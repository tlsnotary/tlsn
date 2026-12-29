//! TLS 1.3 verifier run loop.

use super::MpcCore;
use crate::tls13::PendingTls13Transcript;
use crate::{
    MpcTlsError,
    config::curve_from_named_group,
    msg::{Message, ServerHello},
    tls13::flush_ks13,
};
use hmac_sha256::KeySchedule13;
use key_exchange::PublicKey as KePublicKey;
use mpz_common::Context;
use mpz_memory_core::{Array, MemoryExt, binary::U8};
use serio::stream::IoStreamExt;
use tracing::debug;

pub(super) async fn run(
    mut ctx: Context,
    core: MpcCore,
    mut ks13: KeySchedule13,
    c_hs_ref: Array<U8, 32>,
    s_hs_ref: Array<U8, 32>,
) -> Result<(Context, PendingTls13Transcript), MpcTlsError> {
    let MpcCore {
        vm,
        mut ke,
        pms_out,
        mut record_layer,
    } = core;
    let pms_out =
        pms_out.ok_or_else(|| MpcTlsError::state("padded PMS output is not allocated"))?;

    let mut expected_server_hello: Option<ServerHello> = None;
    let mut sh_hash_used: Option<[u8; 32]> = None;
    let mut joint_client_key: Option<KePublicKey> = None;
    let mut server_finished_hash: Option<[u8; 32]> = None;
    // Time at which the server hello was received. This is the verifier's
    // own clock and is used as the connection start time, rather than any
    // time supplied by the prover.
    let mut time = None;
    let mut handshake_commitment: Option<[u8; 32]> = None;
    let mut decoded_secrets: Option<([u8; 32], [u8; 32])> = None;

    let mut committed_records = None;
    let (sent_records, recv_records) = loop {
        let msg: Message = ctx.io_mut().expect_next().await?;
        match msg {
            Message::ServerHello13 {
                hello,
                sh_hash,
                leader_key_share,
            } => {
                if expected_server_hello.is_some() {
                    return Err(MpcTlsError::hs("server hello already set"));
                }

                time = Some(
                    web_time::UNIX_EPOCH
                        .elapsed()
                        .expect("system time is available")
                        .as_secs(),
                );

                let curve = curve_from_named_group(hello.key.group)
                    .ok_or_else(|| MpcTlsError::hs("unsupported server key group"))?;

                let mut ke = ke
                    .take()
                    .ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;

                ke.set_server_key(KePublicKey::new(curve, hello.key.key.clone()))?;

                // Compute the joint client key from the follower's own share
                // and the leader's public share sent in this TLS 1.3 message.
                let leader_curve = curve_from_named_group(leader_key_share.group)
                    .ok_or_else(|| MpcTlsError::hs("unsupported leader key group"))?;
                let leader_key = KePublicKey::new(leader_curve, leader_key_share.key.clone());
                joint_client_key = Some(ke.local_key()?.combine(&leader_key)?);
                sh_hash_used = Some(sh_hash);

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                    ks13.set_shared_secret_len(&mut *vm, curve.byte_size())?;
                    ke.alloc_vm(&mut *vm, pms_out)?;
                }

                let vm_join = vm.clone();
                let (_, mut ke) = ctx
                    .try_join(
                        move |ctx| {
                            Box::pin(async move {
                                let mut vm = vm_join
                                    .try_lock_owned()
                                    .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                                vm.preprocess(ctx).await.map_err(MpcTlsError::preprocess)?;
                                Ok::<_, MpcTlsError>(())
                            })
                        },
                        move |ctx| {
                            Box::pin(async move {
                                let mut ke = ke;
                                ke.compute_shares(ctx).await?;
                                Ok::<_, MpcTlsError>(ke)
                            })
                        },
                    )
                    .await
                    .map_err(MpcTlsError::preprocess)??;

                ks13.set_sh_hash(sh_hash)?;

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;

                    ke.assign(&mut *vm)?;
                    vm.flush(&mut ctx).await.map_err(MpcTlsError::preprocess)?;
                    flush_ks13(&mut ks13, &mut *vm, &mut ctx).await?;
                }

                ke.finalize().await?;

                expected_server_hello = Some(hello);
            }
            Message::Tls13ServerFinishedHash(hash) => {
                if server_finished_hash.is_some() {
                    return Err(MpcTlsError::hs("tls 1.3 server finished hash already set"));
                }

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                    ks13.set_sf_hash(hash)?;
                    flush_ks13(&mut ks13, &mut *vm, &mut ctx).await?;
                }

                server_finished_hash = Some(hash);

                // Set up the record layer against the TLS 1.3 app keys.
                record_layer.setup(&mut ctx).await?;
            }
            Message::HandshakeCommit(commitment) => {
                if handshake_commitment.is_some() {
                    return Err(MpcTlsError::hs("handshake flight already committed"));
                }
                if sh_hash_used.is_none() {
                    return Err(MpcTlsError::hs("server hello not set before commit"));
                }

                let mut vm = vm
                    .try_lock()
                    .map_err(|_| MpcTlsError::other("VM lock is held"))?;

                // Decode the actual handshake traffic secrets through DEAP.
                // These remain verifier-side and are retained until the
                // deferred handshake flight is opened; DEAP finalization
                // checks the same outputs against the ZK side.
                let mut c_hs_fut = vm.decode(c_hs_ref).map_err(MpcTlsError::hs)?;
                let mut s_hs_fut = vm.decode(s_hs_ref).map_err(MpcTlsError::hs)?;
                vm.execute_all(&mut ctx).await.map_err(MpcTlsError::hs)?;

                let client = c_hs_fut
                    .try_recv()
                    .map_err(MpcTlsError::hs)?
                    .ok_or_else(|| MpcTlsError::hs("client handshake secret is not decoded"))?;
                let server = s_hs_fut
                    .try_recv()
                    .map_err(MpcTlsError::hs)?
                    .ok_or_else(|| MpcTlsError::hs("server handshake secret is not decoded"))?;
                decoded_secrets = Some((client, server));

                handshake_commitment = Some(commitment);
            }
            Message::Encrypt(encrypt) => {
                record_layer.push_encrypt(
                    encrypt.typ,
                    encrypt.version,
                    encrypt.len,
                    encrypt.plaintext,
                )?;
            }
            Message::Decrypt(decrypt) => {
                record_layer.push_decrypt(decrypt.typ, decrypt.version, decrypt.payload)?;
            }
            Message::StartTraffic => {
                record_layer.start_traffic();
            }
            Message::Flush { is_decrypting } => {
                record_layer
                    .flush(&mut ctx, vm.clone(), is_decrypting)
                    .await?;
                debug!("flushed record layer");
            }
            Message::CloseConnection => {
                if committed_records.is_some() {
                    return Err(MpcTlsError::state("record layer already committed"));
                }

                debug!("committing");

                committed_records = Some(record_layer.commit(&mut ctx, vm.clone()).await?);

                debug!("committed");
            }
            Message::Tls13Close { metadata } => {
                let (mut sent_records, mut recv_records) =
                    committed_records.take().ok_or_else(|| {
                        MpcTlsError::state("TLS 1.3 close received before record layer commit")
                    })?;
                metadata
                    .apply(&mut sent_records, &mut recv_records)
                    .map_err(MpcTlsError::peer)?;

                break (sent_records, recv_records);
            }
            other => {
                return Err(MpcTlsError::state(format!(
                    "unexpected TLS 1.3 message: {other:?}"
                )));
            }
        }
    };

    let flight_commitment =
        handshake_commitment.ok_or_else(|| MpcTlsError::hs("handshake not committed"))?;
    let (c_hs, s_hs) =
        decoded_secrets.ok_or_else(|| MpcTlsError::hs("handshake secret is not decoded"))?;

    let expected_server_hello =
        expected_server_hello.ok_or_else(|| MpcTlsError::hs("server hello not set"))?;
    let expected_sh_hash =
        sh_hash_used.ok_or_else(|| MpcTlsError::hs("handshake transcript hash not set"))?;
    let expected_h3 = server_finished_hash
        .ok_or_else(|| MpcTlsError::hs("tls 1.3 server finished hash not set"))?;
    let joint_client_key =
        joint_client_key.ok_or_else(|| MpcTlsError::hs("joint client key not available"))?;

    Ok((
        ctx,
        PendingTls13Transcript {
            time: time.unwrap_or(0),
            expected_server_hello,
            joint_client_key,
            records_sent: sent_records,
            records_recv: recv_records,
            c_hs,
            s_hs,
            sh_hash: expected_sh_hash,
            sf_hash: expected_h3,
            flight_commitment,
        },
    ))
}
