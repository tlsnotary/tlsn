//! TLS 1.2 verifier run loop.

use super::MpcCore;
use crate::{
    MpcTlsError,
    config::curve_from_named_group,
    msg::{Message, ServerHello},
    tls12::{flush_prf, verify_transcript},
};
use hmac_sha256::Prf;
use key_exchange::PublicKey as KePublicKey;
use mpz_common::Context;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::DecodeFutureTyped;
use serio::stream::IoStreamExt;
use tlsn_core::{
    connection::{CertBinding, CertBindingV1_2, TlsVersion},
    transcript::{ServerFinishedTranscriptHash, TlsTranscript},
};
use tracing::debug;

pub(super) async fn run(
    mut ctx: Context,
    core: MpcCore,
    mut prf: Prf,
    mut cf_vd_fut: DecodeFutureTyped<BitVec, [u8; 12]>,
    mut sf_vd_fut: DecodeFutureTyped<BitVec, [u8; 12]>,
) -> Result<(Context, TlsTranscript), MpcTlsError> {
    let MpcCore {
        vm,
        mut ke,
        pms_out,
        mut record_layer,
    } = core;
    let pms_out =
        pms_out.ok_or_else(|| MpcTlsError::state("padded PMS output is not allocated"))?;

    let mut client_random = None;
    let mut server_hello: Option<ServerHello> = None;
    // Time at which the server hello was received. This is the verifier's
    // own clock and is used as the connection start time, rather than any
    // time supplied by the prover.
    let mut time = None;
    let mut expected_cf_vd = None;
    let mut expected_sf_vd = None;
    let mut sf_hash = None;

    loop {
        let msg: Message = ctx.io_mut().expect_next().await?;
        match msg {
            Message::SetClientRandom(random) => {
                if client_random.is_some() {
                    return Err(MpcTlsError::hs("client random already set"));
                }

                prf.set_client_random(random);
                client_random = Some(random);
            }
            Message::ServerHello(hello) => {
                if server_hello.is_some() {
                    return Err(MpcTlsError::hs("server hello already set"));
                }

                time = Some(
                    web_time::UNIX_EPOCH
                        .elapsed()
                        .expect("system time is available")
                        .as_secs(),
                );

                prf.set_server_random(hello.random)?;

                let curve = curve_from_named_group(hello.key.group)
                    .ok_or_else(|| MpcTlsError::hs("unsupported server key group"))?;
                let mut ke = ke
                    .take()
                    .ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;

                ke.set_server_key(KePublicKey::new(curve, hello.key.key.clone()))?;

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;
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

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;

                    ke.assign(&mut *vm)?;
                    vm.flush(&mut ctx).await.map_err(MpcTlsError::preprocess)?;
                    flush_prf(&mut prf, &mut *vm, &mut ctx).await?;
                }

                ke.finalize().await?;
                record_layer.setup(&mut ctx).await?;

                server_hello = Some(hello);
            }
            Message::ClientFinishedVd(handshake_hash) => {
                if expected_cf_vd.is_some() {
                    return Err(MpcTlsError::hs("client finished VD already computed"));
                }

                prf.set_cf_hash(handshake_hash)?;

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                    flush_prf(&mut prf, &mut *vm, &mut ctx).await?;
                }

                expected_cf_vd = Some(
                    cf_vd_fut
                        .try_recv()
                        .map_err(MpcTlsError::hs)?
                        .ok_or(MpcTlsError::hs("client finished VD not computed"))?,
                );
            }
            Message::ServerFinishedVd(handshake_hash) => {
                if expected_sf_vd.is_some() {
                    return Err(MpcTlsError::hs("server finished VD already computed"));
                }

                sf_hash = Some(ServerFinishedTranscriptHash::new(handshake_hash));
                prf.set_sf_hash(handshake_hash)?;

                {
                    let mut vm = vm
                        .try_lock()
                        .map_err(|_| MpcTlsError::other("VM lock is held"))?;
                    flush_prf(&mut prf, &mut *vm, &mut ctx).await?;
                }

                expected_sf_vd = Some(
                    sf_vd_fut
                        .try_recv()
                        .map_err(MpcTlsError::hs)?
                        .ok_or(MpcTlsError::hs("server finished VD not computed"))?,
                );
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
                break;
            }
            other => {
                return Err(MpcTlsError::state(format!(
                    "unexpected TLS 1.2 message: {other:?}"
                )));
            }
        }
    }

    debug!("committing");

    let (sent_records, recv_records) = record_layer.commit(&mut ctx, vm).await?;

    debug!("committed");

    let server_hello = server_hello.ok_or(MpcTlsError::hs("server hello not set"))?;
    let client_random = client_random.ok_or(MpcTlsError::hs("client random not set"))?;
    let time = time.ok_or(MpcTlsError::hs("server hello time not set"))?;
    let expected_cf_vd =
        expected_cf_vd.ok_or(MpcTlsError::hs("client finished VD not computed"))?;
    let expected_sf_vd =
        expected_sf_vd.ok_or(MpcTlsError::hs("server finished VD not computed"))?;
    let sf_hash = sf_hash.ok_or(MpcTlsError::hs("server finished hash not set"))?;

    let binding = CertBinding::V1_2(CertBindingV1_2 {
        client_random,
        server_random: server_hello.random,
        server_ephemeral_key: server_hello
            .key
            .try_into()
            .expect("only supported key scheme should have been accepted"),
    });

    let transcript = TlsTranscript::builder()
        .time(time)
        .version(TlsVersion::V1_2)
        .certificate_binding(binding)
        .server_finished_transcript_hash(sf_hash)
        .records_sent(sent_records)
        .records_recv(recv_records)
        .build()
        .map_err(MpcTlsError::other)?;

    verify_transcript(&transcript, expected_cf_vd, expected_sf_vd)?;

    Ok((ctx, transcript))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Role;
    use crate::record_layer::RecordLayer;
    use crate::record_layer::aead::MpcAesGcm;
    use hmac_sha256::{MSMode, PrfConfig};
    use mpz_common::context::test_st_context;
    use mpz_core::{Block, bitvec::BitVec};
    use mpz_ideal_vm::IdealVm;
    use mpz_memory_core::{DecodeFuture, DecodeFutureTyped, Slice};
    use mpz_share_conversion::ideal::ideal_share_convert;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    fn never(_: BitVec) -> [u8; 12] {
        panic!("decode future must not be polled before the PMS output check")
    }

    fn dummy_future() -> DecodeFutureTyped<BitVec, [u8; 12]> {
        let (fut, _op) = DecodeFuture::new(Slice::from_range_unchecked(0..0));
        DecodeFutureTyped::new(fut, never)
    }

    #[tokio::test]
    async fn tls12_run_requires_allocated_pms_output() {
        let (ctx, _peer_ctx) = test_st_context(1024);
        let vm: crate::Vm = Arc::new(Mutex::new(IdealVm::new()));
        let mut rng = StdRng::seed_from_u64(11);
        let (enc_c, _) =
            ideal_share_convert::<mpz_fields::gf2_128::Gf2_128>(Block::random(&mut rng));
        let (dec_c, _) =
            ideal_share_convert::<mpz_fields::gf2_128::Gf2_128>(Block::random(&mut rng));
        let record_layer = RecordLayer::new(
            Role::Follower,
            MpcAesGcm::new(enc_c, Role::Follower),
            MpcAesGcm::new(dec_c, Role::Follower),
        );
        let core = MpcCore {
            vm,
            ke: None,
            pms_out: None,
            record_layer,
        };
        let prf = Prf::new(PrfConfig::new(
            hmac_sha256::NetworkMode::Normal,
            MSMode::Standard,
        ));

        let err = run(ctx, core, prf, dummy_future(), dummy_future())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("padded PMS output is not allocated")
        );
    }
}
