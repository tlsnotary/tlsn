//! TLS 1.3 verifier run loop.

use super::MpcCore;
use crate::{
    MpcTlsError,
    config::{curve_from_named_group, named_group_from_curve},
    msg::{Message, ServerHello},
    tls13::{flight_commitment, flush_ks13, parse_client_hello_key_share, parse_server_hello},
};
use hmac_sha256::KeySchedule13;
use key_exchange::PublicKey as KePublicKey;
use mpz_common::Context;
use mpz_memory_core::{Array, MemoryExt, binary::U8};
use serio::stream::IoStreamExt;
use tlsn_core::{connection::TlsVersion, transcript::TlsTranscript};
use tracing::debug;

pub(super) async fn run(
    mut ctx: Context,
    core: MpcCore,
    mut ks13: KeySchedule13,
    c_hs_ref: Array<U8, 32>,
    s_hs_ref: Array<U8, 32>,
) -> Result<(Context, TlsTranscript), MpcTlsError> {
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
    let (
        sent_records,
        recv_records,
        sent,
        close_server_hello,
        flight,
        revealed_c_hs,
        revealed_s_hs,
    ) = loop {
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
                // The MPC-side values are compared against the prover's
                // reveal below; DEAP finalization later checks the same
                // outputs against the ZK side.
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
            Message::Tls13Close {
                sent,
                server_hello,
                flight,
                client_hs_traffic_secret,
                server_hs_traffic_secret,
                metadata,
            } => {
                let (mut sent_records, mut recv_records) =
                    committed_records.take().ok_or_else(|| {
                        MpcTlsError::state("TLS 1.3 close received before record layer commit")
                    })?;
                metadata
                    .apply(&mut sent_records, &mut recv_records)
                    .map_err(MpcTlsError::peer)?;

                break (
                    sent_records,
                    recv_records,
                    sent,
                    server_hello,
                    flight,
                    client_hs_traffic_secret,
                    server_hs_traffic_secret,
                );
            }
            other => {
                return Err(MpcTlsError::state(format!(
                    "unexpected TLS 1.3 message: {other:?}"
                )));
            }
        }
    };

    validate_tls13_close(
        handshake_commitment,
        &flight,
        decoded_secrets,
        revealed_c_hs,
        revealed_s_hs,
    )?;

    let expected_server_hello =
        expected_server_hello.ok_or_else(|| MpcTlsError::hs("server hello not set"))?;
    let expected_sh_hash =
        sh_hash_used.ok_or_else(|| MpcTlsError::hs("handshake transcript hash not set"))?;
    let expected_h3 = server_finished_hash
        .ok_or_else(|| MpcTlsError::hs("tls 1.3 server finished hash not set"))?;
    let joint_client_key =
        joint_client_key.ok_or_else(|| MpcTlsError::hs("joint client key not available"))?;

    validate_tls13_hellos(
        &expected_server_hello,
        &joint_client_key,
        &sent,
        &close_server_hello,
    )?;

    let mut recv_raw = close_server_hello;
    for record in &flight {
        recv_raw.extend_from_slice(record);
    }

    // Decrypts and verifies the flight, both Finished values and
    // CertificateVerify, and derives the real certificate binding.
    let transcript = TlsTranscript::builder()
        .time(time.unwrap_or(0))
        .version(TlsVersion::V1_3)
        .handshake_secrets(revealed_c_hs, revealed_s_hs)
        .tls_sent(&sent)
        .tls_recv(&recv_raw)
        .records_sent(sent_records)
        .records_recv(recv_records)
        .build()
        .map_err(MpcTlsError::other)?;

    validate_tls13_transcript_hashes(
        transcript.tls13_sh_hash(),
        transcript.tls13_sf_hash(),
        expected_sh_hash,
        expected_h3,
    )?;

    Ok((ctx, transcript))
}

/// Checks that the transcript's plaintext hellos match the handshake inputs
/// the verifier relied on for key exchange and committed to.
fn validate_tls13_hellos(
    expected_server_hello: &ServerHello,
    joint_client_key: &KePublicKey,
    sent: &[u8],
    close_server_hello: &[u8],
) -> Result<(), MpcTlsError> {
    // The ServerHello in the transcript must be the one whose key share was
    // used for the joint ECDH.
    let parsed_server_hello = parse_server_hello(close_server_hello)?;
    if parsed_server_hello.random != expected_server_hello.random
        || parsed_server_hello.key != expected_server_hello.key
    {
        return Err(MpcTlsError::peer(
            "TLS 1.3 ServerHello in the transcript does not match the key exchange",
        ));
    }

    // Defense in depth: the ClientHello must carry the joint client key share
    // that the verifier contributed to.
    let expected_group = named_group_from_curve(joint_client_key.curve());
    let client_hello_key = parse_client_hello_key_share(sent, expected_group)?;
    if client_hello_key.group != expected_group || client_hello_key.key != joint_client_key.sec1() {
        return Err(MpcTlsError::peer(
            "TLS 1.3 ClientHello key share does not match the joint client key",
        ));
    }

    Ok(())
}

/// Checks that the transcript's computed key-schedule hashes are the ones that
/// drove the verifier's key schedule.
fn validate_tls13_transcript_hashes(
    transcript_sh_hash: Option<[u8; 32]>,
    transcript_sf_hash: Option<[u8; 32]>,
    expected_sh_hash: [u8; 32],
    expected_h3: [u8; 32],
) -> Result<(), MpcTlsError> {
    let computed_sh_hash = transcript_sh_hash
        .ok_or_else(|| MpcTlsError::other("TLS 1.3 sh hash missing from transcript"))?;
    if computed_sh_hash != expected_sh_hash {
        return Err(MpcTlsError::peer(
            "TLS 1.3 transcript hash h2 does not match the key schedule",
        ));
    }
    let computed_sf_hash = transcript_sf_hash
        .ok_or_else(|| MpcTlsError::other("TLS 1.3 sf hash missing from transcript"))?;
    if computed_sf_hash != expected_h3 {
        return Err(MpcTlsError::peer(
            "TLS 1.3 transcript hash h3 does not match the key schedule",
        ));
    }
    Ok(())
}

/// Validates the TLS 1.3 close data before building the transcript.
///
/// The commitment was made before the prover could learn any secret; replaying
/// exactly these bytes is what makes the handshake transcript immutable. The
/// prover-revealed secrets must also match the DEAP key-schedule outputs; the
/// same outputs are checked against the ZK side when DEAP finalizes.
fn validate_tls13_close(
    handshake_commitment: Option<[u8; 32]>,
    flight: &[Vec<u8>],
    decoded_secrets: Option<([u8; 32], [u8; 32])>,
    revealed_c_hs: [u8; 32],
    revealed_s_hs: [u8; 32],
) -> Result<(), MpcTlsError> {
    let commitment =
        handshake_commitment.ok_or_else(|| MpcTlsError::hs("handshake not committed"))?;
    if flight_commitment(flight) != commitment {
        return Err(MpcTlsError::peer(
            "TLS 1.3 server flight does not match the commitment",
        ));
    }

    let (decoded_c_hs, decoded_s_hs) =
        decoded_secrets.ok_or_else(|| MpcTlsError::hs("handshake secret is not decoded"))?;
    if decoded_c_hs != revealed_c_hs || decoded_s_hs != revealed_s_hs {
        return Err(MpcTlsError::peer(
            "prover-supplied TLS 1.3 handshake traffic secrets do not match the DEAP output",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{validate_tls13_close, validate_tls13_hellos, validate_tls13_transcript_hashes};
    use crate::{msg::ServerHello, tls13::flight_commitment};
    use key_exchange::{Curve, PublicKey as KePublicKey};
    use tls_core::{
        key::PublicKey,
        msgs::{
            base::Payload,
            codec::Codec,
            enums::{
                CipherSuite, Compression, ContentType as TlsContentType, HandshakeType, NamedGroup,
                ProtocolVersion,
            },
            handshake::{
                ClientExtension, ClientHelloPayload, HandshakeMessagePayload, HandshakePayload,
                KeyShareEntry, Random, ServerExtension, ServerHelloPayload, SessionID,
            },
            message::OpaqueMessage,
        },
    };

    fn wire_handshake(payload: &[u8]) -> Vec<u8> {
        OpaqueMessage {
            typ: TlsContentType::Handshake,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(payload.to_vec()),
        }
        .encode()
    }

    fn server_hello_record(random: [u8; 32], group: NamedGroup, key: &[u8]) -> Vec<u8> {
        let message = HandshakeMessagePayload {
            typ: HandshakeType::ServerHello,
            payload: HandshakePayload::ServerHello(ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random(random),
                session_id: SessionID::empty(),
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                compression_method: Compression::Null,
                extensions: vec![ServerExtension::KeyShare(KeyShareEntry::new(group, key))],
            }),
        };
        wire_handshake(&message.get_encoding())
    }

    fn client_hello_record(group: NamedGroup, key: &[u8]) -> Vec<u8> {
        let message = HandshakeMessagePayload {
            typ: HandshakeType::ClientHello,
            payload: HandshakePayload::ClientHello(ClientHelloPayload {
                client_version: ProtocolVersion::TLSv1_2,
                random: Random([0x11; 32]),
                session_id: SessionID::empty(),
                cipher_suites: vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
                compression_methods: vec![Compression::Null],
                extensions: vec![ClientExtension::KeyShare(vec![KeyShareEntry::new(
                    group, key,
                )])],
            }),
        };
        wire_handshake(&message.get_encoding())
    }

    fn hello_fixture() -> (ServerHello, KePublicKey, Vec<u8>, Vec<u8>) {
        let group = NamedGroup::secp256r1;
        let key = vec![0x04; 65];
        let server = ServerHello {
            random: [0xab; 32],
            key: PublicKey::new(group, &key),
        };
        let joint = KePublicKey::new(Curve::P256, key.clone());
        let sent = client_hello_record(group, &key);
        let server_hello = server_hello_record([0xab; 32], group, &key);
        (server, joint, sent, server_hello)
    }

    #[test]
    fn hello_binding_accepts_matching_server_and_client_hellos() {
        let (server, joint, sent, server_hello) = hello_fixture();

        validate_tls13_hellos(&server, &joint, &sent, &server_hello).unwrap();
    }

    #[test]
    fn hello_binding_rejects_server_hello_mismatch() {
        let (server, joint, sent, server_hello) = hello_fixture();

        let wrong_random = ServerHello {
            random: [0xcd; 32],
            ..server.clone()
        };
        let err = validate_tls13_hellos(&wrong_random, &joint, &sent, &server_hello).unwrap_err();
        assert!(err.to_string().contains("ServerHello in the transcript"));

        let wrong_key = ServerHello {
            random: server.random,
            key: PublicKey::new(NamedGroup::secp256r1, &[0x05; 65]),
        };
        let err = validate_tls13_hellos(&wrong_key, &joint, &sent, &server_hello).unwrap_err();
        assert!(err.to_string().contains("ServerHello in the transcript"));
    }

    #[test]
    fn hello_binding_rejects_client_hello_key_share_mismatch() {
        let (server, joint, _sent, server_hello) = hello_fixture();
        let wrong_sent = client_hello_record(NamedGroup::secp256r1, &[0x05; 65]);

        let err = validate_tls13_hellos(&server, &joint, &wrong_sent, &server_hello).unwrap_err();
        assert!(err.to_string().contains("ClientHello key share"));
    }

    #[test]
    fn transcript_hash_binding_accepts_matching_hashes() {
        let sh = [0x12; 32];
        let sf = [0x34; 32];
        validate_tls13_transcript_hashes(Some(sh), Some(sf), sh, sf).unwrap();
    }

    #[test]
    fn transcript_hash_binding_rejects_missing_or_mismatched_h2() {
        let sh = [0x12; 32];
        let sf = [0x34; 32];

        assert!(
            validate_tls13_transcript_hashes(None, Some(sf), sh, sf)
                .unwrap_err()
                .to_string()
                .contains("sh hash missing")
        );

        let err = validate_tls13_transcript_hashes(Some([0x99; 32]), Some(sf), sh, sf).unwrap_err();
        assert!(err.to_string().contains("transcript hash h2"));
    }

    #[test]
    fn transcript_hash_binding_rejects_missing_or_mismatched_h3() {
        let sh = [0x12; 32];
        let sf = [0x34; 32];

        assert!(
            validate_tls13_transcript_hashes(Some(sh), None, sh, sf)
                .unwrap_err()
                .to_string()
                .contains("sf hash missing")
        );

        let err = validate_tls13_transcript_hashes(Some(sh), Some([0x99; 32]), sh, sf).unwrap_err();
        assert!(err.to_string().contains("transcript hash h3"));
    }

    #[test]
    fn close_validation_accepts_matching_commitment_and_secrets() {
        let flight = vec![b"server flight".to_vec()];
        let commitment = flight_commitment(&flight);
        let secrets = ([0x11; 32], [0x22; 32]);

        validate_tls13_close(
            Some(commitment),
            &flight,
            Some(secrets),
            secrets.0,
            secrets.1,
        )
        .unwrap();
    }

    #[test]
    fn close_validation_rejects_missing_or_mismatched_commitment() {
        let flight = vec![b"server flight".to_vec()];
        let secrets = ([0x11; 32], [0x22; 32]);

        assert!(validate_tls13_close(None, &flight, Some(secrets), secrets.0, secrets.1).is_err());

        let wrong_commitment = [0x33; 32];
        let err = validate_tls13_close(
            Some(wrong_commitment),
            &flight,
            Some(secrets),
            secrets.0,
            secrets.1,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("server flight does not match the commitment")
        );
    }

    #[test]
    fn close_validation_rejects_tampered_flight() {
        let flight = vec![b"server flight".to_vec()];
        let commitment = flight_commitment(&flight);
        let secrets = ([0x11; 32], [0x22; 32]);

        let mut tampered = flight.clone();
        tampered[0][0] ^= 0x01;
        let err = validate_tls13_close(
            Some(commitment),
            &tampered,
            Some(secrets),
            secrets.0,
            secrets.1,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("server flight does not match the commitment")
        );
    }

    #[test]
    fn close_validation_rejects_missing_mismatched_secrets() {
        let flight = vec![b"server flight".to_vec()];
        let commitment = flight_commitment(&flight);
        let secrets = ([0x11; 32], [0x22; 32]);

        assert!(
            validate_tls13_close(Some(commitment), &flight, None, secrets.0, secrets.1).is_err()
        );

        let err = validate_tls13_close(
            Some(commitment),
            &flight,
            Some(secrets),
            [0x44; 32],
            secrets.1,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("handshake traffic secrets do not match the DEAP output")
        );

        let err = validate_tls13_close(
            Some(commitment),
            &flight,
            Some(secrets),
            secrets.0,
            [0x44; 32],
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("handshake traffic secrets do not match the DEAP output")
        );
    }
}
