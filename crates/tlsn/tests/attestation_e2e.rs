//! End-to-end attestation presentation tests across a live TLS session.
//!
//! These exercise the full path from a real prover/verifier TLS session through
//! attestation creation, presentation proof construction, and presentation
//! verification for proxy and MPC modes across TLS 1.2 and TLS 1.3. They are
//! gated on `tlsn_insecure` so the MPC setup is cheap.

#![cfg(tlsn_insecure)]

use tlsn::{
    Session,
    attestation::{
        Attestation, AttestationConfig, CryptoProvider,
        connection::FlightCommitment,
        request::{Request as AttestationRequest, RequestConfig},
        signing::SignatureAlgId,
    },
    config::{
        prove::ProveConfig,
        prover::ProverConfig,
        tls_commit::{mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
        verifier::VerifierConfig,
    },
    connection::{ConnectionInfo, DnsName, HandshakeData, ServerName, TlsVersion},
    hash::HashAlgId,
    prover::ProverOutput,
    transcript::{
        Direction, ServerFinishedTranscriptHash, Tls12HandshakeTranscript, TlsTranscript,
        Transcript, TranscriptCommitConfig, TranscriptCommitment, TranscriptCommitmentKind,
    },
    verifier::{ServerCertVerifier, Tls13DeferredEvidence, VerifierCommitStart, VerifierOutput},
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture::{
    SupportedProtocolVersion, TLS12_ONLY, TLS13_ONLY, bind_with_versions,
    bind_with_versions_and_client_auth,
};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_DOMAIN};
use tokio_util::compat::TokioAsyncReadCompatExt;

#[allow(dead_code)]
mod utils;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Proxy,
    Mpc,
}

struct ProverData {
    transcript: Transcript,
    tls_transcript: TlsTranscript,
    tls12_handshake_transcript: Option<Tls12HandshakeTranscript>,
    tls13_handshake_sent: Option<Vec<u8>>,
    tls13_handshake_server_hello: Option<Vec<u8>>,
    tls13_handshake_flight: Option<Vec<Vec<u8>>>,
    tls13_handshake_secrets: Option<mpc_tls::HandshakeTrafficSecrets>,
    tls13_handshake_flight_commitment: Option<[u8; 32]>,
    tls13_handshake_key_exchange_binding: Option<tlsn_core::tls13::Tls13KeyExchangeBinding>,
    tls13_sh_hash: Option<[u8; 32]>,
    tls13_sf_hash: Option<[u8; 32]>,
    output: ProverOutput,
}

struct NotaryData {
    connection_info: ConnectionInfo,
    tls_transcript: Option<TlsTranscript>,
    tls13_evidence: Option<Tls13DeferredEvidence>,
    transcript_commitments: Vec<TranscriptCommitment>,
}

fn provider() -> CryptoProvider {
    let mut provider = CryptoProvider::default();
    provider.signer.set_secp256k1(&[42u8; 32]).unwrap();
    provider.cert = ServerCertVerifier::new(&RootCertStore {
        roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
    })
    .unwrap();
    provider
}

async fn run_attestation_presentation(mode: Mode, tls_version: TlsVersion, client_auth: bool) {
    let provider = provider();
    let server_name = ServerName::Dns(SERVER_DOMAIN.try_into().unwrap());
    let server_versions: &'static [&'static SupportedProtocolVersion] = match tls_version {
        TlsVersion::V1_2 => TLS12_ONLY,
        TlsVersion::V1_3 => TLS13_ONLY,
    };

    let proxy_config = ProxyTlsConfig::builder()
        .server_name(DnsName::try_from(SERVER_DOMAIN).unwrap())
        .tls_version(tls_version)
        .build()
        .unwrap();
    let mpc_config = MpcTlsConfig::builder()
        .max_sent_data(1 << 12)
        .max_sent_records(4)
        .max_recv_data(1 << 14)
        .max_recv_data_online(1 << 10)
        .max_recv_records_online(6)
        .tls_version(tls_version)
        .build()
        .unwrap();

    let (prover_socket, verifier_socket) = tokio::io::duplex(2 << 23);
    let mut session_p = Session::new(prover_socket.compat());
    let mut session_v = Session::new(verifier_socket.compat());

    let prover = session_p
        .new_prover(ProverConfig::builder().build().unwrap())
        .unwrap();
    let verifier = session_v
        .new_verifier(
            VerifierConfig::builder()
                .root_store(RootCertStore {
                    roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
                })
                .build()
                .unwrap(),
        )
        .unwrap();

    let (session_p_driver, session_p_handle) = session_p.split();
    let (session_v_driver, session_v_handle) = session_v.split();

    let session_p_task = tokio::spawn(session_p_driver);
    let session_v_task = tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = if client_auth {
        tokio::spawn(bind_with_versions_and_client_auth(
            server_socket.compat(),
            server_versions,
        ))
    } else {
        tokio::spawn(bind_with_versions(server_socket.compat(), server_versions))
    };
    let (prover_server_socket, verifier_server_socket) = match mode {
        Mode::Mpc => (Some(client_socket), None),
        Mode::Proxy => (None, Some(client_socket)),
    };

    let prover_fut = async move {
        let mut prover = match mode {
            Mode::Proxy => utils::run_prover_proxy(proxy_config, prover, client_auth).await,
            Mode::Mpc => {
                utils::run_prover_mpc(
                    mpc_config,
                    prover,
                    prover_server_socket.unwrap(),
                    client_auth,
                )
                .await
            }
        };

        let transcript = prover.transcript().clone();
        let tls_transcript = prover.tls_transcript().clone();
        let tls12_handshake_transcript = prover.tls12_handshake_transcript().cloned();
        let tls13_handshake_sent = prover.tls13_handshake_sent().map(ToOwned::to_owned);
        let tls13_handshake_server_hello =
            prover.tls13_handshake_server_hello().map(ToOwned::to_owned);
        let tls13_handshake_flight = prover
            .tls13_handshake_flight()
            .map(|flight| flight.to_vec());
        let tls13_handshake_secrets = prover.tls13_handshake_traffic_secrets();
        let tls13_handshake_flight_commitment = prover.tls13_handshake_flight_commitment();
        let tls13_handshake_key_exchange_binding =
            prover.tls13_handshake_key_exchange_binding().unwrap();
        let tls13_sh_hash = prover.tls_transcript().tls13_sh_hash();
        let tls13_sf_hash = prover.tls_transcript().tls13_sf_hash();

        let sent_len = transcript.sent().len();
        let recv_len = transcript.received().len();
        let kind = TranscriptCommitmentKind::Hash {
            alg: HashAlgId::SHA256,
        };
        let mut commit_builder = TranscriptCommitConfig::builder(&transcript);
        commit_builder
            .commit_with_kind(&(0..sent_len), Direction::Sent, kind)
            .unwrap();
        commit_builder
            .commit_with_kind(&(0..recv_len), Direction::Received, kind)
            .unwrap();
        let commit_config = commit_builder.build().unwrap();

        let mut prove_builder = ProveConfig::builder(&transcript);
        match mode {
            Mode::Proxy => {
                prove_builder.server_identity();
            }
            Mode::Mpc => {
                prove_builder.hide_server_identity();
            }
        }
        prove_builder.reveal_sent(&(0..sent_len)).unwrap();
        prove_builder.reveal_recv(&(0..recv_len)).unwrap();
        prove_builder.transcript_commit(commit_config);
        let prove_config = prove_builder.build().unwrap();

        let output = prover.prove(&prove_config).await.unwrap();
        prover.close().await.unwrap();

        ProverData {
            transcript,
            tls_transcript,
            tls12_handshake_transcript,
            tls13_handshake_sent,
            tls13_handshake_server_hello,
            tls13_handshake_flight,
            tls13_handshake_secrets,
            tls13_handshake_flight_commitment,
            tls13_handshake_key_exchange_binding,
            tls13_sh_hash,
            tls13_sf_hash,
            output,
        }
    };

    let verifier_fut = async move {
        let verifier = verifier.commit().await.unwrap();
        let verifier = match verifier {
            VerifierCommitStart::Proxy(verifier) => verifier
                .accept()
                .await
                .unwrap()
                .run(verifier_server_socket.unwrap().compat())
                .await
                .unwrap(),
            VerifierCommitStart::Mpc(verifier) => {
                assert!(verifier_server_socket.is_none());
                verifier.accept().await.unwrap().run().await.unwrap()
            }
        };

        let (
            VerifierOutput {
                transcript_commitments,
                ..
            },
            verifier,
        ) = verifier.verify().await.unwrap().accept().await.unwrap();

        let connection_info = ConnectionInfo {
            time: verifier.connection_time(),
            version: verifier.tls_version(),
            transcript_length: verifier.transcript_length(),
        };
        let tls_transcript = verifier.tls_transcript().cloned();
        let tls13_evidence = verifier.tls13_evidence();
        verifier.close().await.unwrap();

        NotaryData {
            connection_info,
            tls_transcript,
            tls13_evidence,
            transcript_commitments,
        }
    };

    let (prover, notary) = tokio::join!(prover_fut, verifier_fut);

    session_p_handle.close();
    session_v_handle.close();
    let _ = session_p_task.await.unwrap();
    let _ = session_v_task.await.unwrap();
    server_task.await.unwrap().unwrap();

    assert_eq!(
        prover.tls_transcript.version(),
        tls_version,
        "prover negotiated version mismatch in {mode:?}"
    );
    assert_eq!(
        notary.connection_info.version, tls_version,
        "notary observed version mismatch in {mode:?}"
    );
    if mode == Mode::Mpc && tls_version == TlsVersion::V1_3 {
        // In hidden-identity MPC mode the notary must attest only the deferred
        // handshake anchors. The raw handshake (including any client auth
        // flight) is disclosed only to the presentation verifier.
        assert!(
            notary.tls_transcript.is_none(),
            "notary must not obtain the raw TLS 1.3 handshake transcript"
        );
        assert!(notary.tls13_evidence.is_some());
    }
    assert_eq!(
        notary.connection_info.transcript_length.sent as usize,
        prover.transcript.sent().len(),
        "sent transcript length mismatch in {mode:?} {tls_version:?}"
    );
    assert_eq!(
        notary.connection_info.transcript_length.received as usize,
        prover.transcript.received().len(),
        "received transcript length mismatch in {mode:?} {tls_version:?}"
    );

    // Build the attestation request from the prover's session secrets.
    let request_config = RequestConfig::default();
    let mut request_builder = AttestationRequest::builder(&request_config);
    request_builder
        .server_name(server_name.clone())
        .handshake_data(HandshakeData {
            certs: prover
                .tls_transcript
                .server_cert_chain()
                .expect("server cert chain is present")
                .to_vec(),
            sig: prover
                .tls_transcript
                .server_signature()
                .expect("server signature is present")
                .clone(),
            binding: prover.tls_transcript.certificate_binding().clone(),
        })
        .transcript(prover.transcript.clone())
        .transcript_commitments(
            prover.output.transcript_secrets,
            prover.output.transcript_commitments,
        );

    match tls_version {
        TlsVersion::V1_2 => {
            let handshake_transcript = prover.tls12_handshake_transcript.ok_or_else(|| {
                format!("{mode:?} TLS 1.2 prover did not expose handshake transcript")
            });
            request_builder.handshake_transcript(handshake_transcript.unwrap());
        }
        TlsVersion::V1_3 => {
            let (
                Some(sf_hash),
                Some(sent),
                Some(server_hello),
                Some(flight),
                Some(secrets),
                Some(flight_commitment),
                Some(key_exchange_binding),
                Some(sh_hash),
            ) = (
                prover.tls13_sf_hash,
                prover.tls13_handshake_sent,
                prover.tls13_handshake_server_hello,
                prover.tls13_handshake_flight,
                prover.tls13_handshake_secrets,
                prover.tls13_handshake_flight_commitment,
                prover.tls13_handshake_key_exchange_binding,
                prover.tls13_sh_hash,
            )
            else {
                panic!("{mode:?} TLS 1.3 prover did not expose handshake evidence");
            };
            request_builder
                .tls13_handshake_raw(sent, server_hello, flight)
                .tls13_handshake_traffic_secrets(secrets.client, secrets.server)
                .server_hello_transcript_hash(sh_hash)
                .server_finished_transcript_hash(ServerFinishedTranscriptHash::new(sf_hash))
                .flight_commitment(FlightCommitment::new(flight_commitment))
                .tls13_key_exchange_binding(key_exchange_binding);
        }
    }

    let (request, secrets) = request_builder.build(&provider).unwrap();

    // Notary builds the attestation from its own verified session view.
    let attestation_config = AttestationConfig::builder()
        .supported_signature_algs([SignatureAlgId::SECP256K1])
        .build()
        .unwrap();
    let mut attestation_builder = Attestation::builder(&attestation_config)
        .accept_request(request.clone())
        .unwrap();
    attestation_builder
        .connection_info(notary.connection_info.clone())
        .transcript_commitments(notary.transcript_commitments);

    match tls_version {
        TlsVersion::V1_2 => {
            let tls_transcript = notary
                .tls_transcript
                .expect("TLS 1.2 verifier transcript is present");
            attestation_builder
                .cert_binding(tls_transcript.certificate_binding().clone())
                .unwrap();
            if let Some(hash) = tls_transcript.server_finished_transcript_hash() {
                attestation_builder.server_finished_transcript_hash(*hash);
            }
        }
        TlsVersion::V1_3 => {
            let evidence = notary
                .tls13_evidence
                .expect("TLS 1.3 verifier did not expose attestation evidence");
            attestation_builder
                .server_hello_transcript_hash(evidence.server_hello_transcript_hash())
                .unwrap()
                .server_finished_transcript_hash(evidence.server_finished_transcript_hash())
                .tls13_handshake_traffic_secrets(
                    evidence.client_handshake_traffic_secret(),
                    evidence.server_handshake_traffic_secret(),
                )
                .unwrap()
                .flight_commitment(FlightCommitment::new(evidence.flight_commitment()))
                .unwrap()
                .key_exchange_binding(evidence.key_exchange_binding().clone())
                .unwrap();
        }
    }

    let attestation = attestation_builder.build(&provider).unwrap();
    request.validate(&attestation, &provider).unwrap();

    let sent_len = secrets.transcript().sent().len();
    let recv_len = secrets.transcript().received().len();
    let mut proof_builder = secrets.transcript_proof_builder();
    proof_builder
        .reveal(&(0..sent_len), Direction::Sent)
        .unwrap();
    proof_builder
        .reveal(&(0..recv_len), Direction::Received)
        .unwrap();
    let transcript_proof = proof_builder.build().unwrap();

    let mut presentation_builder = attestation.presentation_builder(&provider);
    presentation_builder
        .identity_proof(secrets.identity_proof())
        .transcript_proof(transcript_proof);
    let presentation = presentation_builder.build().unwrap();

    let output = presentation.verify(&provider).unwrap_or_else(|err| {
        panic!("presentation verification failed in {mode:?} {tls_version:?}: {err}")
    });
    assert_eq!(output.server_name, server_name);
    assert_eq!(output.connection_info, notary.connection_info);
    let partial = output.transcript.unwrap();
    assert_eq!(
        partial.sent_unsafe(partial.len_sent()).unwrap(),
        secrets.transcript().sent()
    );
    assert_eq!(
        partial.received_unsafe(partial.len_received()).unwrap(),
        secrets.transcript().received()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_tls12_attestation_presentation() {
    run_attestation_presentation(Mode::Proxy, TlsVersion::V1_2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_tls13_attestation_presentation() {
    run_attestation_presentation(Mode::Proxy, TlsVersion::V1_3, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mpc_tls12_attestation_presentation() {
    run_attestation_presentation(Mode::Mpc, TlsVersion::V1_2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mpc_tls13_attestation_presentation() {
    run_attestation_presentation(Mode::Mpc, TlsVersion::V1_3, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_tls13_client_auth_attestation_presentation() {
    run_attestation_presentation(Mode::Proxy, TlsVersion::V1_3, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mpc_tls13_client_auth_attestation_presentation() {
    run_attestation_presentation(Mode::Mpc, TlsVersion::V1_3, true).await;
}
