use futures_rustls::rustls::NamedGroup;
use tls_server_fixture::SERVER_DOMAIN;
use tlsn::{
    Session,
    config::{
        Curve, Curves,
        prove::ProveConfig,
        prover::ProverConfig,
        tls_commit::{
            mpc::{MpcTlsConfig, NetworkSetting},
            proxy::ProxyTlsConfig,
        },
        verifier::VerifierConfig,
    },
    connection::{CertBinding, DnsName, ServerName, TlsVersion},
    hash::HashAlgId,
    transcript::{
        Direction, TranscriptCommitConfig, TranscriptCommitment, TranscriptCommitmentKind,
        TranscriptSecret,
    },
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture::{
    SupportedProtocolVersion, TLS12_ONLY, TLS13_ONLY, bind_with_kx_group, bind_with_versions,
    bind_with_versions_and_cert, bind_with_versions_and_client_auth,
};
use tlsn_server_fixture_certs::{
    CA_CERT_DER, SERVER_ECDSA_P384_CERT_DER, SERVER_ECDSA_P384_KEY_DER,
};
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{info, warn};

mod utils;
use utils::{VerifierObservation, finish_prover, run_prover_mpc, run_prover_proxy, run_verifier};

/// Drives a full proxy-mode prover↔verifier session against the fixture server.
///
/// The prover commits to `tls_version`, so the client offers exactly that
/// version; `server_versions` is pinned independently to prove the server's
/// support set does not silently change the negotiated version.
///
/// Returns what the verifier observed: its output, the negotiated version, and
/// the certificate binding.
async fn run_proxy_e2e(
    server_versions: &'static [&'static SupportedProtocolVersion],
    tls_version: TlsVersion,
    client_auth: bool,
) -> VerifierObservation {
    let config = ProxyTlsConfig::builder()
        .server_name(DnsName::try_from(SERVER_DOMAIN).unwrap())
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

    tokio::spawn(session_p_driver);
    tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = if client_auth {
        tokio::spawn(bind_with_versions_and_client_auth(
            server_socket.compat(),
            server_versions,
        ))
    } else {
        tokio::spawn(bind_with_versions(server_socket.compat(), server_versions))
    };

    let prover_fut = async {
        let prover = run_prover_proxy(config, prover, client_auth).await;
        finish_prover(prover).await
    };

    let ((_full_transcript, _prover_output), verifier_obs) =
        tokio::join!(prover_fut, run_verifier(verifier, Some(client_socket)));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();

    verifier_obs
}

/// Asserts the canonical proxy-mode happy-path output: the server name is
/// revealed and the first 10 bytes of each direction were authenticated.
fn assert_happy_path(obs: &VerifierObservation) {
    let partial_transcript = obs.output.transcript.as_ref().unwrap();
    let ServerName::Dns(server_name) = obs.output.server_name.as_ref().unwrap();

    assert_eq!(server_name.as_str(), SERVER_DOMAIN);
    assert!(!partial_transcript.is_complete());
    assert_eq!(
        partial_transcript.sent_authed().iter().next().unwrap(),
        0..10
    );
    assert_eq!(
        partial_transcript.received_authed().iter().next().unwrap(),
        0..10
    );
}

// Base happy-path integration tests. `test_mpc_tls12` runs by default as a
// local sanity smoke test; the rest are part of the integration test suite.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mpc_tls12() {
    test_mpc_tls12_with_curves(Curve::P256.into(), None, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13() {
    test_mpc_tls13_with_curves(
        Curves::default(),
        None,
        NetworkSetting::Latency,
        true,
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy_tls12() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    let obs = run_proxy_e2e(TLS12_ONLY, TlsVersion::V1_2, false).await;

    assert_eq!(obs.version, TlsVersion::V1_2);
    assert!(matches!(obs.cert_binding, CertBinding::V1_2(_)));
    assert_happy_path(&obs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy_tls13() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    let obs = run_proxy_e2e(TLS13_ONLY, TlsVersion::V1_3, false).await;

    assert_eq!(obs.version, TlsVersion::V1_3);
    assert!(
        matches!(obs.cert_binding, CertBinding::V1_3(_)),
        "expected a TLS 1.3 certificate binding"
    );
    assert_happy_path(&obs);
}

// Client authentication matrix: TLS 1.2/1.3 × Proxy/MPC.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy_tls12_client_auth() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    let obs = run_proxy_e2e(TLS12_ONLY, TlsVersion::V1_2, true).await;

    assert_eq!(obs.version, TlsVersion::V1_2);
    assert!(matches!(obs.cert_binding, CertBinding::V1_2(_)));
    assert_happy_path(&obs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy_tls13_client_auth() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    let obs = run_proxy_e2e(TLS13_ONLY, TlsVersion::V1_3, true).await;

    assert_eq!(obs.version, TlsVersion::V1_3);
    assert!(
        matches!(obs.cert_binding, CertBinding::V1_3(_)),
        "expected a TLS 1.3 certificate binding"
    );
    assert_happy_path(&obs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls12_client_auth() {
    test_mpc_tls12_with_curves(Curve::P256.into(), None, true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_client_auth() {
    test_mpc_tls13_with_curves(Curves::default(), None, NetworkSetting::Latency, true, true).await;
}

// Extended curve/network configurations.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls12_dual_curve() {
    test_mpc_tls12_with_curves(
        [Curve::P256, Curve::P384].into(),
        Some(NamedGroup::secp384r1),
        true,
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_dual_curve() {
    test_mpc_tls13_with_curves(
        [Curve::P256, Curve::P384].into(),
        Some(NamedGroup::secp384r1),
        NetworkSetting::Latency,
        true,
        false,
    )
    .await;
}

/// TLS 1.3 with P-384 and normal PRF mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_p384() {
    test_mpc_tls13_with_curves(
        Curve::P384.into(),
        Some(NamedGroup::secp384r1),
        NetworkSetting::Bandwidth,
        false,
        false,
    )
    .await;
}

/// TLS 1.3 with P-384 and reduced (low-bandwidth) PRF mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_p384_reduced() {
    test_mpc_tls13_with_curves(
        Curve::P384.into(),
        Some(NamedGroup::secp384r1),
        NetworkSetting::Latency,
        false,
        false,
    )
    .await;
}

/// TLS 1.3 with P-384 and deferred decryption.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_p384_deferred() {
    test_mpc_tls13_with_curves(
        Curve::P384.into(),
        Some(NamedGroup::secp384r1),
        NetworkSetting::Bandwidth,
        true,
        false,
    )
    .await;
}

// Decryption mode variants. Base MPC tests cover deferred decryption; these
// cover online decryption (deferred disabled).

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls12_online() {
    test_mpc_tls12_with_curves(Curve::P256.into(), None, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_online() {
    test_mpc_tls13_with_curves(
        Curves::default(),
        None,
        NetworkSetting::Latency,
        false,
        false,
    )
    .await;
}

/// TLS 1.2 with a P-384 ECDSA server certificate.
///
/// The server signature scheme only names the hash, so the curve must be
/// determined from the certificate key. This covers the full prover/verifier
/// path that previously mislabeled P-384 signatures as P-256.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls12_ecdsa_p384_server_cert() {
    test_mpc_tls12_with_curves_and_server(
        Curve::P256.into(),
        None,
        true,
        false,
        Some((SERVER_ECDSA_P384_CERT_DER, SERVER_ECDSA_P384_KEY_DER)),
    )
    .await;
}

async fn test_mpc_tls12_with_curves(
    curves: Curves,
    server_kx_group: Option<NamedGroup>,
    defer_decryption: bool,
    client_auth: bool,
) {
    test_mpc_tls12_with_curves_and_server(
        curves,
        server_kx_group,
        defer_decryption,
        client_auth,
        None,
    )
    .await;
}

async fn test_mpc_tls12_with_curves_and_server(
    curves: Curves,
    server_kx_group: Option<NamedGroup>,
    defer_decryption: bool,
    client_auth: bool,
    server_cert: Option<(&'static [u8], &'static [u8])>,
) {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    // Maximum number of bytes that can be sent from prover to server
    const MAX_SENT_DATA: usize = 1 << 12;
    // Maximum number of application records sent from prover to server
    const MAX_SENT_RECORDS: usize = 4;
    // Maximum number of bytes that can be received by prover from server
    const MAX_RECV_DATA: usize = 1 << 14;
    // Maximum number of application records received by prover from server
    const MAX_RECV_RECORDS: usize = 6;

    let mut config = MpcTlsConfig::builder()
        .max_sent_data(MAX_SENT_DATA)
        .max_sent_records(MAX_SENT_RECORDS)
        .max_recv_data(MAX_RECV_DATA)
        .max_recv_records_online(MAX_RECV_RECORDS)
        .defer_decryption_from_start(defer_decryption)
        .curves(curves);
    if !defer_decryption {
        config = config.max_recv_data_online(MAX_RECV_DATA);
    }
    let config = config.build().unwrap();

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

    tokio::spawn(session_p_driver);
    tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = tokio::spawn(async move {
        if client_auth {
            bind_with_versions_and_client_auth(server_socket.compat(), TLS12_ONLY).await
        } else {
            match server_cert {
                Some((cert_der, key_der)) => {
                    bind_with_versions_and_cert(
                        server_socket.compat(),
                        TLS12_ONLY,
                        cert_der,
                        key_der,
                    )
                    .await
                }
                None => bind_with_kx_group(server_socket.compat(), server_kx_group).await,
            }
        }
    });

    let prover_fut = async {
        let prover = run_prover_mpc(config, prover, client_socket, client_auth).await;
        finish_prover(prover).await
    };

    let ((_full_transcript, _prover_output), verifier_obs) =
        tokio::join!(prover_fut, run_verifier(verifier, None));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();
    let partial_transcript = verifier_obs.output.transcript.unwrap();
    let ServerName::Dns(server_name) = verifier_obs.output.server_name.unwrap();

    assert_eq!(server_name.as_str(), SERVER_DOMAIN);
    assert!(!partial_transcript.is_complete());
    assert_eq!(
        partial_transcript.sent_authed().iter().next().unwrap(),
        0..10
    );
    assert_eq!(
        partial_transcript.received_authed().iter().next().unwrap(),
        0..10
    );
}

async fn test_mpc_tls13_with_curves(
    curves: Curves,
    server_kx_group: Option<NamedGroup>,
    network: NetworkSetting,
    defer_decryption: bool,
    client_auth: bool,
) {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    const MAX_SENT_DATA: usize = 1 << 12;
    const MAX_SENT_RECORDS: usize = 4;
    // Keep the receive budget snug: online decryption scales GHASH
    // preprocessing with this budget, while deferred mode only uses it as the
    // overall receive bound.
    const MAX_RECV_DATA: usize = 1 << 10;
    const MAX_RECV_RECORDS: usize = 6;

    let mut config = MpcTlsConfig::builder()
        .max_sent_data(MAX_SENT_DATA)
        .max_sent_records(MAX_SENT_RECORDS)
        .max_recv_data(MAX_RECV_DATA)
        .max_recv_records_online(MAX_RECV_RECORDS)
        .defer_decryption_from_start(defer_decryption)
        .tls_version(TlsVersion::V1_3)
        .curves(curves)
        .network(network);
    if !defer_decryption {
        config = config.max_recv_data_online(MAX_RECV_DATA);
    }
    let config = config.build().unwrap();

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

    tokio::spawn(session_p_driver);
    tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = if client_auth {
        tokio::spawn(bind_with_versions_and_client_auth(
            server_socket.compat(),
            TLS13_ONLY,
        ))
    } else {
        match server_kx_group {
            Some(group) => tokio::spawn(bind_with_kx_group(server_socket.compat(), Some(group))),
            None => tokio::spawn(bind_with_versions(server_socket.compat(), TLS13_ONLY)),
        }
    };

    let prover_fut = async {
        let prover = run_prover_mpc(config, prover, client_socket, client_auth).await;
        finish_prover(prover).await
    };

    let ((_full_transcript, _prover_output), obs) =
        tokio::join!(prover_fut, run_verifier(verifier, None));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();

    assert_eq!(obs.version, TlsVersion::V1_3);
    match &obs.cert_binding {
        CertBinding::V1_3(binding) => assert_ne!(binding.cv_transcript_hash, [0u8; 32]),
        _ => panic!("expected a TLS 1.3 certificate binding"),
    }
    assert_happy_path(&obs);
}

/// Exact-version matrix: the proxy client offers only the committed version,
/// so the session succeeds exactly when the server supports it. Each session
/// must complete and reveal correctly.
///
/// | server offers | client commits to |
/// |---------------|-------------------|
/// | 1.3 + 1.2     | 1.2 or 1.3        |
/// | 1.2 only      | 1.2               |
/// | 1.3 only      | 1.3               |
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy_version_matrix() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    let cases: &[(&'static [&'static SupportedProtocolVersion], TlsVersion)] = &[
        (tlsn_server_fixture::BOTH_VERSIONS, TlsVersion::V1_2),
        (tlsn_server_fixture::BOTH_VERSIONS, TlsVersion::V1_3),
        (TLS12_ONLY, TlsVersion::V1_2),
        (TLS13_ONLY, TlsVersion::V1_3),
    ];

    for (server_versions, expected) in cases {
        info!("exact version matrix: expecting {:?}", expected);
        let obs = run_proxy_e2e(server_versions, *expected, false).await;

        assert_eq!(
            obs.version, *expected,
            "unexpected negotiated version for server set {server_versions:?}"
        );
        match expected {
            TlsVersion::V1_2 => assert!(matches!(obs.cert_binding, CertBinding::V1_2(_))),
            TlsVersion::V1_3 => assert!(matches!(obs.cert_binding, CertBinding::V1_3(_))),
        }
        assert_happy_path(&obs);
    }
}

/// Prepared commitments are the ones both parties end up with, also next to one
/// that was not prepared, and a proof cannot leave them out.
async fn run_prepared_commitments_test(
    server_versions: &'static [&'static SupportedProtocolVersion],
    tls_version: TlsVersion,
) {
    let config = ProxyTlsConfig::builder()
        .server_name(DnsName::try_from(SERVER_DOMAIN).unwrap())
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

    tokio::spawn(session_p_driver);
    tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = tokio::spawn(bind_with_versions(server_socket.compat(), server_versions));

    let prover_fut = async {
        let mut prover = run_prover_proxy(config, prover, false).await;
        let transcript = prover.transcript().clone();

        let sent_range = 10..transcript.sent().len();
        let recv_range = 10..transcript.received().len();
        let commit_config = |sent_algs: &[HashAlgId], recv_algs: &[HashAlgId]| {
            let mut builder = TranscriptCommitConfig::builder(&transcript);
            for &alg in sent_algs {
                let kind = TranscriptCommitmentKind::Hash { alg };
                builder
                    .commit_with_kind(&sent_range, Direction::Sent, kind)
                    .unwrap();
            }
            for &alg in recv_algs {
                let kind = TranscriptCommitmentKind::Hash { alg };
                builder
                    .commit_with_kind(&recv_range, Direction::Received, kind)
                    .unwrap();
            }
            builder.build().unwrap()
        };
        let prove_config = |sent_algs: &[HashAlgId], recv_algs: &[HashAlgId]| {
            let mut builder = ProveConfig::builder(&transcript);
            builder.transcript_commit(commit_config(sent_algs, recv_algs));
            builder.build().unwrap()
        };

        // Same range index and algorithm in both directions, so direction must
        // be part of the prepared commitment lookup.
        let to_prepare = commit_config(&[HashAlgId::SHA256], &[HashAlgId::SHA256]);
        let prepared = prover.prepare_commitments(&to_prepare).unwrap();
        assert_eq!(prepared.len(), 2);
        assert!(prover.prepare_commitments(&to_prepare).is_err());

        // The verifier serves a single request, which has to be the next one.
        let without_sent_prepared = prove_config(&[HashAlgId::BLAKE3], &[HashAlgId::SHA256]);
        let err = prover.prove(&without_sent_prepared).await.unwrap_err();
        assert!(err.is_config());
        let without_recv_prepared = prove_config(&[HashAlgId::SHA256], &[HashAlgId::BLAKE3]);
        let err = prover.prove(&without_recv_prepared).await.unwrap_err();
        assert!(err.is_config());

        // One prepared sent commitment, one unprepared sent commitment, and one
        // prepared received commitment.
        let all = prove_config(
            &[HashAlgId::BLAKE3, HashAlgId::SHA256],
            &[HashAlgId::SHA256],
        );
        let output = prover.prove(&all).await.unwrap();

        // Proving consumed the prepared commitments and their blinders.
        let next = prover.prepare_commitments(&to_prepare).unwrap();
        assert_ne!(next[0].0, prepared[0].0);
        assert_ne!(next[1].0, prepared[1].0);

        prover.close().await.unwrap();

        (prepared, output)
    };

    let ((prepared, prover_output), verifier_obs) =
        tokio::join!(prover_fut, run_verifier(verifier, Some(client_socket)));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();

    let hashes = |commitments: Vec<TranscriptCommitment>| {
        commitments
            .into_iter()
            .map(|commitment| match commitment {
                TranscriptCommitment::Hash(hash) => hash,
                _ => panic!("only hash commitments were requested"),
            })
            .collect::<Vec<_>>()
    };
    let proven = hashes(prover_output.transcript_commitments);
    assert_eq!(proven.len(), 3);
    assert_eq!(proven[1], prepared[0].0);
    assert_eq!(proven[2], prepared[1].0);
    assert_eq!(hashes(verifier_obs.output.transcript_commitments), proven);

    // The commitment that was not prepared got a blinder of its own.
    let blinders = prover_output
        .transcript_secrets
        .iter()
        .map(|secret| match secret {
            TranscriptSecret::Hash(secret) => secret.blinder.as_bytes(),
            _ => panic!("only hash commitments were requested"),
        })
        .collect::<Vec<_>>();
    assert_eq!(blinders[1], prepared[0].1.blinder.as_bytes());
    assert_eq!(blinders[2], prepared[1].1.blinder.as_bytes());
    assert_ne!(blinders[0], blinders[1]);
    assert_ne!(blinders[0], blinders[2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_prepared_commitments() {
    run_prepared_commitments_test(TLS12_ONLY, TlsVersion::V1_2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_prepared_commitments_tls13() {
    run_prepared_commitments_test(TLS13_ONLY, TlsVersion::V1_3).await;
}

/// Even an empty preparation must block a second preparation until a proof
/// succeeds, after which preparing is allowed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_prepare_empty_commitments() {
    let config = ProxyTlsConfig::builder()
        .server_name(DnsName::try_from(SERVER_DOMAIN).unwrap())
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

    tokio::spawn(session_p_driver);
    tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = tokio::spawn(bind_with_versions(server_socket.compat(), TLS12_ONLY));

    let prover_fut = async {
        let mut prover = run_prover_proxy(config, prover, false).await;
        let transcript = prover.transcript().clone();

        let empty = TranscriptCommitConfig::builder(&transcript)
            .build()
            .unwrap();
        let prepared = prover.prepare_commitments(&empty).unwrap();
        assert!(prepared.is_empty());
        assert!(prover.prepare_commitments(&empty).is_err());

        let mut builder = ProveConfig::builder(&transcript);
        builder.server_identity();
        builder.reveal_sent(&(0..10)).unwrap();
        builder.reveal_recv(&(0..10)).unwrap();
        let config = builder.build().unwrap();
        let output = prover.prove(&config).await.unwrap();
        assert!(output.transcript_commitments.is_empty());

        // The successful proof cleared even an empty preparation.
        let mut builder = TranscriptCommitConfig::builder(&transcript);
        builder
            .commit_with_kind(
                &(10..transcript.sent().len()),
                Direction::Sent,
                TranscriptCommitmentKind::Hash {
                    alg: HashAlgId::SHA256,
                },
            )
            .unwrap();
        let to_prepare = builder.build().unwrap();
        let next = prover.prepare_commitments(&to_prepare).unwrap();
        assert_eq!(next.len(), 1);

        prover.close().await.unwrap();
    };

    let (_, verifier_obs) = tokio::join!(prover_fut, run_verifier(verifier, Some(client_socket)));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();
    assert!(verifier_obs.output.transcript_commitments.is_empty());
}
