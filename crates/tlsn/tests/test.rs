use futures_rustls::rustls::NamedGroup;
use tls_server_fixture::SERVER_DOMAIN;
use tlsn::{
    Session,
    config::{
        Curve, Curves,
        prover::ProverConfig,
        tls_commit::{
            mpc::{MpcTlsConfig, NetworkSetting},
            proxy::ProxyTlsConfig,
        },
        verifier::VerifierConfig,
    },
    connection::{CertBinding, DnsName, ServerName, TlsVersion},
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture::{
    SupportedProtocolVersion, TLS12_ONLY, TLS13_ONLY, bind_with_kx_group, bind_with_versions,
    bind_with_versions_and_cert,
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
    let server_task = tokio::spawn(bind_with_versions(server_socket.compat(), server_versions));

    let prover_fut = async {
        let prover = run_prover_proxy(config, prover, false).await;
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
    test_mpc_tls12_with_curves(Curve::P256.into(), None, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13() {
    test_mpc_tls13_with_curves(Curves::default(), None, NetworkSetting::Latency, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy_tls12() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

    let obs = run_proxy_e2e(TLS12_ONLY, TlsVersion::V1_2).await;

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

    let obs = run_proxy_e2e(TLS13_ONLY, TlsVersion::V1_3).await;

    assert_eq!(obs.version, TlsVersion::V1_3);
    assert!(
        matches!(obs.cert_binding, CertBinding::V1_3(_)),
        "expected a TLS 1.3 certificate binding"
    );
    assert_happy_path(&obs);
}

// Extended curve/network configurations.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls12_dual_curve() {
    test_mpc_tls12_with_curves(
        [Curve::P256, Curve::P384].into(),
        Some(NamedGroup::secp384r1),
        true,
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
    )
    .await;
}

// Decryption mode variants. Base MPC tests cover deferred decryption; these
// cover online decryption (deferred disabled).

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls12_online() {
    test_mpc_tls12_with_curves(Curve::P256.into(), None, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_tls13_online() {
    test_mpc_tls13_with_curves(Curves::default(), None, NetworkSetting::Latency, false).await;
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
        Some((SERVER_ECDSA_P384_CERT_DER, SERVER_ECDSA_P384_KEY_DER)),
    )
    .await;
}

async fn test_mpc_tls12_with_curves(
    curves: Curves,
    server_kx_group: Option<NamedGroup>,
    defer_decryption: bool,
) {
    test_mpc_tls12_with_curves_and_server(curves, server_kx_group, defer_decryption, None).await;
}

async fn test_mpc_tls12_with_curves_and_server(
    curves: Curves,
    server_kx_group: Option<NamedGroup>,
    defer_decryption: bool,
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
        match server_cert {
            Some((cert_der, key_der)) => {
                bind_with_versions_and_cert(server_socket.compat(), TLS12_ONLY, cert_der, key_der)
                    .await
            }
            None => bind_with_kx_group(server_socket.compat(), server_kx_group).await,
        }
    });

    let prover_fut = async {
        let prover = run_prover_mpc(config, prover, client_socket, false).await;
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
    let server_task = match server_kx_group {
        Some(group) => tokio::spawn(bind_with_kx_group(server_socket.compat(), Some(group))),
        None => tokio::spawn(bind_with_versions(server_socket.compat(), TLS13_ONLY)),
    };

    let prover_fut = async {
        let prover = run_prover_mpc(config, prover, client_socket, false).await;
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
        let obs = run_proxy_e2e(server_versions, *expected).await;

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
