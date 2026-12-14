use futures_rustls::rustls::NamedGroup;
use tls_server_fixture::SERVER_DOMAIN;
use tlsn::{
    Session,
    config::{
        Curve, Curves,
        prover::ProverConfig,
        tls_commit::{mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
        verifier::VerifierConfig,
    },
    connection::{DnsName, ServerName},
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture::bind_with_kx_group;
use tlsn_server_fixture_certs::CA_CERT_DER;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{info, warn};

mod utils;
use utils::{finish_prover, link_pair, run_prover_mpc, run_prover_proxy, run_verifier};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc() {
    test_mpc_with_curves(Curve::P256.into(), None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_mpc_dual_curve_server_selects_p384() {
    test_mpc_with_curves(
        [Curve::P256, Curve::P384].into(),
        Some(NamedGroup::secp384r1),
    )
    .await;
}

async fn test_mpc_with_curves(curves: Curves, server_kx_group: Option<NamedGroup>) {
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

    let config = MpcTlsConfig::builder()
        .max_sent_data(MAX_SENT_DATA)
        .max_sent_records(MAX_SENT_RECORDS)
        .max_recv_data(MAX_RECV_DATA)
        .max_recv_records_online(MAX_RECV_RECORDS)
        .curves(curves)
        .build()
        .unwrap();

    let (prover_socket, verifier_socket) = link_pair(
        "TLSN_TOXIPROXY_MPC_LISTEN",
        "TLSN_TOXIPROXY_MPC_UPSTREAM",
        2 << 23,
    )
    .await;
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

    let (client_socket, server_socket) = link_pair(
        "TLSN_TOXIPROXY_SERVER_LISTEN",
        "TLSN_TOXIPROXY_SERVER_UPSTREAM",
        2 << 16,
    )
    .await;
    let server_task = tokio::spawn(bind_with_kx_group(server_socket.compat(), server_kx_group));

    let prover_fut = async {
        let prover = run_prover_mpc(config, prover, client_socket).await;
        finish_prover(prover).await
    };

    let ((_full_transcript, _prover_output), verifier_output) =
        tokio::join!(prover_fut, run_verifier(verifier, None));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();
    let partial_transcript = verifier_output.transcript.unwrap();
    let ServerName::Dns(server_name) = verifier_output.server_name.unwrap();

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn test_proxy() {
    match tracing_subscriber::fmt::try_init() {
        Ok(_) => info!("set up tracing subscriber"),
        Err(_) => warn!("tracing subscriber already set up"),
    };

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
    let server_task = tokio::spawn(bind_with_kx_group(server_socket.compat(), None));

    let prover_fut = async {
        let prover = run_prover_proxy(config, prover).await;
        finish_prover(prover).await
    };

    let ((_full_transcript, _prover_output), verifier_output) =
        tokio::join!(prover_fut, run_verifier(verifier, Some(client_socket)));

    session_p_handle.close();
    session_v_handle.close();

    let _ = server_task.await.unwrap();
    let partial_transcript = verifier_output.transcript.unwrap();
    let ServerName::Dns(server_name) = verifier_output.server_name.unwrap();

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
