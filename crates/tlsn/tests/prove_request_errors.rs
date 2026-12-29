//! Error-path integration tests for the prove/verify request exchange.
//!
//! These cover the verifier's response wiring around `accept()`:
//! certificate rejection, policy rejection, and a mismatched proof must all
//! return errors to both peers rather than hanging or succeeding.

#![cfg(tlsn_insecure)]

use std::time::Duration;

use tlsn::{
    Session,
    config::{
        prove::ProveConfig,
        prover::ProverConfig,
        tls_commit::{mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
        verifier::VerifierConfig,
    },
    connection::{DnsName, TlsVersion},
    prover::Prover,
    verifier::{Verifier, VerifierCommitStart, state},
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_server_fixture::{TLS12_ONLY, bind_with_versions};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_DOMAIN};
use tokio_util::compat::TokioAsyncReadCompatExt;

#[allow(dead_code)]
mod utils;

#[derive(Clone, Copy, Debug)]
enum Mode {
    Mpc,
    Proxy,
}

#[derive(Clone, Copy, Debug)]
enum ProverCase {
    CertRejected,
    HiddenIdentityInProxy,
    TamperedTranscript,
}

fn mpc_config() -> MpcTlsConfig {
    MpcTlsConfig::builder()
        .max_sent_data(1 << 12)
        .max_sent_records(4)
        .max_recv_data(1 << 14)
        .max_recv_data_online(1 << 10)
        .max_recv_records_online(6)
        .tls_version(TlsVersion::V1_2)
        .build()
        .unwrap()
}

fn proxy_config() -> ProxyTlsConfig {
    ProxyTlsConfig::builder()
        .server_name(DnsName::try_from(SERVER_DOMAIN).unwrap())
        .tls_version(TlsVersion::V1_2)
        .build()
        .unwrap()
}

fn verifier_config(case: ProverCase) -> VerifierConfig {
    let roots = match case {
        ProverCase::CertRejected => vec![],
        _ => vec![CertificateDer(CA_CERT_DER.to_vec())],
    };
    VerifierConfig::builder()
        .root_store(RootCertStore { roots })
        .build()
        .unwrap()
}

async fn commit_and_run_verifier(
    mode: Mode,
    verifier: Verifier,
    server_socket: Option<tokio::io::DuplexStream>,
) -> Verifier<state::Committed> {
    let start = verifier.commit().await.unwrap();
    match (mode, start) {
        (Mode::Mpc, VerifierCommitStart::Mpc(verifier)) => {
            verifier.accept().await.unwrap().run().await.unwrap()
        }
        (Mode::Proxy, VerifierCommitStart::Proxy(verifier)) => {
            let socket = server_socket.expect("proxy verifier needs the server socket");
            verifier
                .accept()
                .await
                .unwrap()
                .run(socket.compat())
                .await
                .unwrap()
        }
        (_, _) => panic!("prover and verifier selected different modes"),
    }
}

async fn run_prover_action(
    mode: Mode,
    case: ProverCase,
    prover: Prover,
    server_socket: Option<tokio::io::DuplexStream>,
) -> Result<(), tlsn::Error> {
    let mut prover = match mode {
        Mode::Mpc => {
            utils::run_prover_mpc(mpc_config(), prover, server_socket.unwrap(), false).await
        }
        Mode::Proxy => utils::run_prover_proxy(proxy_config(), prover, false).await,
    };

    let result = match case {
        ProverCase::CertRejected => {
            let config = ProveConfig::builder(prover.transcript()).build().unwrap();
            prover.prove(&config).await.map(|_| ())
        }
        ProverCase::HiddenIdentityInProxy => {
            let mut builder = ProveConfig::builder(prover.transcript());
            builder.hide_server_identity();
            let config = builder.build().unwrap();
            // Bypass the prover-side config check to send the invalid request.
            prover
                .prove_with_wire_config(&config, &config)
                .await
                .map(|_| ())
        }
        ProverCase::TamperedTranscript => {
            let sent_len = prover.transcript().sent().len();
            let mut builder = ProveConfig::builder(prover.transcript());
            builder.reveal_sent(&(0..sent_len)).unwrap();
            let config = builder.build().unwrap();
            prover
                .prove_with_unauthenticated_transcript(&config)
                .await
                .map(|_| ())
        }
    };

    let _ = prover.close().await;
    result
}

async fn run_case(
    mode: Mode,
    case: ProverCase,
) -> (Result<(), tlsn::Error>, Result<(), tlsn::Error>) {
    let (prover_socket, verifier_socket) = tokio::io::duplex(2 << 23);
    let mut session_p = Session::new(prover_socket.compat());
    let mut session_v = Session::new(verifier_socket.compat());

    let prover = session_p
        .new_prover(ProverConfig::builder().build().unwrap())
        .unwrap();
    let verifier = session_v.new_verifier(verifier_config(case)).unwrap();

    let (session_p_driver, session_p_handle) = session_p.split();
    let (session_v_driver, session_v_handle) = session_v.split();
    let session_p_task = tokio::spawn(session_p_driver);
    let session_v_task = tokio::spawn(session_v_driver);

    let (client_socket, server_socket) = tokio::io::duplex(2 << 16);
    let server_task = tokio::spawn(bind_with_versions(server_socket.compat(), TLS12_ONLY));

    let (prover_server_socket, verifier_server_socket) = match mode {
        Mode::Mpc => (Some(client_socket), None),
        Mode::Proxy => (None, Some(client_socket)),
    };

    let prover_fut =
        async move { run_prover_action(mode, case, prover, prover_server_socket).await };
    let verifier_fut = async move {
        let verifier = commit_and_run_verifier(mode, verifier, verifier_server_socket).await;
        let verifier = verifier.verify().await.map_err(|e| e.to_string()).unwrap();
        verifier.accept().await.map(|_| ())
    };

    let (prover_result, verifier_result) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(15), prover_fut),
        tokio::time::timeout(Duration::from_secs(15), verifier_fut),
    );
    let prover_result = prover_result.expect("prover timed out");
    let verifier_result = verifier_result.expect("verifier timed out");

    session_p_handle.close();
    session_v_handle.close();
    let _ = session_p_task.await;
    let _ = session_v_task.await;
    server_task.abort();
    let _ = server_task.await;

    (prover_result, verifier_result)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifier_rejects_untrusted_certificate_and_prover_gets_error() {
    let (prover, verifier) = run_case(Mode::Proxy, ProverCase::CertRejected).await;

    let prover_err = prover.expect_err("prover must see verifier rejection");
    let verifier_err = verifier.expect_err("verifier must reject untrusted certificate");

    assert!(
        prover_err.to_string().contains("certificate"),
        "prover error should carry verifier rejection reason, got: {prover_err}"
    );
    assert!(
        verifier_err.to_string().contains("certificate"),
        "verifier error should mention certificate verification, got: {verifier_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifier_rejects_hidden_identity_in_proxy_and_prover_gets_error() {
    let (prover, verifier) = run_case(Mode::Proxy, ProverCase::HiddenIdentityInProxy).await;

    let prover_err = prover.expect_err("prover must see policy rejection");
    let verifier_err = verifier.expect_err("verifier must reject hidden identity in proxy mode");

    assert!(
        prover_err.to_string().contains("hidden server identity"),
        "prover error should carry rejection reason, got: {prover_err}"
    );
    assert!(
        verifier_err.to_string().contains("hidden server identity"),
        "verifier error should mention hidden identity policy, got: {verifier_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifier_rejects_tampered_transcript_request() {
    let (prover, verifier) = run_case(Mode::Mpc, ProverCase::TamperedTranscript).await;

    // Under the insecure IdealVm the prover's local proof does not exchange
    // proof data, so only the verifier's rejection is guaranteed here.
    let _ = prover;
    let verifier_err = verifier.expect_err("verifier must reject tampered transcript");

    assert!(
        verifier_err.to_string().contains("sent auth data mismatch"),
        "verifier error should mention the transcript mismatch, got: {verifier_err}"
    );
}
