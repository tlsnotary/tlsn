use std::{env, future::IntoFuture};

use futures::{AsyncReadExt, AsyncWriteExt};
use tlsn::{
    config::{
        prove::ProveConfig,
        tls::TlsClientConfig,
        tls_commit::{mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
    },
    connection::ServerName,
    hash::HashAlgId,
    prover::Prover,
    transcript::{Direction, Transcript, TranscriptCommitConfig, TranscriptCommitmentKind},
    verifier::{Verifier, VerifierCommitStart},
    webpki::{CertificateDer, RootCertStore},
};
use tlsn_core::{ProverOutput, VerifierOutput};
use tlsn_server_fixture_certs::{CA_CERT_DER, SERVER_DOMAIN};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt;

/// A bidirectional byte stream that can be boxed as a single trait object.
pub trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Io for T {}

/// A boxed byte stream, so a test can run over either an in-memory duplex or a
/// real TCP connection through Toxiproxy.
pub type BoxedIo = Box<dyn Io>;

/// Returns a connected pair of byte streams.
///
/// When `listen_key` is set in the environment, the first stream connects to
/// that address (a Toxiproxy listener) and the second stream is the connection
/// accepted on `upstream_key`, the address Toxiproxy forwards to. Otherwise the
/// pair is an in-memory duplex with `duplex_cap` bytes of buffer.
pub async fn link_pair(
    listen_key: &str,
    upstream_key: &str,
    duplex_cap: usize,
) -> (BoxedIo, BoxedIo) {
    let Ok(listen_addr) = env::var(listen_key) else {
        let (a, b) = tokio::io::duplex(duplex_cap);
        return (Box::new(a), Box::new(b));
    };

    let upstream_addr = env::var(upstream_key)
        .unwrap_or_else(|_| panic!("{upstream_key} must be set when {listen_key} is set"));

    let listener = TcpListener::bind(&upstream_addr)
        .await
        .unwrap_or_else(|err| panic!("failed to bind {upstream_addr}: {err}"));
    let accept = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("failed to accept toxiproxy connection");
        stream
    });

    let client = TcpStream::connect(&listen_addr)
        .await
        .unwrap_or_else(|err| panic!("failed to connect to toxiproxy at {listen_addr}: {err}"));

    (
        Box::new(client),
        Box::new(accept.await.expect("accept task panicked")),
    )
}

pub async fn run_prover_mpc<S>(
    config: MpcTlsConfig,
    prover: Prover,
    server_socket: S,
) -> Prover<tlsn::prover::state::Committed>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let prover = prover.commit(config).await.unwrap();

    let (mut tls_connection, prover) = prover
        .connect(
            TlsClientConfig::builder()
                .server_name(ServerName::Dns(SERVER_DOMAIN.try_into().unwrap()))
                .root_store(RootCertStore {
                    roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
                })
                .build()
                .unwrap(),
            server_socket.compat(),
        )
        .unwrap();
    let prover_task = tokio::spawn(prover.into_future());

    tls_connection
        .write_all(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tls_connection.close().await.unwrap();

    let mut response = vec![0u8; 1024];
    tls_connection.read_to_end(&mut response).await.unwrap();

    prover_task.await.unwrap().unwrap()
}

pub async fn run_prover_proxy(
    config: ProxyTlsConfig,
    prover: Prover,
) -> Prover<tlsn::prover::state::Committed> {
    let prover = prover.commit(config).await.unwrap();

    let (mut tls_connection, prover) = prover
        .connect(
            TlsClientConfig::builder()
                .server_name(ServerName::Dns(SERVER_DOMAIN.try_into().unwrap()))
                .root_store(RootCertStore {
                    roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
                })
                .build()
                .unwrap(),
        )
        .unwrap();
    let prover_task = tokio::spawn(prover.into_future());

    tls_connection
        .write_all(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    let mut response = vec![0u8; 1024];
    tls_connection.read_to_end(&mut response).await.unwrap();

    tls_connection.close().await.unwrap();

    prover_task.await.unwrap().unwrap()
}

pub async fn finish_prover(
    mut prover: Prover<tlsn::prover::state::Committed>,
) -> (Transcript, ProverOutput) {
    let sent_tx_len = prover.transcript().sent().len();
    let recv_tx_len = prover.transcript().received().len();

    let mut builder = TranscriptCommitConfig::builder(prover.transcript());

    let kind = TranscriptCommitmentKind::Hash {
        alg: HashAlgId::SHA256,
    };
    builder
        .commit_with_kind(&(0..sent_tx_len), Direction::Sent, kind)
        .unwrap();
    builder
        .commit_with_kind(&(0..recv_tx_len), Direction::Received, kind)
        .unwrap();
    builder
        .commit_with_kind(&(1..sent_tx_len - 1), Direction::Sent, kind)
        .unwrap();
    builder
        .commit_with_kind(&(1..recv_tx_len - 1), Direction::Received, kind)
        .unwrap();

    let transcript_commit = builder.build().unwrap();

    let mut builder = ProveConfig::builder(prover.transcript());

    builder.server_identity();

    builder.reveal_sent(&(0..10)).unwrap();
    builder.reveal_recv(&(0..10)).unwrap();

    builder.transcript_commit(transcript_commit);

    let config = builder.build().unwrap();
    let transcript = prover.transcript().clone();
    let output = prover.prove(&config).await.unwrap();
    prover.close().await.unwrap();

    (transcript, output)
}

pub async fn run_verifier(
    verifier: Verifier,
    server_socket: Option<tokio::io::DuplexStream>,
) -> VerifierOutput {
    let verifier = verifier.commit().await.unwrap();

    let verifier = match verifier {
        VerifierCommitStart::Mpc(verifier) => verifier.accept().await.unwrap().run().await.unwrap(),
        VerifierCommitStart::Proxy(verifier) => {
            let socket = server_socket.unwrap();
            verifier
                .accept()
                .await
                .unwrap()
                .run(socket.compat())
                .await
                .unwrap()
        }
    };

    let (output, verifier) = verifier.verify().await.unwrap().accept().await.unwrap();
    verifier.close().await.unwrap();

    output
}
