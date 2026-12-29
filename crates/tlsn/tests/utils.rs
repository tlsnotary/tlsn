use std::future::IntoFuture;

use futures::{AsyncReadExt, AsyncWriteExt};
use tlsn::{
    config::{
        prove::ProveConfig,
        tls::TlsClientConfig,
        tls_commit::{mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
    },
    connection::{CertBinding, ServerName, TlsVersion},
    hash::HashAlgId,
    prover::Prover,
    transcript::{
        Direction, Transcript, TranscriptCommitConfig, TranscriptCommitment,
        TranscriptCommitmentKind,
    },
    verifier::{Verifier, VerifierCommitStart},
    webpki::{CertificateDer, PrivateKeyDer, RootCertStore},
};
use tlsn_core::{ProverOutput, VerifierOutput};

/// What [`run_verifier`] observed: the verifier output, the negotiated TLS
/// version, and the certificate binding.
pub struct VerifierObservation {
    pub output: VerifierOutput,
    pub version: TlsVersion,
    pub cert_binding: CertBinding,
}
use tlsn_server_fixture_certs::{CA_CERT_DER, CLIENT_CERT_DER, CLIENT_KEY_DER, SERVER_DOMAIN};
use tokio_util::compat::TokioAsyncReadCompatExt;

fn tls_client_config(client_auth: bool) -> TlsClientConfig {
    let mut builder = TlsClientConfig::builder()
        .server_name(ServerName::Dns(SERVER_DOMAIN.try_into().unwrap()))
        .root_store(RootCertStore {
            roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
        });
    if client_auth {
        builder = builder.client_auth((
            vec![CertificateDer(CLIENT_CERT_DER.to_vec())],
            PrivateKeyDer(CLIENT_KEY_DER.to_vec()),
        ));
    }
    builder.build().unwrap()
}

pub async fn run_prover_mpc<S>(
    config: MpcTlsConfig,
    prover: Prover,
    server_socket: S,
    client_auth: bool,
) -> Prover<tlsn::prover::state::Committed>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let prover = prover.commit(config).await.unwrap();

    let (mut tls_connection, prover) = prover
        .connect(tls_client_config(client_auth), server_socket.compat())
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
    client_auth: bool,
) -> Prover<tlsn::prover::state::Committed> {
    let prover = prover.commit(config).await.unwrap();

    let (mut tls_connection, prover) = prover.connect(tls_client_config(client_auth)).unwrap();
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

    let mut builder = TranscriptCommitConfig::builder(prover.transcript());
    builder
        .commit_with_kind(&(0..recv_tx_len), Direction::Received, kind)
        .unwrap()
        .commit_with_kind(&(1..sent_tx_len - 1), Direction::Sent, kind)
        .unwrap();
    let to_prepare = builder.build().unwrap();
    let prepared = prover.prepare_commitments(&to_prepare).unwrap();

    let mut builder = ProveConfig::builder(prover.transcript());

    builder.server_identity();

    builder.reveal_sent(&(0..10)).unwrap();
    builder.reveal_recv(&(0..10)).unwrap();

    builder.transcript_commit(transcript_commit);

    let config = builder.build().unwrap();
    let transcript = prover.transcript().clone();
    let output = prover.prove(&config).await.unwrap();
    prover.close().await.unwrap();

    assert_eq!(output.transcript_commitments.len(), 4);
    for ((hash, _), proven) in prepared.iter().zip(&output.transcript_commitments[1..]) {
        assert!(matches!(proven, TranscriptCommitment::Hash(proven) if proven == hash));
    }

    (transcript, output)
}

pub async fn run_verifier(
    verifier: Verifier,
    server_socket: Option<tokio::io::DuplexStream>,
) -> VerifierObservation {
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
    let transcript = verifier
        .tls_transcript()
        .expect("transcript should be complete after accept");
    let version = transcript.version();
    let cert_binding = transcript.certificate_binding().clone();
    verifier.close().await.unwrap();

    VerifierObservation {
        output,
        version,
        cert_binding,
    }
}
