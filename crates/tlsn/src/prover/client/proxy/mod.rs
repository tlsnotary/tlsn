//! Implementation of proxy-TLS client.

use crate::{
    Error as TlsnError,
    deps::ProverZk,
    prover::{
        client::{DecryptState, TlsClient, TlsOutput},
        close::CloseState,
    },
    proxy::{ProxyProver, TlsBytes},
};
use futures::FutureExt;
use mpz_common::Context;
use rustls::{
    CipherSuite, ClientConnection, NamedGroup, RootCertStore, SignatureScheme,
    SupportedCipherSuite,
    client::Resumption,
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::{
    io::{Read, Write},
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    task::Poll,
};
use tls_core::dns::ServerName;
use tlsn_core::{config::tls::TlsClientConfig, connection::TlsVersion};
use tracing::{debug, trace};
use webpki::anchor_from_trusted_cert;

mod capture;
pub(crate) mod keylog;
use capture::{CaptureLease, CapturePool};
use keylog::SecretLog;

const ALLOWED_GROUPS: &[NamedGroup] = &[NamedGroup::secp256r1];
const ALLOWED_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
];

/// Signature schemes the TLS 1.3 proxy client advertises and accepts.
///
/// The tlsn TLS 1.3 finalize path only understands `ecdsa_secp256r1_sha256`,
/// `ecdsa_secp384r1_sha384`, and `rsa_pss_rsae_sha256` signatures. Restricting
/// the offered schemes (`mapping`) to these forces an RSA-cert server to sign
/// with `rsa_pss_rsae_sha256` rather than a variant the builder would reject.
/// `all` additionally keeps the RSA-PKCS#1-SHA* algorithms so the certificate
/// chain (which verifies off `all`, not `mapping`) still validates.
///
/// This is only installed for TLS 1.3; TLS 1.2 keeps the default provider's
/// algorithms, as its finalize path still supports them.
static PROXY_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P256_SHA384,
        webpki::ring::ECDSA_P384_SHA256,
        webpki::ring::ECDSA_P384_SHA384,
        webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki::ring::RSA_PKCS1_2048_8192_SHA256,
        webpki::ring::RSA_PKCS1_2048_8192_SHA384,
        webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[webpki::ring::ECDSA_P256_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[webpki::ring::ECDSA_P384_SHA384],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
    ],
};

pub(crate) struct ProxyTlsClient {
    /// TLS client connection state machine.
    conn: ClientConnection,
    /// Secrets captured during the handshake for finalization.
    secret_log: Arc<SecretLog>,
    // Returns the leaked capturing TLS 1.3 suite to the pool when this client is
    // dropped, so the leak stays bounded by peak concurrency.
    _capture_lease: CaptureLease,
    /// Connection timestamp, set when the handshake completes.
    time: Option<u64>,
    /// Captured TLS and application traffic for the transcript.
    traffic: TlsBytes,
    /// Whether the server transport closed abruptly (EOF/BrokenPipe). This is
    /// a transport fact rather than close state: it decides whether sending
    /// our close_notify can still succeed.
    transport_closed: bool,
    /// Decrypted application bytes still buffered by rustls.
    plaintext_bytes_to_read: usize,
    /// Per-direction close state. Drives the finalize decision.
    close: CloseState,
    /// Protocol state machine.
    state: State,
    /// Shared decryption toggle.
    decrypt: Arc<DecryptState>,
}

enum State {
    Init {
        prover: Box<ProxyProver>,
    },
    Handshaking {
        prover: Box<ProxyProver>,
    },
    Connected {
        sent_close_notify: bool,
        prover: Box<ProxyProver>,
    },
    Finalizing {
        fut: Pin<FinalizeFuture>,
    },
    Error,
}

type FinalizeFuture =
    Box<dyn Future<Output = Result<(Context, ProverZk, TlsOutput), TlsnError>> + Send>;

impl ProxyTlsClient {
    pub(crate) fn new(
        prover: Box<ProxyProver>,
        config: &TlsClientConfig,
        server_name: ServerName,
        tls_version: TlsVersion,
    ) -> Result<Self, TlsnError> {
        let provider = rustls::crypto::ring::default_provider();

        let kx_groups = provider
            .kx_groups
            .iter()
            .filter(|g| ALLOWED_GROUPS.contains(&g.name()))
            .copied()
            .collect();
        let mut cipher_suites: Vec<SupportedCipherSuite> = provider
            .cipher_suites
            .iter()
            .filter(|s| match s {
                SupportedCipherSuite::Tls12(tls12) => ALLOWED_SUITES.contains(&tls12.common.suite),
                _ => false,
            })
            .copied()
            .collect();

        // Lease the secret-capturing TLS 1.3 suite and wire it in. The filter
        // above drops the default 1.3 suite, so this is the only 1.3 suite
        // offered and any negotiated 1.3 session has its secrets at finalize.
        // With a 1.2-only version list, the suite is simply never negotiated.
        let capture_lease = CapturePool::lease();
        cipher_suites.push(capture_lease.suite());

        let signature_verification_algorithms = match tls_version {
            TlsVersion::V1_2 => provider.signature_verification_algorithms,
            TlsVersion::V1_3 => PROXY_SIG_ALGS,
        };

        let provider = CryptoProvider {
            kx_groups,
            cipher_suites,
            signature_verification_algorithms,
            ..provider
        };

        let secret_log = Arc::new(SecretLog::new(capture_lease.log()));
        let mut config = create_client_config(config, provider, tls_version)?;
        config.key_log = secret_log.clone();

        let conn = ClientConnection::new(Arc::new(config), server_name.into_pki_server_name())
            .map_err(|err| {
                TlsnError::internal()
                    .with_msg("rustls error")
                    .with_source(err)
            })?;

        let decrypt = DecryptState {
            decrypt: AtomicBool::new(true),
        };

        let tls_client = Self {
            conn,
            secret_log,
            _capture_lease: capture_lease,
            time: None,
            traffic: TlsBytes::default(),
            transport_closed: false,
            plaintext_bytes_to_read: 0,
            close: CloseState::new(),
            state: State::Init { prover },
            decrypt: Arc::new(decrypt),
        };

        Ok(tls_client)
    }
}

impl TlsClient for ProxyTlsClient {
    type Error = TlsnError;

    fn wants_read_tls(&self) -> bool {
        self.conn.wants_read()
    }

    fn wants_write_tls(&self) -> bool {
        self.conn.wants_write()
    }

    fn read_tls(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let mut reader = buf;
        let n = self
            .conn
            .read_tls(&mut reader)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        self.traffic.tls_recv.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_tls(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let mut writer = buf as &mut [u8];
        let n = self
            .conn
            .write_tls(&mut writer)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        self.traffic.tls_sent.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn wants_read(&self) -> bool {
        matches!(self.state, State::Connected { .. })
    }

    fn wants_write(&self) -> bool {
        matches!(
            self.state,
            State::Handshaking { .. } | State::Connected { .. }
        ) && !self.close.close_requested()
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let n = match self.conn.reader().read(buf) {
            Ok(n) => Ok::<_, TlsnError>(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
            Err(e) => return Err(TlsnError::internal().with_source(e)),
        }?;
        self.traffic.app_recv.extend_from_slice(&buf[..n]);
        self.plaintext_bytes_to_read = self.plaintext_bytes_to_read.saturating_sub(n);
        if n == 0 && self.close.peer_closed() {
            self.close.mark_drained();
        }

        Ok(n)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let reader = buf;
        let n = self
            .conn
            .writer()
            .write(reader)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        self.traffic.app_sent.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn client_close(&mut self) {
        self.close.mark_close_requested();
    }

    fn is_handshaking(&self) -> bool {
        matches!(self.state, State::Init { .. } | State::Handshaking { .. })
    }

    fn incoming_finished(&self) -> bool {
        self.close.peer_closed()
    }

    fn plaintext_pending(&self) -> bool {
        self.close.peer_closed() && !self.close.inbound_drained()
    }

    fn has_pending_plaintext(&self) -> bool {
        self.plaintext_bytes_to_read > 0 || self.plaintext_pending()
    }

    fn server_close(&mut self) {
        self.transport_closed = true;
        self.close.mark_peer_closed();
        // Nothing can be written to a dead transport, so the outbound side is
        // finished from the application's point of view.
        self.close.mark_close_requested();
    }

    fn wants_write_shutdown(&self) -> bool {
        matches!(self.state, State::Connected { .. })
            && self.close.close_requested()
            && !self.close.outbound_flushed()
            && !self.conn.wants_write()
    }

    fn write_shutdown_complete(&mut self) {
        self.close.mark_outbound_flushed();
        self.close.mark_outbound_closed();
    }

    fn decrypt(&self) -> Arc<DecryptState> {
        self.decrypt.clone()
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context,
    ) -> std::task::Poll<Result<(Context, ProverZk, TlsOutput), Self::Error>> {
        match std::mem::replace(&mut self.state, State::Error) {
            State::Init { prover } => {
                debug!("inner client is starting");
                self.state = State::Handshaking { prover };
                self.poll(cx)
            }
            State::Handshaking { prover } => {
                debug!("inner client is handshaking");
                let io_state = self.conn.process_new_packets().map_err(|err| {
                    TlsnError::internal()
                        .with_msg("rustls error")
                        .with_source(err)
                })?;
                self.plaintext_bytes_to_read = io_state.plaintext_bytes_to_read();
                if !self.conn.is_handshaking() {
                    let now = web_time::UNIX_EPOCH
                        .elapsed()
                        .expect("system time is available")
                        .as_secs();
                    self.time = Some(now);

                    debug!("inner client is transitioning to connected");
                    self.state = State::Connected {
                        sent_close_notify: false,
                        prover,
                    };
                    self.poll(cx)
                } else if self.transport_closed {
                    Poll::Ready(Err(
                        TlsnError::io().with_msg("server closed during TLS handshake")
                    ))
                } else if self.close.close_requested() {
                    // A client that abandons the handshake leaves no data to
                    // drive rustls and no socket to wake on, so the state
                    // machine would stay pending forever.
                    Poll::Ready(Err(
                        TlsnError::io().with_msg("client closed during TLS handshake")
                    ))
                } else {
                    self.state = State::Handshaking { prover };
                    Poll::Pending
                }
            }
            State::Connected {
                mut sent_close_notify,
                prover,
            } => {
                trace!("inner client is connected");
                let io_state = self.conn.process_new_packets().map_err(|err| {
                    TlsnError::internal()
                        .with_msg("rustls error")
                        .with_source(err)
                })?;
                self.plaintext_bytes_to_read = io_state.plaintext_bytes_to_read();

                if io_state.peer_has_closed() && !self.close.peer_closed() {
                    self.close.mark_peer_closed();
                    // TLS 1.2 requires an immediate close_notify response and
                    // that pending writes be discarded. Writes already handed
                    // to rustls may still be in flight; from here on we stop
                    // accepting new application plaintext.
                    self.close.mark_close_requested();
                    debug!("server closed its TLS write side; responding with close_notify");
                }

                // `wants_read` is false once the state leaves `Connected`, so
                // only mark the inbound side drained while it is still safe to
                // deliver the remaining plaintext.
                if self.close.peer_closed() && io_state.plaintext_bytes_to_read() == 0 {
                    self.close.mark_drained();
                }

                if self.close.close_requested() && !self.transport_closed && !sent_close_notify {
                    debug!("sent close notify");
                    self.conn.send_close_notify();
                    sent_close_notify = true;
                }

                // Send ProxyFinished once, when both directions are finished:
                // the prover's own close_notify has been handed to the proxy
                // stream and the write half is closed, and the server has
                // either sent its TLS close_notify or the proxy stream reached
                // EOF. The counts are final at this point.
                //
                // Do not finalize while rustls still holds decrypted plaintext:
                // `wants_read` is false once the state leaves `Connected`, so
                // the prover would never hand that plaintext to the
                // application and the response would be lost.
                let finalize_now = self.close.can_finalize();

                if finalize_now {
                    let captured = self.secret_log.take()?;
                    let time = self.time.ok_or_else(|| {
                        TlsnError::internal().with_msg("connection timestamp is not set")
                    })?;
                    let traffic = std::mem::take(&mut self.traffic);
                    let tls_sent = traffic.tls_sent.len() as u64;
                    let tls_recv = traffic.tls_recv.len() as u64;

                    let fut = Box::pin(async move {
                        let mut prover = prover;
                        prover.send_finished(tls_sent, tls_recv).await?;
                        prover.finalize(captured, time, traffic).await
                    });

                    self.state = State::Finalizing { fut };
                    self.poll(cx)
                } else {
                    self.state = State::Connected {
                        sent_close_notify,
                        prover,
                    };
                    Poll::Pending
                }
            }
            State::Finalizing { mut fut } => {
                debug!("inner client is finalizing");
                match fut.poll_unpin(cx)? {
                    Poll::Ready(output) => Poll::Ready(Ok(output)),
                    Poll::Pending => {
                        self.state = State::Finalizing { fut };
                        Poll::Pending
                    }
                }
            }
            State::Error => Poll::Ready(Err(
                TlsnError::internal().with_msg("tls proxy client is in error state")
            )),
        }
    }
}

fn create_client_config(
    config: &TlsClientConfig,
    provider: CryptoProvider,
    tls_version: TlsVersion,
) -> Result<rustls::ClientConfig, TlsnError> {
    let mut root_store = RootCertStore::empty();
    for cert in &config.root_store().roots {
        let der = CertificateDer::from_slice(&cert.0);
        let anchor = anchor_from_trusted_cert(&der)
            .map_err(|e| {
                TlsnError::config()
                    .with_msg("failed to parse root certificate")
                    .with_source(e)
            })?
            .to_owned();
        root_store.roots.push(anchor);
    }

    // The prover commits to a single version up front, so offer exactly that
    // version. If the server selects anything else, rustls aborts the
    // handshake with a protocol-version error.
    let versions: &[&rustls::SupportedProtocolVersion] = match tls_version {
        TlsVersion::V1_2 => &[&rustls::version::TLS12],
        TlsVersion::V1_3 => &[&rustls::version::TLS13],
    };
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| {
            TlsnError::config()
                .with_msg("failed to set protocol versions")
                .with_source(e)
        })?
        .with_root_certificates(root_store);

    let mut rustls_config = if let Some((cert, key)) = config.client_auth() {
        builder
            .with_client_auth_cert(
                cert.iter()
                    .map(|cert| CertificateDer::from(cert.0.clone()))
                    .collect(),
                PrivateKeyDer::try_from(key.0.clone()).map_err(|e| {
                    TlsnError::config()
                        .with_msg("failed to parse private key")
                        .with_source(e)
                })?,
            )
            .map_err(|e| {
                TlsnError::config()
                    .with_msg("failed to configure client authentication")
                    .with_source(e)
            })?
    } else {
        builder.with_no_client_auth()
    };

    // disable session resumption, due to more complicated security assumptions
    rustls_config.resumption = Resumption::disabled();

    Ok(rustls_config)
}
