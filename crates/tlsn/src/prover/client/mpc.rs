//! Implementation of an MPC-TLS client.

use crate::{
    deps::{ProverMpc, ProverZk},
    error::Error as TlsnError,
    prover::{
        client::{DecryptState, TlsClient, TlsOutput},
        close::CloseState,
    },
};
use futures::{Future, FutureExt};
use futures_timer::Delay;
use mpc_tls::{MpcTlsLeader, SessionKeysVersion, client::ClientConnection};
use mpz_common::Context;
use rustls_pki_types::CertificateDer;
use std::{
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    task::Poll,
};
use tls_core::dns::ServerName;
use tlsn_core::{
    config::tls::TlsClientConfig,
    connection::TlsVersion,
    transcript::{Tls12HandshakeTranscript, Tls13HandshakeTranscript, TlsTranscript},
};
use tlsn_deap::Deap;
use tokio::sync::Mutex;
use tracing::{Span, debug, instrument, trace, warn};
use webpki::anchor_from_trusted_cert;

type FinalizeFuture = Box<
    dyn Future<
            Output = Result<
                (
                    InnerState,
                    Context,
                    TlsTranscript,
                    Option<Tls12HandshakeTranscript>,
                    Option<Tls13HandshakeTranscript>,
                    Option<mpc_tls::Tls13HandshakeRaw>,
                    Option<mpc_tls::HandshakeTrafficSecrets>,
                ),
                TlsnError,
            >,
        > + Send,
>;

pub(crate) struct MpcTlsClient {
    state: State,
    decrypt: Arc<DecryptState>,
    /// Whether the server side must be closed, as opposed to the client side.
    /// This selects which mpc-tls close path to run; the close state itself is
    /// tracked by `close`.
    server_close_requested: bool,
    /// Whether the client close_notify has been given a poll to reach the
    /// transport before the server side is closed.
    client_close_flushed: bool,
    /// Per-direction close state.
    close: CloseState,
    handshaking: bool,
    /// Lifecycle of the TLS 1.3 handshake-flight timeout.
    flight_timeout: FlightTimeout,
}

/// Timeout state for forcing an incomplete TLS 1.3 server handshake flight.
enum FlightTimeout {
    /// The timer is idle: no timeout is armed or pending, whether because the
    /// flight has not started, the handshake completed, or an expiry was handled.
    Idle,
    /// Armed after the first encrypted flight record, waiting for expiry.
    Armed(Pin<Box<Delay>>),
    /// Expired; the forced finish still needs to be scheduled.
    Expired,
}

enum State {
    Start {
        inner: Box<InnerState>,
    },
    Active {
        inner: Box<InnerState>,
    },
    Busy {
        fut: Pin<Box<dyn Future<Output = Result<Box<InnerState>, TlsnError>> + Send>>,
    },
    CloseActive {
        inner: Box<InnerState>,
    },
    CloseBusy {
        fut: Pin<Box<dyn Future<Output = Result<Box<InnerState>, TlsnError>> + Send>>,
    },
    Finalizing {
        fut: Pin<FinalizeFuture>,
    },
    Finished,
    Error,
}

impl MpcTlsClient {
    pub(crate) fn new(
        keys: SessionKeysVersion,
        vm: Arc<Mutex<Deap<ProverMpc, ProverZk>>>,
        span: Span,
        config: &TlsClientConfig,
        server_name: ServerName,
        mpc_tls: MpcTlsLeader,
        tls_version: TlsVersion,
    ) -> Result<Self, TlsnError> {
        let config = create_client_config(config, tls_version)?;
        let decrypt = DecryptState {
            decrypt: AtomicBool::new(mpc_tls.is_decrypting()),
        };

        let tls = ClientConnection::new(Arc::new(config), mpc_tls, server_name).map_err(|e| {
            TlsnError::config()
                .with_msg("failed to create tls client connection")
                .with_source(e)
        })?;

        let inner = InnerState {
            span,
            tls,
            vm,
            keys,
            decrypt: decrypt.is_decrypting(),
            client_closed: false,
        };

        let client = Self {
            decrypt: Arc::new(decrypt),
            server_close_requested: false,
            client_close_flushed: false,
            close: CloseState::new(),
            handshaking: true,
            flight_timeout: FlightTimeout::Idle,
            state: State::Start {
                inner: Box::new(inner),
            },
        };

        Ok(client)
    }

    fn inner_client_mut(&mut self) -> Option<&mut ClientConnection> {
        if let State::Active { inner } | State::CloseActive { inner } = &mut self.state {
            Some(&mut inner.tls)
        } else {
            None
        }
    }

    fn inner_client(&self) -> Option<&ClientConnection> {
        if let State::Active { inner } | State::CloseActive { inner } = &self.state {
            Some(&inner.tls)
        } else {
            None
        }
    }

    /// Polls the handshake-flight timeout, transitioning `Armed` to `Expired`
    /// when the delay fires.
    fn poll_flight_timeout(&mut self, cx: &mut std::task::Context) {
        let expired = match &mut self.flight_timeout {
            FlightTimeout::Armed(delay) => delay.as_mut().poll(cx).is_ready(),
            _ => false,
        };
        if expired {
            self.flight_timeout = FlightTimeout::Expired;
        }
    }
}

impl TlsClient for MpcTlsClient {
    type Error = TlsnError;

    fn wants_read_tls(&self) -> bool {
        if let Some(client) = self.inner_client() {
            client.wants_read()
        } else {
            false
        }
    }

    fn wants_write_tls(&self) -> bool {
        if let Some(client) = self.inner_client() {
            client.wants_write()
        } else {
            false
        }
    }

    fn read_tls(&mut self, mut buf: &[u8]) -> Result<usize, Self::Error> {
        if let Some(client) = self.inner_client_mut()
            && client.wants_read()
        {
            client.read_tls(&mut buf).map_err(TlsnError::from)
        } else {
            Ok(0)
        }
    }

    fn write_tls(&mut self, mut buf: &mut [u8]) -> Result<usize, Self::Error> {
        if let Some(client) = self.inner_client_mut()
            && client.wants_write()
        {
            client.write_tls(&mut buf).map_err(TlsnError::from)
        } else {
            Ok(0)
        }
    }

    fn wants_read(&self) -> bool {
        if let Some(client) = self.inner_client() {
            !client.plaintext_is_empty()
        } else {
            false
        }
    }

    fn wants_write(&self) -> bool {
        if let Some(client) = self.inner_client() {
            !client.sendable_plaintext_is_full()
        } else {
            false
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        if let Some(client) = self.inner_client_mut()
            && !client.plaintext_is_empty()
        {
            client.read_plaintext(buf).map_err(TlsnError::from)
        } else {
            Ok(0)
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        if let Some(client) = self.inner_client_mut()
            && !client.sendable_plaintext_is_full()
        {
            client
                .write_plaintext(buf)
                .map_err(|err| TlsnError::internal().with_source(err))
        } else {
            Ok(0)
        }
    }

    fn client_close(&mut self) {
        self.close.mark_close_requested();
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn server_close(&mut self) {
        self.server_close_requested = true;
        self.close.mark_peer_closed();
    }

    fn received_close_notify(&self) -> bool {
        self.close.peer_closed()
    }

    fn is_mpc(&self) -> bool {
        true
    }

    fn decrypt(&self) -> Arc<DecryptState> {
        self.decrypt.clone()
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context,
    ) -> Poll<Result<(Context, ProverZk, TlsOutput), Self::Error>> {
        // No-op unless a TLS 1.3 server handshake flight armed the timeout;
        // TLS 1.2 stays in `FlightTimeout::Idle`.
        self.poll_flight_timeout(cx);

        match std::mem::replace(&mut self.state, State::Error) {
            State::Start { inner } => {
                trace!("inner client is starting");
                self.handshaking = true;
                self.state = State::Busy {
                    fut: Box::pin(inner.start()),
                };
                self.poll(cx)
            }
            State::Active { mut inner } => {
                trace!("inner client is active");
                self.handshaking = inner.tls.is_handshaking();
                if inner.peer_closed() {
                    self.close.mark_peer_closed();
                }
                let decrypt = self.decrypt.is_decrypting();

                if inner.tls.is_handshaking() {
                    if matches!(self.flight_timeout, FlightTimeout::Expired) {
                        // Consume the expiry; the forced finish is now tracked
                        // by the `Busy` state.
                        self.flight_timeout = FlightTimeout::Idle;
                        self.state = State::Busy {
                            fut: Box::pin(inner.force_finish_handshake_flight_then_run()),
                        };
                        return self.poll(cx);
                    }

                    if matches!(self.flight_timeout, FlightTimeout::Idle)
                        && inner.tls.handshake_flight_started()
                    {
                        self.flight_timeout = FlightTimeout::Armed(Box::pin(Delay::new(
                            inner.tls.handshake_flight_timeout(),
                        )));
                        self.poll_flight_timeout(cx);
                        if matches!(self.flight_timeout, FlightTimeout::Expired) {
                            // Consume the expiry; the forced finish is now
                            // tracked by the `Busy` state.
                            self.flight_timeout = FlightTimeout::Idle;
                            self.state = State::Busy {
                                fut: Box::pin(inner.force_finish_handshake_flight_then_run()),
                            };
                            return self.poll(cx);
                        }
                    }
                } else {
                    // The handshake is complete, so no timeout is needed.
                    self.flight_timeout = FlightTimeout::Idle;
                }

                if !inner.tls.is_handshaking() {
                    // If the peer closed its TLS write side, still send our own
                    // close_notify before closing our side. Skipping this makes
                    // the peer observe an abrupt EOF.
                    let peer_sent_close_notify = inner.peer_closed();
                    let client_close_requested = self.close.close_requested();

                    if inner.client_closed
                        && self.server_close_requested
                        && !self.client_close_flushed
                    {
                        // Give the prover one poll to forward the client
                        // close_notify before the server side closes.
                        self.client_close_flushed = true;
                        self.state = State::Active { inner };
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }

                    if !inner.client_closed
                        && (peer_sent_close_notify
                            || (client_close_requested && !self.server_close_requested))
                    {
                        // Answer the peer's close_notify with our own, or honor
                        // an app close that happened before the peer closed.
                        self.state = State::Busy {
                            fut: Box::pin(inner.client_close()),
                        };
                    } else if self.server_close_requested {
                        self.state = State::CloseBusy {
                            fut: Box::pin(inner.server_close()),
                        };
                    } else if decrypt != inner.decrypt {
                        inner.tls.enable_decryption(decrypt);

                        inner.decrypt = decrypt;
                        self.state = State::Busy {
                            fut: Box::pin(inner.run()),
                        };
                    } else {
                        self.state = State::Busy {
                            fut: Box::pin(inner.run()),
                        };
                    }
                    return self.poll(cx);
                }

                if self.server_close_requested {
                    // A server that disappears mid-handshake leaves nobody to
                    // drive the MPC handshake and no socket to wake on. Without
                    // this the state machine re-polls itself without bound.
                    return Poll::Ready(Err(
                        TlsnError::io().with_msg("server closed during TLS handshake")
                    ));
                }

                self.state = State::Busy {
                    fut: Box::pin(inner.run()),
                };
                self.poll(cx)
            }
            State::Busy { mut fut } => {
                trace!("inner client is busy");

                match fut.as_mut().poll(cx)? {
                    Poll::Ready(inner) => {
                        self.handshaking = inner.tls.is_handshaking();
                        if inner.peer_closed() {
                            self.close.mark_peer_closed();
                        }
                        self.state = State::Active { inner };
                        // Re-poll immediately if a close transition or the
                        // handshake-flight timeout is pending.
                        if self.server_close_requested
                            || matches!(self.flight_timeout, FlightTimeout::Expired)
                        {
                            return self.poll(cx);
                        }
                    }
                    Poll::Pending => self.state = State::Busy { fut },
                }
                Poll::Pending
            }
            State::CloseActive { inner } => {
                trace!("inner client is active closing");
                self.handshaking = false;
                self.state = State::CloseBusy {
                    fut: Box::pin(inner.run()),
                };
                self.poll(cx)
            }
            State::CloseBusy { mut fut } => {
                trace!("inner client is busy closing");

                match fut.as_mut().poll(cx)? {
                    Poll::Ready(mut inner) if inner.is_record_layer_empty() => {
                        // No buffered TLS data remains in either direction:
                        // every outbound byte has been flushed and every
                        // inbound plaintext byte has been delivered. The peer
                        // may have closed first, in which case no client
                        // close_notify was requested; record the closing
                        // transition anyway.
                        self.close.mark_close_requested();
                        self.close.mark_outbound_flushed();
                        self.close.mark_drained();
                        debug_assert!(self.close.can_finalize());

                        let (
                            ctx,
                            transcript,
                            tls12_handshake_transcript,
                            tls13_handshake_transcript,
                            tls13_handshake_raw,
                            tls13_handshake_secrets,
                        ) = inner.tls.finish().expect("connection should be closed");
                        self.state = State::Finalizing {
                            fut: Box::pin(inner.finalize(
                                ctx,
                                transcript,
                                tls12_handshake_transcript,
                                tls13_handshake_transcript,
                                tls13_handshake_raw,
                                tls13_handshake_secrets,
                            )),
                        };
                        self.poll(cx)
                    }
                    Poll::Ready(inner) => {
                        // There is still buffered plaintext to drain, so the
                        // next poll must drive CloseActive. Without this wake a
                        // caller with no further I/O can park here forever.
                        self.state = State::CloseActive { inner };
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Pending => {
                        self.state = State::CloseBusy { fut };
                        Poll::Pending
                    }
                }
            }
            State::Finalizing { mut fut } => match fut.poll_unpin(cx) {
                Poll::Ready(output) => {
                    let (
                        inner,
                        ctx,
                        tls_transcript,
                        tls12_handshake_transcript,
                        tls13_handshake_transcript,
                        tls13_handshake_raw,
                        tls13_handshake_secrets,
                    ) = output?;
                    let InnerState { vm, keys, .. } = inner;

                    let (_, vm) = Arc::into_inner(vm)
                        .expect("vm should have only 1 reference")
                        .into_inner()
                        .into_inner();

                    // Wrap the version-specific keys so downstream consumers
                    // take a single `TlsKeys` type.
                    let output = TlsOutput {
                        keys: crate::deps::into_tls_keys(keys),
                        tls_transcript,
                        tls12_handshake_transcript,
                        tls13_handshake_transcript,
                        tls13_handshake_raw,
                        tls13_handshake_secrets,
                    };

                    self.state = State::Finished;
                    Poll::Ready(Ok((ctx, vm, output)))
                }
                Poll::Pending => {
                    self.state = State::Finalizing { fut };
                    Poll::Pending
                }
            },
            State::Finished => Poll::Ready(Err(
                TlsnError::internal().with_msg("mpc tls client polled again in finished state")
            )),
            State::Error => Poll::Ready(Err(
                TlsnError::internal().with_msg("mpc tls client is in error state")
            )),
        }
    }
}

struct InnerState {
    span: Span,
    tls: ClientConnection,
    vm: Arc<Mutex<Deap<ProverMpc, ProverZk>>>,
    keys: SessionKeysVersion,
    decrypt: bool,
    client_closed: bool,
}

impl InnerState {
    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    async fn start(mut self: Box<Self>) -> Result<Box<Self>, TlsnError> {
        self.tls
            .start()
            .await
            .map_err(|err| TlsnError::internal().with_source(err))?;
        Ok(self)
    }

    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    async fn force_finish_handshake_flight_then_run(
        mut self: Box<Self>,
    ) -> Result<Box<Self>, TlsnError> {
        self.tls
            .force_finish_handshake_flight()
            .await
            .map_err(|err| TlsnError::internal().with_source(err))?;
        self.run().await
    }

    #[instrument(parent = &self.span, level = "trace", skip_all, err)]
    async fn run(mut self: Box<Self>) -> Result<Box<Self>, TlsnError> {
        let mut state = self
            .tls
            .process_new_packets()
            .await
            .map_err(|err| TlsnError::internal().with_source(err))?;
        loop {
            let new_state = self
                .tls
                .process_new_packets()
                .await
                .map_err(|err| TlsnError::internal().with_source(err))?;

            if new_state.plaintext_bytes_to_read() == state.plaintext_bytes_to_read()
                && new_state.tls_bytes_to_write() == state.tls_bytes_to_write()
            {
                break;
            }
            state = new_state;
        }

        Ok(self)
    }

    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    async fn client_close(mut self: Box<Self>) -> Result<Box<Self>, TlsnError> {
        self = self.run().await?;

        if !self.client_closed {
            debug!("sending close notify");
            if let Err(e) = self.tls.send_close_notify().await {
                warn!("failed to send close_notify to server: {}", e);
            }
            self.client_closed = true;

            // Flush the alert before a subsequent server_close can tear the
            // connection down.
            self = self.run().await?;
        }

        Ok(self)
    }

    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    async fn server_close(mut self: Box<Self>) -> Result<Box<Self>, TlsnError> {
        self = self.run().await?;

        self.tls
            .server_closed()
            .await
            .map_err(|err| TlsnError::internal().with_source(err))?;
        debug!("closed connection serverside");

        Ok(self)
    }

    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    #[allow(clippy::type_complexity)]
    async fn finalize(
        self,
        mut ctx: Context,
        transcript: TlsTranscript,
        tls12_handshake_transcript: Option<Tls12HandshakeTranscript>,
        tls13_handshake_transcript: Option<Tls13HandshakeTranscript>,
        tls13_handshake_raw: Option<mpc_tls::Tls13HandshakeRaw>,
        tls13_handshake_secrets: Option<mpc_tls::HandshakeTrafficSecrets>,
    ) -> Result<
        (
            Self,
            Context,
            TlsTranscript,
            Option<Tls12HandshakeTranscript>,
            Option<Tls13HandshakeTranscript>,
            Option<mpc_tls::Tls13HandshakeRaw>,
            Option<mpc_tls::HandshakeTrafficSecrets>,
        ),
        TlsnError,
    > {
        {
            let mut vm = self.vm.try_lock().expect("VM should not be locked");

            // Finalize DEAP.
            vm.finalize(&mut ctx)
                .await
                .map_err(|err| TlsnError::internal().with_source(err))?;

            debug!("mpc finalized");
        }

        debug!("MPC-TLS done");
        Ok((
            self,
            ctx,
            transcript,
            tls12_handshake_transcript,
            tls13_handshake_transcript,
            tls13_handshake_raw,
            tls13_handshake_secrets,
        ))
    }

    /// Returns whether the peer has closed its TLS write side, including an
    /// alert still queued behind deferred application data.
    fn peer_closed(&self) -> bool {
        self.tls.received_close_notify() || self.tls.has_pending_alert()
    }

    fn is_record_layer_empty(&self) -> bool {
        self.tls.plaintext_is_empty() && self.tls.is_empty()
    }
}

fn create_client_config(
    config: &TlsClientConfig,
    tls_version: TlsVersion,
) -> Result<mpc_tls::client::ClientConfig, TlsnError> {
    let root_store = mpc_tls::client::RootCertStore {
        roots: config
            .root_store()
            .roots
            .iter()
            .map(|cert| {
                let der = CertificateDer::from_slice(&cert.0);
                anchor_from_trusted_cert(&der)
                    .map(|anchor| anchor.to_owned())
                    .map_err(|e| {
                        TlsnError::config()
                            .with_msg("failed to parse root certificate")
                            .with_source(e)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?,
    };

    let mut client_config = if let Some((cert, key)) = config.client_auth() {
        mpc_tls::client::ClientConfig::new_with_client_auth(
            root_store,
            cert.iter()
                .map(|cert| mpc_tls::client::Certificate(cert.0.clone()))
                .collect(),
            mpc_tls::client::PrivateKey(key.0.clone()),
        )
        .map_err(|e| {
            TlsnError::config()
                .with_msg("failed to configure client authentication")
                .with_source(e)
        })?
    } else {
        mpc_tls::client::ClientConfig::new(root_store)
    };

    // The record layer is configured for exactly one version at allocation, so
    // the client must offer only that version.
    client_config.restrict_to_version(tls_version);

    Ok(client_config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_core::{
        config::tls::TlsClientConfig,
        connection::ServerName,
        webpki::{CertificateDer, RootCertStore},
    };

    fn client_config(root_certs: Vec<Vec<u8>>, client_auth: bool) -> TlsClientConfig {
        let mut builder = TlsClientConfig::builder()
            .server_name(ServerName::Dns("test-server.io".try_into().unwrap()))
            .root_store(RootCertStore {
                roots: root_certs.into_iter().map(CertificateDer).collect(),
            });
        if client_auth {
            builder = builder.client_auth((
                vec![CertificateDer(tls_server_fixture::SERVER_CERT_DER.to_vec())],
                tlsn_core::webpki::PrivateKeyDer(tls_server_fixture::SERVER_KEY_DER.to_vec()),
            ));
        }
        builder.build().unwrap()
    }

    #[test]
    fn create_client_config_accepts_valid_roots_for_both_versions() {
        let config = client_config(vec![tls_server_fixture::CA_CERT_DER.to_vec()], false);
        assert!(create_client_config(&config, TlsVersion::V1_2).is_ok());
        assert!(create_client_config(&config, TlsVersion::V1_3).is_ok());
    }

    #[test]
    fn create_client_config_rejects_invalid_root_certificate() {
        let config = client_config(vec![vec![0, 1, 2, 3]], false);
        let err = match create_client_config(&config, TlsVersion::V1_2) {
            Err(err) => err,
            Ok(_) => panic!("invalid root certificate should be rejected"),
        };
        assert!(err.to_string().contains("failed to parse root certificate"));
    }

    #[test]
    fn create_client_config_configures_client_auth() {
        let config = client_config(vec![tls_server_fixture::CA_CERT_DER.to_vec()], true);
        assert!(create_client_config(&config, TlsVersion::V1_2).is_ok());
        assert!(create_client_config(&config, TlsVersion::V1_3).is_ok());
    }
}
