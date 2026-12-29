//! Prover.

pub(crate) mod client;
mod close;
mod conn;
mod control;
mod future;
mod prove;
pub mod state;

#[cfg(test)]
mod tests;

pub use conn::TlsConnection;
pub use control::ProverControl;
pub use future::ProverFuture;
pub use tlsn_core::ProverOutput;

use crate::{
    Error, Mpc, PROXY_STREAM_PREFIX, ProtocolConfig, Proxy, Result, TlsOutput,
    deps::{ProverDeps, ProverMpcDeps, ProverProxyDeps},
    msg::{
        HandshakeTranscriptDisclosure, ProveRequestMsg, Response, ServerIdentityDisclosure,
        TlsCommitRequestMsg,
    },
    prover::{
        client::{MpcTlsClient, ProxyTlsClient, TlsClient},
        close::CloseState,
        future::FutureState,
        state::ConnectedProj,
    },
    session::SessionClosure,
    tag::verify_tags,
    transport::is_transport_gone,
};

use futures::{AsyncRead, AsyncWrite, ready};
use mpz_common::Context;
use mpz_vm_core::Execute;
use serio::{SinkExt, stream::IoStreamExt};
use std::{fmt::Debug, marker::PhantomData, pin::Pin, sync::Arc, task::Poll};
use tls_core::dns::ServerName as TlsServerName;
use tlsn_core::{
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig, tls_commit::TlsCommitConfig,
    },
    connection::{HandshakeData, ServerName, TlsVersion},
    hash::HashProvider,
    transcript::{
        Tls12HandshakeTranscript, Tls13HandshakeTranscript, TlsTranscript, Transcript,
        TranscriptCommitConfig,
        hash::{PlaintextHash, PlaintextHashSecret, hash_plaintext},
    },
};
use tlsn_mux::{Handle, Stream};
use tracing::{Span, debug, info_span, instrument};

const BUF_CAP: usize = 16 * 1024 * 1024;

/// A prover instance.
pub struct Prover<T: state::ProverState = state::Initialized> {
    config: ProverConfig,
    span: Span,
    ctx: Option<Context>,
    mux_handle: Handle,
    closure: Arc<SessionClosure>,
    state: T,
}

impl<T: state::ProverState> Debug for Prover<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prover")
            .field("config", &self.config)
            .field("span", &self.span)
            .field("ctx", &self.ctx)
            .field("mux_handle", &"{{ .. }}")
            .field("state", &"{{ .. }}")
            .finish()
    }
}

impl Prover<state::Initialized> {
    /// Creates a new prover.
    ///
    /// # Arguments
    ///
    /// * `ctx` - A thread context.
    /// * `mux_handle` - A handle for the multiplexer.
    /// * `config` - The configuration for the prover.
    pub(crate) fn new(
        ctx: Context,
        mux_handle: Handle,
        config: ProverConfig,
        closure: Arc<SessionClosure>,
    ) -> Self {
        let span = info_span!("prover");
        Self {
            config,
            span,
            ctx: Some(ctx),
            mux_handle,
            closure,
            state: state::Initialized,
        }
    }

    /// Starts the TLS commitment protocol.
    ///
    /// This initiates the TLS commitment protocol, including performing any
    /// necessary preprocessing operations.
    ///
    /// # Arguments
    ///
    /// * `config` - The TLS commitment configuration.
    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    pub async fn commit<P: ProtocolConfig>(
        mut self,
        config: P,
    ) -> Result<Prover<state::CommitAccepted<P::Commit>>> {
        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("commitment protocol context was dropped"))?;

        // Sends protocol configuration to verifier for compatibility check.
        ctx.io_mut()
            .send(TlsCommitRequestMsg {
                config: config.clone().into(),
                version: crate::VERSION.clone(),
            })
            .await
            .map_err(|e| {
                Error::io()
                    .with_msg("commitment protocol failed to send request")
                    .with_source(e)
            })?;

        ctx.io_mut()
            .expect_next::<Response>()
            .await
            .map_err(|e| {
                Error::io()
                    .with_msg("commitment protocol failed to receive response")
                    .with_source(e)
            })?
            .result
            .map_err(|e| {
                Error::user()
                    .with_msg("commitment protocol rejected by verifier")
                    .with_source(e)
            })?;

        let commit_config: TlsCommitConfig = config.into();
        let mut deps = ProverDeps::new(commit_config, ctx);
        deps.setup().await?;

        debug!("setup complete");

        Ok(Prover {
            config: self.config,
            span: self.span,
            ctx: None,
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::CommitAccepted {
                deps,
                _pd: PhantomData,
            },
        })
    }
}

impl Prover<state::CommitAccepted<Mpc>> {
    /// Connects to the server via MPC-TLS.
    ///
    /// This method is used for MPC mode only.
    ///
    /// # Arguments
    ///
    /// * `config` - The TLS client configuration.
    /// * `server_socket` - The connection to the server. On TCP transports,
    ///   disable Nagle's algorithm; see [Performance](crate#performance).
    ///
    /// # Returns
    ///
    /// * handle to the TLS connection
    /// * the connected prover
    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    pub fn connect<S: AsyncWrite + AsyncRead + Send + Unpin>(
        self,
        config: TlsClientConfig,
        server_socket: S,
    ) -> Result<(TlsConnection, Prover<state::Connected<S>>)> {
        let ProverDeps::Mpc(deps) = self.state.deps else {
            unreachable!("mpc-tls received incorrect deps")
        };
        let ProverMpcDeps {
            vm,
            mpc_tls,
            keys,
            tls_version,
        } = *deps;

        let ServerName::Dns(server_name) = config.server_name();
        let server_name =
            TlsServerName::try_from(server_name.as_ref()).expect("name was validated");
        let span = self.span.clone();

        let keys = keys.expect("keys should be available");
        let client = MpcTlsClient::new(keys, vm, span, &config, server_name, mpc_tls, tls_version)?;
        let tls_client: Box<dyn TlsClient<Error = Error> + Send> = Box::new(client);

        let control = ProverControl {
            decrypt: tls_client.decrypt(),
        };

        let (client_io, tlsn_conn) = futures_plex::duplex(BUF_CAP);
        let (client_end, socket_end) = futures_plex::duplex(BUF_CAP);

        let prover = Prover {
            ctx: self.ctx,
            mux_handle: self.mux_handle,
            closure: self.closure,
            config: self.config,
            span: self.span,
            state: state::Connected {
                server_name: config.server_name().clone(),
                tls_client,
                control,
                client_io,
                output: None,
                server_socket,
                client_end,
                socket_end,
                close: CloseState::new(),
                server_transport_closed: false,
                pipe_closed: false,
                pipe_drained: false,
            },
        };

        let conn = TlsConnection::new(tlsn_conn);

        Ok((conn, prover))
    }
}

impl Prover<state::CommitAccepted<Proxy>> {
    /// Connects to the proxy.
    ///
    /// This method is used for proxy mode only. The proxy stream through the
    /// verifier is opened internally.
    ///
    /// # Arguments
    ///
    /// * `config` - The TLS client configuration.
    ///
    /// # Returns
    ///
    /// * handle to the TLS connection
    /// * the connected prover
    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    pub fn connect(
        self,
        config: TlsClientConfig,
    ) -> Result<(TlsConnection, Prover<state::Connected<Stream>>)> {
        let ProverDeps::Proxy(ProverProxyDeps {
            prover: proxy_prover,
            id,
            tls_version,
        }) = self.state.deps
        else {
            unreachable!("proxy-tls received incorrect deps")
        };

        let mut proxy_id = PROXY_STREAM_PREFIX.to_vec();
        proxy_id.extend_from_slice(id.as_bytes());
        let proxy_socket = self.mux_handle.new_stream(&proxy_id)?;

        let ServerName::Dns(server_name) = config.server_name();
        let server_name =
            TlsServerName::try_from(server_name.as_ref()).expect("name was validated");

        let tls_client: Box<dyn TlsClient<Error = Error> + Send> = Box::new(ProxyTlsClient::new(
            proxy_prover,
            &config,
            server_name,
            tls_version,
        )?);

        let control = ProverControl {
            decrypt: tls_client.decrypt(),
        };

        let (client_io, tlsn_conn) = futures_plex::duplex(BUF_CAP);
        let (client_end, socket_end) = futures_plex::duplex(BUF_CAP);

        let prover = Prover {
            ctx: self.ctx,
            mux_handle: self.mux_handle,
            closure: self.closure,
            config: self.config,
            span: self.span,
            state: state::Connected {
                server_name: config.server_name().clone(),
                tls_client,
                control,
                client_io,
                output: None,
                server_socket: proxy_socket,
                client_end,
                socket_end,
                close: CloseState::new(),
                server_transport_closed: false,
                pipe_closed: false,
                pipe_drained: false,
            },
        };

        let conn = TlsConnection::new(tlsn_conn);

        Ok((conn, prover))
    }
}

impl<S> Prover<state::Connected<S>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    /// Returns a [`ProverControl`] for connection specific settings.
    pub fn control(&self) -> ProverControl {
        self.state.control.clone()
    }

    fn poll(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Result<(), Error>> {
        let mut state = Pin::new(&mut self.state).project();

        // The verifier may disappear while the prover is parked waiting on a
        // silent server. The session driver notices the broken connection and
        // wakes us here so the prover fails instead of hanging forever.
        //
        // Only fail while the TLS output is still missing: once it exists the
        // connection phase has succeeded, and a session that closes while the
        // transport handles are being closed must not turn that success into an
        // error.
        if state.output.is_none() {
            self.closure.register(cx.waker());
            if self.closure.is_closed() {
                return Poll::Ready(Err(
                    Error::io().with_msg("session closed while the prover was connected")
                ));
            }
        }

        Self::poll_io(&mut state, cx)?;

        if state.output.is_some() {
            // The TLS side is finished producing bytes, but those bytes may
            // still be staged between the TLS client and the transport. Close
            // the staging channel, then wait until its reader reports EOF
            // before closing the transport write half.
            if !*state.pipe_closed {
                ready!(state.client_end.as_mut().poll_close(cx))?;
                *state.pipe_closed = true;
            }

            if !*state.pipe_drained {
                if !poll_write_to_server(
                    cx,
                    &state.socket_end,
                    state.server_socket.as_mut(),
                    &mut *state.server_transport_closed,
                )? {
                    return Poll::Pending;
                }
                *state.pipe_drained = true;
                if *state.server_transport_closed && !state.close.peer_closed() {
                    state.close.mark_peer_closed();
                }
            }

            ready!(state.client_io.poll_close(cx))?;
            ready!(state.server_socket.poll_close(cx))?;

            return Poll::Ready(Ok(()));
        }

        Poll::Pending
    }

    fn poll_io(state: &mut ConnectedProj<S>, cx: &mut std::task::Context<'_>) -> Result<()> {
        Self::io_to_tls_client(state, cx)?;

        let read_tls_ready = state.tls_client.wants_read_tls();
        let write_ready = state.tls_client.wants_write();
        let was_handshaking = state.tls_client.is_handshaking();

        if state.output.is_none()
            && let Poll::Ready(output) = state.tls_client.poll(cx)?
        {
            *state.output = Some(output);
        }

        // A client that closes its write half during the handshake may still
        // be reading the response; the server still drives the handshake. Hold
        // the close until the handshake is over so already-written plaintext
        // is sent before the TLS close_notify.
        if state.close.close_requested()
            && state.output.is_none()
            && was_handshaking
            && !state.tls_client.is_handshaking()
        {
            state.tls_client.client_close();
            cx.waker().wake_by_ref();
        }

        // A peer that sends close_notify has finished its TLS stream even if
        // it keeps the TCP connection open. Treat that as server closure so
        // the prover does not wait for a FIN that may never arrive.
        if !state.close.peer_closed() && state.tls_client.received_close_notify() {
            state.close.mark_peer_closed();
            state.tls_client.server_close();
            cx.waker().wake_by_ref();
        }

        let progressed = Self::io_from_tls_client_progress(state, cx)?;

        // The peer's TLS write side is finished. Give the application EOF once
        // no decrypted plaintext is left, so a reader that waits for EOF can
        // close its write side and let the prover finalize. After the EOF is
        // queued, the prover must not write to `client_io` again.
        if !state.close.eof_delivered()
            && state.tls_client.incoming_finished()
            && !state.tls_client.plaintext_pending()
        {
            // The inbound side is definitively finished: the peer closed and
            // all plaintext was delivered to the app.
            state.close.mark_peer_closed();
            state.close.mark_drained();

            match state.client_io.as_mut().poll_close(cx) {
                Poll::Ready(Ok(())) => state.close.mark_eof_delivered(),
                Poll::Ready(Err(e)) => return Err(Error::from(e)),
                Poll::Pending => {}
            }
        }

        // Only close once nothing is left to forward: the staging channel is
        // closed and drained, so every TLS byte has been handed to the
        // transport.
        if state.tls_client.wants_write_shutdown() && *state.pipe_drained {
            match state.server_socket.as_mut().poll_close(cx) {
                Poll::Ready(Ok(())) => {
                    state.tls_client.write_shutdown_complete();
                    // Wake the prover loop so its next poll re-polls the TLS
                    // client and observes the completed write shutdown.
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(Err(e)) => return Err(Error::from(e)),
                Poll::Pending => {}
            }
        }

        // Re-poll if this phase moved bytes or a direction that was blocked
        // became consumable. Checking after `io_from_tls_client` also covers
        // readiness changes caused by draining decrypted plaintext.
        if progressed
            || (!read_tls_ready && state.tls_client.wants_read_tls())
            || (!write_ready && state.tls_client.wants_write())
        {
            cx.waker().wake_by_ref();
        }

        Ok(())
    }
}

impl<S> IntoFuture for Prover<state::Connected<S>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = Result<Prover<state::Committed>, Error>;
    type IntoFuture = ProverFuture<S>;

    fn into_future(self) -> Self::IntoFuture {
        ProverFuture {
            state: FutureState::Connected {
                prover: Box::new(self),
            },
        }
    }
}

impl<S> Prover<state::Connected<S>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    async fn finish(self) -> Result<Prover<state::Committed>, Error> {
        let (
            mut ctx,
            mut vm,
            TlsOutput {
                keys,
                tls_transcript,
                tls12_handshake_transcript,
                tls13_handshake_transcript,
                tls13_handshake_raw,
                tls13_handshake_secrets,
            },
        ) = self
            .state
            .output
            .ok_or(Error::internal().with_msg("prover has not yet closed the connection"))?;

        // Prove tag verification of received records.
        // The prover drops the proof output.
        let _ = verify_tags(
            &mut vm,
            keys.recv_tag_key_iv(),
            keys.server_write_mac_key(),
            tls_transcript.recv().to_vec(),
        )
        .map_err(|err| {
            Error::internal()
                .with_msg("tag verification setup failed")
                .with_source(err)
        })?;

        vm.execute_all(&mut ctx).await.map_err(|err| {
            Error::internal()
                .with_msg("tag verification zk execution failed")
                .with_source(err)
        })?;

        debug!("verified tags from server");

        let transcript = tls_transcript.to_transcript().map_err(|e| {
            Error::internal()
                .with_msg("prover could not create transcript")
                .with_source(e)
        })?;

        let mpc = self.state.tls_client.is_mpc();
        let prover = Prover {
            config: self.config,
            span: self.span,
            ctx: Some(ctx),
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::Committed {
                vm: Arc::new(tokio::sync::Mutex::new(vm)),
                mpc,
                server_name: self.state.server_name,
                keys,
                tls_transcript,
                tls12_handshake_transcript,
                tls13_handshake_transcript,
                tls13_handshake_raw,
                tls13_handshake_secrets,
                transcript,
                prepared: None,
            },
        };

        Ok(prover)
    }

    fn io_to_tls_client(
        state: &mut ConnectedProj<S>,
        cx: &mut std::task::Context<'_>,
    ) -> Result<(), Error> {
        // tls_conn -> tls_client
        // Always poll to register wakers, then check wants_write()
        if let Poll::Ready(mut simplex) = state.client_io.as_mut().poll_lock_read(cx)
            && let Poll::Ready(buf) = simplex.poll_get(cx)?
        {
            if !buf.is_empty() {
                if state.tls_client.wants_write() {
                    let write = state.tls_client.write(buf)?;
                    if write > 0 {
                        simplex.advance(write);
                    }
                }
            } else if !state.close.close_requested() && !*state.server_transport_closed {
                state.close.mark_close_requested();
                if !state.tls_client.is_handshaking() {
                    state.tls_client.client_close();
                }
            }
        }

        // server_socket -> socket_end
        match state
            .socket_end
            .poll_write_from(cx, state.server_socket.as_mut())
        {
            Poll::Ready(Ok(write)) => {
                if write == 0 && !*state.server_transport_closed {
                    *state.server_transport_closed = true;
                    state.close.mark_peer_closed();
                } else if write > 0 {
                    cx.waker().wake_by_ref();
                }
            }
            Poll::Ready(Err(err)) if is_transport_gone(&err) => {
                // In MPC mode `server_socket` is the server connection, so an
                // abrupt close here is a server RST. In proxy mode it is the
                // mux stream to the verifier, so the same error means a
                // verifier/mux failure — which should be fatal. This layer does
                // not know the mode, so treat it as the server transport
                // closing in both cases; the proxy session will then fail when
                // it next needs the verifier.
                *state.server_transport_closed = true;
                state.close.mark_peer_closed();
            }
            Poll::Ready(Err(err)) => return Err(Error::from(err)),
            Poll::Pending => {}
        }

        // client_end -> tls_client
        // Always poll to register wakers, then check wants_read_tls()
        if let Poll::Ready(mut simplex) = state.client_end.as_mut().poll_lock_read(cx)
            && let Poll::Ready(buf) = simplex.poll_get(cx)?
        {
            if state.tls_client.wants_read_tls() {
                let read = state.tls_client.read_tls(buf)?;
                if read > 0 {
                    simplex.advance(read);
                    cx.waker().wake_by_ref();
                }
            }
        } else if *state.server_transport_closed {
            state.tls_client.server_close();
        }

        Ok(())
    }

    #[cfg(test)]
    fn io_from_tls_client(
        state: &mut ConnectedProj<S>,
        cx: &mut std::task::Context<'_>,
    ) -> Result<(), Error> {
        Self::io_from_tls_client_progress(state, cx).map(|_| ())
    }

    fn io_from_tls_client_progress(
        state: &mut ConnectedProj<S>,
        cx: &mut std::task::Context<'_>,
    ) -> Result<bool, Error> {
        let mut progressed = false;

        // tls_client -> client_end
        // Always poll to register wakers, then check wants_write_tls().
        // Skipped once the client end is closed: writing to it would fail with
        // a broken pipe, which is expected rather than an error.
        if !*state.pipe_closed
            && let Poll::Ready(mut simplex) = state.client_end.as_mut().poll_lock_write(cx)
            && let Poll::Ready(buf) = simplex.poll_mut(cx)?
        {
            let write = state.tls_client.write_tls(buf)?;
            if write > 0 {
                simplex.advance_mut(write);
                progressed = true;
            } else if state.tls_client.wants_write_tls() {
                cx.waker().wake_by_ref();
            } else if state.tls_client.wants_write_shutdown() && !*state.pipe_closed {
                // Every TLS byte has been handed to the staging channel.
                // Closing the client end marks the end of the stream: the
                // reader below only sees end-of-file once it has drained
                // everything, which is the signal that the server socket may
                // be closed.
                //
                // Close through the write guard already held: the duplex would
                // re-take the same lock and only ever get `Pending`, so the
                // close would never happen. No wake is needed afterwards — the
                // close wakes the reader itself, and the drain below
                // re-schedules whenever it makes progress.
                match Pin::new(&mut *simplex).poll_close(cx) {
                    Poll::Ready(Ok(())) => *state.pipe_closed = true,
                    Poll::Ready(Err(e)) => return Err(Error::from(e)),
                    Poll::Pending => {}
                }
            }
        }

        // socket_end -> server_socket.
        // Drained is sticky: once the channel is empty it stays empty, and a
        // later poll that cannot take the lock must not reset it. Stop once it
        // is set, so nothing is written into a socket that is being closed.
        if !*state.pipe_drained
            && poll_write_to_server(
                cx,
                &state.socket_end,
                state.server_socket.as_mut(),
                &mut *state.server_transport_closed,
            )?
        {
            *state.pipe_drained = true;
            if *state.server_transport_closed && !state.close.peer_closed() {
                state.close.mark_peer_closed();
            }
        }

        // tls_client -> tls_conn
        // Always poll to register wakers, then check wants_read()
        if !state.close.eof_delivered()
            && let Poll::Ready(mut simplex) = state.client_io.as_mut().poll_lock_write(cx)
        {
            // Defer the fatal-app-close decision until `poll_mut`'s mutable
            // borrow has ended, so the number of bytes still buffered in the
            // app-side pipe can be inspected.
            let mut app_gone = None;
            match simplex.poll_mut(cx) {
                Poll::Ready(Ok(buf)) if state.tls_client.wants_read() => {
                    let read = state.tls_client.read(buf)?;
                    if read > 0 {
                        simplex.advance_mut(read);
                        progressed = true;
                    }
                }
                Poll::Ready(Err(err))
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    app_gone = Some(err);
                }
                Poll::Ready(Err(err)) => return Err(Error::from(err)),
                _ => {}
            }

            if let Some(err) = app_gone {
                // The application side is gone. Anything still buffered by
                // the TLS client, or already handed to the app-side pipe but
                // not read, can never be delivered.
                if state.tls_client.has_pending_plaintext() || simplex.remaining() > 0 {
                    return Err(Error::from(err));
                }
                // A closed application with nothing left to deliver is benign.
            }
        }

        Ok(progressed)
    }
}

/// Moves staged bytes from the socket end of the staging channel into the
/// server socket.
///
/// Returns whether the channel has been fully drained. It reports end-of-file
/// only after every buffered byte has been read out, so this is a reliable
/// "nothing is left to forward" signal once the client end is closed.
fn poll_write_to_server<S>(
    cx: &mut std::task::Context<'_>,
    buf: &futures_plex::DuplexStream,
    server_socket: S,
    server_transport_closed: &mut bool,
) -> Result<bool, Error>
where
    S: AsyncWrite + Unpin,
{
    let drained = match buf.poll_read_to(cx, server_socket) {
        // The destination may accept only part of the buffer per poll.
        // Schedule another poll after making progress so queued records do not
        // wait for unrelated I/O to wake this prover.
        Poll::Ready(Ok(written)) if written > 0 => {
            cx.waker().wake_by_ref();
            false
        }
        // End-of-file: the write half is closed and nothing remains buffered.
        Poll::Ready(Ok(_)) => true,
        // The socket is gone, so nothing further can be forwarded. Treat this
        // as drained so the shutdown path still runs, as it did before there
        // was any drain check.
        Poll::Ready(Err(err)) if is_transport_gone(&err) => {
            *server_transport_closed = true;
            true
        }
        Poll::Ready(Err(err)) => return Err(Error::from(err)),
        Poll::Pending => false,
    };

    Ok(drained)
}

/// Validates that the requested server-identity disclosure is supported for
/// the protocol mode.
fn validate_server_identity_config(server_identity: bool, mpc: bool) -> Result<()> {
    if !server_identity && !mpc {
        return Err(
            Error::config().with_msg("hidden server identity is only supported in MPC mode")
        );
    }

    Ok(())
}

impl Prover<state::Committed> {
    /// Returns the TLS transcript.
    pub fn tls_transcript(&self) -> &TlsTranscript {
        &self.state.tls_transcript
    }

    /// Returns the raw TLS 1.2 handshake transcript covered by the server
    /// Finished verify data (`ClientHello..client Finished`), if available.
    pub fn tls12_handshake_transcript(&self) -> Option<&Tls12HandshakeTranscript> {
        self.state.tls12_handshake_transcript.as_ref()
    }

    /// Returns the raw TLS 1.3 handshake transcript covered by the server
    /// Finished transcript hash (`ClientHello..server Finished`), if available.
    pub fn tls13_handshake_transcript(&self) -> Option<&Tls13HandshakeTranscript> {
        self.state.tls13_handshake_transcript.as_ref()
    }

    /// Returns the raw client TLS 1.3 handshake-epoch records, if available.
    pub fn tls13_handshake_sent(&self) -> Option<&[u8]> {
        self.state
            .tls13_handshake_raw
            .as_ref()
            .map(mpc_tls::Tls13HandshakeRaw::sent)
    }

    /// Returns the raw plaintext ServerHello record, if available.
    pub fn tls13_handshake_server_hello(&self) -> Option<&[u8]> {
        self.state
            .tls13_handshake_raw
            .as_ref()
            .map(mpc_tls::Tls13HandshakeRaw::server_hello)
    }

    /// Returns the raw encrypted TLS 1.3 server handshake-epoch records, if
    /// available.
    pub fn tls13_handshake_flight(&self) -> Option<&[Vec<u8>]> {
        self.state
            .tls13_handshake_raw
            .as_ref()
            .map(mpc_tls::Tls13HandshakeRaw::flight)
    }

    /// Returns the commitment to the raw encrypted TLS 1.3 server handshake
    /// flight, if available.
    pub fn tls13_handshake_flight_commitment(&self) -> Option<[u8; 32]> {
        self.state
            .tls13_handshake_raw
            .as_ref()
            .map(mpc_tls::Tls13HandshakeRaw::flight_commitment)
    }

    /// Returns the TLS 1.3 handshake traffic secrets, if available.
    pub fn tls13_handshake_traffic_secrets(&self) -> Option<mpc_tls::HandshakeTrafficSecrets> {
        self.state.tls13_handshake_secrets
    }

    /// Returns the TLS 1.3 key-exchange binding derived from the raw
    /// handshake hello records, if available.
    pub fn tls13_handshake_key_exchange_binding(
        &self,
    ) -> Result<Option<tlsn_core::tls13::Tls13KeyExchangeBinding>> {
        let Some(raw) = self.state.tls13_handshake_raw.as_ref() else {
            return Ok(None);
        };
        let binding =
            tlsn_core::tls13::Tls13KeyExchangeBinding::from_raw(raw.sent(), raw.server_hello())
                .map_err(|e| {
                    Error::internal()
                        .with_msg("prover could not derive TLS 1.3 key-exchange binding")
                        .with_source(e)
                })?;
        Ok(Some(binding))
    }

    /// Returns the transcript.
    pub fn transcript(&self) -> &Transcript {
        &self.state.transcript
    }

    /// Prepares hash commitments and returns their openings, in the order of
    /// `config`, so that they can be used while [`prove`](Self::prove) runs.
    ///
    /// Nothing is sent to the verifier, and nothing is proven until `prove`
    /// succeeds: do not release anything derived from the openings before that.
    /// It reuses the blinders drawn here, and fails if its configuration lacks
    /// one of these commitments or if a proven hash differs.
    ///
    /// The commitments stay prepared until a `prove` succeeds. Preparing again
    /// before that is an error.
    ///
    /// # Arguments
    ///
    /// * `config` - The commitments to prepare.
    #[instrument(parent = &self.span, level = "debug", skip_all, err)]
    pub fn prepare_commitments(
        &mut self,
        config: &TranscriptCommitConfig,
    ) -> Result<Vec<(PlaintextHash, PlaintextHashSecret)>> {
        let state::Committed {
            transcript,
            prepared,
            ..
        } = &mut self.state;

        if prepared.is_some() {
            return Err(Error::config().with_msg("commitments were already prepared"));
        }

        let provider = HashProvider::default();
        let openings: Vec<(PlaintextHash, PlaintextHashSecret)> = config
            .iter_hash()
            .map(|((direction, idx), alg)| {
                let hasher = provider
                    .get(alg)
                    .map_err(|e| Error::config().with_source(e))?;
                let plaintext = transcript.get(*direction, idx).ok_or_else(|| {
                    Error::config().with_msg("commitment is out of bounds of the transcript")
                })?;
                let blinder = rand::random();

                Ok((
                    PlaintextHash {
                        direction: *direction,
                        idx: idx.clone(),
                        hash: hash_plaintext(hasher, plaintext.data(), &blinder),
                    },
                    PlaintextHashSecret {
                        direction: *direction,
                        idx: idx.clone(),
                        alg: *alg,
                        blinder,
                    },
                ))
            })
            .collect::<Result<_>>()?;

        *prepared = Some(openings.clone());

        Ok(openings)
    }

    /// Proves information to the verifier.
    ///
    /// # Arguments
    ///
    /// * `config` - The disclosure configuration. It must include every
    ///   [prepared](Self::prepare_commitments) commitment.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn prove(&mut self, config: &ProveConfig) -> Result<ProverOutput> {
        self.prove_inner(config, config, true, false).await
    }

    /// Sends the wire request from `wire_config` while proving `config`.
    ///
    /// Test-only hook used by integration tests to send malformed requests or
    /// deliberately mismatched proofs.
    #[cfg(tlsn_insecure)]
    #[doc(hidden)]
    pub async fn prove_with_wire_config(
        &mut self,
        config: &ProveConfig,
        wire_config: &ProveConfig,
    ) -> Result<ProverOutput> {
        self.prove_inner(config, wire_config, false, false).await
    }

    /// Sends a partial transcript with no authenticated ranges.
    ///
    /// Test-only hook for exercising verifier-side transcript validation.
    #[cfg(tlsn_insecure)]
    #[doc(hidden)]
    pub async fn prove_with_unauthenticated_transcript(
        &mut self,
        config: &ProveConfig,
    ) -> Result<ProverOutput> {
        self.prove_inner(config, config, false, true).await
    }

    async fn prove_inner(
        &mut self,
        config: &ProveConfig,
        wire_config: &ProveConfig,
        validate: bool,
        tamper_transcript: bool,
    ) -> Result<ProverOutput> {
        let ctx = self
            .ctx
            .as_mut()
            .ok_or_else(|| Error::internal().with_msg("proving context was dropped"))?;
        let state::Committed {
            vm,
            keys,
            server_name,
            tls_transcript,
            tls12_handshake_transcript,
            tls13_handshake_secrets: _,
            tls13_handshake_raw,
            transcript,
            mpc,
            prepared,
            ..
        } = &self.state;

        if validate {
            validate_server_identity_config(wire_config.server_identity(), *mpc)?;
        }

        if let Some(prepared) = prepared.as_ref() {
            for (_, secret) in prepared.iter() {
                let is_configured = config.transcript_commit().is_some_and(|commit| {
                    commit.iter_hash().any(|((direction, idx), alg)| {
                        (direction, idx, alg) == (&secret.direction, &secret.idx, &secret.alg)
                    })
                });
                if !is_configured {
                    return Err(
                        Error::config().with_msg("a prepared commitment is not being proven")
                    );
                }
            }
        }

        let identity = if wire_config.server_identity() {
            let handshake = HandshakeData {
                certs: tls_transcript
                    .server_cert_chain()
                    .expect("server cert chain is present")
                    .to_vec(),
                sig: tls_transcript
                    .server_signature()
                    .expect("server signature is present")
                    .clone(),
                binding: tls_transcript.certificate_binding().clone(),
            };
            let handshake_transcript = match tls_transcript.version() {
                TlsVersion::V1_2 => {
                    if handshake.is_multi_tenant_certificate().map_err(|e| {
                        Error::internal()
                            .with_msg("failed to inspect server certificate")
                            .with_source(e)
                    })? {
                        tls12_handshake_transcript
                            .clone()
                            .map(HandshakeTranscriptDisclosure::Tls12)
                    } else {
                        None
                    }
                }
                // TLS 1.3 verifiers defer handshake verification to the server
                // identity disclosure, so always attach the raw handshake
                // prefix, ServerHello and encrypted server flight.
                TlsVersion::V1_3 => tls13_handshake_raw
                    .as_ref()
                    .map(|raw| HandshakeTranscriptDisclosure::Tls13(raw.clone())),
            };

            Some(ServerIdentityDisclosure {
                name: server_name.clone(),
                handshake,
                handshake_transcript,
            })
        } else {
            None
        };

        let partial_transcript = wire_config.reveal().map(|(sent, recv)| {
            if tamper_transcript {
                tlsn_core::transcript::PartialTranscript::new(
                    transcript.sent().len(),
                    transcript.received().len(),
                )
            } else {
                transcript.to_partial(sent.clone(), recv.clone())
            }
        });

        let msg = ProveRequestMsg {
            request: wire_config.to_request(),
            identity,
            transcript: partial_transcript,
        };

        ctx.io_mut().send(msg).await.map_err(|e| {
            Error::io()
                .with_msg("failed to send prove configuration")
                .with_source(e)
        })?;

        // Fork into two lanes so the proof can start while the verifier checks
        // the server identity and responds. The verifier forks the same lanes
        // in the same order: lane 0 carries the proof protocol and lane 1
        // carries the response.
        let vm = vm.clone();
        let keys = keys.clone();
        let transcript = transcript.clone();
        let tls_transcript = tls_transcript.clone();
        let config = config.clone();
        let prepared = prepared.clone().unwrap_or_default();

        let (output, ()) = ctx
            .try_join(
                move |ctx| {
                    Box::pin(async move {
                        let mut vm = vm.lock().await;
                        prove::prove(
                            ctx,
                            &mut *vm,
                            &keys,
                            &transcript,
                            &tls_transcript,
                            &config,
                            &prepared,
                        )
                        .await
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        ctx.io_mut()
                            .expect_next::<Response>()
                            .await
                            .map_err(|e| {
                                Error::io()
                                    .with_msg("failed to receive prove response from verifier")
                                    .with_source(e)
                            })?
                            .result
                            .map_err(|e| {
                                Error::user()
                                    .with_msg("proving rejected by verifier")
                                    .with_source(e)
                            })
                    })
                },
            )
            .await
            .map_err(|e| {
                Error::internal()
                    .with_msg("proving failed during parallel prove request")
                    .with_source(e)
            })??;

        self.state.prepared = None;

        Ok(output)
    }

    /// Closes the connection with the verifier.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn close(self) -> Result<()> {
        Ok(())
    }
}
