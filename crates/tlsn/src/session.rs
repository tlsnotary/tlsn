use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};

use futures::{AsyncRead, AsyncWrite};
use mpz_common::{Session as MpzSession, ThreadPool, ThreadPoolBuildError, io::Io, mux::Mux};
use tlsn_core::config::{prover::ProverConfig, verifier::VerifierConfig};
use tlsn_mux::{Connection, Handle};

use crate::{
    Error, Result,
    prover::{Prover, state as prover_state},
    verifier::{Verifier, state as verifier_state},
};

/// Default maximum memory budget for the mux receive buffers per session.
///
/// This is shared by the connection-wide and per-stream receive windows.
pub const DEFAULT_MAX_MUX_MEMORY: usize = 20 * 1024 * 1024;

/// Configuration for a [`Session`].
#[derive(Debug, Clone)]
pub struct SessionConfig {
    mux: tlsn_mux::Config,
}

impl SessionConfig {
    /// Creates a new builder.
    pub fn builder() -> SessionConfigBuilder {
        SessionConfigBuilder::default()
    }

    /// Returns the underlying [`tlsn_mux::Config`].
    fn to_mux_config(&self) -> tlsn_mux::Config {
        self.mux.clone()
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            mux: session_mux_config(None, None).expect("default mux config is valid"),
        }
    }
}

/// Builds a [`tlsn_mux::Config`] with the session's fixed settings applied.
///
/// Mux-specific validation is performed by [`tlsn_mux::ConfigBuilder`].
fn session_mux_config(
    max_num_streams: Option<usize>,
    max_mux_memory: Option<usize>,
) -> Result<tlsn_mux::Config, tlsn_mux::ConfigError> {
    let max_mux_memory = max_mux_memory.unwrap_or(DEFAULT_MAX_MUX_MEMORY);
    // Intentionally use the same budget for both windows: a bursty stream
    // (e.g. during MPC preprocessing) may use the full connection budget to
    // dispatch as much data as possible on high-bandwidth links.
    let mut builder = tlsn_mux::Config::builder()
        .max_connection_receive_window(Some(max_mux_memory))
        .stream_receive_window(Some(max_mux_memory))
        .keep_alive(true)
        .close_sync(true);

    if let Some(max_num_streams) = max_num_streams {
        builder = builder.max_num_streams(max_num_streams);
    }

    builder.build()
}

/// Builder for [`SessionConfig`].
#[derive(Debug, Default)]
pub struct SessionConfigBuilder {
    max_num_streams: Option<usize>,
    max_mux_memory: Option<usize>,
}

impl SessionConfigBuilder {
    /// Sets the maximum number of concurrent streams per session.
    ///
    /// Defaults to the mux default (512) when unset. This limits active stream
    /// slots and is independent of the receive windows.
    pub fn max_num_streams(mut self, max_num_streams: usize) -> Self {
        self.max_num_streams = Some(max_num_streams);
        self
    }

    /// Sets the maximum memory budget for the mux receive buffers, in bytes.
    ///
    /// Defaults to 20 MiB when unset. The connection-wide and per-stream
    /// receive windows are both set to this limit. Both peers must configure
    /// the same value, as it is not negotiated.
    ///
    /// Must be greater than zero, at most [`u32::MAX`], and at least the
    /// maximum mux frame size (16 KiB); otherwise [`build`](Self::build)
    /// fails.
    pub fn max_mux_memory(mut self, max_mux_memory: usize) -> Self {
        self.max_mux_memory = Some(max_mux_memory);
        self
    }

    /// Builds the configuration.
    ///
    /// Returns an error if the mux configuration is invalid.
    pub fn build(self) -> Result<SessionConfig, SessionConfigError> {
        Ok(SessionConfig {
            mux: session_mux_config(self.max_num_streams, self.max_mux_memory)?,
        })
    }
}

/// Error for [`SessionConfig`].
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct SessionConfigError(#[from] tlsn_mux::ConfigError);

/// Tracks whether the session connection has ended.
///
/// Protocol participants register their waker here so they can be cancelled
/// when the connection is lost, even if no I/O they currently own would wake
/// them.
#[derive(Debug, Default)]
pub(crate) struct SessionClosure {
    closed: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl SessionClosure {
    /// Marks the session as closed and wakes all registered participants.
    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let wakers: Vec<Waker> = self.wakers.lock().unwrap().drain(..).collect();
        for waker in wakers {
            waker.wake();
        }
    }

    /// Returns whether the session has closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Registers a waker to be woken if the session closes.
    pub(crate) fn register(&self, waker: &Waker) {
        let mut wakers = self.wakers.lock().unwrap();

        // Re-check under the lock: `close()` may have run between the caller's
        // own check and this registration.
        if self.is_closed() {
            drop(wakers);
            waker.wake_by_ref();
            return;
        }

        if !wakers.iter().any(|w| w.will_wake(waker)) {
            wakers.push(waker.clone());
        }
    }

    /// Returns a future that resolves when the session closes.
    pub(crate) fn closed(&self) -> Closed<'_> {
        Closed { closure: self }
    }
}

/// Future that resolves once the session connection has closed.
pub(crate) struct Closed<'a> {
    closure: &'a SessionClosure,
}

impl Future for Closed<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.closure.register(cx.waker());
        if self.closure.is_closed() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Closes the session when dropped.
///
/// This is a field rather than a [`Drop`] implementation on [`Session`] so
/// that [`Session::split`] can still move the session's fields into the
/// driver and handle.
struct ClosureGuard(Arc<SessionClosure>);

impl ClosureGuard {
    fn share(&self) -> Arc<SessionClosure> {
        self.0.clone()
    }

    fn close(&self) {
        self.0.close();
    }
}

impl Drop for ClosureGuard {
    fn drop(&mut self) {
        // The session may be dropped without ever completing (e.g. the task
        // driving it is aborted). Participants must still learn that the
        // session is gone.
        self.0.close();
    }
}

/// A TLSNotary session over a communication channel.
///
/// Wraps an async IO stream and provides multiplexing for the protocol. Use
/// [`new_prover`](Self::new_prover) or [`new_verifier`](Self::new_verifier) to
/// create protocol participants.
///
/// The session must be polled continuously (either directly or via
/// [`split`](Self::split)) to drive the underlying connection. After the
/// session closes, the underlying IO can be reclaimed with
/// [`try_take`](Self::try_take).
///
/// **Important**: The order in which provers and verifiers are created must
/// match on both sides. For example, if the prover side calls `new_prover`
/// then `new_verifier`, the verifier side must call `new_verifier` then
/// `new_prover`.
#[must_use = "session must be polled continuously to make progress, including during closing."]
pub struct Session<Io> {
    conn: Option<Connection<Io>>,
    executor: MpzSession,
    handle: Handle,
    closure: ClosureGuard,
}

impl<Io> Session<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    /// Creates a new session over `io`, the prover ↔ verifier channel.
    ///
    /// On TCP transports, disable Nagle's algorithm; see
    /// [Performance](crate#performance).
    pub fn new(io: Io) -> Self {
        Self::new_with_config(io, SessionConfig::default())
    }

    /// Creates a new session over `io` with the given configuration.
    ///
    /// On TCP transports, disable Nagle's algorithm; see
    /// [Performance](crate#performance).
    pub fn new_with_config(io: Io, config: SessionConfig) -> Self {
        let mux_config = config.to_mux_config();

        let conn = tlsn_mux::Connection::new(io, mux_config);
        let handle = conn.handle().expect("handle should be available");
        let executor = build_executor(MuxHandle {
            handle: handle.clone(),
        });

        Self {
            conn: Some(conn),
            executor,
            handle,
            closure: ClosureGuard(Arc::new(SessionClosure::default())),
        }
    }

    /// Creates a new prover.
    pub fn new_prover(
        &mut self,
        config: ProverConfig,
    ) -> Result<Prover<prover_state::Initialized>> {
        let ctx = self.executor.new_context().map_err(|e| {
            Error::internal()
                .with_msg("failed to create new prover")
                .with_source(e)
        })?;

        Ok(Prover::new(
            ctx,
            self.handle.clone(),
            config,
            self.closure.share(),
        ))
    }

    /// Creates a new verifier.
    pub fn new_verifier(
        &mut self,
        config: VerifierConfig,
    ) -> Result<Verifier<verifier_state::Initialized>> {
        let ctx = self.executor.new_context().map_err(|e| {
            Error::internal()
                .with_msg("failed to create new verifier")
                .with_source(e)
        })?;

        Ok(Verifier::new(
            ctx,
            self.handle.clone(),
            config,
            self.closure.share(),
        ))
    }

    /// Returns `true` if the session is closed.
    pub fn is_closed(&self) -> bool {
        self.conn
            .as_ref()
            .map(|mux| mux.is_complete())
            .unwrap_or_default()
    }

    /// Closes the session.
    ///
    /// This will cause the session to begin closing. Session must continue to
    /// be polled until completion.
    pub fn close(&mut self) {
        if let Some(conn) = self.conn.as_mut() {
            conn.close()
        }
    }

    /// Attempts to take the IO, returning an error if it is not available.
    pub fn try_take(&mut self) -> Result<Io> {
        let conn = self.conn.take().ok_or_else(|| {
            Error::io().with_msg("failed to take the session io, it was already taken")
        })?;

        match conn.try_into_io() {
            Err(conn) => {
                self.conn = Some(conn);
                Err(Error::io()
                    .with_msg("failed to take the session io, session was not completed yet"))
            }
            Ok(conn) => Ok(conn),
        }
    }

    /// Polls the session.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let poll = self
            .conn
            .as_mut()
            .ok_or_else(|| {
                Error::io()
                    .with_msg("failed to poll the session connection because it has been taken")
            })?
            .poll(cx)
            .map_err(|e| {
                Error::io()
                    .with_msg("error occurred while polling the session connection")
                    .with_source(e)
            });

        if poll.is_ready() {
            self.closure.close();
        }

        poll
    }

    /// Splits the session into a driver and handle.
    ///
    /// The driver must be polled to make progress. The handle is used
    /// for creating provers/verifiers and closing the session.
    pub fn split(self) -> (SessionDriver<Io>, SessionHandle) {
        let should_close = Arc::new(AtomicBool::new(false));
        let waker = Arc::new(Mutex::new(None::<Waker>));
        let handle_closure = self.closure.share();

        (
            SessionDriver {
                conn: self.conn,
                should_close: should_close.clone(),
                waker: waker.clone(),
                closure: self.closure,
            },
            SessionHandle {
                executor: self.executor,
                should_close,
                waker,
                handle: self.handle,
                closure: handle_closure,
            },
        )
    }
}

impl<Io> Future for Session<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Session::poll(&mut (*self), cx)
    }
}

/// The polling half of a split session.
///
/// Must be polled continuously to drive the session. Returns the underlying
/// IO when the session closes.
#[must_use = "driver must be polled to make progress"]
pub struct SessionDriver<Io> {
    conn: Option<Connection<Io>>,
    should_close: Arc<AtomicBool>,
    waker: Arc<Mutex<Option<Waker>>>,
    closure: ClosureGuard,
}

impl<Io> SessionDriver<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    /// Polls the driver.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Io>> {
        // Store the waker so the handle can wake us when close() is called.
        {
            let mut waker_guard = self.waker.lock().unwrap();
            *waker_guard = Some(cx.waker().clone());
        }

        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| Error::io().with_msg("session driver already completed"))?;

        if self.should_close.load(Ordering::Acquire) {
            conn.close();
        }

        match conn.poll(cx) {
            Poll::Ready(Ok(())) => {
                self.closure.close();
            }
            Poll::Ready(Err(e)) => {
                self.closure.close();
                return Poll::Ready(Err(Error::io()
                    .with_msg("error polling session connection")
                    .with_source(e)));
            }
            Poll::Pending => return Poll::Pending,
        }

        let conn = self.conn.take().unwrap();
        Poll::Ready(
            conn.try_into_io()
                .map_err(|_| Error::io().with_msg("failed to take session io")),
        )
    }
}

impl<Io> Future for SessionDriver<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<Io>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        SessionDriver::poll(&mut *self, cx)
    }
}

/// The control half of a split session.
///
/// Used to create provers/verifiers and control the session lifecycle.
pub struct SessionHandle {
    executor: MpzSession,
    should_close: Arc<AtomicBool>,
    waker: Arc<Mutex<Option<Waker>>>,
    handle: Handle,
    closure: Arc<SessionClosure>,
}

impl SessionHandle {
    /// Creates a new prover.
    pub fn new_prover(
        &mut self,
        config: ProverConfig,
    ) -> Result<Prover<prover_state::Initialized>> {
        let ctx = self.executor.new_context().map_err(|e| {
            Error::internal()
                .with_msg("failed to create new prover")
                .with_source(e)
        })?;

        Ok(Prover::new(
            ctx,
            self.handle.clone(),
            config,
            self.closure.clone(),
        ))
    }

    /// Creates a new verifier.
    pub fn new_verifier(
        &mut self,
        config: VerifierConfig,
    ) -> Result<Verifier<verifier_state::Initialized>> {
        let ctx = self.executor.new_context().map_err(|e| {
            Error::internal()
                .with_msg("failed to create new verifier")
                .with_source(e)
        })?;

        Ok(Verifier::new(
            ctx,
            self.handle.clone(),
            config,
            self.closure.clone(),
        ))
    }

    /// Signals the session to close.
    ///
    /// The driver must continue to be polled until it completes.
    pub fn close(&self) {
        self.should_close.store(true, Ordering::Release);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }
}

/// Multiplexer controller providing streams.
struct MuxHandle {
    handle: Handle,
}

impl std::fmt::Debug for MuxHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxHandle").finish_non_exhaustive()
    }
}

impl Mux for MuxHandle {
    fn open(&self, id: &[u8]) -> Result<Io, std::io::Error> {
        let stream = self.handle.new_stream(id).map_err(std::io::Error::other)?;
        let io = Io::from_io(stream);

        Ok(io)
    }
}

/// Builds a session backed by the process-wide global thread pool, with the
/// given muxer.
fn build_executor(mux: MuxHandle) -> MpzSession {
    #[cfg(all(feature = "web", target_arch = "wasm32"))]
    let cores = web_spawn::available_parallelism().map(|n| n.get());

    #[cfg(not(all(feature = "web", target_arch = "wasm32")))]
    let cores = std::thread::available_parallelism().map(|n| n.get());

    let builder = ThreadPool::builder().num_threads(cores.unwrap_or(8));

    #[cfg(all(feature = "web", target_arch = "wasm32"))]
    let builder = builder.spawn(|f| {
        let _ = web_spawn::spawn(f);
        Ok(())
    });

    // Install our configured pool as the process-wide global pool on first
    // use.
    match builder.build_global() {
        Ok(()) | Err(ThreadPoolBuildError::AlreadyInitialized) => {}
        Err(e) => panic!("failed to build global thread pool: {e}"),
    }

    MpzSession::builder()
        .pool(ThreadPool::global())
        .build(mux)
        .expect("session should build")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(SessionConfig::builder().build().is_ok());
    }

    #[test]
    fn oversized_max_num_streams_is_accepted() {
        assert!(
            SessionConfig::builder()
                .max_num_streams(usize::MAX)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn max_mux_memory_is_validated() {
        let err = SessionConfig::builder()
            .max_mux_memory(0)
            .build()
            .unwrap_err();
        assert!(matches!(err.0, tlsn_mux::ConfigError::ReceiveWindowZero));

        let err = SessionConfig::builder()
            .max_mux_memory(1024)
            .build()
            .unwrap_err();
        assert!(matches!(
            err.0,
            tlsn_mux::ConfigError::MaxFrameSizeExceedsConnectionWindow { .. }
        ));

        let err = SessionConfig::builder()
            .max_mux_memory(u32::MAX as usize + 1)
            .build()
            .unwrap_err();
        assert!(matches!(
            err.0,
            tlsn_mux::ConfigError::ReceiveWindowTooLarge { .. }
        ));
    }

    #[test]
    fn unsplit_session_drop_closes_closure() {
        let session = Session::new(futures::io::Cursor::new(Vec::<u8>::new()));
        let closure = session.closure.share();
        assert!(!closure.is_closed());

        drop(session);

        assert!(closure.is_closed());
    }

    #[test]
    fn handle_drop_does_not_close_session() {
        let session = Session::new(futures::io::Cursor::new(Vec::<u8>::new()));
        let closure = session.closure.share();

        let (driver, handle) = session.split();
        drop(handle);
        assert!(
            !closure.is_closed(),
            "dropping the handle must not end the session"
        );

        drop(driver);
        assert!(closure.is_closed());
    }
}
