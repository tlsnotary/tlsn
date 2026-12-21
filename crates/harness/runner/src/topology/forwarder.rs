use std::{future::Future, io::ErrorKind, net::Ipv4Addr, pin::Pin, time::Duration};

use anyhow::{Context, Result};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const UPSTREAM_RETRY_DELAY: Duration = Duration::from_millis(50);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A logical shaped link in the harness network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Link {
    Protocol,
    App,
}

impl Link {
    /// Returns the canonical name of the link.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::App => "app",
        }
    }
}

/// Traffic configuration applied to a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkConfig {
    /// Egress bandwidth in Mbps. Zero leaves bandwidth uncapped.
    pub bandwidth: usize,
    /// Egress delay in milliseconds. Zero leaves delay unset.
    pub delay: usize,
}

/// The proxy backend responsible for a shaped link.
///
/// Implementations own the link's `connect` listener and forward traffic to its
/// upstream `bind` address. A shaping backend such as Toxiproxy can implement
/// this trait without changing the runner, services, or executors.
pub trait LinkProxy: Send {
    /// Starts accepting connections. Must be idempotent.
    fn start(&mut self) -> BoxFuture<'_, Result<()>>;

    /// Stops accepting connections and aborts active forwarded connections.
    fn shutdown(&mut self);

    /// Applies traffic shaping to this link.
    fn set_config(&mut self, config: LinkConfig) -> BoxFuture<'_, Result<()>>;

    /// Validates that this proxy backend is available before startup.
    ///
    /// Backends with external prerequisites (binaries, ports, permissions)
    /// should override this; in-process backends can use the default no-op.
    fn preflight(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Returns whether this backend applies the configured traffic shaping.
    fn supports_traffic_shaping(&self) -> bool {
        false
    }
}

/// A local TCP forwarder that accepts connections on a "connect" address and
/// forwards them to a service's "bind" address.
///
/// Traffic shaping is not implemented by this backend yet; it logs a warning
/// once and forwards unshaped.
pub struct TcpForwarder {
    name: &'static str,
    listen: (Ipv4Addr, u16),
    upstream: (Ipv4Addr, u16),
    handle: Option<JoinHandle<()>>,
    warned_unshaped: bool,
}

impl TcpForwarder {
    /// Creates a new forwarder from `listen` to `upstream`.
    pub fn new(name: &'static str, listen: (Ipv4Addr, u16), upstream: (Ipv4Addr, u16)) -> Self {
        Self {
            name,
            listen,
            upstream,
            handle: None,
            warned_unshaped: false,
        }
    }

    /// Starts accepting connections. Calling this more than once is a no-op.
    pub async fn start(&mut self) -> Result<()> {
        if self.handle.is_some() {
            return Ok(());
        }

        let listener = TcpListener::bind(self.listen).await.with_context(|| {
            format!(
                "failed to bind {} forwarder to {}:{}",
                self.name, self.listen.0, self.listen.1
            )
        })?;
        let name = self.name;
        let upstream = self.upstream;

        let handle = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}

                let (inbound, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!("{name} forwarder accept failed: {err}");
                        continue;
                    }
                };

                connections.spawn(async move {
                    if let Err(err) = forward(name, inbound, upstream).await {
                        tracing::debug!("{name} forwarder connection ended: {err:#}");
                    }
                });
            }
        });

        self.handle = Some(handle);

        Ok(())
    }

    /// Stops the forwarder and aborts active forwarded connections.
    pub fn shutdown(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }

    fn warn_unshaped(&mut self, config: LinkConfig) {
        if (config.bandwidth > 0 || config.delay > 0) && !self.warned_unshaped {
            self.warned_unshaped = true;
            tracing::warn!(
                "{} link uses an unshaped in-process forwarder; ignoring requested \
                 {} Mbps / {} ms link configuration",
                self.name,
                config.bandwidth,
                config.delay
            );
        }
    }
}

impl LinkProxy for TcpForwarder {
    fn start(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { TcpForwarder::start(self).await })
    }

    fn shutdown(&mut self) {
        TcpForwarder::shutdown(self);
    }

    fn set_config(&mut self, config: LinkConfig) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.warn_unshaped(config);
            Ok(())
        })
    }
}

impl Drop for TcpForwarder {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn forward(
    name: &'static str,
    mut inbound: TcpStream,
    upstream: (Ipv4Addr, u16),
) -> Result<()> {
    let mut outbound = connect_upstream(name, upstream).await?;
    let _ = inbound.set_nodelay(true);
    let _ = outbound.set_nodelay(true);
    copy_bidirectional(&mut inbound, &mut outbound).await?;
    Ok(())
}

async fn connect_upstream(name: &'static str, upstream: (Ipv4Addr, u16)) -> Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
    loop {
        match TcpStream::connect(upstream).await {
            Ok(stream) => return Ok(stream),
            Err(err)
                if err.kind() == ErrorKind::ConnectionRefused
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(UPSTREAM_RETRY_DELAY).await;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "{name} forwarder failed to connect to upstream {}:{}",
                        upstream.0, upstream.1
                    )
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn forwards_connections_to_upstream() {
        let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream = upstream_listener.local_addr().unwrap();

        let listen_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let listen = listen_listener.local_addr().unwrap();
        drop(listen_listener);

        let mut forwarder = TcpForwarder::new(
            "test",
            (Ipv4Addr::LOCALHOST, listen.port()),
            (Ipv4Addr::LOCALHOST, upstream.port()),
        );
        forwarder.start().await.unwrap();
        // Starting again is idempotent.
        forwarder.start().await.unwrap();

        let client = TcpStream::connect(listen).await.unwrap();
        let (mut server, _) = upstream_listener.accept().await.unwrap();
        let (mut client_read, mut client_write) = client.into_split();

        client_write.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        server.write_all(b"pong").await.unwrap();
        client_read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        forwarder.shutdown();
    }
}
