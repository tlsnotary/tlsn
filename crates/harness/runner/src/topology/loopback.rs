use std::{collections::HashMap, path::Path, sync::Arc};

use anyhow::Result;
use harness_core::network::NetworkConfig;

use super::{
    forwarder::{Link, LinkConfig, LinkProxy, TcpForwarder},
    local::{LocalTopology, link_endpoint},
    toxiproxy::{ToxiproxyLinkProxy, ToxiproxyServer},
};

/// Selects the proxy backend used for shaped links in local topologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ProxyBackend {
    /// In-process TCP forwarder without traffic shaping.
    #[default]
    Forwarder,
    /// Proxies managed by a runner-owned toxiproxy-server process.
    Toxiproxy,
}

impl ProxyBackend {
    /// Returns the canonical name of the proxy backend.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Forwarder => "forwarder",
            Self::Toxiproxy => "toxiproxy",
        }
    }

    fn build_link_proxies(
        self,
        config: &NetworkConfig,
        toxiproxy_server: &Path,
    ) -> Result<HashMap<Link, Box<dyn LinkProxy>>> {
        match self {
            Self::Forwarder => {
                let mut proxies: HashMap<Link, Box<dyn LinkProxy>> = HashMap::new();
                for link in [Link::Protocol, Link::App] {
                    let endpoint = link_endpoint(link, config);
                    proxies.insert(
                        link,
                        Box::new(TcpForwarder::new(
                            link.name(),
                            endpoint.connect,
                            endpoint.bind,
                        )),
                    );
                }
                Ok(proxies)
            }
            Self::Toxiproxy => {
                let server = Arc::new(ToxiproxyServer::new(toxiproxy_server.to_path_buf())?);
                let mut proxies: HashMap<Link, Box<dyn LinkProxy>> = HashMap::new();
                for link in [Link::Protocol, Link::App] {
                    let endpoint = link_endpoint(link, config);
                    proxies.insert(
                        link,
                        Box::new(ToxiproxyLinkProxy::new(
                            link,
                            endpoint.connect,
                            endpoint.bind,
                            server.clone(),
                        )),
                    );
                }
                Ok(proxies)
            }
        }
    }
}

/// A single-host topology where all endpoints live on `127.0.0.1` with
/// dynamically allocated ports.
///
/// The shapeable protocol and app links are fronted by link proxies selected
/// through [`ProxyBackend`]. Each proxy implements [`LinkProxy`], so a shaping
/// backend can replace it without changing the runner, services, or executors.
pub struct LoopbackTopology {
    local: LocalTopology,
    backend: ProxyBackend,
}

impl LoopbackTopology {
    /// Creates a loopback topology using the selected proxy backend.
    pub fn with_backend(backend: ProxyBackend, toxiproxy_server: &Path) -> Result<Self> {
        let local =
            LocalTopology::new(|config| backend.build_link_proxies(config, toxiproxy_server))?;
        Ok(Self { local, backend })
    }

    /// Returns the selected link proxy backend.
    pub fn backend(&self) -> ProxyBackend {
        self.backend
    }

    /// Returns the network configuration.
    pub fn config(&self) -> &NetworkConfig {
        self.local.config()
    }

    /// Loopback topology requires no setup.
    pub fn create(&mut self) -> Result<()> {
        Ok(())
    }

    /// Loopback topology requires no teardown.
    pub fn delete(&self) -> Result<()> {
        Ok(())
    }

    /// Validates that link proxy backends are available before startup.
    pub async fn preflight(&self) -> Result<()> {
        self.local.preflight().await
    }

    /// Starts the link proxies used by the shapeable links.
    pub async fn start(&mut self) -> Result<()> {
        self.local.start().await
    }

    /// Stops the link proxies.
    pub fn shutdown(&mut self) {
        self.local.shutdown();
    }

    /// Returns whether the selected proxy backend applies traffic shaping.
    pub fn supports_traffic_shaping(&self) -> bool {
        self.local.supports_traffic_shaping()
    }

    /// Applies the protocol link configuration.
    pub async fn set_proto_config(&mut self, bandwidth: usize, delay: usize) -> Result<()> {
        self.set_link_config(Link::Protocol, LinkConfig { bandwidth, delay })
            .await
    }

    /// Applies the app link configuration.
    pub async fn set_app_config(&mut self, bandwidth: usize, delay: usize) -> Result<()> {
        self.set_link_config(Link::App, LinkConfig { bandwidth, delay })
            .await
    }

    /// Applies traffic configuration to a specific link proxy.
    pub async fn set_link_config(&mut self, link: Link, config: LinkConfig) -> Result<()> {
        self.local.set_link_config(link, config).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    use harness_core::network::PORT_BROWSER;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener as AsyncTcpListener, TcpStream};

    use super::*;

    #[test]
    fn loopback_config_uses_unique_loopback_ports() {
        let topology =
            LoopbackTopology::with_backend(ProxyBackend::default(), Path::new("toxiproxy-server"))
                .unwrap();
        let config = topology.config();

        let endpoints = [
            config.wasm,
            config.proto_proxy,
            config.app_proxy,
            config.rpc_0,
            config.rpc_1,
            config.proto_0,
            config.proto_1,
            config.app,
        ];

        assert!(endpoints.iter().all(|endpoint| {
            endpoint.bind.0 == Ipv4Addr::LOCALHOST && endpoint.connect.0 == Ipv4Addr::LOCALHOST
        }));

        for endpoint in [config.proto_1, config.app] {
            assert_ne!(endpoint.bind, endpoint.connect);
        }
        for endpoint in [
            config.wasm,
            config.proto_proxy,
            config.app_proxy,
            config.rpc_0,
            config.rpc_1,
            config.proto_0,
        ] {
            assert_eq!(endpoint.bind, endpoint.connect);
        }

        let mut ports: HashSet<_> = endpoints.iter().map(|endpoint| endpoint.bind.1).collect();
        assert_eq!(ports.len(), endpoints.len());
        for endpoint in [config.proto_1, config.app] {
            assert!(ports.insert(endpoint.connect.1));
        }
        assert_eq!(ports.len(), 10);
        assert!(!ports.contains(&PORT_BROWSER));

        assert_eq!(config.host, Ipv4Addr::LOCALHOST);
        assert_eq!(config.app_0, Ipv4Addr::LOCALHOST);
        assert_eq!(config.app_1, Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn loopback_default_backend_is_unshaped_forwarder() {
        let topology =
            LoopbackTopology::with_backend(ProxyBackend::default(), Path::new("toxiproxy-server"))
                .unwrap();
        assert_eq!(ProxyBackend::default().name(), "forwarder");
        assert!(!topology.supports_traffic_shaping());
    }

    #[test]
    fn loopback_toxiproxy_backend_supports_shaping() {
        let topology =
            LoopbackTopology::with_backend(ProxyBackend::Toxiproxy, Path::new("toxiproxy-server"))
                .unwrap();
        assert_eq!(ProxyBackend::Toxiproxy.name(), "toxiproxy");
        assert!(topology.supports_traffic_shaping());
    }

    #[tokio::test]
    async fn loopback_start_forwards_connect_to_bind() {
        let mut topology =
            LoopbackTopology::with_backend(ProxyBackend::default(), Path::new("toxiproxy-server"))
                .unwrap();
        let config = topology.config().clone();

        let upstream = AsyncTcpListener::bind(config.app.bind).await.unwrap();
        topology.start().await.unwrap();

        let client = TcpStream::connect(config.app.connect).await.unwrap();
        let (mut server, _) = upstream.accept().await.unwrap();
        let (mut client_read, mut client_write) = client.into_split();

        client_write.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        server.write_all(b"pong").await.unwrap();
        client_read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        topology.shutdown();
    }
}
