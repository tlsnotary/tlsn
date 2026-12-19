use std::{
    collections::HashMap,
    net::{Ipv4Addr, TcpListener},
};

use anyhow::{Context, Result, anyhow};
use harness_core::network::{Endpoint, NetworkConfig, PORT_BROWSER};

use super::forwarder::{Link, LinkConfig, LinkProxy};

/// Shared single-host endpoints and link proxies used by local topologies.
///
/// Topologies provide a factory that builds the link proxy implementations;
/// endpoint allocation and proxy lifecycle/config routing stay here so
/// different proxy backends share the same local wiring.
pub(super) struct LocalTopology {
    config: NetworkConfig,
    proxies: HashMap<Link, Box<dyn LinkProxy>>,
}

impl LocalTopology {
    /// Allocates a fresh local network and builds its link proxies.
    pub(super) fn new(
        build_proxies: impl FnOnce(&NetworkConfig) -> Result<HashMap<Link, Box<dyn LinkProxy>>>,
    ) -> Result<Self> {
        let config = allocate_local_config()?;
        let proxies = build_proxies(&config)?;
        Ok(Self { config, proxies })
    }

    /// Returns the network configuration.
    pub(super) fn config(&self) -> &NetworkConfig {
        &self.config
    }

    /// Validates that all link proxies are configured and available.
    pub(super) async fn preflight(&self) -> Result<()> {
        for link in [Link::Protocol, Link::App] {
            if !self.proxies.contains_key(&link) {
                return Err(anyhow!("no proxy configured for {} link", link.name()));
            }
        }
        for (link, proxy) in &self.proxies {
            proxy
                .preflight()
                .await
                .with_context(|| format!("{} link proxy is unavailable", link.name()))?;
        }
        Ok(())
    }

    /// Starts all link proxies.
    pub(super) async fn start(&mut self) -> Result<()> {
        let mut start_error = None;
        for (link, proxy) in &mut self.proxies {
            if let Err(err) = proxy.start().await {
                start_error = Some((*link, err));
                break;
            }
        }
        if let Some((link, err)) = start_error {
            self.shutdown();
            return Err(err).with_context(|| format!("failed to start {} link proxy", link.name()));
        }
        Ok(())
    }

    /// Stops all link proxies.
    pub(super) fn shutdown(&mut self) {
        for proxy in self.proxies.values_mut() {
            proxy.shutdown();
        }
    }

    /// Applies traffic configuration to a specific link proxy.
    pub(super) async fn set_link_config(&mut self, link: Link, config: LinkConfig) -> Result<()> {
        let proxy = self
            .proxies
            .get_mut(&link)
            .ok_or_else(|| anyhow!("no proxy configured for {} link", link.name()))?;
        proxy.set_config(config).await
    }

    /// Returns whether all configured link proxies apply traffic shaping.
    pub(super) fn supports_traffic_shaping(&self) -> bool {
        self.proxies
            .values()
            .all(|proxy| proxy.supports_traffic_shaping())
    }
}

/// Returns the endpoint associated with a logical link.
pub(super) fn link_endpoint(link: Link, config: &NetworkConfig) -> Endpoint {
    match link {
        Link::Protocol => config.proto_1,
        Link::App => config.app,
    }
}

/// Allocates the local endpoint configuration with distinct bind/connect
/// addresses for the shapeable protocol and app links.
fn allocate_local_config() -> Result<NetworkConfig> {
    let ports = allocate_ports(10)?;
    let host = Ipv4Addr::LOCALHOST;
    let direct = |port: u16| Endpoint::same((host, port));
    let proxied = |bind: u16, connect: u16| Endpoint::new((host, bind), (host, connect));

    Ok(NetworkConfig {
        subnet: "127.0.0.0/8".parse().expect("valid loopback subnet"),
        wasm: direct(ports[0]),
        host,
        proto_proxy: direct(ports[1]),
        app_proxy: direct(ports[2]),
        rpc_0: direct(ports[3]),
        rpc_1: direct(ports[4]),
        proto_0: direct(ports[5]),
        proto_1: proxied(ports[6], ports[8]),
        app: proxied(ports[7], ports[9]),
        app_0: host,
        app_1: host,
    })
}

/// Allocates unique ephemeral TCP ports on loopback.
fn allocate_ports(count: usize) -> Result<Vec<u16>> {
    loop {
        let listeners = (0..count)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .collect::<std::io::Result<Vec<_>>>()?;
        let ports = listeners
            .iter()
            .map(|listener| {
                listener
                    .local_addr()
                    .expect("listener has local addr")
                    .port()
            })
            .collect::<Vec<_>>();

        if ports.contains(&PORT_BROWSER) {
            continue;
        }

        return Ok(ports);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::forwarder::BoxFuture;

    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct TestProxy {
        available: bool,
        preflighted: Arc<AtomicBool>,
    }

    impl LinkProxy for TestProxy {
        fn start(&mut self) -> BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown(&mut self) {}

        fn set_config(&mut self, _config: LinkConfig) -> BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn preflight(&self) -> BoxFuture<'_, Result<()>> {
            let available = self.available;
            let preflighted = self.preflighted.clone();
            Box::pin(async move {
                preflighted.store(true, Ordering::Relaxed);
                if available {
                    Ok(())
                } else {
                    Err(anyhow!("backend unavailable"))
                }
            })
        }
    }

    fn local_with_test_proxies(
        protocol_available: bool,
        app_available: bool,
    ) -> (LocalTopology, Arc<AtomicBool>) {
        let preflighted = Arc::new(AtomicBool::new(false));
        let local = LocalTopology::new(|_| {
            let mut proxies: HashMap<Link, Box<dyn LinkProxy>> = HashMap::new();
            proxies.insert(
                Link::Protocol,
                Box::new(TestProxy {
                    available: protocol_available,
                    preflighted: preflighted.clone(),
                }),
            );
            proxies.insert(
                Link::App,
                Box::new(TestProxy {
                    available: app_available,
                    preflighted: preflighted.clone(),
                }),
            );
            Ok(proxies)
        })
        .unwrap();
        (local, preflighted)
    }

    #[test]
    fn link_endpoint_matches_config() {
        let config = allocate_local_config().unwrap();
        assert_eq!(link_endpoint(Link::Protocol, &config), config.proto_1);
        assert_eq!(link_endpoint(Link::App, &config), config.app);
    }

    #[tokio::test]
    async fn preflight_succeeds_when_all_proxies_are_available() {
        let (local, preflighted) = local_with_test_proxies(true, true);
        local.preflight().await.unwrap();
        assert!(preflighted.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn preflight_propagates_backend_failure() {
        let (local, _) = local_with_test_proxies(false, true);
        let err = local.preflight().await.unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("link proxy is unavailable"));
        assert!(message.contains("backend unavailable"));
    }

    #[tokio::test]
    async fn preflight_rejects_missing_link_proxy() {
        let local = LocalTopology::new(|_| Ok(HashMap::new())).unwrap();
        let err = local.preflight().await.unwrap_err();
        assert!(format!("{err:#}").contains("no proxy configured"));
    }
}
