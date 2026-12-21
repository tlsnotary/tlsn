mod forwarder;
pub mod launch;
mod local;
pub mod loopback;
pub mod netns;
mod toxiproxy;

use anyhow::Result;
use std::path::Path;

use harness_core::network::NetworkConfig;
use ipnet::Ipv4Net;

pub use launch::LaunchContext;
pub use loopback::{LoopbackTopology, ProxyBackend};
pub use netns::NetnsTopology;

/// The requested topology implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum TopologyKind {
    /// Use netns on Linux and loopback elsewhere.
    #[default]
    Auto,
    /// Linux network namespaces and veth interfaces.
    Netns,
    /// Local loopback with dynamically allocated ports.
    Loopback,
}

impl TopologyKind {
    /// Resolves `auto` to a concrete topology for the current platform.
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto if cfg!(target_os = "linux") => Self::Netns,
            Self::Auto => Self::Loopback,
            other => other,
        }
    }

    /// Returns the canonical name of the topology.
    pub fn name(self) -> &'static str {
        match self.resolve() {
            Self::Netns => "netns",
            Self::Loopback => "loopback",
            Self::Auto => unreachable!("auto must resolve before name()"),
        }
    }
}

/// A logical harness node that launches processes in a topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopologyNode {
    Prover,
    Verifier,
    App,
}

/// The selected harness topology.
pub enum Topology {
    Netns(Box<NetnsTopology>),
    Loopback(LoopbackTopology),
}

impl Topology {
    /// Creates the requested topology.
    pub fn new(
        kind: TopologyKind,
        subnet: Ipv4Net,
        proxy_backend: ProxyBackend,
        toxiproxy_server: &Path,
    ) -> Result<Self> {
        match kind.resolve() {
            TopologyKind::Netns => Ok(Self::Netns(Box::new(NetnsTopology::new(
                NetworkConfig::new(subnet),
            )?))),
            TopologyKind::Loopback => Ok(Self::Loopback(LoopbackTopology::with_backend(
                proxy_backend,
                toxiproxy_server,
            )?)),
            TopologyKind::Auto => unreachable!("auto must resolve before constructing topology"),
        }
    }

    /// Returns the canonical name of the active topology.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Netns(_) => "netns",
            Self::Loopback(_) => "loopback",
        }
    }

    /// Returns the network configuration for this topology.
    pub fn config(&self) -> &NetworkConfig {
        match self {
            Self::Netns(topology) => topology.config(),
            Self::Loopback(topology) => topology.config(),
        }
    }

    /// Returns the launch context for a logical node.
    pub fn launch_context(&self, node: TopologyNode) -> LaunchContext {
        match self {
            Self::Netns(topology) => topology.launch_context(node),
            Self::Loopback(_) => LaunchContext::local(),
        }
    }

    /// Returns whether this topology supports traffic shaping.
    pub fn supports_traffic_shaping(&self) -> bool {
        match self {
            Self::Netns(_) => true,
            Self::Loopback(topology) => topology.supports_traffic_shaping(),
        }
    }

    /// Returns whether traffic shaping uses the Toxiproxy proxy backend.
    pub fn uses_toxiproxy(&self) -> bool {
        matches!(
            self,
            Self::Loopback(topology) if topology.backend() == ProxyBackend::Toxiproxy
        )
    }

    /// Returns whether traffic shaping applies to persistent network resources
    /// that can be reconfigured out-of-band with `set-network`.
    pub fn supports_persistent_shaping(&self) -> bool {
        matches!(self, Self::Netns(_))
    }

    /// Creates any resources required by the topology.
    pub fn create(&mut self) -> Result<()> {
        match self {
            Self::Netns(topology) => topology.create(),
            Self::Loopback(topology) => topology.create(),
        }
    }

    /// Deletes any resources created by the topology.
    pub fn delete(&self) -> Result<()> {
        match self {
            Self::Netns(topology) => topology.delete(),
            Self::Loopback(topology) => topology.delete(),
        }
    }

    /// Validates that topology runtime resources are available before startup.
    pub async fn preflight(&self) -> Result<()> {
        match self {
            Self::Netns(_) => Ok(()),
            Self::Loopback(topology) => topology.preflight().await,
        }
    }

    /// Starts ephemeral runtime resources owned by the topology.
    pub async fn start(&mut self) -> Result<()> {
        match self {
            Self::Netns(_) => Ok(()),
            Self::Loopback(topology) => topology.start().await,
        }
    }

    /// Stops ephemeral runtime resources owned by the topology.
    pub fn shutdown(&mut self) {
        if let Self::Loopback(topology) = self {
            topology.shutdown();
        }
    }

    /// Applies the protocol link traffic configuration.
    pub async fn set_proto_config(&mut self, bandwidth: usize, delay: usize) -> Result<()> {
        match self {
            Self::Netns(topology) => topology.set_proto_config(bandwidth, delay),
            Self::Loopback(topology) => topology.set_proto_config(bandwidth, delay).await,
        }
    }

    /// Applies the app link traffic configuration.
    pub async fn set_app_config(&mut self, bandwidth: usize, delay: usize) -> Result<()> {
        match self {
            Self::Netns(topology) => topology.set_app_config(bandwidth, delay),
            Self::Loopback(topology) => topology.set_app_config(bandwidth, delay).await,
        }
    }

    /// Prints the topology network configuration.
    pub fn print_network(&self) {
        use harness_core::network::Endpoint;

        let config = self.config();
        println!("topology: {}", self.name());
        println!("host: {}", config.host);
        print_endpoint("protocol proxy", config.proto_proxy);
        print_endpoint("app proxy", config.app_proxy);
        print_endpoint("executor 0 rpc", config.rpc_0);
        print_endpoint("executor 1 rpc", config.rpc_1);
        print_endpoint("protocol 0", config.proto_0);
        print_endpoint("protocol 1", config.proto_1);
        print_endpoint("app", config.app);

        fn print_endpoint(label: &str, endpoint: Endpoint) {
            let (bind_addr, bind_port) = endpoint.bind;
            if endpoint.bind == endpoint.connect {
                println!("{label}: {bind_addr}:{bind_port}");
            } else {
                let (connect_addr, connect_port) = endpoint.connect;
                println!(
                    "{label}: {bind_addr}:{bind_port} (connect {connect_addr}:{connect_port})"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core::network::{NS_0, NS_1, NS_APP};

    fn subnet() -> Ipv4Net {
        "10.250.0.0/24".parse().unwrap()
    }

    #[test]
    fn loopback_topology_has_no_namespaces_and_no_setup() {
        let mut topology = Topology::new(
            TopologyKind::Loopback,
            subnet(),
            ProxyBackend::Forwarder,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        assert_eq!(topology.name(), "loopback");
        assert!(!topology.supports_traffic_shaping());
        assert!(!topology.supports_persistent_shaping());
        assert!(topology.launch_context(TopologyNode::Prover).is_local());
        assert!(topology.launch_context(TopologyNode::Verifier).is_local());
        assert!(topology.launch_context(TopologyNode::App).is_local());
        assert!(topology.create().is_ok());
        assert!(topology.delete().is_ok());
    }

    #[test]
    fn toxiproxy_backend_is_reported_only_for_loopback() {
        let loopback_forwarder = Topology::new(
            TopologyKind::Loopback,
            subnet(),
            ProxyBackend::Forwarder,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        assert!(!loopback_forwarder.uses_toxiproxy());

        let loopback_toxiproxy = Topology::new(
            TopologyKind::Loopback,
            subnet(),
            ProxyBackend::Toxiproxy,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        assert!(loopback_toxiproxy.uses_toxiproxy());

        let netns = Topology::new(
            TopologyKind::Netns,
            subnet(),
            ProxyBackend::Toxiproxy,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        assert!(!netns.uses_toxiproxy());
    }

    #[tokio::test]
    async fn netns_topology_keeps_namespace_contexts_and_shaping() {
        let topology = Topology::new(
            TopologyKind::Netns,
            subnet(),
            ProxyBackend::Forwarder,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        assert_eq!(topology.name(), "netns");
        assert!(topology.supports_traffic_shaping());
        assert!(topology.supports_persistent_shaping());
        topology.preflight().await.unwrap();

        match topology.launch_context(TopologyNode::Prover) {
            LaunchContext::Netns(ns) => assert_eq!(ns.name(), NS_0),
            _ => panic!("expected prover namespace"),
        }
        match topology.launch_context(TopologyNode::Verifier) {
            LaunchContext::Netns(ns) => assert_eq!(ns.name(), NS_1),
            _ => panic!("expected verifier namespace"),
        }
        match topology.launch_context(TopologyNode::App) {
            LaunchContext::Netns(ns) => assert_eq!(ns.name(), NS_APP),
            _ => panic!("expected app namespace"),
        }
    }

    #[tokio::test]
    async fn loopback_topology_preflights_starts_and_stops_local_forwarders() {
        let mut topology = Topology::new(
            TopologyKind::Loopback,
            subnet(),
            ProxyBackend::Forwarder,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        topology.preflight().await.unwrap();
        topology.start().await.unwrap();
        topology.start().await.unwrap();
        assert!(topology.config().proto_1.bind != topology.config().proto_1.connect);
        assert!(topology.config().app.bind != topology.config().app.connect);
        topology.shutdown();
    }

    #[test]
    fn netns_endpoints_keep_bind_and_connect_equal() {
        let topology = Topology::new(
            TopologyKind::Netns,
            subnet(),
            ProxyBackend::Forwarder,
            Path::new("toxiproxy-server"),
        )
        .unwrap();
        let config = topology.config();
        for endpoint in [
            config.wasm,
            config.proto_proxy,
            config.app_proxy,
            config.rpc_0,
            config.rpc_1,
            config.proto_0,
            config.proto_1,
            config.app,
        ] {
            assert_eq!(endpoint.bind, endpoint.connect);
        }
    }

    #[test]
    fn auto_resolves_to_platform_default() {
        if cfg!(target_os = "linux") {
            assert_eq!(TopologyKind::Auto.resolve(), TopologyKind::Netns);
        } else {
            assert_eq!(TopologyKind::Auto.resolve(), TopologyKind::Loopback);
        }
    }
}
