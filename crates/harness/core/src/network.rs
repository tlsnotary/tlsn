use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

pub const PORT_PROTO: u16 = 8000;
pub const PORT_APP_SERVER: u16 = 8000;
pub const PORT_PROXY: u16 = 8000;
pub const PORT_WASM_SERVER: u16 = 8080;
pub const PORT_RPC: u16 = 8000;
pub const PORT_BROWSER: u16 = 8001;
pub const NS_0: &str = "tlsn-ns0";
pub const NS_1: &str = "tlsn-ns1";
pub const NS_APP: &str = "tlsn-nsapp";
pub const BRIDGE: &str = "tlsn-br";
pub const VETH_PROTO_0: &str = "tlsn-vethp0";
pub const VETH_PROTO_1: &str = "tlsn-vethp1";
pub const VETH_RPC_0: &str = "tlsn-vethr0";
pub const VETH_RPC_1: &str = "tlsn-vethr1";
pub const VETH_PROTO_PROXY: &str = "tlsn-vethppx";
pub const VETH_APP_PROXY: &str = "tlsn-vethapx";
pub const VETH_APP: &str = "tlsn-vethapp";
pub const VETH_APP_0: &str = "tlsn-vethapp0";
pub const VETH_APP_1: &str = "tlsn-vethapp1";

/// A service endpoint with separate bind and connect addresses.
///
/// `bind` is the address owned by the service listening for connections.
/// `connect` is the address clients and peers use to reach the service. These
/// are identical in direct topologies, but differ when a userspace proxy sits
/// between the client and the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Address the owning service binds to.
    pub bind: (Ipv4Addr, u16),
    /// Address clients and peers connect to.
    pub connect: (Ipv4Addr, u16),
}

impl Endpoint {
    /// Creates an endpoint with distinct bind and connect addresses.
    pub const fn new(bind: (Ipv4Addr, u16), connect: (Ipv4Addr, u16)) -> Self {
        Self { bind, connect }
    }

    /// Creates an endpoint where the bind and connect addresses are equal.
    pub const fn same(addr: (Ipv4Addr, u16)) -> Self {
        Self {
            bind: addr,
            connect: addr,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub subnet: Ipv4Net,
    pub wasm: Endpoint,
    pub host: Ipv4Addr,
    pub proto_proxy: Endpoint,
    pub app_proxy: Endpoint,
    pub rpc_0: Endpoint,
    pub rpc_1: Endpoint,
    pub proto_0: Endpoint,
    pub proto_1: Endpoint,
    pub app: Endpoint,
    pub app_0: Ipv4Addr,
    pub app_1: Ipv4Addr,
}

impl NetworkConfig {
    pub fn new(subnet: Ipv4Net) -> Self {
        let mut hosts = subnet.hosts();
        Self {
            subnet,
            host: hosts.next().unwrap(),
            wasm: Endpoint::same((Ipv4Addr::new(127, 0, 0, 1), PORT_WASM_SERVER)),
            proto_proxy: Endpoint::same((hosts.next().unwrap(), PORT_PROXY)),
            app_proxy: Endpoint::same((hosts.next().unwrap(), PORT_PROXY)),
            rpc_0: Endpoint::same((hosts.next().unwrap(), PORT_RPC)),
            rpc_1: Endpoint::same((hosts.next().unwrap(), PORT_RPC)),
            proto_0: Endpoint::same((hosts.next().unwrap(), PORT_PROTO)),
            proto_1: Endpoint::same((hosts.next().unwrap(), PORT_PROTO)),
            app: Endpoint::same((hosts.next().unwrap(), PORT_APP_SERVER)),
            app_0: hosts.next().unwrap(),
            app_1: hosts.next().unwrap(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_same_uses_same_bind_and_connect_address() {
        let addr = (Ipv4Addr::new(127, 0, 0, 1), 8000);
        let endpoint = Endpoint::same(addr);
        assert_eq!(endpoint.bind, addr);
        assert_eq!(endpoint.connect, addr);
    }

    #[test]
    fn endpoint_new_preserves_distinct_addresses() {
        let bind = (Ipv4Addr::new(127, 0, 0, 1), 9000);
        let connect = (Ipv4Addr::new(127, 0, 0, 1), 9001);
        let endpoint = Endpoint::new(bind, connect);
        assert_eq!(endpoint.bind, bind);
        assert_eq!(endpoint.connect, connect);
    }
}
