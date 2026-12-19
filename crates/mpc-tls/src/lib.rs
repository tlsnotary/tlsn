//! TLSNotary MPC-TLS protocol implementation.

#![deny(missing_docs, unreachable_pub, unused_must_use)]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

pub mod client;
mod config;
mod decode;
mod error;
pub(crate) mod follower;
pub(crate) mod leader;
mod msg;
mod record_layer;
mod tls12;
mod tls13;

pub use config::{Config, ConfigBuilder, ConfigBuilderError};
pub use error::MpcTlsError;
pub use follower::MpcTlsFollower;
pub use key_exchange::Curve;
pub use leader::MpcTlsLeader;
pub use tls12::SessionKeys;
pub use tls13::{HandshakeTrafficSecrets, SessionKeys13};

use std::sync::Arc;

use mpz_memory_core::binary::Binary;
use mpz_vm_core::Vm as VmTrait;

use tokio::sync::Mutex;

/// Virtual machine type.
pub type Vm = Arc<Mutex<dyn VmTrait<Binary> + Send + Sync + 'static>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Leader,
    Follower,
}

/// Versioned TLS session keys returned by allocation.
///
/// Which version is produced depends on the expected version configured up
/// front, because the record layer's protection mode is fixed at allocation.
#[derive(Debug, Clone)]
pub enum SessionKeysVersion {
    /// TLS 1.2 session keys.
    V1_2(SessionKeys),
    /// TLS 1.3 application-epoch session keys.
    V1_3(SessionKeys13),
}

impl SessionKeysVersion {
    /// Returns the TLS 1.2 keys, if any.
    pub fn as_v1_2(&self) -> Option<&SessionKeys> {
        match self {
            Self::V1_2(keys) => Some(keys),
            Self::V1_3(_) => None,
        }
    }

    /// Returns the TLS 1.3 keys, if any.
    pub fn as_v1_3(&self) -> Option<&SessionKeys13> {
        match self {
            Self::V1_2(_) => None,
            Self::V1_3(keys) => Some(keys),
        }
    }
}
