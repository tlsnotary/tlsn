//! TLSNotary protocol implementation.
//!
//! This crate provides the core protocol for generating and verifying proofs
//! of TLS sessions. A prover can demonstrate to a verifier that specific data
//! was exchanged with a TLS server, without revealing the full transcript.
//!
//! # Overview
//!
//! The protocol involves two parties:
//!
//! - **Prover** ([`Prover`](prover::Prover)): connects to a TLS server and
//!   generates proofs about the session.
//! - **Verifier** ([`Verifier`](verifier::Verifier)): collaborates with the
//!   prover during the TLS session and verifies the resulting proofs.
//!
//! Both parties communicate through an established [`Session`].
//!
//! # Workflow
//!
//! The protocol has two main phases:
//!
//! **Commitment**: The prover and verifier collaborate to construct a TLS
//! transcript commitment from the prover's communication with a TLS server.
//! This authenticates the transcript for the verifier, without the verifier
//! learning the contents.
//!
//! **Selective Disclosure**: The prover selectively reveals portions of the
//! committed transcript to the verifier, proving statements about the data
//! exchanged with the server.
//!
//! ## Steps
//!
//! 1. Establish a communication channel between prover and verifier.
//! 2. Create a [`Session`] on each side from the channel.
//! 3. Create a [`Prover`](prover::Prover) or [`Verifier`](verifier::Verifier).
//! 4. Run the commitment phase: the prover connects to the TLS server and
//!    exchanges data to obtain a commitment to the TLS transcript.
//! 5. (Optional) Perform selective disclosure: the prover provably reveals
//!    selected data to the verifier.
//!
//! # Performance
//!
//! The MPC-TLS protocol is highly interactive: prover and verifier exchange
//! many small messages, and each one is on the critical path. On such traffic,
//! Nagle's algorithm — enabled by default on TCP sockets — coalesces small
//! writes and waits for outstanding ACKs before sending, adding a round-trip's
//! worth of delay to each exchange and significantly slowing the protocol.
//!
//! For this reason you should **disable Nagle's algorithm** by enabling
//! `TCP_NODELAY` on every TCP socket you hand to this crate, namely:
//!
//! - the prover ↔ verifier channel passed to [`Session::new`];
//! - the connection to the TLS server passed to
//!   [`Prover::connect`](prover::Prover::connect) (MPC mode);
//! - the connection to the TLS server passed to
//!   [`Verifier::run`](verifier::Verifier::run) (proxy mode).
//!
//! With [`tokio`](https://docs.rs/tokio) this is done via
//! [`TcpStream::set_nodelay`](https://docs.rs/tokio/latest/tokio/net/struct.TcpStream.html#method.set_nodelay):
//!
//! ```ignore
//! let socket = tokio::net::TcpStream::connect(addr).await?;
//! socket.set_nodelay(true)?;
//! ```
//!
//! This setting has no effect on non-TCP transports (e.g. WebSocket relays or
//! in-memory duplex streams).

#![deny(missing_docs, unreachable_pub, unused_must_use)]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

mod deps;
mod error;
mod future;
pub(crate) mod ghash;
mod keys;
pub(crate) mod map;
pub(crate) mod msg;
pub mod prover;
mod proxy;
mod session;
pub(crate) mod tag;
pub(crate) mod transcript_internal;
mod transport;
pub mod verifier;

pub use error::Error;
pub use rangeset;
pub use session::{
    DEFAULT_MAX_MUX_MEMORY, Session, SessionConfig, SessionConfigBuilder, SessionConfigError,
    SessionDriver, SessionHandle,
};
pub use tlsn_attestation as attestation;
pub use tlsn_core::{config, connection, hash, transcript, webpki};
pub use tlsn_mux::Stream;

/// Result type.
pub type Result<T, E = Error> = core::result::Result<T, E>;

use crate::keys::TlsKeys;
use semver::Version;
use std::sync::LazyLock;
use tlsn_core::{
    config::tls_commit::{TlsCommitConfig, mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
    transcript::TlsTranscript,
};

// Package version.
pub(crate) static VERSION: LazyLock<Version> = LazyLock::new(|| {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("cargo pkg version should be a valid semver")
});

// Prefix for the proxy stream id between prover and verifier.
pub(crate) const PROXY_STREAM_PREFIX: &[u8] = b"proxy_stream";

/// The party's role in the TLSN protocol.
///
/// A Notary is classified as a Verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// The prover.
    Prover,
    /// The verifier.
    Verifier,
}

/// Output of a TLS session.
pub(crate) struct TlsOutput {
    pub(crate) keys: TlsKeys,
    pub(crate) tls_transcript: TlsTranscript,
    pub(crate) tls12_handshake_transcript: Option<tlsn_core::transcript::Tls12HandshakeTranscript>,
    pub(crate) tls13_handshake_transcript: Option<tlsn_core::transcript::Tls13HandshakeTranscript>,
    pub(crate) tls13_handshake_raw: Option<mpc_tls::Tls13HandshakeRaw>,
    pub(crate) tls13_handshake_secrets: Option<mpc_tls::HandshakeTrafficSecrets>,
}

/// Protocol variant.
pub trait ProtocolConfig: Clone + Into<TlsCommitConfig> + sealed::Sealed {
    /// TLS commitment protocol.
    type Commit;
}

impl ProtocolConfig for MpcTlsConfig {
    type Commit = Mpc;
}

impl ProtocolConfig for ProxyTlsConfig {
    type Commit = Proxy;
}

/// MPC-TLS commitment protocol.
#[derive(Debug)]
pub struct Mpc {}

/// Proxy-TLS commitment protocol.
#[derive(Debug)]
pub struct Proxy {}

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::MpcTlsConfig {}
    impl Sealed for super::ProxyTlsConfig {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_and_constants_are_stable() {
        assert_eq!(PROXY_STREAM_PREFIX, b"proxy_stream");
        assert_eq!(Role::Prover, Role::Prover);
        assert_ne!(Role::Prover, Role::Verifier);
        assert_eq!(format!("{:?}", Role::Verifier), "Verifier");
        assert_eq!(VERSION.major, 0);
        assert!(!VERSION.to_string().is_empty());
    }
}
