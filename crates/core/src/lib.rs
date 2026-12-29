//! TLSNotary core library.
//!
//! # Platform Support
//!
//! This crate depends on `rand`, which requires `getrandom` for OS-level
//! randomness. On targets where `getrandom` has no built-in backend (e.g.,
//! custom or embedded targets), set:
//!
//! ```text
//! RUSTFLAGS='--cfg getrandom_backend="unsupported"'
//! ```
//!
//! This allows compilation to succeed. Note that
//! [`Blinded::new`](hash::Blinded::new) requires a working RNG and will panic
//! on unsupported targets.

#![deny(missing_docs, unreachable_pub, unused_must_use)]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

pub mod connection;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
pub mod hash;
pub mod merkle;
pub mod tls12;
pub mod tls13;
pub mod transcript;
pub mod webpki;
pub use rangeset;
pub mod config;
pub(crate) mod display;

use serde::{Deserialize, Serialize};

use crate::{
    connection::ServerName,
    transcript::{PartialTranscript, TranscriptCommitment, TranscriptSecret},
};

/// Prover output.
#[derive(Serialize, Deserialize)]
pub struct ProverOutput {
    /// Transcript commitments.
    pub transcript_commitments: Vec<TranscriptCommitment>,
    /// Transcript commitment secrets.
    pub transcript_secrets: Vec<TranscriptSecret>,
}

opaque_debug::implement!(ProverOutput);

/// Verifier output.
#[derive(Serialize, Deserialize)]
pub struct VerifierOutput {
    /// Server identity.
    pub server_name: Option<ServerName>,
    /// Transcript data.
    pub transcript: Option<PartialTranscript>,
    /// Transcript commitments.
    pub transcript_commitments: Vec<TranscriptCommitment>,
}

opaque_debug::implement!(VerifierOutput);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prover_and_verifier_outputs_roundtrip_bcs() {
        let prover = ProverOutput {
            transcript_commitments: vec![],
            transcript_secrets: vec![],
        };
        let encoded = serde_json::to_vec(&prover).unwrap();
        let _: ProverOutput = serde_json::from_slice(&encoded).unwrap();

        let verifier = VerifierOutput {
            server_name: Some(ServerName::Dns("example.com".try_into().unwrap())),
            transcript: None,
            transcript_commitments: vec![],
        };
        let encoded = serde_json::to_vec(&verifier).unwrap();
        let decoded: VerifierOutput = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            decoded.server_name,
            Some(ServerName::Dns("example.com".try_into().unwrap()))
        );
        assert!(decoded.transcript.is_none());
    }
}
