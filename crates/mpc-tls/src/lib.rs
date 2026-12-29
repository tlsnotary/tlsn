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
pub use tls13::{
    HandshakeTrafficSecrets, PendingTls13Transcript, SessionKeys13, Tls13HandshakeRaw,
};

use tlsn_core::transcript::TlsTranscript;

/// Context and transcript components returned when a connection closes.
pub(crate) type FinishedConnection = (
    mpz_common::Context,
    TlsTranscript,
    Option<tlsn_core::transcript::Tls12HandshakeTranscript>,
    Option<tlsn_core::transcript::Tls13HandshakeTranscript>,
    Option<crate::tls13::Tls13HandshakeRaw>,
    Option<crate::tls13::HandshakeTrafficSecrets>,
);

/// Result of running the MPC-TLS verifier side.
#[derive(Debug, Clone)]
pub enum MpcTlsTranscript {
    /// A complete transcript (TLS 1.2, or TLS 1.3 when available).
    Complete(TlsTranscript),
    /// TLS 1.3 session state whose server handshake flight is still deferred.
    PendingTls13(PendingTls13Transcript),
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use tls_core::msgs::enums::NamedGroup;
    use tls_core::msgs::handshake::Random;
    use tlsn_core::{
        connection::{CertBinding, CertBindingV1_2, KeyType, ServerEphemKey, TlsVersion},
        transcript::{ContentType, Record, TlsTranscript},
    };

    #[test]
    fn mpc_tls_transcript_complete_and_pending_clone_debug() {
        let finished = Record::tls12(
            0,
            ContentType::Handshake,
            None,
            vec![0; 8],
            vec![1],
            Some(vec![0; 16]),
        );
        let transcript = TlsTranscript::builder()
            .time(5)
            .version(TlsVersion::V1_2)
            .certificate_binding(CertBinding::V1_2(CertBindingV1_2 {
                client_random: [0; 32],
                server_random: [0; 32],
                server_ephemeral_key: ServerEphemKey {
                    typ: KeyType::SECP256R1,
                    key: vec![0; 65],
                },
            }))
            .records_sent(vec![finished.clone()])
            .records_recv(vec![finished])
            .build()
            .unwrap();
        let complete = MpcTlsTranscript::Complete(transcript);
        let cloned = complete.clone();
        assert!(format!("{cloned:?}").contains("Complete"));

        let pending = PendingTls13Transcript {
            time: 9,
            expected_server_hello: crate::msg::ServerHello {
                random: [1; 32],
                key: tls_core::key::PublicKey::new(NamedGroup::secp256r1, &[2u8; 65]),
            },
            joint_client_key: key_exchange::PublicKey::new(crate::Curve::P256, vec![3; 65]),
            records_sent: vec![],
            records_recv: vec![],
            c_hs: [4; 32],
            s_hs: [5; 32],
            sh_hash: [6; 32],
            sf_hash: [7; 32],
            flight_commitment: [8; 32],
        };
        let pending = MpcTlsTranscript::PendingTls13(pending);
        let cloned = pending.clone();
        assert!(format!("{cloned:?}").contains("PendingTls13"));
        match pending {
            MpcTlsTranscript::PendingTls13(p) => {
                assert_eq!(p.version(), TlsVersion::V1_3);
                assert_eq!(p.time(), 9);
                assert_eq!(p.client_handshake_traffic_secret(), [4; 32]);
                assert_eq!(p.server_finished_transcript_hash(), [7; 32]);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn pending_hello_fields_and_random_helper() {
        let random = Random([7; 32]);
        assert_eq!(random.0, [7; 32]);
    }
}
