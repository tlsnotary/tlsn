/// Canonical serialization of TLSNotary types.
///
/// This trait is used to serialize types into a canonical byte representation.
pub(crate) trait CanonicalSerialize {
    /// Serializes the type.
    fn serialize(&self) -> Vec<u8>;
}

impl<T> CanonicalSerialize for T
where
    T: serde::Serialize,
{
    fn serialize(&self) -> Vec<u8> {
        // For now we use BCS for serialization. In future releases we will want
        // to consider this further, particularly with respect to EVM
        // compatibility.
        bcs::to_bytes(self).unwrap()
    }
}

/// A type with a domain separator which is used during hashing to mitigate type
/// confusion attacks.
pub(crate) trait DomainSeparator {
    /// Returns the domain separator for the type.
    fn domain(&self) -> &[u8];
}

macro_rules! impl_domain_separator {
    ($type:ty) => {
        impl $crate::serialize::DomainSeparator for $type {
            fn domain(&self) -> &[u8] {
                use std::sync::LazyLock;

                // Computes a 16 byte hash of the type's name to use as a domain
                // separator.
                static DOMAIN: LazyLock<[u8; 16]> = LazyLock::new(|| {
                    let domain: [u8; 32] = blake3::hash(stringify!($type).as_bytes()).into();
                    domain[..16].try_into().unwrap()
                });

                &*DOMAIN
            }
        }
    };
}

pub(crate) use impl_domain_separator;

impl_domain_separator!(tlsn_core::connection::ConnectionInfo);
impl_domain_separator!(tlsn_core::connection::CertBinding);
impl_domain_separator!(tlsn_core::connection::CertBindingV1_2);
impl_domain_separator!(tlsn_core::connection::CertBindingV1_3);
impl_domain_separator!(tlsn_core::transcript::TranscriptCommitment);
impl_domain_separator!(tlsn_core::transcript::TranscriptSecret);
impl_domain_separator!(tlsn_core::transcript::hash::PlaintextHash);
impl_domain_separator!(tlsn_core::transcript::ServerFinishedTranscriptHash);
impl_domain_separator!(tlsn_core::tls13::Tls13KeyExchangeBinding);

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_core::{
        connection::{CertBinding, CertBindingV1_2, CertBindingV1_3, ConnectionInfo, TlsVersion},
        transcript::ServerFinishedTranscriptHash,
    };

    #[test]
    fn canonical_serialization_is_deterministic_bcs() {
        let info = ConnectionInfo {
            time: 1,
            version: TlsVersion::V1_2,
            transcript_length: tlsn_core::connection::TranscriptLength {
                sent: 2,
                received: 3,
            },
        };
        let bytes = info.serialize();
        assert_eq!(bytes, bcs::to_bytes(&info).unwrap());
        assert_eq!(bytes, info.serialize());
    }

    #[test]
    fn domain_separators_are_stable_and_distinct() {
        let binding = CertBinding::V1_2(CertBindingV1_2 {
            client_random: [0; 32],
            server_random: [0; 32],
            server_ephemeral_key: tlsn_core::connection::ServerEphemKey {
                typ: tlsn_core::connection::KeyType::SECP256R1,
                key: vec![],
            },
        });
        let binding13 = CertBindingV1_3 {
            cv_transcript_hash: [0; 32],
            sig_scheme: tlsn_core::connection::SignatureScheme13::RsaPssRsaeSha256,
        };
        let hash = ServerFinishedTranscriptHash::new([0; 32]);
        let domain = binding.domain();
        assert_eq!(domain.len(), 16);
        assert_eq!(domain, binding.clone().domain());
        assert_ne!(domain, binding13.domain());
        assert_ne!(binding13.domain(), hash.domain());
    }
}
