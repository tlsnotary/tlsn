//! Versioned attestation bodies.
//!
//! The wire envelope (signature + header) is shared, but the attested fields
//! and their validation rules are specific to the TLS version and the kind of
//! handshake evidence the Notary was able to authenticate.
//!
//! Keeping the variants separate avoids representing impossible field
//! combinations as independent `Option`s on one flat body.

use serde::{Deserialize, Serialize};

use tlsn_core::{
    connection::{CertBindingV1_2, ConnectionInfo},
    hash::{Hash, HashAlgorithm},
    merkle::MerkleTree,
    tls13::Tls13KeyExchangeBinding,
    transcript::{ServerFinishedTranscriptHash, TranscriptCommitment},
};

use crate::{
    Extension, Field, FieldId,
    connection::{
        FlightCommitment, HandshakeTrafficSecret, HandshakeTranscriptCommitment,
        ServerCertCommitment, ServerHelloTranscriptHash,
    },
    hash::HashAlgorithmExt,
    signing::VerifyingKey,
};

/// Attestation body, tagged by TLS version and handshake-evidence shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Body {
    /// TLS 1.2 attestation.
    Tls12(Tls12Body),
    /// TLS 1.3 attestation.
    Tls13(Tls13Body),
}

/// TLS 1.2 attestation body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tls12Body {
    pub(crate) verifying_key: Field<VerifyingKey>,
    pub(crate) connection_info: Field<ConnectionInfo>,
    pub(crate) cert_binding: Field<CertBindingV1_2>,
    pub(crate) cert_commitment: Field<ServerCertCommitment>,
    pub(crate) handshake_transcript_commitment: Option<Field<HandshakeTranscriptCommitment>>,
    pub(crate) server_finished_transcript_hash: Option<Field<ServerFinishedTranscriptHash>>,
    pub(crate) extensions: Vec<Field<Extension>>,
    pub(crate) transcript_commitments: Vec<Field<TranscriptCommitment>>,
}

/// TLS 1.3 attestation body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tls13Body {
    pub(crate) verifying_key: Field<VerifyingKey>,
    pub(crate) connection_info: Field<ConnectionInfo>,
    pub(crate) cert_commitment: Field<ServerCertCommitment>,
    /// `h2 = H(ClientHello..ServerHello)`.
    pub(crate) server_hello_transcript_hash: Field<ServerHelloTranscriptHash>,
    /// `h3 = H(ClientHello..server Finished)`.
    pub(crate) server_finished_transcript_hash: Field<ServerFinishedTranscriptHash>,
    /// Client handshake traffic secret.
    pub(crate) client_handshake_traffic_secret: Field<HandshakeTrafficSecret>,
    /// Server handshake traffic secret.
    pub(crate) server_handshake_traffic_secret: Field<HandshakeTrafficSecret>,
    /// Commitment to the raw encrypted server handshake flight.
    pub(crate) flight_commitment: Field<FlightCommitment>,
    /// Key-exchange binding for the disclosed plaintext hellos.
    pub(crate) key_exchange_binding: Field<Tls13KeyExchangeBinding>,
    pub(crate) extensions: Vec<Field<Extension>>,
    pub(crate) transcript_commitments: Vec<Field<TranscriptCommitment>>,
}

impl Body {
    /// Returns the attestation verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        match self {
            Self::Tls12(body) => &body.verifying_key.data,
            Self::Tls13(body) => &body.verifying_key.data,
        }
    }

    fn extension_fields(&self) -> &[Field<Extension>] {
        match self {
            Self::Tls12(body) => &body.extensions,
            Self::Tls13(body) => &body.extensions,
        }
    }

    fn transcript_commitment_fields(&self) -> &[Field<TranscriptCommitment>] {
        match self {
            Self::Tls12(body) => &body.transcript_commitments,
            Self::Tls13(body) => &body.transcript_commitments,
        }
    }

    /// Returns an iterator over the extensions.
    pub fn extensions(&self) -> impl Iterator<Item = &Extension> {
        self.extension_fields().iter().map(|field| &field.data)
    }

    pub(crate) fn connection_info(&self) -> &ConnectionInfo {
        match self {
            Self::Tls12(body) => &body.connection_info.data,
            Self::Tls13(body) => &body.connection_info.data,
        }
    }

    pub(crate) fn cert_commitment(&self) -> &ServerCertCommitment {
        match self {
            Self::Tls12(body) => &body.cert_commitment.data,
            Self::Tls13(body) => &body.cert_commitment.data,
        }
    }

    pub(crate) fn transcript_commitments(&self) -> impl Iterator<Item = &TranscriptCommitment> {
        self.transcript_commitment_fields()
            .iter()
            .map(|field| &field.data)
    }

    /// Computes the Merkle root of the attestation fields.
    pub(crate) fn root(&self, hasher: &dyn HashAlgorithm) -> tlsn_core::hash::TypedHash {
        let mut tree = MerkleTree::new(hasher.id());
        let fields = self
            .hash_fields(hasher)
            .into_iter()
            .map(|(_, hash)| hash)
            .collect::<Vec<_>>();
        tree.insert(hasher, fields);
        tree.root()
    }

    /// Returns the fields of the body hashed and sorted by id.
    pub(crate) fn hash_fields(&self, hasher: &dyn HashAlgorithm) -> Vec<(FieldId, Hash)> {
        let mut fields = match self {
            Self::Tls12(body) => body.hash_fields(hasher),
            Self::Tls13(body) => body.hash_fields(hasher),
        };
        fields.sort_by_key(|(id, _)| *id);
        fields
    }
}

impl Tls12Body {
    fn hash_fields(&self, hasher: &dyn HashAlgorithm) -> Vec<(FieldId, Hash)> {
        let mut fields = vec![
            (
                self.verifying_key.id,
                hasher.hash_separated(&self.verifying_key.data),
            ),
            (
                self.connection_info.id,
                hasher.hash_separated(&self.connection_info.data),
            ),
            (
                self.cert_binding.id,
                hasher.hash_separated(&self.cert_binding.data),
            ),
            (
                self.cert_commitment.id,
                hasher.hash_separated(&self.cert_commitment.data),
            ),
        ];

        if let Some(field) = &self.handshake_transcript_commitment {
            fields.push((field.id, hasher.hash_separated(&field.data)));
        }
        if let Some(field) = &self.server_finished_transcript_hash {
            fields.push((field.id, hasher.hash_separated(&field.data)));
        }
        for field in &self.extensions {
            fields.push((field.id, hasher.hash_separated(&field.data)));
        }
        for field in &self.transcript_commitments {
            fields.push((field.id, hasher.hash_separated(&field.data)));
        }
        fields
    }
}

impl Tls13Body {
    fn hash_fields(&self, hasher: &dyn HashAlgorithm) -> Vec<(FieldId, Hash)> {
        let mut fields = vec![
            (
                self.verifying_key.id,
                hasher.hash_separated(&self.verifying_key.data),
            ),
            (
                self.connection_info.id,
                hasher.hash_separated(&self.connection_info.data),
            ),
            (
                self.cert_commitment.id,
                hasher.hash_separated(&self.cert_commitment.data),
            ),
            (
                self.server_hello_transcript_hash.id,
                hasher.hash_separated(&self.server_hello_transcript_hash.data),
            ),
            (
                self.server_finished_transcript_hash.id,
                hasher.hash_separated(&self.server_finished_transcript_hash.data),
            ),
            (
                self.client_handshake_traffic_secret.id,
                hasher.hash_separated(&self.client_handshake_traffic_secret.data),
            ),
            (
                self.server_handshake_traffic_secret.id,
                hasher.hash_separated(&self.server_handshake_traffic_secret.data),
            ),
            (
                self.flight_commitment.id,
                hasher.hash_separated(&self.flight_commitment.data),
            ),
            (
                self.key_exchange_binding.id,
                hasher.hash_separated(&self.key_exchange_binding.data),
            ),
        ];

        for field in &self.extensions {
            fields.push((field.id, hasher.hash_separated(&field.data)));
        }
        for field in &self.transcript_commitments {
            fields.push((field.id, hasher.hash_separated(&field.data)));
        }
        fields
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        connection::{HandshakeTrafficSecret, ServerHelloTranscriptHash},
        fixtures::{attestation_fixture, request_fixture},
        signing::{KeyAlgId, SignatureAlgId, VerifyingKey},
    };
    use tlsn_core::{
        connection::{ConnectionInfo, TranscriptLength},
        fixtures::ConnectionFixture,
        hash::{Blake3, HashAlgId, TypedHash},
        transcript::Transcript,
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    fn hash() -> TypedHash {
        TypedHash {
            alg: HashAlgId::SHA256,
            value: tlsn_core::hash::Hash::default(),
        }
    }

    fn tls13_body() -> Tls13Body {
        Tls13Body {
            verifying_key: Field {
                id: FieldId(0),
                data: VerifyingKey {
                    alg: KeyAlgId::K256,
                    data: vec![1, 2, 3],
                },
            },
            connection_info: Field {
                id: FieldId(1),
                data: ConnectionInfo {
                    time: 42,
                    version: tlsn_core::connection::TlsVersion::V1_3,
                    transcript_length: TranscriptLength {
                        sent: 3,
                        received: 4,
                    },
                },
            },
            cert_commitment: Field {
                id: FieldId(2),
                data: ServerCertCommitment(hash()),
            },
            server_hello_transcript_hash: Field {
                id: FieldId(3),
                data: ServerHelloTranscriptHash([1; 32]),
            },
            server_finished_transcript_hash: Field {
                id: FieldId(4),
                data: ServerFinishedTranscriptHash::new([2; 32]),
            },
            client_handshake_traffic_secret: Field {
                id: FieldId(5),
                data: HandshakeTrafficSecret([3; 32]),
            },
            server_handshake_traffic_secret: Field {
                id: FieldId(6),
                data: HandshakeTrafficSecret([4; 32]),
            },
            flight_commitment: Field {
                id: FieldId(7),
                data: FlightCommitment::new([5; 32]),
            },
            key_exchange_binding: Field {
                id: FieldId(8),
                data: {
                    let key = tls_core::key::PublicKey::new(
                        tls_core::msgs::enums::NamedGroup::secp256r1,
                        &[0x04; 65],
                    );
                    Tls13KeyExchangeBinding::new([6; 32], key.clone(), key)
                },
            },
            extensions: vec![Field {
                id: FieldId(9),
                data: Extension {
                    id: b"ext".to_vec(),
                    value: b"val".to_vec(),
                },
            }],
            transcript_commitments: vec![Field {
                id: FieldId(10),
                data: TranscriptCommitment::Hash(tlsn_core::transcript::hash::PlaintextHash {
                    direction: tlsn_core::transcript::Direction::Sent,
                    idx: rangeset::set::RangeSet::from(0..1),
                    hash: TypedHash {
                        alg: HashAlgId::SHA256,
                        value: tlsn_core::hash::Hash::default(),
                    },
                }),
            }],
        }
    }

    #[test]
    fn tls12_body_accessors_and_hash_fields() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let crate::fixtures::RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let attestation = attestation_fixture(request, connection, SignatureAlgId::SECP256K1, &[]);
        let Body::Tls12(body) = &attestation.body else {
            panic!("expected TLS 1.2 body");
        };
        assert_eq!(attestation.body.verifying_key().alg, KeyAlgId::K256);
        assert_eq!(attestation.body.extensions().count(), 0);
        assert_eq!(
            attestation.body.connection_info().version,
            tlsn_core::connection::TlsVersion::V1_2
        );
        assert!(body.handshake_transcript_commitment.is_some());
        assert!(body.server_finished_transcript_hash.is_some());

        let hasher = Blake3::default();
        let fields = attestation.body.hash_fields(&hasher);
        assert!(fields.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(fields.len(), 6);
        let root1 = attestation.body.root(&hasher);
        let root2 = attestation.body.root(&hasher);
        assert_eq!(root1, root2);
    }

    #[test]
    fn tls13_body_accessors_and_hash_fields() {
        let body = Body::Tls13(tls13_body());
        assert_eq!(body.verifying_key().data, vec![1, 2, 3]);
        assert_eq!(body.extensions().count(), 1);
        assert_eq!(body.connection_info().time, 42);
        assert_eq!(body.cert_commitment(), &ServerCertCommitment(hash()));
        assert_eq!(body.transcript_commitments().count(), 1);

        let hasher = Blake3::default();
        let fields = body.hash_fields(&hasher);
        assert!(fields.windows(2).all(|w| w[0].0 < w[1].0));
        // 9 TLS 1.3 fields + 1 extension + 1 transcript commitment.
        assert_eq!(fields.len(), 11);
        assert_ne!(body.root(&hasher), hash());

        let encoded = bcs::to_bytes(&body).unwrap();
        let decoded: Body = bcs::from_bytes(&encoded).unwrap();
        assert!(matches!(decoded, Body::Tls13(_)));
        assert_eq!(decoded.root(&hasher), body.root(&hasher));
    }

    #[test]
    fn tls12_optional_fields_change_hash_and_root() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let crate::fixtures::RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let attestation = attestation_fixture(request, connection, SignatureAlgId::SECP256K1, &[]);
        let hasher = Blake3::default();
        let Body::Tls12(mut body) = attestation.body.clone() else {
            panic!("expected TLS 1.2 body");
        };
        let full_root = Body::Tls12(body.clone()).root(&hasher);

        body.handshake_transcript_commitment = None;
        let without_transcript = Body::Tls12(body.clone()).root(&hasher);
        assert_ne!(full_root, without_transcript);

        body.server_finished_transcript_hash = None;
        let without_hash = Body::Tls12(body.clone()).root(&hasher);
        assert_ne!(without_transcript, without_hash);
    }
}
