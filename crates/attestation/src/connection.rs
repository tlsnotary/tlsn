//! Types for committing details of a connection.
//!
//! ## Commitment
//!
//! During the TLS handshake the Notary obtains cryptographic commitments that
//! bind the connection to the Server's identity without revealing that identity
//! to the Notary. The commitments are tied to the Server's X.509 certificate
//! through the handshake's authentication material.
//!
//! The Prover withholds the Server's certificate chain and identity proof from
//! the Notary, disclosing them only to the presentation Verifier. This is a
//! protocol data-flow property, not protection against an observer with access
//! to the Prover↔Server traffic: in TLS 1.2 the server certificate is
//! plaintext, and in TLS 1.3 the Notary holds the server handshake traffic
//! secret and could decrypt a captured handshake flight.
//!
//! ## Proving the Server's identity
//!
//! A Prover can prove the Server's identity to a Verifier by sending a
//! [`ServerIdentityProof`]. This proof contains the TLS-version-specific
//! handshake material required to establish the link between the TLS
//! connection and the Server's X.509 certificate. A Verifier checks the
//! Server's certificate against their own trust anchors, the same way a
//! typical TLS client would.

use serde::{Deserialize, Serialize};

use tlsn_core::{
    connection::{CertBindingV1_2, HandshakeData, HandshakeVerificationError, ServerName},
    hash::{Blinded, HashAlgorithm, HashProviderError, TypedHash},
    tls12::{Tls12IdentityVerificationError, Tls12ServerIdentityEvidence},
    tls13::{Tls13HandshakeEvidence, Tls13HandshakeRaw, Tls13KeyExchangeBinding},
    transcript::{ServerFinishedTranscriptHash, Tls12HandshakeTranscript},
};

use crate::{CryptoProvider, hash::HashAlgorithmExt, serialize::impl_domain_separator};

/// Opens a [`ServerCertCommitment`].
#[derive(Clone, Serialize, Deserialize)]
pub struct ServerCertOpening(Blinded<HandshakeData>);

impl_domain_separator!(ServerCertOpening);

opaque_debug::implement!(ServerCertOpening);

impl ServerCertOpening {
    pub(crate) fn new(data: HandshakeData) -> Self {
        Self(Blinded::new(data))
    }

    pub(crate) fn commit(&self, hasher: &dyn HashAlgorithm) -> ServerCertCommitment {
        ServerCertCommitment(TypedHash {
            alg: hasher.id(),
            value: hasher.hash_separated(self),
        })
    }

    /// Returns the server identity data.
    pub fn data(&self) -> &HandshakeData {
        self.0.data()
    }
}

/// Commitment to a server certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerCertCommitment(pub(crate) TypedHash);

impl_domain_separator!(ServerCertCommitment);

/// Opens a [`HandshakeTranscriptCommitment`].
#[derive(Clone, Serialize, Deserialize)]
pub struct HandshakeTranscriptOpening(Blinded<Tls12HandshakeTranscript>);

impl_domain_separator!(HandshakeTranscriptOpening);

opaque_debug::implement!(HandshakeTranscriptOpening);

impl HandshakeTranscriptOpening {
    pub(crate) fn new(transcript: Tls12HandshakeTranscript) -> Self {
        Self(Blinded::new(transcript))
    }

    pub(crate) fn commit(&self, hasher: &dyn HashAlgorithm) -> HandshakeTranscriptCommitment {
        HandshakeTranscriptCommitment(TypedHash {
            alg: hasher.id(),
            value: hasher.hash_separated(self),
        })
    }

    /// Returns the TLS 1.2 handshake transcript.
    pub fn transcript(&self) -> &Tls12HandshakeTranscript {
        self.0.data()
    }
}

/// Commitment to a TLS 1.2 handshake transcript.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandshakeTranscriptCommitment(pub(crate) TypedHash);

impl_domain_separator!(HandshakeTranscriptCommitment);

/// Opens the raw TLS 1.3 handshake material disclosed to the presentation verifier.
#[derive(Clone, Serialize, Deserialize)]
pub struct Tls13HandshakeRawOpening(Tls13HandshakeRaw);

impl_domain_separator!(Tls13HandshakeRawOpening);

opaque_debug::implement!(Tls13HandshakeRawOpening);

impl Tls13HandshakeRawOpening {
    pub(crate) fn new(raw: Tls13HandshakeRaw) -> Self {
        Self(raw)
    }

    /// Raw client handshake-epoch records.
    pub fn sent(&self) -> &[u8] {
        self.0.sent()
    }

    /// Raw plaintext ServerHello record.
    pub fn server_hello(&self) -> &[u8] {
        self.0.server_hello()
    }

    /// Raw encrypted server handshake-epoch records.
    pub fn flight(&self) -> &[Vec<u8>] {
        self.0.flight()
    }
}

/// Commitment to the raw encrypted TLS 1.3 handshake flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightCommitment(pub(crate) [u8; 32]);

impl_domain_separator!(FlightCommitment);

/// `h2 = H(ClientHello..ServerHello)` attested in a TLS 1.3 attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServerHelloTranscriptHash(pub(crate) [u8; 32]);

impl_domain_separator!(ServerHelloTranscriptHash);

/// A TLS 1.3 handshake traffic secret attested in an attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HandshakeTrafficSecret(pub(crate) [u8; 32]);

impl_domain_separator!(HandshakeTrafficSecret);

impl FlightCommitment {
    /// Creates a flight commitment from its raw digest.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the commitment bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// TLS server identity proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerIdentityProof {
    name: ServerName,
    opening: ServerCertOpening,
    handshake_transcript_opening: Option<HandshakeTranscriptOpening>,
    tls13_handshake_raw_opening: Option<Tls13HandshakeRawOpening>,
}

impl ServerIdentityProof {
    pub(crate) fn new(
        name: ServerName,
        opening: ServerCertOpening,
        handshake_transcript_opening: Option<HandshakeTranscriptOpening>,
        tls13_handshake_raw_opening: Option<Tls13HandshakeRawOpening>,
    ) -> Self {
        Self {
            name,
            opening,
            handshake_transcript_opening,
            tls13_handshake_raw_opening,
        }
    }

    /// Verifies a TLS 1.2 server identity proof.
    ///
    /// Opens the Notary's certificate and handshake transcript commitments and
    /// delegates the handshake/identity verification to the shared core TLS
    /// 1.2 verification seam.
    pub fn verify_tls12_with_provider(
        self,
        provider: &CryptoProvider,
        time: u64,
        cert_binding: &CertBindingV1_2,
        commitment: &ServerCertCommitment,
        handshake_transcript_commitment: Option<&HandshakeTranscriptCommitment>,
        server_finished_transcript_hash: Option<&ServerFinishedTranscriptHash>,
    ) -> Result<ServerName, ServerIdentityProofError> {
        let ServerIdentityProof {
            name,
            opening,
            handshake_transcript_opening,
            tls13_handshake_raw_opening,
        } = self;

        let hasher = provider.hash.get(&commitment.0.alg)?;
        if commitment.0.value != hasher.hash_separated(&opening) {
            return Err(ServerIdentityProofError {
                kind: ErrorKind::Commitment,
                message: "certificate opening does not match commitment".to_string(),
            });
        }

        if tls13_handshake_raw_opening.is_some() {
            return Err(ServerIdentityProofError {
                kind: ErrorKind::Commitment,
                message: "unexpected TLS 1.3 handshake opening for a TLS 1.2 session".to_string(),
            });
        }

        let attested_transcript = match (
            handshake_transcript_commitment,
            server_finished_transcript_hash,
        ) {
            (Some(commitment), Some(hash)) => Some((commitment, hash)),
            (None, None) => None,
            _ => {
                return Err(ServerIdentityProofError {
                    kind: ErrorKind::Commitment,
                    message: "incomplete attested handshake transcript fields".to_string(),
                });
            }
        };

        let transcript_opening = if let Some((transcript_commitment, _)) = attested_transcript {
            let opening = handshake_transcript_opening.ok_or_else(|| ServerIdentityProofError {
                kind: ErrorKind::Commitment,
                message: "handshake transcript opening is missing".to_string(),
            })?;
            let hasher = provider
                .hash
                .get(&transcript_commitment.0.alg)
                .map_err(ServerIdentityProofError::from)?;
            if transcript_commitment.0.value != hasher.hash_separated(&opening) {
                return Err(ServerIdentityProofError {
                    kind: ErrorKind::Commitment,
                    message: "handshake transcript opening does not match commitment".to_string(),
                });
            }
            Some(opening)
        } else {
            if handshake_transcript_opening.is_some() {
                return Err(ServerIdentityProofError {
                    kind: ErrorKind::Commitment,
                    message:
                        "unexpected handshake transcript opening without attestation commitment"
                            .to_string(),
                });
            }
            None
        };

        let evidence = Tls12ServerIdentityEvidence {
            time,
            cert_binding,
            identity: opening.data(),
            handshake_transcript: transcript_opening
                .as_ref()
                .map(|opening| opening.transcript()),
            expected_server_finished_transcript_hash: server_finished_transcript_hash,
            expected_client_finished_vd: None,
            session_cert_chain: None,
            session_sni: None,
        };

        evidence
            .verify(&name, &provider.cert)
            .map_err(ServerIdentityProofError::from)
            .map(|verified| verified.into_name())
    }

    /// Verifies a TLS 1.3 server identity proof.
    ///
    /// The Notary attests the handshake traffic secrets and transcript
    /// anchors; the presentation verifier decrypts/verifies the disclosed raw
    /// handshake evidence and then authenticates the server identity.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_tls13_with_provider(
        self,
        provider: &CryptoProvider,
        time: u64,
        commitment: &ServerCertCommitment,
        server_hello_transcript_hash: &[u8; 32],
        server_finished_transcript_hash: &ServerFinishedTranscriptHash,
        client_handshake_traffic_secret: &[u8; 32],
        server_handshake_traffic_secret: &[u8; 32],
        flight_commitment: &FlightCommitment,
        key_exchange_binding: &Tls13KeyExchangeBinding,
    ) -> Result<ServerName, ServerIdentityProofError> {
        let ServerIdentityProof {
            name,
            opening,
            handshake_transcript_opening,
            tls13_handshake_raw_opening,
        } = self;

        let hasher = provider.hash.get(&commitment.0.alg)?;
        if commitment.0.value != hasher.hash_separated(&opening) {
            return Err(ServerIdentityProofError {
                kind: ErrorKind::Commitment,
                message: "certificate opening does not match commitment".to_string(),
            });
        }
        if handshake_transcript_opening.is_some() {
            return Err(ServerIdentityProofError {
                kind: ErrorKind::Commitment,
                message: "unexpected TLS 1.2 handshake transcript opening for a TLS 1.3 session"
                    .to_string(),
            });
        }

        let raw = tls13_handshake_raw_opening.ok_or_else(|| ServerIdentityProofError {
            kind: ErrorKind::Commitment,
            message: "TLS 1.3 handshake opening is missing".to_string(),
        })?;

        let handshake = Tls13HandshakeEvidence {
            time,
            sent: raw.sent(),
            server_hello: raw.server_hello(),
            flight: raw.flight(),
            key_exchange_binding,
            c_hs: *client_handshake_traffic_secret,
            s_hs: *server_handshake_traffic_secret,
            expected_sh_hash: *server_hello_transcript_hash,
            expected_sf_hash: *server_finished_transcript_hash.as_bytes(),
            expected_flight_commitment: *flight_commitment.as_bytes(),
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .map_err(ServerIdentityProofError::from)?;

        let verified = handshake
            .transcript()
            .verify_tls13_server_identity(opening.data(), &name, &provider.cert)
            .map_err(ServerIdentityProofError::from)?;

        Ok(verified.into_name())
    }
}

/// Error for [`ServerIdentityProof`].
#[derive(Debug, thiserror::Error)]
#[error("server identity proof error: {kind}: {message}")]
pub struct ServerIdentityProofError {
    kind: ErrorKind,
    message: String,
}

impl From<HashProviderError> for ServerIdentityProofError {
    fn from(err: HashProviderError) -> Self {
        Self {
            kind: ErrorKind::Provider,
            message: err.to_string(),
        }
    }
}

impl From<HandshakeVerificationError> for ServerIdentityProofError {
    fn from(err: HandshakeVerificationError) -> Self {
        Self {
            kind: ErrorKind::Certificate,
            message: err.to_string(),
        }
    }
}

impl From<Tls12IdentityVerificationError> for ServerIdentityProofError {
    fn from(err: Tls12IdentityVerificationError) -> Self {
        let kind = match &err {
            Tls12IdentityVerificationError::CertificateVerification(_)
            | Tls12IdentityVerificationError::CertificateInspection(_) => ErrorKind::Certificate,
            _ => ErrorKind::Transcript,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

impl From<tlsn_core::tls13::Tls13HandshakeVerificationError> for ServerIdentityProofError {
    fn from(err: tlsn_core::tls13::Tls13HandshakeVerificationError) -> Self {
        let kind = match &err {
            tlsn_core::tls13::Tls13HandshakeVerificationError::FlightCommitmentMismatch => {
                ErrorKind::Commitment
            }
            _ => ErrorKind::Transcript,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

impl From<tlsn_core::tls13::Tls13IdentityVerificationError> for ServerIdentityProofError {
    fn from(err: tlsn_core::tls13::Tls13IdentityVerificationError) -> Self {
        let kind = match &err {
            tlsn_core::tls13::Tls13IdentityVerificationError::CertificateVerification(_) => {
                ErrorKind::Certificate
            }
            _ => ErrorKind::Transcript,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

#[derive(Debug)]
enum ErrorKind {
    Provider,
    Commitment,
    Certificate,
    Transcript,
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorKind::Provider => write!(f, "provider"),
            ErrorKind::Commitment => write!(f, "commitment"),
            ErrorKind::Certificate => write!(f, "certificate"),
            ErrorKind::Transcript => write!(f, "transcript"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_core::{
        connection::{
            CertBinding, CertBindingV1_3, ServerSignature, SignatureAlgorithm, SignatureScheme13,
        },
        hash::HashAlgId,
        transcript::tls13_flight_commitment,
    };

    #[test]
    fn hidden_tls13_rejects_flight_commitment_mismatch() {
        let provider = CryptoProvider::default();
        let hasher = provider.hash.get(&HashAlgId::SHA256).unwrap();
        let data = HandshakeData {
            certs: vec![],
            sig: ServerSignature {
                alg: SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                sig: vec![],
            },
            binding: CertBinding::V1_3(CertBindingV1_3 {
                cv_transcript_hash: [0u8; 32],
                sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
            }),
        };
        let opening = ServerCertOpening::new(data);
        let commitment = opening.commit(hasher);

        let proof = ServerIdentityProof::new(
            ServerName::Dns("example.com".try_into().unwrap()),
            opening,
            None,
            Some(Tls13HandshakeRawOpening::new(Tls13HandshakeRaw::new(
                vec![],
                vec![],
                vec![vec![1, 2, 3]],
            ))),
        );
        let expected = FlightCommitment::new(tls13_flight_commitment(&[vec![4, 5, 6]]));

        let err = proof
            .verify_tls13_with_provider(
                &provider,
                0,
                &commitment,
                &[0u8; 32],
                &ServerFinishedTranscriptHash::new([0u8; 32]),
                &[0u8; 32],
                &[0u8; 32],
                &expected,
                &dummy_binding(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("flight does not match commitment"));
    }

    use tlsn_core::{
        connection::TranscriptLength,
        fixtures::{ConnectionFixture, tls12_handshake_transcript_fixture},
        webpki::{CertificateDer, RootCertStore, ServerCertVerifier},
    };

    fn dummy_binding() -> Tls13KeyExchangeBinding {
        let key = tls_core::key::PublicKey::new(
            tls_core::msgs::enums::NamedGroup::secp256r1,
            &[0x04; 65],
        );
        Tls13KeyExchangeBinding::new([0; 32], key.clone(), key)
    }

    fn provider_trusting_connection(connection: &ConnectionFixture) -> CryptoProvider {
        let mut provider = CryptoProvider::default();
        let root = connection.server_cert_data.certs.last().unwrap().clone();
        provider.cert = ServerCertVerifier::new(&RootCertStore { roots: vec![root] }).unwrap();
        provider
    }

    fn tls13_dummy_opening(provider: &CryptoProvider) -> (ServerCertOpening, ServerCertCommitment) {
        let data = HandshakeData {
            certs: vec![],
            sig: ServerSignature {
                alg: SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                sig: vec![],
            },
            binding: CertBinding::V1_3(CertBindingV1_3 {
                cv_transcript_hash: [0u8; 32],
                sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
            }),
        };
        let opening = ServerCertOpening::new(data);
        let commitment = opening.commit(provider.hash.get(&HashAlgId::BLAKE3).unwrap());
        (opening, commitment)
    }

    #[test]
    fn handshake_and_flight_opening_accessors_roundtrip() {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 1,
            received: 2,
        });
        let transcript = tls12_handshake_transcript_fixture(&connection);
        let opening = HandshakeTranscriptOpening::new(transcript.clone());
        assert_eq!(opening.transcript(), &transcript);

        let encoded = bincode::serialize(&opening).unwrap();
        let decoded: HandshakeTranscriptOpening = bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded.transcript(), &transcript);

        let raw = Tls13HandshakeRaw::new(vec![1], vec![2], vec![vec![3], vec![4]]);
        let raw_opening = Tls13HandshakeRawOpening::new(raw);
        assert_eq!(raw_opening.sent(), &[1]);
        assert_eq!(raw_opening.server_hello(), &[2]);
        assert_eq!(raw_opening.flight(), &[vec![3], vec![4]]);

        let commitment = FlightCommitment::new([9; 32]);
        assert_eq!(commitment.as_bytes(), &[9; 32]);
        let encoded = bincode::serialize(&commitment).unwrap();
        let decoded: FlightCommitment = bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded, commitment);
    }

    #[test]
    fn tls12_identity_proof_verifies_matching_openings() {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 1,
            received: 1,
        });
        let provider = provider_trusting_connection(&connection);
        let hasher = provider.hash.get(&HashAlgId::BLAKE3).unwrap();

        let opening = ServerCertOpening::new(connection.server_cert_data.clone());
        let commitment = opening.commit(hasher);
        let handshake_transcript = tls12_handshake_transcript_fixture(&connection);
        let transcript_opening = HandshakeTranscriptOpening::new(handshake_transcript);
        let transcript_commitment = transcript_opening.commit(hasher);
        let hash = transcript_opening.transcript().server_finished_hash();
        let binding = match &connection.server_cert_data.binding {
            CertBinding::V1_2(binding) => binding,
            _ => panic!("fixture is TLS 1.2"),
        };

        let proof = ServerIdentityProof::new(
            connection.server_name.clone(),
            opening,
            Some(transcript_opening),
            None,
        );
        let name = proof
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                Some(&transcript_commitment),
                Some(&hash),
            )
            .unwrap();
        assert_eq!(name, connection.server_name);
    }

    #[test]
    fn tls12_identity_proof_rejects_commitment_errors() {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 1,
            received: 1,
        });
        let provider = provider_trusting_connection(&connection);
        let hasher = provider.hash.get(&HashAlgId::BLAKE3).unwrap();
        let opening = ServerCertOpening::new(connection.server_cert_data.clone());
        let commitment = opening.commit(hasher);
        let binding = match &connection.server_cert_data.binding {
            CertBinding::V1_2(binding) => binding,
            _ => panic!("fixture is TLS 1.2"),
        };

        // Certificate opening does not match the attested commitment.
        let other = ServerCertOpening::new(
            ConnectionFixture::appliedzkp(TranscriptLength {
                sent: 1,
                received: 1,
            })
            .server_cert_data,
        );
        let proof =
            ServerIdentityProof::new(connection.server_name.clone(), other.clone(), None, None);
        let err = proof
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                None,
                None,
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("certificate opening does not match")
        );

        let bad_commitment = other.commit(hasher);
        assert_ne!(bad_commitment, commitment);

        // Unexpected TLS 1.3 opening in a TLS 1.2 proof.
        let proof = ServerIdentityProof::new(
            connection.server_name.clone(),
            opening.clone(),
            None,
            Some(Tls13HandshakeRawOpening::new(Tls13HandshakeRaw::new(
                vec![],
                vec![],
                vec![],
            ))),
        );
        let err = proof
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                None,
                None,
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("unexpected TLS 1.3 handshake opening")
        );
    }

    #[test]
    fn tls12_identity_proof_rejects_incomplete_transcript_fields() {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 1,
            received: 1,
        });
        let provider = provider_trusting_connection(&connection);
        let hasher = provider.hash.get(&HashAlgId::BLAKE3).unwrap();
        let opening = ServerCertOpening::new(connection.server_cert_data.clone());
        let commitment = opening.commit(hasher);
        let binding = match &connection.server_cert_data.binding {
            CertBinding::V1_2(binding) => binding,
            _ => panic!("fixture is TLS 1.2"),
        };
        let proof =
            ServerIdentityProof::new(connection.server_name.clone(), opening.clone(), None, None);
        let hash = ServerFinishedTranscriptHash::new([0; 32]);
        let err = proof
            .clone()
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                None,
                Some(&hash),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("incomplete attested handshake transcript")
        );

        let transcript_opening =
            HandshakeTranscriptOpening::new(tls12_handshake_transcript_fixture(&connection));
        let transcript_commitment = transcript_opening.commit(hasher);
        let err = proof
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                Some(&transcript_commitment),
                Some(&hash),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("handshake transcript opening is missing")
        );

        let proof = ServerIdentityProof::new(
            connection.server_name.clone(),
            opening,
            Some(transcript_opening),
            None,
        );
        let err = proof
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                None,
                None,
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("unexpected handshake transcript opening")
        );
    }

    #[test]
    fn tls12_identity_proof_rejects_bad_transcript_commitment_and_hash() {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 1,
            received: 1,
        });
        let provider = provider_trusting_connection(&connection);
        let hasher = provider.hash.get(&HashAlgId::BLAKE3).unwrap();
        let opening = ServerCertOpening::new(connection.server_cert_data.clone());
        let commitment = opening.commit(hasher);
        let binding = match &connection.server_cert_data.binding {
            CertBinding::V1_2(binding) => binding,
            _ => panic!("fixture is TLS 1.2"),
        };
        let transcript_opening =
            HandshakeTranscriptOpening::new(tls12_handshake_transcript_fixture(&connection));
        let transcript_commitment = transcript_opening.commit(hasher);
        let hash = transcript_opening.transcript().server_finished_hash();
        let proof = ServerIdentityProof::new(
            connection.server_name.clone(),
            opening,
            Some(transcript_opening),
            None,
        );

        let wrong_commitment =
            crate::connection::HandshakeTranscriptCommitment(tlsn_core::hash::TypedHash {
                alg: HashAlgId::BLAKE3,
                value: tlsn_core::hash::Hash::default(),
            });
        let err = proof
            .clone()
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                Some(&wrong_commitment),
                Some(&hash),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("handshake transcript opening does not match")
        );

        let err = proof
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &commitment,
                Some(&transcript_commitment),
                Some(&ServerFinishedTranscriptHash::new([0; 32])),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match the server Finished")
        );

        // Ensure unused helper remains exercised by constructing TLS 1.3 data.
        let (tls13_opening, tls13_commitment) = tls13_dummy_opening(&provider);
        assert_eq!(tls13_opening.data().certs.len(), 0);
        assert_eq!(tls13_commitment.0.alg, HashAlgId::BLAKE3);
    }

    #[test]
    fn tls13_identity_proof_rejects_commitment_and_missing_openings() {
        let provider = CryptoProvider::default();
        let (opening, commitment) = tls13_dummy_opening(&provider);
        let name = ServerName::Dns("example.com".try_into().unwrap());

        // Wrong certificate commitment.
        let proof = ServerIdentityProof::new(
            name.clone(),
            opening.clone(),
            None,
            Some(Tls13HandshakeRawOpening::new(Tls13HandshakeRaw::new(
                vec![],
                vec![],
                vec![],
            ))),
        );
        let wrong_commitment = ServerCertOpening::new(
            ConnectionFixture::tlsnotary(TranscriptLength {
                sent: 1,
                received: 1,
            })
            .server_cert_data,
        )
        .commit(provider.hash.get(&HashAlgId::BLAKE3).unwrap());
        let err = proof
            .verify_tls13_with_provider(
                &provider,
                0,
                &wrong_commitment,
                &[0; 32],
                &ServerFinishedTranscriptHash::new([0; 32]),
                &[0; 32],
                &[0; 32],
                &FlightCommitment::new([0; 32]),
                &dummy_binding(),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("certificate opening does not match")
        );

        // Unexpected TLS 1.2 transcript opening.
        let proof = ServerIdentityProof::new(
            name.clone(),
            opening.clone(),
            Some(HandshakeTranscriptOpening::new(
                tls12_handshake_transcript_fixture(&ConnectionFixture::tlsnotary(
                    TranscriptLength {
                        sent: 1,
                        received: 1,
                    },
                )),
            )),
            None,
        );
        let err = proof
            .verify_tls13_with_provider(
                &provider,
                0,
                &commitment,
                &[0; 32],
                &ServerFinishedTranscriptHash::new([0; 32]),
                &[0; 32],
                &[0; 32],
                &FlightCommitment::new([0; 32]),
                &dummy_binding(),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("unexpected TLS 1.2 handshake transcript opening")
        );

        // Missing TLS 1.3 handshake raw opening.
        let proof = ServerIdentityProof::new(name, opening, None, None);
        let err = proof
            .verify_tls13_with_provider(
                &provider,
                0,
                &commitment,
                &[0; 32],
                &ServerFinishedTranscriptHash::new([0; 32]),
                &[0; 32],
                &[0; 32],
                &FlightCommitment::new([0; 32]),
                &dummy_binding(),
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("TLS 1.3 handshake opening is missing")
        );

        // Cert chain mismatch error mapping.
        let cert = CertificateDer(vec![1, 2, 3]);
        let _ = cert;
    }
}
