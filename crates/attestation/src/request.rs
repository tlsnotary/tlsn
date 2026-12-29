//! Attestation requests.
//!
//! After the TLS connection, a Prover can request an attestation from the
//! Notary which contains various information about the connection. During this
//! process the Prover has the opportunity to configure certain aspects of the
//! attestation, such as which signature algorithm the Notary should use to sign
//! the attestation. Or which hash algorithm the Notary should use to merkelize
//! the fields.
//!
//! A [`Request`] can be created using a [`RequestBuilder`]. The builder will
//! take both configuration via a [`RequestConfig`] as well as the Prover's
//! secret data. The [`Secrets`](crate::Secrets) are of course not shared with
//! the Notary but are used to create commitments which are included in the
//! attestation.

mod builder;
mod config;

use serde::{Deserialize, Serialize};

use tlsn_core::{
    hash::HashAlgId, tls13::Tls13KeyExchangeBinding, transcript::ServerFinishedTranscriptHash,
};

use crate::{
    Attestation, Body, CryptoProvider, Extension,
    connection::{FlightCommitment, HandshakeTranscriptCommitment, ServerCertCommitment},
    serialize::CanonicalSerialize,
    signing::SignatureAlgId,
};

pub use builder::{RequestBuilder, RequestBuilderError};
pub use config::{RequestConfig, RequestConfigBuilder, RequestConfigBuilderError};

/// Attestation request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// TLS 1.2 attestation request.
    Tls12(Tls12Request),
    /// TLS 1.3 attestation request.
    Tls13(Tls13Request),
}

/// TLS 1.2 attestation request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tls12Request {
    pub(crate) signature_alg: SignatureAlgId,
    pub(crate) hash_alg: HashAlgId,
    pub(crate) server_cert_commitment: ServerCertCommitment,
    pub(crate) handshake_transcript_commitment: HandshakeTranscriptCommitment,
    pub(crate) server_finished_transcript_hash: ServerFinishedTranscriptHash,
    pub(crate) extensions: Vec<Extension>,
}

/// TLS 1.3 attestation request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tls13Request {
    pub(crate) signature_alg: SignatureAlgId,
    pub(crate) hash_alg: HashAlgId,
    pub(crate) server_cert_commitment: ServerCertCommitment,
    /// `h2 = H(ClientHello..ServerHello)`.
    pub(crate) server_hello_transcript_hash: [u8; 32],
    /// `h3 = H(ClientHello..server Finished)`.
    pub(crate) server_finished_transcript_hash: ServerFinishedTranscriptHash,
    /// Client handshake traffic secret.
    pub(crate) client_handshake_traffic_secret: [u8; 32],
    /// Server handshake traffic secret.
    pub(crate) server_handshake_traffic_secret: [u8; 32],
    /// Commitment to the raw encrypted server handshake flight.
    pub(crate) flight_commitment: FlightCommitment,
    /// Expected key-exchange binding for the disclosed plaintext hellos.
    pub(crate) key_exchange_binding: Tls13KeyExchangeBinding,
    pub(crate) extensions: Vec<Extension>,
}

impl Request {
    /// Returns a new request builder.
    pub fn builder(config: &RequestConfig) -> RequestBuilder<'_> {
        RequestBuilder::new(config)
    }

    /// Validates the content of the attestation against this request.
    pub fn validate(
        &self,
        attestation: &Attestation,
        provider: &CryptoProvider,
    ) -> Result<(), AttestationValidationError> {
        let (signature_alg, hash_alg, server_cert_commitment, extensions) = match self {
            Self::Tls12(request) => (
                request.signature_alg,
                request.hash_alg,
                &request.server_cert_commitment,
                &request.extensions,
            ),
            Self::Tls13(request) => (
                request.signature_alg,
                request.hash_alg,
                &request.server_cert_commitment,
                &request.extensions,
            ),
        };

        if attestation.signature.alg != signature_alg {
            return Err(AttestationValidationError::inconsistent(format!(
                "signature algorithm: expected {:?}, got {:?}",
                signature_alg, attestation.signature.alg
            )));
        }

        if attestation.header.root.alg != hash_alg {
            return Err(AttestationValidationError::inconsistent(format!(
                "hash algorithm: expected {:?}, got {:?}",
                hash_alg, attestation.header.root.alg
            )));
        }

        if attestation.body.cert_commitment() != server_cert_commitment {
            return Err(AttestationValidationError::inconsistent(
                "server certificate commitment does not match",
            ));
        }

        match (self, &attestation.body) {
            (Self::Tls12(request), Body::Tls12(body)) => {
                if body
                    .handshake_transcript_commitment
                    .as_ref()
                    .map(|field| &field.data)
                    != Some(&request.handshake_transcript_commitment)
                {
                    return Err(AttestationValidationError::inconsistent(
                        "handshake transcript commitment does not match",
                    ));
                }

                if body
                    .server_finished_transcript_hash
                    .as_ref()
                    .map(|field| &field.data)
                    != Some(&request.server_finished_transcript_hash)
                {
                    return Err(AttestationValidationError::inconsistent(
                        "server Finished transcript hash does not match",
                    ));
                }
            }
            (Self::Tls13(request), Body::Tls13(body)) => {
                if body.server_hello_transcript_hash.data.0 != request.server_hello_transcript_hash
                {
                    return Err(AttestationValidationError::inconsistent(
                        "TLS 1.3 server hello transcript hash does not match",
                    ));
                }
                if body.server_finished_transcript_hash.data
                    != request.server_finished_transcript_hash
                {
                    return Err(AttestationValidationError::inconsistent(
                        "server Finished transcript hash does not match",
                    ));
                }
                if body.client_handshake_traffic_secret.data.0
                    != request.client_handshake_traffic_secret
                {
                    return Err(AttestationValidationError::inconsistent(
                        "TLS 1.3 client handshake traffic secret does not match",
                    ));
                }
                if body.server_handshake_traffic_secret.data.0
                    != request.server_handshake_traffic_secret
                {
                    return Err(AttestationValidationError::inconsistent(
                        "TLS 1.3 server handshake traffic secret does not match",
                    ));
                }
                if body.flight_commitment.data != request.flight_commitment {
                    return Err(AttestationValidationError::inconsistent(
                        "TLS 1.3 flight commitment does not match",
                    ));
                }
                if body.key_exchange_binding.data != request.key_exchange_binding {
                    return Err(AttestationValidationError::inconsistent(
                        "TLS 1.3 key exchange binding does not match",
                    ));
                }
            }
            _ => {
                return Err(AttestationValidationError::inconsistent(
                    "attestation TLS version does not match request",
                ));
            }
        }

        // TODO: improve the O(M*N) complexity of this check.
        for extension in extensions {
            if !attestation.body.extensions().any(|e| e == extension) {
                return Err(AttestationValidationError::inconsistent(
                    "extension is missing from the attestation",
                ));
            }
        }

        let verifier = provider
            .signature
            .get(&attestation.signature.alg)
            .map_err(|_| {
                AttestationValidationError::provider(format!(
                    "provider not configured for signature algorithm id {:?}",
                    attestation.signature.alg,
                ))
            })?;

        verifier
            .verify(
                attestation.body.verifying_key(),
                &CanonicalSerialize::serialize(&attestation.header),
                &attestation.signature.data,
            )
            .map_err(|_| {
                AttestationValidationError::inconsistent("failed to verify the signature")
            })?;

        Ok(())
    }
}

/// Error for [`Request::validate`].
#[derive(Debug, thiserror::Error)]
#[error("attestation validation error: {kind}: {message}")]
pub struct AttestationValidationError {
    kind: ErrorKind,
    message: String,
}

impl AttestationValidationError {
    fn inconsistent(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Inconsistent,
            message: msg.into(),
        }
    }

    fn provider(msg: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Provider,
            message: msg.into(),
        }
    }
}

#[derive(Debug)]
enum ErrorKind {
    Inconsistent,
    Provider,
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorKind::Inconsistent => write!(f, "inconsistent"),
            ErrorKind::Provider => write!(f, "provider"),
        }
    }
}

#[cfg(test)]
mod test {
    use tlsn_core::{
        connection::TranscriptLength, fixtures::ConnectionFixture, hash::HashAlgId,
        transcript::Transcript,
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    use crate::{
        Body, CryptoProvider,
        connection::ServerCertOpening,
        fixtures::{RequestFixture, attestation_fixture, custom_provider_fixture, request_fixture},
        request::{AttestationValidationError, ErrorKind, Request, Tls13Request},
        signing::SignatureAlgId,
    };

    #[test]
    fn test_success() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());

        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);

        let provider = CryptoProvider::default();

        assert!(request.validate(&attestation, &provider).is_ok())
    }

    #[test]
    fn test_wrong_signature_alg() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { mut request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());

        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);

        let Request::Tls12(tls12) = &mut request else {
            panic!("expected TLS 1.2 request");
        };
        tls12.signature_alg = SignatureAlgId::SECP256R1;

        let provider = CryptoProvider::default();

        let res = request.validate(&attestation, &provider);
        assert!(res.is_err());
    }

    #[test]
    fn test_wrong_hash_alg() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { mut request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());

        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);

        let Request::Tls12(tls12) = &mut request else {
            panic!("expected TLS 1.2 request");
        };
        tls12.hash_alg = HashAlgId::SHA256;

        let provider = CryptoProvider::default();

        let res = request.validate(&attestation, &provider);
        assert!(res.is_err())
    }

    #[test]
    fn test_wrong_server_commitment() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { mut request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());

        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);

        let ConnectionFixture {
            server_cert_data, ..
        } = ConnectionFixture::appliedzkp(TranscriptLength {
            sent: 100,
            received: 100,
        });
        let opening = ServerCertOpening::new(server_cert_data);

        let provider = CryptoProvider::default();
        let Request::Tls12(tls12) = &mut request else {
            panic!("expected TLS 1.2 request");
        };
        tls12.server_cert_commitment =
            opening.commit(provider.hash.get(&HashAlgId::BLAKE3).unwrap());

        let res = request.validate(&attestation, &provider);
        assert!(res.is_err())
    }

    #[test]
    fn test_wrong_sig() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());

        let mut attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);

        // Corrupt the signature.
        attestation.signature.data[1] = attestation.signature.data[1].wrapping_add(1);

        let provider = CryptoProvider::default();

        assert!(request.validate(&attestation, &provider).is_err())
    }

    #[test]
    fn test_wrong_provider() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());

        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);

        let provider = custom_provider_fixture();

        assert!(matches!(
            request.validate(&attestation, &provider),
            Err(AttestationValidationError {
                kind: ErrorKind::Provider,
                ..
            })
        ))
    }

    #[test]
    fn test_mismatched_tls12_transcript_fields_are_rejected() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let RequestFixture { mut request, .. } =
            request_fixture(transcript.clone(), connection.clone(), Vec::new());
        let attestation = attestation_fixture(
            request.clone(),
            connection.clone(),
            SignatureAlgId::SECP256K1,
            &[],
        );
        let provider = CryptoProvider::default();

        let Request::Tls12(tls12) = &mut request else {
            panic!("expected TLS 1.2 request");
        };
        tls12.handshake_transcript_commitment =
            crate::connection::HandshakeTranscriptCommitment(tlsn_core::hash::TypedHash {
                alg: HashAlgId::BLAKE3,
                value: tlsn_core::hash::Hash::default(),
            });
        let err = request.validate(&attestation, &provider).unwrap_err();
        assert!(err.to_string().contains("handshake transcript commitment"));

        let RequestFixture { mut request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);
        let Request::Tls12(tls12) = &mut request else {
            panic!("expected TLS 1.2 request");
        };
        tls12.server_finished_transcript_hash =
            tlsn_core::transcript::ServerFinishedTranscriptHash::new([0; 32]);
        let err = request.validate(&attestation, &provider).unwrap_err();
        assert!(
            err.to_string().contains("server Finished transcript hash"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_tls_version_mismatch_is_rejected() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let attestation =
            attestation_fixture(request.clone(), connection, SignatureAlgId::SECP256K1, &[]);
        let provider = CryptoProvider::default();

        let Request::Tls12(tls12) = request else {
            panic!("expected TLS 1.2 request");
        };
        let mismatched = Request::Tls13(Tls13Request {
            signature_alg: tls12.signature_alg,
            hash_alg: tls12.hash_alg,
            server_cert_commitment: tls12.server_cert_commitment,
            server_hello_transcript_hash: [0; 32],
            server_finished_transcript_hash: tls12.server_finished_transcript_hash,
            client_handshake_traffic_secret: [0; 32],
            server_handshake_traffic_secret: [0; 32],
            flight_commitment: crate::connection::FlightCommitment::new([0; 32]),
            key_exchange_binding: {
                let key = tls_core::key::PublicKey::new(
                    tls_core::msgs::enums::NamedGroup::secp256r1,
                    &[0x04; 65],
                );
                tlsn_core::tls13::Tls13KeyExchangeBinding::new([0; 32], key.clone(), key)
            },
            extensions: vec![],
        });
        let err = mismatched.validate(&attestation, &provider).unwrap_err();
        assert!(err.to_string().contains("TLS version does not match"));
    }

    #[test]
    fn test_missing_requested_extension_is_rejected() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let extension = crate::Extension {
            id: b"ext".to_vec(),
            value: b"value".to_vec(),
        };
        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), vec![extension]);
        let attestation_config = crate::AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256K1])
            .extension_validator(|_| Ok(()))
            .build()
            .unwrap();
        let mut provider = CryptoProvider::default();
        provider.signer.set_secp256k1(&[42; 32]).unwrap();
        let hash = match &request {
            Request::Tls12(request) => request.server_finished_transcript_hash,
            Request::Tls13(request) => request.server_finished_transcript_hash,
        };
        let mut builder = crate::Attestation::builder(&attestation_config)
            .accept_request(request.clone())
            .unwrap();
        builder
            .connection_info(connection.connection_info)
            .cert_binding(connection.server_cert_data.binding)
            .unwrap()
            .server_finished_transcript_hash(hash);
        let mut attestation = builder.build(&provider).unwrap();
        let Body::Tls12(body) = &mut attestation.body else {
            panic!("expected TLS 1.2 body");
        };
        body.extensions.clear();
        let err = request.validate(&attestation, &provider).unwrap_err();
        assert!(err.to_string().contains("extension is missing"));
    }
}
