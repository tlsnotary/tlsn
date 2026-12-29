use std::error::Error;

use rand::{RngExt, rng};

use tlsn_core::{
    connection::{CertBinding, CertBindingV1_2, ConnectionInfo, TlsVersion},
    hash::HashAlgId,
    tls13::Tls13KeyExchangeBinding,
    transcript::{ServerFinishedTranscriptHash, TranscriptCommitment},
};

use crate::{
    Attestation, AttestationConfig, Body, CryptoProvider, Extension, FieldId, Header, Tls12Body,
    Tls13Body, VERSION,
    connection::{
        FlightCommitment, HandshakeTrafficSecret, HandshakeTranscriptCommitment,
        ServerCertCommitment, ServerHelloTranscriptHash,
    },
    request::Request,
    serialize::CanonicalSerialize,
    signing::SignatureAlgId,
};

/// Attestation builder state for accepting a request.
#[derive(Debug)]
pub struct Accept {}

#[derive(Debug)]
pub struct Sign {
    common: SignCommon,
    kind: SignKind,
}

#[derive(Debug)]
struct SignCommon {
    signature_alg: SignatureAlgId,
    hash_alg: HashAlgId,
    connection_info: Option<ConnectionInfo>,
    cert_commitment: ServerCertCommitment,
    extensions: Vec<Extension>,
    transcript_commitments: Vec<TranscriptCommitment>,
}

#[derive(Debug)]
enum SignKind {
    Tls12 {
        cert_binding: Option<CertBindingV1_2>,
        handshake_transcript_commitment: HandshakeTranscriptCommitment,
        expected_server_finished_transcript_hash: ServerFinishedTranscriptHash,
        server_finished_transcript_hash: Option<ServerFinishedTranscriptHash>,
    },
    Tls13 {
        expected: Box<Tls13Expected>,
        server_finished_transcript_hash: Option<ServerFinishedTranscriptHash>,
        server_hello_transcript_hash: Option<[u8; 32]>,
        client_handshake_traffic_secret: Option<[u8; 32]>,
        server_handshake_traffic_secret: Option<[u8; 32]>,
        flight_commitment: Option<FlightCommitment>,
        key_exchange_binding: Option<Tls13KeyExchangeBinding>,
    },
}

#[derive(Debug)]
struct Tls13Expected {
    server_hello_transcript_hash: [u8; 32],
    server_finished_transcript_hash: ServerFinishedTranscriptHash,
    client_handshake_traffic_secret: [u8; 32],
    server_handshake_traffic_secret: [u8; 32],
    flight_commitment: FlightCommitment,
    key_exchange_binding: Tls13KeyExchangeBinding,
}

/// An attestation builder.
#[derive(Debug)]
pub struct AttestationBuilder<'a, T = Accept> {
    config: &'a AttestationConfig,
    state: T,
}

impl<'a> AttestationBuilder<'a, Accept> {
    /// Creates a new attestation builder.
    pub fn new(config: &'a AttestationConfig) -> Self {
        Self {
            config,
            state: Accept {},
        }
    }

    /// Accepts the attestation request.
    pub fn accept_request(
        self,
        request: Request,
    ) -> Result<AttestationBuilder<'a, Sign>, AttestationBuilderError> {
        let config = self.config;

        let (common, kind) = match request {
            Request::Tls12(request) => (
                SignCommon {
                    signature_alg: request.signature_alg,
                    hash_alg: request.hash_alg,
                    connection_info: None,
                    cert_commitment: request.server_cert_commitment,
                    extensions: request.extensions,
                    transcript_commitments: Vec::new(),
                },
                SignKind::Tls12 {
                    cert_binding: None,
                    handshake_transcript_commitment: request.handshake_transcript_commitment,
                    expected_server_finished_transcript_hash: request
                        .server_finished_transcript_hash,
                    server_finished_transcript_hash: None,
                },
            ),
            Request::Tls13(request) => (
                SignCommon {
                    signature_alg: request.signature_alg,
                    hash_alg: request.hash_alg,
                    connection_info: None,
                    cert_commitment: request.server_cert_commitment,
                    extensions: request.extensions,
                    transcript_commitments: Vec::new(),
                },
                SignKind::Tls13 {
                    expected: Box::new(Tls13Expected {
                        server_hello_transcript_hash: request.server_hello_transcript_hash,
                        server_finished_transcript_hash: request.server_finished_transcript_hash,
                        client_handshake_traffic_secret: request.client_handshake_traffic_secret,
                        server_handshake_traffic_secret: request.server_handshake_traffic_secret,
                        flight_commitment: request.flight_commitment,
                        key_exchange_binding: request.key_exchange_binding,
                    }),
                    server_finished_transcript_hash: None,
                    server_hello_transcript_hash: None,
                    client_handshake_traffic_secret: None,
                    server_handshake_traffic_secret: None,
                    flight_commitment: None,
                    key_exchange_binding: None,
                },
            ),
        };

        if !config
            .supported_signature_algs()
            .contains(&common.signature_alg)
        {
            return Err(AttestationBuilderError::new(
                ErrorKind::Request,
                format!("unsupported signature algorithm: {}", common.signature_alg),
            ));
        }

        if !config.supported_hash_algs().contains(&common.hash_alg) {
            return Err(AttestationBuilderError::new(
                ErrorKind::Request,
                format!("unsupported hash algorithm: {}", common.hash_alg),
            ));
        }

        if let Some(validator) = config.extension_validator() {
            validator(&common.extensions)
                .map_err(|err| AttestationBuilderError::new(ErrorKind::Extension, err))?;
        }

        Ok(AttestationBuilder {
            config: self.config,
            state: Sign { common, kind },
        })
    }
}

impl AttestationBuilder<'_, Sign> {
    /// Sets the connection information.
    pub fn connection_info(&mut self, connection_info: ConnectionInfo) -> &mut Self {
        self.state.common.connection_info = Some(connection_info);
        self
    }

    /// Sets the certificate binding observed by the Notary for a TLS 1.2
    /// connection.
    ///
    /// Returns an error if this is a TLS 1.3 attestation or the binding is not
    /// a TLS 1.2 binding.
    pub fn cert_binding(
        &mut self,
        binding: CertBinding,
    ) -> Result<&mut Self, AttestationBuilderError> {
        let SignKind::Tls12 { cert_binding, .. } = &mut self.state.kind else {
            return Err(AttestationBuilderError::new(
                ErrorKind::Field,
                "TLS 1.3 attestations do not accept a Notary-observed certificate binding",
            ));
        };
        let CertBinding::V1_2(binding) = binding else {
            return Err(AttestationBuilderError::new(
                ErrorKind::Field,
                "TLS 1.3 certificate binding is not valid for a TLS 1.2 attestation",
            ));
        };
        *cert_binding = Some(binding);
        Ok(self)
    }

    /// Sets the authenticated server Finished transcript hash.
    pub fn server_finished_transcript_hash(
        &mut self,
        hash: ServerFinishedTranscriptHash,
    ) -> &mut Self {
        match &mut self.state.kind {
            SignKind::Tls12 {
                server_finished_transcript_hash,
                ..
            }
            | SignKind::Tls13 {
                server_finished_transcript_hash,
                ..
            } => *server_finished_transcript_hash = Some(hash),
        }
        self
    }

    /// Sets the authenticated `h2 = H(ClientHello..ServerHello)`.
    ///
    /// Returns an error if this is not a TLS 1.3 attestation.
    pub fn server_hello_transcript_hash(
        &mut self,
        hash: [u8; 32],
    ) -> Result<&mut Self, AttestationBuilderError> {
        let SignKind::Tls13 {
            server_hello_transcript_hash,
            ..
        } = &mut self.state.kind
        else {
            return Err(AttestationBuilderError::new(
                ErrorKind::Field,
                "h2 is not valid for a TLS 1.2 attestation",
            ));
        };
        *server_hello_transcript_hash = Some(hash);
        Ok(self)
    }

    /// Sets the authenticated TLS 1.3 handshake traffic secrets.
    ///
    /// Returns an error if this is not a TLS 1.3 attestation.
    pub fn tls13_handshake_traffic_secrets(
        &mut self,
        client_handshake_traffic_secret: [u8; 32],
        server_handshake_traffic_secret: [u8; 32],
    ) -> Result<&mut Self, AttestationBuilderError> {
        let SignKind::Tls13 {
            client_handshake_traffic_secret: client,
            server_handshake_traffic_secret: server,
            ..
        } = &mut self.state.kind
        else {
            return Err(AttestationBuilderError::new(
                ErrorKind::Field,
                "TLS 1.3 handshake traffic secrets are not valid for a TLS 1.2 attestation",
            ));
        };
        *client = Some(client_handshake_traffic_secret);
        *server = Some(server_handshake_traffic_secret);
        Ok(self)
    }

    /// Sets the commitment to the raw encrypted TLS 1.3 server handshake
    /// flight.
    ///
    /// Returns an error if this is not a TLS 1.3 attestation.
    pub fn flight_commitment(
        &mut self,
        commitment: FlightCommitment,
    ) -> Result<&mut Self, AttestationBuilderError> {
        let SignKind::Tls13 {
            flight_commitment, ..
        } = &mut self.state.kind
        else {
            return Err(AttestationBuilderError::new(
                ErrorKind::Field,
                "TLS 1.3 flight commitment is not valid for a TLS 1.2 attestation",
            ));
        };
        *flight_commitment = Some(commitment);
        Ok(self)
    }

    /// Sets the expected TLS 1.3 key-exchange binding for the disclosed
    /// plaintext hellos.
    ///
    /// Returns an error if this is not a TLS 1.3 attestation.
    pub fn key_exchange_binding(
        &mut self,
        binding: Tls13KeyExchangeBinding,
    ) -> Result<&mut Self, AttestationBuilderError> {
        let SignKind::Tls13 {
            key_exchange_binding,
            ..
        } = &mut self.state.kind
        else {
            return Err(AttestationBuilderError::new(
                ErrorKind::Field,
                "TLS 1.3 key exchange binding is not valid for a TLS 1.2 attestation",
            ));
        };
        *key_exchange_binding = Some(binding);
        Ok(self)
    }

    /// Adds an extension to the attestation.
    pub fn extension(&mut self, extension: Extension) -> &mut Self {
        self.state.common.extensions.push(extension);
        self
    }

    /// Sets the transcript commitments.
    pub fn transcript_commitments(
        &mut self,
        transcript_commitments: Vec<TranscriptCommitment>,
    ) -> &mut Self {
        self.state.common.transcript_commitments = transcript_commitments;
        self
    }

    /// Builds the attestation.
    pub fn build(self, provider: &CryptoProvider) -> Result<Attestation, AttestationBuilderError> {
        let Sign { common, kind } = self.state;
        let SignCommon {
            signature_alg,
            hash_alg,
            connection_info,
            cert_commitment,
            extensions,
            transcript_commitments,
        } = common;

        let hasher = provider.hash.get(&hash_alg).map_err(|_| {
            AttestationBuilderError::new(
                ErrorKind::Config,
                format!("accepted hash algorithm {hash_alg} but it's missing in the provider"),
            )
        })?;
        let signer = provider.signer.get(&signature_alg).map_err(|_| {
            AttestationBuilderError::new(
                ErrorKind::Config,
                format!(
                    "accepted signature algorithm {signature_alg} but it's missing in the provider"
                ),
            )
        })?;

        let connection_info = connection_info.ok_or_else(|| {
            AttestationBuilderError::new(ErrorKind::Field, "connection info was not set")
        })?;

        let mut field_id = FieldId::default();
        let verifying_key = field_id.next(signer.verifying_key());
        let connection_info = field_id.next(connection_info);
        let cert_commitment = field_id.next(cert_commitment);

        let body = match kind {
            SignKind::Tls12 {
                cert_binding,
                handshake_transcript_commitment,
                expected_server_finished_transcript_hash,
                server_finished_transcript_hash,
            } => {
                if connection_info.data.version != TlsVersion::V1_2 {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.2 request cannot be used for a non-TLS 1.2 connection",
                    ));
                }
                let cert_binding = cert_binding.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "certificate binding was not set",
                    )
                })?;
                let actual_hash = server_finished_transcript_hash.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.2 attestation requires a server Finished transcript hash",
                    )
                })?;
                if expected_server_finished_transcript_hash != actual_hash {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "server Finished transcript hash does not match the request",
                    ));
                }
                Body::Tls12(Tls12Body {
                    verifying_key,
                    connection_info,
                    cert_binding: field_id.next(cert_binding),
                    cert_commitment,
                    handshake_transcript_commitment: Some(
                        field_id.next(handshake_transcript_commitment),
                    ),
                    server_finished_transcript_hash: Some(field_id.next(actual_hash)),
                    extensions: extensions
                        .into_iter()
                        .map(|extension| field_id.next(extension))
                        .collect(),
                    transcript_commitments: transcript_commitments
                        .into_iter()
                        .map(|commitment| field_id.next(commitment))
                        .collect(),
                })
            }
            SignKind::Tls13 {
                expected,
                server_finished_transcript_hash,
                server_hello_transcript_hash,
                client_handshake_traffic_secret,
                server_handshake_traffic_secret,
                flight_commitment,
                key_exchange_binding,
            } => {
                if connection_info.data.version != TlsVersion::V1_3 {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 request cannot be used for a non-TLS 1.3 connection",
                    ));
                }
                let expected = *expected;
                let actual_hash = server_finished_transcript_hash.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 attestation requires a server Finished transcript hash",
                    )
                })?;
                if expected.server_finished_transcript_hash != actual_hash {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "server Finished transcript hash does not match the request",
                    ));
                }

                let actual_sh_hash = server_hello_transcript_hash.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 attestation requires h2",
                    )
                })?;
                if expected.server_hello_transcript_hash != actual_sh_hash {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "server hello transcript hash does not match the request",
                    ));
                }

                let actual_c_hs = client_handshake_traffic_secret.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 attestation requires the client handshake traffic secret",
                    )
                })?;
                if expected.client_handshake_traffic_secret != actual_c_hs {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "client handshake traffic secret does not match the request",
                    ));
                }

                let actual_s_hs = server_handshake_traffic_secret.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 attestation requires the server handshake traffic secret",
                    )
                })?;
                if expected.server_handshake_traffic_secret != actual_s_hs {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "server handshake traffic secret does not match the request",
                    ));
                }

                let actual_commitment = flight_commitment.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 attestation requires a flight commitment",
                    )
                })?;
                if expected.flight_commitment != actual_commitment {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 flight commitment does not match the request",
                    ));
                }

                let actual_binding = key_exchange_binding.ok_or_else(|| {
                    AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 attestation requires a key exchange binding",
                    )
                })?;
                if expected.key_exchange_binding != actual_binding {
                    return Err(AttestationBuilderError::new(
                        ErrorKind::Field,
                        "TLS 1.3 key exchange binding does not match the request",
                    ));
                }

                Body::Tls13(Tls13Body {
                    verifying_key,
                    connection_info,
                    cert_commitment,
                    server_hello_transcript_hash: field_id
                        .next(ServerHelloTranscriptHash(actual_sh_hash)),
                    server_finished_transcript_hash: field_id.next(actual_hash),
                    client_handshake_traffic_secret: field_id
                        .next(HandshakeTrafficSecret(actual_c_hs)),
                    server_handshake_traffic_secret: field_id
                        .next(HandshakeTrafficSecret(actual_s_hs)),
                    flight_commitment: field_id.next(actual_commitment),
                    key_exchange_binding: field_id.next(actual_binding),
                    extensions: extensions
                        .into_iter()
                        .map(|extension| field_id.next(extension))
                        .collect(),
                    transcript_commitments: transcript_commitments
                        .into_iter()
                        .map(|commitment| field_id.next(commitment))
                        .collect(),
                })
            }
        };

        let header = Header {
            id: rng().random(),
            version: VERSION,
            root: body.root(hasher),
        };

        let signature = signer
            .sign(&CanonicalSerialize::serialize(&header))
            .map_err(|err| AttestationBuilderError::new(ErrorKind::Signature, err))?;

        Ok(Attestation {
            signature,
            header,
            body,
        })
    }
}

/// Error for [`AttestationBuilder`].
#[derive(Debug, thiserror::Error)]
pub struct AttestationBuilderError {
    kind: ErrorKind,
    source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

#[derive(Debug)]
enum ErrorKind {
    Request,
    Config,
    Field,
    Signature,
    Extension,
}

impl AttestationBuilderError {
    fn new<E>(kind: ErrorKind, error: E) -> Self
    where
        E: Into<Box<dyn Error + Send + Sync + 'static>>,
    {
        Self {
            kind,
            source: Some(error.into()),
        }
    }

    /// Returns whether the error originates from a bad request.
    pub fn is_request(&self) -> bool {
        matches!(self.kind, ErrorKind::Request)
    }
}

impl std::fmt::Display for AttestationBuilderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            ErrorKind::Request => f.write_str("request error")?,
            ErrorKind::Config => f.write_str("config error")?,
            ErrorKind::Field => f.write_str("field error")?,
            ErrorKind::Signature => f.write_str("signature error")?,
            ErrorKind::Extension => f.write_str("extension error")?,
        }

        if let Some(source) = &self.source {
            write!(f, " caused by: {source}")?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod test {
    use rstest::{fixture, rstest};
    use tlsn_core::{fixtures::ConnectionFixture, transcript::Transcript};
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    use crate::fixtures::{RequestFixture, request_fixture};

    use super::*;

    #[fixture]
    #[once]
    fn attestation_config() -> AttestationConfig {
        AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256K1])
            .build()
            .unwrap()
    }

    #[fixture]
    #[once]
    fn crypto_provider() -> CryptoProvider {
        let mut provider = CryptoProvider::default();
        provider.signer.set_secp256k1(&[42u8; 32]).unwrap();
        provider
    }

    #[rstest]
    fn test_attestation_builder_accept_unsupported_signer() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } = request_fixture(transcript, connection, Vec::new());

        let attestation_config = AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256R1])
            .build()
            .unwrap();

        let err = Attestation::builder(&attestation_config)
            .accept_request(request)
            .err()
            .unwrap();
        assert!(err.is_request());
    }

    #[rstest]
    fn test_attestation_builder_accept_unsupported_hasher() {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } = request_fixture(transcript, connection, Vec::new());

        let attestation_config = AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256K1])
            .supported_hash_algs([HashAlgId::KECCAK256])
            .build()
            .unwrap();

        let err = Attestation::builder(&attestation_config)
            .accept_request(request)
            .err()
            .unwrap();
        assert!(err.is_request());
    }

    #[rstest]
    fn test_attestation_builder_sign_missing_signer(attestation_config: &AttestationConfig) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } = request_fixture(transcript, connection, Vec::new());
        let hash = match &request {
            Request::Tls12(request) => request.server_finished_transcript_hash,
            Request::Tls13(request) => request.server_finished_transcript_hash,
        };

        let mut attestation_builder = Attestation::builder(attestation_config)
            .accept_request(request)
            .unwrap();
        attestation_builder.server_finished_transcript_hash(hash);

        let mut provider = CryptoProvider::default();
        provider.signer.set_secp256r1(&[42u8; 32]).unwrap();

        let err = attestation_builder.build(&provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Config));
    }

    #[rstest]
    fn test_attestation_builder_sign_missing_cert_binding(
        attestation_config: &AttestationConfig,
        crypto_provider: &CryptoProvider,
    ) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let hash = match &request {
            Request::Tls12(request) => request.server_finished_transcript_hash,
            Request::Tls13(request) => request.server_finished_transcript_hash,
        };

        let mut attestation_builder = Attestation::builder(attestation_config)
            .accept_request(request)
            .unwrap();

        let ConnectionFixture {
            connection_info, ..
        } = connection;

        attestation_builder
            .connection_info(connection_info)
            .server_finished_transcript_hash(hash);

        let err = attestation_builder.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));
    }

    #[rstest]
    fn test_attestation_builder_sign_missing_connection_info(
        attestation_config: &AttestationConfig,
        crypto_provider: &CryptoProvider,
    ) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let hash = match &request {
            Request::Tls12(request) => request.server_finished_transcript_hash,
            Request::Tls13(request) => request.server_finished_transcript_hash,
        };

        let mut attestation_builder = Attestation::builder(attestation_config)
            .accept_request(request)
            .unwrap();

        let ConnectionFixture {
            server_cert_data, ..
        } = connection;

        attestation_builder
            .cert_binding(server_cert_data.binding)
            .unwrap()
            .server_finished_transcript_hash(hash);

        let err = attestation_builder.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));
    }

    #[rstest]
    fn test_attestation_builder_reject_extensions_by_default(
        attestation_config: &AttestationConfig,
    ) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } = request_fixture(
            transcript,
            connection.clone(),
            vec![Extension {
                id: b"foo".to_vec(),
                value: b"bar".to_vec(),
            }],
        );

        let err = Attestation::builder(attestation_config)
            .accept_request(request)
            .unwrap_err();

        assert!(matches!(err.kind, ErrorKind::Extension));
    }

    #[rstest]
    fn test_attestation_builder_accept_extension(crypto_provider: &CryptoProvider) {
        let attestation_config = AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256K1])
            .extension_validator(|_| Ok(()))
            .build()
            .unwrap();

        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());

        let RequestFixture { request, .. } = request_fixture(
            transcript,
            connection.clone(),
            vec![Extension {
                id: b"foo".to_vec(),
                value: b"bar".to_vec(),
            }],
        );
        let hash = match &request {
            Request::Tls12(request) => request.server_finished_transcript_hash,
            Request::Tls13(request) => request.server_finished_transcript_hash,
        };

        let mut attestation_builder = Attestation::builder(&attestation_config)
            .accept_request(request)
            .unwrap();

        let ConnectionFixture {
            server_cert_data,
            connection_info,
            ..
        } = connection;

        attestation_builder
            .connection_info(connection_info)
            .cert_binding(server_cert_data.binding)
            .unwrap()
            .server_finished_transcript_hash(hash);

        let attestation = attestation_builder.build(crypto_provider).unwrap();

        assert_eq!(attestation.body.extensions().count(), 1);
    }
    fn tls13_request(provider: &CryptoProvider) -> Request {
        use crate::request::RequestConfig;
        use tlsn_core::{
            connection::{
                CertBinding, CertBindingV1_3, HandshakeData, ServerName, ServerSignature,
                SignatureAlgorithm, SignatureScheme13,
            },
            transcript::{ServerFinishedTranscriptHash, Transcript},
            webpki::CertificateDer,
        };
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let config = RequestConfig::default();
        let mut builder = Request::builder(&config);
        builder
            .server_name(ServerName::Dns("example.com".try_into().unwrap()))
            .handshake_data(HandshakeData {
                certs: vec![CertificateDer(vec![1, 2, 3])],
                sig: ServerSignature {
                    alg: SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                    sig: vec![4, 5, 6],
                },
                binding: CertBinding::V1_3(CertBindingV1_3 {
                    cv_transcript_hash: [7; 32],
                    sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
                }),
            })
            .tls13_handshake_raw(vec![1], vec![2], vec![vec![3]])
            .tls13_handshake_traffic_secrets([4; 32], [5; 32])
            .server_hello_transcript_hash([6; 32])
            .server_finished_transcript_hash(ServerFinishedTranscriptHash::new([8; 32]))
            .tls13_key_exchange_binding({
                let key = tls_core::key::PublicKey::new(
                    tls_core::msgs::enums::NamedGroup::secp256r1,
                    &[0x04; 65],
                );
                tlsn_core::tls13::Tls13KeyExchangeBinding::new([0xab; 32], key.clone(), key)
            })
            .transcript(transcript);
        builder.build(provider).unwrap().0
    }

    fn tls13_attestation_builder<'a>(
        attestation_config: &'a AttestationConfig,
        request: Request,
    ) -> AttestationBuilder<'a, Sign> {
        Attestation::builder(attestation_config)
            .accept_request(request)
            .unwrap()
    }

    #[rstest]
    fn test_tls13_builder_builds_and_rejects_mismatches(
        attestation_config: &AttestationConfig,
        crypto_provider: &CryptoProvider,
    ) {
        use tlsn_core::connection::ConnectionInfo;

        let request = tls13_request(crypto_provider);
        let Request::Tls13(tls13) = &request else {
            panic!("expected TLS 1.3 request");
        };
        let sh_hash = tls13.server_hello_transcript_hash;
        let sf_hash = tls13.server_finished_transcript_hash;
        let c_hs = tls13.client_handshake_traffic_secret;
        let s_hs = tls13.server_handshake_traffic_secret;
        let flight_commitment = tls13.flight_commitment.clone();
        let key_exchange_binding = tls13.key_exchange_binding.clone();
        let connection_info = ConnectionInfo {
            time: 1,
            version: tlsn_core::connection::TlsVersion::V1_3,
            transcript_length: tlsn_core::connection::TranscriptLength {
                sent: 1,
                received: 1,
            },
        };

        let make_builder = |request: Request| {
            let mut builder = tls13_attestation_builder(attestation_config, request);
            builder.connection_info(connection_info.clone());
            builder
        };

        let mut builder = make_builder(request.clone());
        builder
            .server_hello_transcript_hash(sh_hash)
            .unwrap()
            .server_finished_transcript_hash(sf_hash)
            .tls13_handshake_traffic_secrets(c_hs, s_hs)
            .unwrap()
            .flight_commitment(flight_commitment.clone())
            .unwrap()
            .key_exchange_binding(key_exchange_binding.clone())
            .unwrap();
        let attestation = builder.build(crypto_provider).unwrap();
        assert!(matches!(attestation.body, Body::Tls13(_)));

        macro_rules! build_err {
            ($sh:expr, $sf:expr, $c:expr, $s:expr, $fc:expr) => {{
                let mut b = make_builder(request.clone());
                b.server_hello_transcript_hash($sh)
                    .unwrap()
                    .server_finished_transcript_hash($sf)
                    .tls13_handshake_traffic_secrets($c, $s)
                    .unwrap()
                    .flight_commitment($fc)
                    .unwrap()
                    .key_exchange_binding(key_exchange_binding.clone())
                    .unwrap();
                b.build(crypto_provider).unwrap_err()
            }};
        }

        let err = build_err!(
            sh_hash,
            ServerFinishedTranscriptHash::new([0; 32]),
            c_hs,
            s_hs,
            flight_commitment.clone()
        );
        assert!(matches!(err.kind, ErrorKind::Field));

        let err = build_err!([0; 32], sf_hash, c_hs, s_hs, flight_commitment.clone());
        assert!(matches!(err.kind, ErrorKind::Field));

        let err = build_err!(sh_hash, sf_hash, [0; 32], s_hs, flight_commitment.clone());
        assert!(matches!(err.kind, ErrorKind::Field));

        let err = build_err!(sh_hash, sf_hash, c_hs, [0; 32], flight_commitment.clone());
        assert!(matches!(err.kind, ErrorKind::Field));

        let err = build_err!(sh_hash, sf_hash, c_hs, s_hs, FlightCommitment::new([0; 32]));
        assert!(matches!(err.kind, ErrorKind::Field));

        let other_binding = Tls13KeyExchangeBinding::new(
            [0xcd; 32],
            tls_core::key::PublicKey::new(
                tls_core::msgs::enums::NamedGroup::secp256r1,
                &[0x04; 65],
            ),
            tls_core::key::PublicKey::new(
                tls_core::msgs::enums::NamedGroup::secp256r1,
                &[0x04; 65],
            ),
        );
        let mut b = make_builder(request.clone());
        b.server_hello_transcript_hash(sh_hash)
            .unwrap()
            .server_finished_transcript_hash(sf_hash)
            .tls13_handshake_traffic_secrets(c_hs, s_hs)
            .unwrap()
            .flight_commitment(flight_commitment.clone())
            .unwrap()
            .key_exchange_binding(other_binding)
            .unwrap();
        let err = b.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));
        assert!(
            err.to_string()
                .contains("key exchange binding does not match")
        );

        // Missing required fields are rejected.
        let b = make_builder(request.clone());
        let err = b.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));

        let mut b = make_builder(request.clone());
        b.server_finished_transcript_hash(sf_hash);
        let err = b.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));

        let mut b = make_builder(request.clone());
        b.server_finished_transcript_hash(sf_hash)
            .server_hello_transcript_hash(sh_hash)
            .unwrap();
        let err = b.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));

        let mut b = make_builder(request.clone());
        b.server_finished_transcript_hash(sf_hash)
            .server_hello_transcript_hash(sh_hash)
            .unwrap()
            .tls13_handshake_traffic_secrets(c_hs, s_hs)
            .unwrap();
        let err = b.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));

        let mut b = make_builder(request.clone());
        b.server_finished_transcript_hash(sf_hash)
            .server_hello_transcript_hash(sh_hash)
            .unwrap()
            .tls13_handshake_traffic_secrets(c_hs, s_hs)
            .unwrap();
        let err = b.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));

        // Wrong connection TLS version.
        let mut builder = tls13_attestation_builder(attestation_config, request);
        builder.connection_info(ConnectionInfo {
            time: 1,
            version: tlsn_core::connection::TlsVersion::V1_2,
            transcript_length: tlsn_core::connection::TranscriptLength {
                sent: 1,
                received: 1,
            },
        });
        builder
            .server_hello_transcript_hash(sh_hash)
            .unwrap()
            .server_finished_transcript_hash(sf_hash)
            .tls13_handshake_traffic_secrets(c_hs, s_hs)
            .unwrap()
            .flight_commitment(flight_commitment)
            .unwrap()
            .key_exchange_binding(key_exchange_binding)
            .unwrap();
        let err = builder.build(crypto_provider).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Field));
    }

    #[rstest]
    fn test_tls13_builder_rejects_tls12_cert_binding(attestation_config: &AttestationConfig) {
        let request = tls13_request(&crypto_provider());
        let mut builder = tls13_attestation_builder(attestation_config, request);
        assert!(
            builder
                .cert_binding(tlsn_core::connection::CertBinding::V1_2(
                    tlsn_core::connection::CertBindingV1_2 {
                        client_random: [0; 32],
                        server_random: [0; 32],
                        server_ephemeral_key: tlsn_core::connection::ServerEphemKey {
                            typ: tlsn_core::connection::KeyType::SECP256R1,
                            key: vec![0; 65],
                        },
                    }
                ))
                .is_err()
        );
    }

    #[rstest]
    fn test_tls12_builder_rejects_tls13_only_setters(attestation_config: &AttestationConfig) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let RequestFixture { request } = request_fixture(transcript, connection, Vec::new());
        let mut builder = Attestation::builder(attestation_config)
            .accept_request(request)
            .unwrap();
        assert!(builder.server_hello_transcript_hash([0; 32]).is_err());
        assert!(
            builder
                .tls13_handshake_traffic_secrets([0; 32], [0; 32])
                .is_err()
        );
        assert!(
            builder
                .flight_commitment(FlightCommitment::new([0; 32]))
                .is_err()
        );
        assert!(
            builder
                .key_exchange_binding({
                    let key = tls_core::key::PublicKey::new(
                        tls_core::msgs::enums::NamedGroup::secp256r1,
                        &[0x04; 65],
                    );
                    Tls13KeyExchangeBinding::new([0; 32], key.clone(), key)
                })
                .is_err()
        );
    }
}
