use tlsn_core::{
    connection::{CertBinding, HandshakeData, ServerName},
    tls13::{Tls13HandshakeRaw, Tls13KeyExchangeBinding},
    transcript::{
        ServerFinishedTranscriptHash, Tls12HandshakeTranscript, Transcript, TranscriptCommitment,
        TranscriptSecret, tls13_flight_commitment,
    },
};

use crate::{
    CryptoProvider, Secrets,
    connection::{
        FlightCommitment, HandshakeTranscriptOpening, ServerCertOpening, Tls13HandshakeRawOpening,
    },
    request::{Request, RequestConfig, Tls12Request, Tls13Request},
};

/// Builder for [`Request`].
pub struct RequestBuilder<'a> {
    config: &'a RequestConfig,
    server_name: Option<ServerName>,
    handshake_data: Option<HandshakeData>,
    handshake_transcript: Option<Tls12HandshakeTranscript>,
    tls13_handshake_sent: Option<Vec<u8>>,
    tls13_handshake_server_hello: Option<Vec<u8>>,
    tls13_handshake_flight: Option<Vec<Vec<u8>>>,
    tls13_client_handshake_traffic_secret: Option<[u8; 32]>,
    tls13_server_handshake_traffic_secret: Option<[u8; 32]>,
    server_hello_transcript_hash: Option<[u8; 32]>,
    server_finished_transcript_hash: Option<ServerFinishedTranscriptHash>,
    flight_commitment: Option<FlightCommitment>,
    tls13_key_exchange_binding: Option<Tls13KeyExchangeBinding>,
    transcript: Option<Transcript>,
    transcript_commitments: Vec<TranscriptCommitment>,
    transcript_commitment_secrets: Vec<TranscriptSecret>,
}

impl<'a> RequestBuilder<'a> {
    /// Creates a new request builder.
    pub fn new(config: &'a RequestConfig) -> Self {
        Self {
            config,
            server_name: None,
            handshake_data: None,
            handshake_transcript: None,
            tls13_handshake_sent: None,
            tls13_handshake_server_hello: None,
            tls13_handshake_flight: None,
            tls13_client_handshake_traffic_secret: None,
            tls13_server_handshake_traffic_secret: None,
            server_hello_transcript_hash: None,
            server_finished_transcript_hash: None,
            flight_commitment: None,
            tls13_key_exchange_binding: None,
            transcript: None,
            transcript_commitments: Vec::new(),
            transcript_commitment_secrets: Vec::new(),
        }
    }

    /// Sets the server name.
    pub fn server_name(&mut self, name: ServerName) -> &mut Self {
        self.server_name = Some(name);
        self
    }

    /// Sets the handshake data.
    pub fn handshake_data(&mut self, data: HandshakeData) -> &mut Self {
        self.handshake_data = Some(data);
        self
    }

    /// Sets the TLS 1.2 handshake transcript covered by the server Finished
    /// verify data.
    pub fn handshake_transcript(&mut self, transcript: Tls12HandshakeTranscript) -> &mut Self {
        self.handshake_transcript = Some(transcript);
        self
    }

    /// Sets the TLS 1.3 server Finished transcript hash (`h3`).
    pub fn server_finished_transcript_hash(
        &mut self,
        hash: ServerFinishedTranscriptHash,
    ) -> &mut Self {
        self.server_finished_transcript_hash = Some(hash);
        self
    }

    /// Sets the raw TLS 1.3 handshake records disclosed only to the
    /// presentation verifier.
    pub fn tls13_handshake_raw(
        &mut self,
        sent: Vec<u8>,
        server_hello: Vec<u8>,
        flight: Vec<Vec<u8>>,
    ) -> &mut Self {
        self.tls13_handshake_sent = Some(sent);
        self.tls13_handshake_server_hello = Some(server_hello);
        self.tls13_handshake_flight = Some(flight);
        self
    }

    /// Sets the TLS 1.3 handshake traffic secrets.
    pub fn tls13_handshake_traffic_secrets(
        &mut self,
        client_handshake_traffic_secret: [u8; 32],
        server_handshake_traffic_secret: [u8; 32],
    ) -> &mut Self {
        self.tls13_client_handshake_traffic_secret = Some(client_handshake_traffic_secret);
        self.tls13_server_handshake_traffic_secret = Some(server_handshake_traffic_secret);
        self
    }

    /// Sets `h2 = H(ClientHello..ServerHello)`.
    pub fn server_hello_transcript_hash(&mut self, hash: [u8; 32]) -> &mut Self {
        self.server_hello_transcript_hash = Some(hash);
        self
    }

    /// Sets the expected commitment to the raw encrypted TLS 1.3 server
    /// handshake flight.
    ///
    /// If provided, it must match the commitment derived from the flight.
    pub fn flight_commitment(&mut self, commitment: FlightCommitment) -> &mut Self {
        self.flight_commitment = Some(commitment);
        self
    }

    /// Sets the expected key-exchange binding for the disclosed plaintext
    /// hellos.
    pub fn tls13_key_exchange_binding(&mut self, binding: Tls13KeyExchangeBinding) -> &mut Self {
        self.tls13_key_exchange_binding = Some(binding);
        self
    }

    /// Sets the transcript.
    pub fn transcript(&mut self, transcript: Transcript) -> &mut Self {
        self.transcript = Some(transcript);
        self
    }

    /// Sets the transcript commitments.
    pub fn transcript_commitments(
        &mut self,
        secrets: Vec<TranscriptSecret>,
        commitments: Vec<TranscriptCommitment>,
    ) -> &mut Self {
        self.transcript_commitment_secrets = secrets;
        self.transcript_commitments = commitments;
        self
    }

    /// Builds the attestation request and returns the corresponding secrets.
    pub fn build(
        self,
        provider: &CryptoProvider,
    ) -> Result<(Request, Secrets), RequestBuilderError> {
        let Self {
            config,
            server_name,
            handshake_data: server_cert_data,
            handshake_transcript,
            tls13_handshake_sent,
            tls13_handshake_server_hello,
            tls13_handshake_flight,
            tls13_client_handshake_traffic_secret,
            tls13_server_handshake_traffic_secret,
            server_hello_transcript_hash,
            server_finished_transcript_hash,
            flight_commitment,
            tls13_key_exchange_binding,
            transcript,
            transcript_commitments,
            transcript_commitment_secrets,
        } = self;

        let signature_alg = *config.signature_alg();
        let hash_alg = *config.hash_alg();

        let hasher = provider.hash.get(&hash_alg).map_err(|_| {
            RequestBuilderError::new(format!("unsupported hash algorithm: {hash_alg}"))
        })?;

        let server_name =
            server_name.ok_or_else(|| RequestBuilderError::new("server name is missing"))?;

        let server_cert_data = server_cert_data
            .ok_or_else(|| RequestBuilderError::new("server identity data is missing"))?;
        let is_tls12 = matches!(server_cert_data.binding, CertBinding::V1_2(_));
        let server_cert_opening = ServerCertOpening::new(server_cert_data);

        let transcript =
            transcript.ok_or_else(|| RequestBuilderError::new("transcript is missing"))?;

        let server_cert_commitment = server_cert_opening.commit(hasher);
        let extensions = config.extensions().to_vec();

        let (request, handshake_transcript_opening, tls13_handshake_raw_opening) = if is_tls12 {
            if handshake_transcript.is_none() {
                return Err(RequestBuilderError::new(
                    "TLS 1.2 handshake transcript is missing",
                ));
            }
            if tls13_handshake_sent.is_some()
                || tls13_handshake_server_hello.is_some()
                || tls13_handshake_flight.is_some()
                || tls13_client_handshake_traffic_secret.is_some()
                || tls13_server_handshake_traffic_secret.is_some()
                || server_hello_transcript_hash.is_some()
                || server_finished_transcript_hash.is_some()
                || flight_commitment.is_some()
                || tls13_key_exchange_binding.is_some()
            {
                return Err(RequestBuilderError::new(
                    "TLS 1.3 handshake evidence provided for a TLS 1.2 connection",
                ));
            }
            let transcript = handshake_transcript.expect("checked above");
            let opening = HandshakeTranscriptOpening::new(transcript);
            let commitment = opening.commit(hasher);
            let hash = opening.transcript().server_finished_hash();
            let request = Request::Tls12(Tls12Request {
                signature_alg,
                hash_alg,
                server_cert_commitment,
                handshake_transcript_commitment: commitment,
                server_finished_transcript_hash: hash,
                extensions,
            });
            (request, Some(opening), None)
        } else {
            if handshake_transcript.is_some() {
                return Err(RequestBuilderError::new(
                    "TLS 1.2 handshake transcript provided for a non-TLS 1.2 connection",
                ));
            }

            let sf_hash = server_finished_transcript_hash.ok_or_else(|| {
                RequestBuilderError::new("TLS 1.3 server Finished transcript hash is missing")
            })?;
            let sent = tls13_handshake_sent.ok_or_else(|| {
                RequestBuilderError::new("TLS 1.3 handshake sent records are missing")
            })?;
            let server_hello = tls13_handshake_server_hello
                .ok_or_else(|| RequestBuilderError::new("TLS 1.3 ServerHello record is missing"))?;
            let flight = tls13_handshake_flight
                .ok_or_else(|| RequestBuilderError::new("TLS 1.3 handshake flight is missing"))?;
            let client_hs = tls13_client_handshake_traffic_secret.ok_or_else(|| {
                RequestBuilderError::new("TLS 1.3 client handshake traffic secret is missing")
            })?;
            let server_hs = tls13_server_handshake_traffic_secret.ok_or_else(|| {
                RequestBuilderError::new("TLS 1.3 server handshake traffic secret is missing")
            })?;
            let sh_hash = server_hello_transcript_hash.ok_or_else(|| {
                RequestBuilderError::new("TLS 1.3 server hello transcript hash is missing")
            })?;
            let key_exchange_binding = tls13_key_exchange_binding.ok_or_else(|| {
                RequestBuilderError::new("TLS 1.3 key exchange binding is missing")
            })?;

            let commitment = FlightCommitment::new(tls13_flight_commitment(&flight));
            if let Some(expected) = flight_commitment
                && expected != commitment
            {
                return Err(RequestBuilderError::new(
                    "TLS 1.3 flight commitment does not match the handshake flight",
                ));
            }
            let raw_opening =
                Tls13HandshakeRawOpening::new(Tls13HandshakeRaw::new(sent, server_hello, flight));
            let request = Request::Tls13(Tls13Request {
                signature_alg,
                hash_alg,
                server_cert_commitment,
                server_hello_transcript_hash: sh_hash,
                server_finished_transcript_hash: sf_hash,
                client_handshake_traffic_secret: client_hs,
                server_handshake_traffic_secret: server_hs,
                flight_commitment: commitment,
                key_exchange_binding,
                extensions,
            });
            (request, None, Some(raw_opening))
        };

        let secrets = Secrets {
            server_name,
            server_cert_opening,
            handshake_transcript_opening,
            tls13_handshake_raw_opening,
            transcript,
            transcript_commitments,
            transcript_commitment_secrets,
        };

        Ok((request, secrets))
    }
}

/// Error for [`RequestBuilder`].
#[derive(Debug, thiserror::Error)]
#[error("request builder error: {message}")]
pub struct RequestBuilderError {
    message: String,
}

impl RequestBuilderError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_core::{
        connection::{
            CertBinding, CertBindingV1_3, HandshakeData, ServerName, ServerSignature,
            SignatureAlgorithm, SignatureScheme13,
        },
        fixtures::{ConnectionFixture, tls12_handshake_transcript_fixture},
        transcript::Transcript,
        webpki::CertificateDer,
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    fn provider() -> CryptoProvider {
        CryptoProvider::default()
    }

    fn tls12_connection() -> ConnectionFixture {
        ConnectionFixture::tlsnotary(Transcript::new(GET_WITH_HEADER, OK_JSON).length())
    }

    fn tls13_handshake_data() -> HandshakeData {
        HandshakeData {
            certs: vec![CertificateDer(vec![1, 2, 3])],
            sig: ServerSignature {
                alg: SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                sig: vec![4, 5, 6],
            },
            binding: CertBinding::V1_3(CertBindingV1_3 {
                cv_transcript_hash: [7; 32],
                sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
            }),
        }
    }

    fn test_binding() -> Tls13KeyExchangeBinding {
        let key = tls_core::key::PublicKey::new(
            tls_core::msgs::enums::NamedGroup::secp256r1,
            &[0x04; 65],
        );
        Tls13KeyExchangeBinding::new([0xab; 32], key.clone(), key)
    }

    fn tls13_builder<'a>(config: &'a RequestConfig, flight: Vec<Vec<u8>>) -> RequestBuilder<'a> {
        let mut builder = Request::builder(config);
        builder
            .server_name(ServerName::Dns("example.com".try_into().unwrap()))
            .handshake_data(tls13_handshake_data())
            .tls13_handshake_raw(vec![1], vec![2], flight)
            .tls13_handshake_traffic_secrets([3; 32], [4; 32])
            .server_hello_transcript_hash([5; 32])
            .server_finished_transcript_hash(ServerFinishedTranscriptHash::new([0x0b; 32]))
            .tls13_key_exchange_binding(test_binding())
            .transcript(Transcript::new(GET_WITH_HEADER, OK_JSON));
        builder
    }

    #[test]
    fn builds_tls12_request_and_secrets() {
        let config = RequestConfig::default();
        let provider = provider();
        let connection = tls12_connection();
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let handshake_transcript = tls12_handshake_transcript_fixture(&connection);

        let mut builder = Request::builder(&config);
        builder
            .server_name(connection.server_name.clone())
            .handshake_data(connection.server_cert_data.clone())
            .handshake_transcript(handshake_transcript.clone())
            .transcript(transcript.clone());

        let (request, secrets) = builder.build(&provider).unwrap();
        let Request::Tls12(tls12) = &request else {
            panic!("expected TLS 1.2 request");
        };
        assert_eq!(
            tls12.server_finished_transcript_hash,
            handshake_transcript.server_finished_hash()
        );
        assert_eq!(secrets.server_name(), &connection.server_name);
        assert_eq!(secrets.transcript().sent(), transcript.sent());
        assert_eq!(secrets.transcript().received(), transcript.received());
        let proof = secrets.identity_proof();
        assert!(matches!(
            proof,
            crate::connection::ServerIdentityProof { .. }
        ));
        assert!(secrets.handshake_transcript_opening.is_some());
        assert!(secrets.tls13_handshake_raw_opening.is_none());
    }

    #[test]
    fn tls12_request_requires_all_fields_and_rejects_tls13_evidence() {
        let config = RequestConfig::default();
        let provider = provider();
        let connection = tls12_connection();

        let mut builder = Request::builder(&config);
        builder
            .transcript(Transcript::new(b"a", b"b"))
            .handshake_data(connection.server_cert_data.clone())
            .handshake_transcript(tls12_handshake_transcript_fixture(&connection));
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("server name is missing"));

        let mut builder = Request::builder(&config);
        builder
            .server_name(connection.server_name.clone())
            .handshake_transcript(tls12_handshake_transcript_fixture(&connection))
            .transcript(Transcript::new(b"a", b"b"));
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("server identity data is missing"));

        let mut builder = Request::builder(&config);
        builder
            .server_name(connection.server_name.clone())
            .handshake_data(connection.server_cert_data.clone())
            .handshake_transcript(tls12_handshake_transcript_fixture(&connection));
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("transcript is missing"));

        let mut builder = Request::builder(&config);
        builder
            .server_name(connection.server_name.clone())
            .handshake_data(connection.server_cert_data.clone())
            .transcript(Transcript::new(b"a", b"b"));
        let err = builder.build(&provider).unwrap_err();
        assert!(
            err.to_string()
                .contains("TLS 1.2 handshake transcript is missing")
        );

        let mut builder = Request::builder(&config);
        builder
            .server_name(connection.server_name.clone())
            .handshake_data(connection.server_cert_data.clone())
            .handshake_transcript(tls12_handshake_transcript_fixture(&connection))
            .server_finished_transcript_hash(ServerFinishedTranscriptHash::new([1; 32]))
            .transcript(Transcript::new(b"a", b"b"));
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("TLS 1.3 handshake evidence"));
    }

    #[test]
    fn builds_tls13_request_and_secrets_with_matching_flight_commitment() {
        let config = RequestConfig::default();
        let provider = provider();
        let flight = vec![vec![9, 8, 7], vec![6, 5]];
        let expected_commitment = FlightCommitment::new(tls13_flight_commitment(&flight));

        let mut builder = tls13_builder(&config, flight.clone());
        builder.flight_commitment(expected_commitment.clone());
        let (request, secrets) = builder.build(&provider).unwrap();
        let Request::Tls13(request) = &request else {
            panic!("expected TLS 1.3 request");
        };
        assert_eq!(request.server_hello_transcript_hash, [5; 32]);
        assert_eq!(request.client_handshake_traffic_secret, [3; 32]);
        assert_eq!(request.server_handshake_traffic_secret, [4; 32]);
        assert_eq!(request.flight_commitment, expected_commitment);
        assert_eq!(request.key_exchange_binding, test_binding());
        assert_eq!(
            request.server_finished_transcript_hash,
            ServerFinishedTranscriptHash::new([0x0b; 32])
        );
        assert!(secrets.handshake_transcript_opening.is_none());
        let raw = secrets.tls13_handshake_raw_opening.as_ref().unwrap();
        assert_eq!(raw.sent(), &[1]);
        assert_eq!(raw.server_hello(), &[2]);
        assert_eq!(raw.flight(), &flight);

        // A mismatched expected flight commitment is rejected.
        let mut builder = tls13_builder(&config, flight);
        builder.flight_commitment(FlightCommitment::new([0; 32]));
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("flight commitment does not match"));
    }

    #[test]
    fn tls13_request_rejects_tls12_transcript_and_missing_fields() {
        let config = RequestConfig::default();
        let provider = provider();

        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.handshake_transcript =
            Some(tls12_handshake_transcript_fixture(&tls12_connection()));
        let err = builder.build(&provider).unwrap_err();
        assert!(
            err.to_string()
                .contains("TLS 1.2 handshake transcript provided")
        );

        // Missing TLS 1.3 server Finished transcript hash.
        let mut builder = Request::builder(&config);
        builder
            .server_name(ServerName::Dns("example.com".try_into().unwrap()))
            .handshake_data(tls13_handshake_data())
            .transcript(Transcript::new(b"a", b"b"));
        let err = builder.build(&provider).unwrap_err();
        assert!(
            err.to_string()
                .contains("TLS 1.3 server Finished transcript hash is missing")
        );

        // Missing sent records.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.tls13_handshake_sent = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("sent records are missing"));

        // Missing ServerHello record.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.tls13_handshake_server_hello = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("ServerHello record is missing"));

        // Missing flight.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.tls13_handshake_flight = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("handshake flight is missing"));

        // Missing client handshake traffic secret.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.tls13_client_handshake_traffic_secret = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(
            err.to_string()
                .contains("client handshake traffic secret is missing")
        );

        // Missing server handshake traffic secret.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.tls13_server_handshake_traffic_secret = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(
            err.to_string()
                .contains("server handshake traffic secret is missing")
        );

        // Missing h2.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.server_hello_transcript_hash = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(
            err.to_string()
                .contains("server hello transcript hash is missing")
        );

        // Missing key exchange binding.
        let mut builder = tls13_builder(&config, vec![vec![1]]);
        builder.tls13_key_exchange_binding = None;
        let err = builder.build(&provider).unwrap_err();
        assert!(err.to_string().contains("key exchange binding is missing"));
    }
}
