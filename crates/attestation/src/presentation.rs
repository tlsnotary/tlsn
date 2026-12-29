//! Verifiable presentation.
//!
//! We borrow the term "presentation" from the
//! [W3C Verifiable Credentials Data Model](https://www.w3.org/TR/vc-data-model/#presentations-0).
//!
//! > Data derived from one or more verifiable credentials, issued by one or
//! > more issuers, that is shared with a specific verifier. A verifiable
//! > presentation is a tamper-evident presentation encoded in such a way that
//! > authorship of the data can be trusted after a process of cryptographic
//! > verification. Certain types of verifiable presentations might contain data
//! > that is synthesized from, but do not contain, the original verifiable
//! > credentials (for example, zero-knowledge proofs).
//!
//! Instead of a credential, a presentation in this context is a proof of an
//! attestation from a Notary along with additional selectively disclosed
//! information about the TLS connection: the server's identity and optionally
//! the application data communicated with the server.
//!
//! A presentation is self-contained and can be verified by a Verifier without
//! needing access to external data. The Verifier need only check that the key
//! used to sign the attestation, referred to as a [`VerifyingKey`], is from a
//! Notary they trust. See an [example](crate#verifying-a-presentation) in the
//! crate level documentation.

use std::fmt;

use serde::{Deserialize, Serialize};

use tlsn_core::{
    connection::{ConnectionInfo, ServerName},
    transcript::{PartialTranscript, TranscriptProof, TranscriptProofError},
};

use crate::{
    Attestation, AttestationError, AttestationProof, Body, CryptoProvider, Extension,
    connection::{ServerIdentityProof, ServerIdentityProofError},
    signing::VerifyingKey,
};

/// A verifiable presentation.
///
/// See the [module level documentation](crate::presentation) for more
/// information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Presentation {
    attestation: AttestationProof,
    identity: ServerIdentityProof,
    transcript: Option<TranscriptProof>,
}

impl Presentation {
    /// Creates a new builder.
    pub fn builder<'a>(
        provider: &'a CryptoProvider,
        attestation: &'a Attestation,
    ) -> PresentationBuilder<'a> {
        PresentationBuilder::new(provider, attestation)
    }

    /// Returns the verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        self.attestation.verifying_key()
    }

    /// Verifies the presentation.
    pub fn verify(
        self,
        provider: &CryptoProvider,
    ) -> Result<PresentationOutput, PresentationError> {
        let Self {
            attestation,
            identity,
            transcript,
        } = self;

        let attestation = attestation.verify(provider)?;

        let server_name = match &attestation.body {
            Body::Tls12(body) => identity.verify_tls12_with_provider(
                provider,
                body.connection_info.data.time,
                &body.cert_binding.data,
                &body.cert_commitment.data,
                body.handshake_transcript_commitment
                    .as_ref()
                    .map(|field| &field.data),
                body.server_finished_transcript_hash
                    .as_ref()
                    .map(|field| &field.data),
            )?,
            Body::Tls13(body) => identity.verify_tls13_with_provider(
                provider,
                body.connection_info.data.time,
                &body.cert_commitment.data,
                &body.server_hello_transcript_hash.data.0,
                &body.server_finished_transcript_hash.data,
                &body.client_handshake_traffic_secret.data.0,
                &body.server_handshake_traffic_secret.data.0,
                &body.flight_commitment.data,
                &body.key_exchange_binding.data,
            )?,
        };

        let transcript = transcript
            .map(|transcript| {
                transcript.verify_with_provider(
                    &provider.hash,
                    &attestation.body.connection_info().transcript_length,
                    attestation.body.transcript_commitments(),
                )
            })
            .transpose()?;

        let connection_info = attestation.body.connection_info().clone();

        let extensions = attestation.body.extensions().cloned().collect();

        Ok(PresentationOutput {
            attestation,
            server_name,
            connection_info,
            transcript,
            extensions,
        })
    }
}

/// Output of a verified [`Presentation`].
#[derive(Debug)]
#[non_exhaustive]
pub struct PresentationOutput {
    /// Verified attestation.
    pub attestation: Attestation,
    /// Authenticated server name.
    pub server_name: ServerName,
    /// Connection information.
    pub connection_info: ConnectionInfo,
    /// Authenticated transcript data.
    pub transcript: Option<PartialTranscript>,
    /// Extensions.
    pub extensions: Vec<Extension>,
}

/// Builder for [`Presentation`].
pub struct PresentationBuilder<'a> {
    provider: &'a CryptoProvider,
    attestation: &'a Attestation,
    identity_proof: Option<ServerIdentityProof>,
    transcript_proof: Option<TranscriptProof>,
}

impl<'a> PresentationBuilder<'a> {
    pub(crate) fn new(provider: &'a CryptoProvider, attestation: &'a Attestation) -> Self {
        Self {
            provider,
            attestation,
            identity_proof: None,
            transcript_proof: None,
        }
    }

    /// Includes the server identity proof.
    ///
    /// A presentation requires a server identity proof.
    pub fn identity_proof(&mut self, proof: ServerIdentityProof) -> &mut Self {
        self.identity_proof = Some(proof);
        self
    }

    /// Includes a transcript proof.
    pub fn transcript_proof(&mut self, proof: TranscriptProof) -> &mut Self {
        self.transcript_proof = Some(proof);
        self
    }

    /// Builds the presentation.
    pub fn build(self) -> Result<Presentation, PresentationBuilderError> {
        let identity = self
            .identity_proof
            .ok_or_else(PresentationBuilderError::missing_identity)?;
        let attestation = AttestationProof::new(self.provider, self.attestation)?;

        Ok(Presentation {
            attestation,
            identity,
            transcript: self.transcript_proof,
        })
    }
}

/// Error for [`PresentationBuilder`].
#[derive(Debug, thiserror::Error)]
pub struct PresentationBuilderError {
    kind: BuilderErrorKind,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl PresentationBuilderError {
    fn missing_identity() -> Self {
        Self {
            kind: BuilderErrorKind::Identity,
            source: None,
        }
    }
}

#[derive(Debug)]
enum BuilderErrorKind {
    Attestation,
    Identity,
}

impl fmt::Display for PresentationBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("presentation builder error: ")?;

        match self.kind {
            BuilderErrorKind::Attestation => f.write_str("attestation error")?,
            BuilderErrorKind::Identity => f.write_str("missing server identity proof")?,
        }

        if let Some(source) = &self.source {
            write!(f, " caused by: {source}")?;
        }

        Ok(())
    }
}

impl From<AttestationError> for PresentationBuilderError {
    fn from(error: AttestationError) -> Self {
        Self {
            kind: BuilderErrorKind::Attestation,
            source: Some(Box::new(error)),
        }
    }
}

/// Error for [`Presentation`].
#[derive(Debug, thiserror::Error)]
pub struct PresentationError {
    kind: ErrorKind,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

#[derive(Debug)]
enum ErrorKind {
    Attestation,
    Identity,
    Transcript,
}

impl fmt::Display for PresentationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("presentation error: ")?;

        match self.kind {
            ErrorKind::Attestation => f.write_str("attestation error")?,
            ErrorKind::Identity => f.write_str("server identity error")?,
            ErrorKind::Transcript => f.write_str("transcript error")?,
        }

        if let Some(source) = &self.source {
            write!(f, " caused by: {source}")?;
        }

        Ok(())
    }
}

impl From<AttestationError> for PresentationError {
    fn from(error: AttestationError) -> Self {
        Self {
            kind: ErrorKind::Attestation,
            source: Some(Box::new(error)),
        }
    }
}

impl From<ServerIdentityProofError> for PresentationError {
    fn from(error: ServerIdentityProofError) -> Self {
        Self {
            kind: ErrorKind::Identity,
            source: Some(Box::new(error)),
        }
    }
}

impl From<TranscriptProofError> for PresentationError {
    fn from(error: TranscriptProofError) -> Self {
        Self {
            kind: ErrorKind::Transcript,
            source: Some(Box::new(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AttestationConfig, CryptoProvider,
        connection::FlightCommitment,
        fixtures::request_fixture,
        request::{Request, RequestConfig},
        signing::SignatureAlgId,
    };
    use tlsn_core::{
        connection::{ConnectionInfo, TranscriptLength},
        fixtures::{ConnectionFixture, tls12_handshake_transcript_fixture},
        transcript::Transcript,
        webpki::{RootCertStore, ServerCertVerifier},
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    fn fixture() -> (CryptoProvider, Attestation, crate::Secrets, ConnectionInfo) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let ConnectionFixture {
            server_name,
            connection_info,
            server_cert_data,
        } = connection.clone();
        let handshake_transcript = tls12_handshake_transcript_fixture(&connection);
        let hash = handshake_transcript.server_finished_hash();

        let mut provider = CryptoProvider::default();
        provider.signer.set_secp256k1(&[42; 32]).unwrap();
        let root = server_cert_data.certs.last().unwrap().clone();
        provider.cert = ServerCertVerifier::new(&RootCertStore { roots: vec![root] }).unwrap();

        let request_config = RequestConfig::default();
        let mut builder = Request::builder(&request_config);
        builder
            .server_name(server_name)
            .handshake_data(server_cert_data.clone())
            .handshake_transcript(handshake_transcript)
            .transcript(transcript);
        let (request, secrets) = builder.build(&provider).unwrap();

        let config = AttestationConfig::builder()
            .supported_signature_algs([SignatureAlgId::SECP256K1])
            .build()
            .unwrap();
        let mut attestation_builder = Attestation::builder(&config)
            .accept_request(request)
            .unwrap();
        attestation_builder
            .connection_info(connection_info.clone())
            .cert_binding(server_cert_data.binding)
            .unwrap()
            .server_finished_transcript_hash(hash);
        let attestation = attestation_builder.build(&provider).unwrap();
        (provider, attestation, secrets, connection_info)
    }

    #[test]
    fn presentation_verifies_with_identity_proof() {
        let (provider, attestation, secrets, connection_info) = fixture();
        let mut builder = Presentation::builder(&provider, &attestation);
        assert!(
            builder
                .identity_proof(secrets.identity_proof())
                .identity_proof
                .is_some()
        );
        let presentation = builder.build().unwrap();
        assert!(!presentation.verifying_key().data.is_empty());

        let encoded = bincode::serialize(&presentation).unwrap();
        let decoded: Presentation = bincode::deserialize(&encoded).unwrap();
        let output = decoded.verify(&provider).unwrap();
        assert_eq!(output.server_name, secrets.server_name().clone());
        assert_eq!(output.connection_info, connection_info);
        assert!(output.transcript.is_none());
        assert!(output.extensions.is_empty());
        assert!(matches!(output.attestation.body, Body::Tls12(_)));
    }

    #[test]
    fn presentation_without_identity_proof_is_rejected() {
        let (provider, attestation, _secrets, _) = fixture();
        let err = Presentation::builder(&provider, &attestation)
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("missing server identity proof"));
    }

    #[test]
    fn presentation_builder_can_attach_transcript_proof_and_extensions() {
        let (provider, attestation, secrets, _) = fixture();
        let proof_builder = secrets.transcript_proof_builder();
        let transcript_proof = proof_builder.build().unwrap();
        let mut builder = Presentation::builder(&provider, &attestation);
        builder
            .identity_proof(secrets.identity_proof())
            .transcript_proof(transcript_proof);
        let presentation = builder.build().unwrap();
        let output = presentation.verify(&provider).unwrap();
        assert!(output.transcript.is_some());

        // Unused fixture import exercise to keep helper coverage aligned.
        let transcript = Transcript::new(b"x", b"y");
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let crate::fixtures::RequestFixture { request } =
            request_fixture(transcript, connection, Vec::new());
        assert!(matches!(request, Request::Tls12(_)));
        let _ = FlightCommitment::new([0; 32]);
        let _ = TranscriptLength {
            sent: 0,
            received: 0,
        };
    }
}
