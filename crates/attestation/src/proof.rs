use std::fmt;

use serde::{Deserialize, Serialize};

use tlsn_core::{
    hash::HashAlgorithm,
    merkle::{MerkleProof, MerkleTree},
};

use crate::{
    Attestation, Body, CryptoProvider, Header,
    serialize::CanonicalSerialize,
    signing::{Signature, VerifyingKey},
};

/// Proof of an attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationProof {
    signature: Signature,
    header: Header,
    body: BodyProof,
}

impl AttestationProof {
    pub(crate) fn new(
        provider: &CryptoProvider,
        attestation: &Attestation,
    ) -> Result<Self, AttestationError> {
        let hasher = provider
            .hash
            .get(&attestation.header.root.alg)
            .map_err(|e| AttestationError::new(ErrorKind::Provider, e))?;

        let body = BodyProof::new(hasher, attestation.body.clone())?;

        Ok(Self {
            signature: attestation.signature.clone(),
            header: attestation.header.clone(),
            body,
        })
    }

    /// Returns the verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        self.body.verifying_key()
    }

    /// Verifies the attestation proof.
    ///
    /// # Arguments
    ///
    /// * `provider` - Cryptography provider.
    /// * `verifying_key` - Verifying key for the Notary signature.
    pub fn verify(self, provider: &CryptoProvider) -> Result<Attestation, AttestationError> {
        let signature_verifier = provider
            .signature
            .get(&self.signature.alg)
            .map_err(|e| AttestationError::new(ErrorKind::Provider, e))?;

        // Verify that the body is corresponding to the header.
        let body = self.body.verify_with_provider(provider, &self.header)?;

        // Verify signature of the header.
        signature_verifier
            .verify(
                body.verifying_key(),
                &CanonicalSerialize::serialize(&self.header),
                &self.signature.data,
            )
            .map_err(|e| AttestationError::new(ErrorKind::Signature, e))?;

        Ok(Attestation {
            signature: self.signature,
            header: self.header,
            body,
        })
    }
}

/// Proof of an attestation body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BodyProof {
    body: Body,
    /// A proof of inclusion of a subset of fields in the `body`.
    // Currently, proves the inclusion of all fields.
    proof: MerkleProof,
}

impl BodyProof {
    /// Returns a new body proof.
    // TODO: Support creating a proof for a subset of fields instead of the
    // entire body.
    pub(crate) fn new(
        hasher: &dyn HashAlgorithm,
        body: Body,
    ) -> Result<BodyProof, AttestationError> {
        let (indices, leaves): (Vec<_>, Vec<_>) = body
            .hash_fields(hasher)
            .into_iter()
            .map(|(id, hash)| (id.0 as usize, hash))
            .unzip();

        let mut tree = MerkleTree::new(hasher.id());
        tree.insert(hasher, leaves);

        let proof = tree.proof(&indices);

        Ok(BodyProof { body, proof })
    }

    pub(crate) fn verifying_key(&self) -> &VerifyingKey {
        self.body.verifying_key()
    }

    /// Verifies the proof against the attestation header.
    pub(crate) fn verify_with_provider(
        self,
        provider: &CryptoProvider,
        header: &Header,
    ) -> Result<Body, AttestationError> {
        let hasher = provider
            .hash
            .get(&header.root.alg)
            .map_err(|e| AttestationError::new(ErrorKind::Provider, e))?;

        let fields = self
            .body
            .hash_fields(hasher)
            .into_iter()
            .map(|(id, hash)| (id.0 as usize, hash));

        self.proof
            .verify(hasher, &header.root, fields)
            .map_err(|e| AttestationError::new(ErrorKind::Body, e))?;

        Ok(self.body)
    }
}

/// Error for [`AttestationProof`].
#[derive(Debug, thiserror::Error)]
pub struct AttestationError {
    kind: ErrorKind,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl AttestationError {
    fn new<E>(kind: ErrorKind, source: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self {
            kind,
            source: Some(source.into()),
        }
    }
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("attestation proof error: ")?;

        match self.kind {
            ErrorKind::Provider => f.write_str("provider error")?,
            ErrorKind::Signature => f.write_str("signature error")?,
            ErrorKind::Body => f.write_str("body proof error")?,
        }

        if let Some(source) = &self.source {
            write!(f, " caused by: {source}")?;
        }

        Ok(())
    }
}

#[derive(Debug)]
enum ErrorKind {
    Provider,
    Signature,
    Body,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fixtures::{attestation_fixture, request_fixture},
        signing::SignatureAlgId,
    };
    use tlsn_core::{
        fixtures::ConnectionFixture,
        hash::{HashAlgId, TypedHash},
        transcript::Transcript,
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    fn fixture() -> (CryptoProvider, Attestation) {
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let crate::fixtures::RequestFixture { request } =
            request_fixture(transcript, connection.clone(), Vec::new());
        let attestation = attestation_fixture(request, connection, SignatureAlgId::SECP256K1, &[]);
        (CryptoProvider::default(), attestation)
    }

    #[test]
    fn attestation_proof_verifies_and_roundtrips() {
        let (provider, attestation) = fixture();
        let proof = AttestationProof::new(&provider, &attestation).unwrap();
        assert_eq!(
            proof.verifying_key(),
            &attestation.body.verifying_key().clone()
        );

        let encoded = bcs::to_bytes(&proof).unwrap();
        let decoded: AttestationProof = bcs::from_bytes(&encoded).unwrap();
        let verified = decoded.verify(&provider).unwrap();
        assert_eq!(verified.header, attestation.header);
        assert!(matches!(verified.body, Body::Tls12(_)));
    }

    #[test]
    fn attestation_proof_rejects_tampering() {
        let (provider, attestation) = fixture();

        let mut proof = AttestationProof::new(&provider, &attestation).unwrap();
        proof.signature.data[0] ^= 0xff;
        let err = proof.verify(&provider).unwrap_err();
        assert!(err.to_string().contains("signature error"));

        let mut proof = AttestationProof::new(&provider, &attestation).unwrap();
        proof.header.root = TypedHash {
            alg: HashAlgId::BLAKE3,
            value: tlsn_core::hash::Hash::default(),
        };
        let err = proof.verify(&provider).unwrap_err();
        assert!(err.to_string().contains("body proof error"));

        let mut proof = AttestationProof::new(&provider, &attestation).unwrap();
        proof.header.id.0[0] ^= 0xff;
        let err = proof.verify(&provider).unwrap_err();
        assert!(err.to_string().contains("signature error"));

        let mut proof = AttestationProof::new(&provider, &attestation).unwrap();
        let Body::Tls12(body) = &mut proof.body.body else {
            panic!("expected TLS 1.2 body");
        };
        body.connection_info.data.time += 1;
        let err = proof.verify(&provider).unwrap_err();
        assert!(err.to_string().contains("body proof error"));

        let proof = AttestationProof::new(&provider, &attestation).unwrap();
        let wrong_provider = crate::fixtures::custom_provider_fixture();
        let err = proof.verify(&wrong_provider).unwrap_err();
        assert!(err.to_string().contains("provider error"));
    }

    #[test]
    fn body_proof_checks_header_root() {
        let (provider, attestation) = fixture();
        let hasher = provider.hash.get(&HashAlgId::BLAKE3).unwrap();
        let proof = BodyProof::new(hasher, attestation.body.clone()).unwrap();
        assert_eq!(proof.verifying_key(), attestation.body.verifying_key());

        let mut header = attestation.header.clone();
        header.root.value = tlsn_core::hash::Hash::default();
        let err = proof.verify_with_provider(&provider, &header).unwrap_err();
        assert!(err.to_string().contains("body proof error"));
    }
}
