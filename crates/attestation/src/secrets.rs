use serde::{Deserialize, Serialize};

use tlsn_core::{
    connection::ServerName,
    transcript::{Transcript, TranscriptCommitment, TranscriptProofBuilder, TranscriptSecret},
};

use crate::connection::{
    HandshakeTranscriptOpening, ServerCertOpening, ServerIdentityProof, Tls13HandshakeRawOpening,
};

/// Secret data of an [`Attestation`](crate::Attestation).
#[derive(Clone, Serialize, Deserialize)]
pub struct Secrets {
    pub(crate) server_name: ServerName,
    pub(crate) server_cert_opening: ServerCertOpening,
    pub(crate) handshake_transcript_opening: Option<HandshakeTranscriptOpening>,
    pub(crate) tls13_handshake_raw_opening: Option<Tls13HandshakeRawOpening>,
    pub(crate) transcript: Transcript,
    pub(crate) transcript_commitments: Vec<TranscriptCommitment>,
    pub(crate) transcript_commitment_secrets: Vec<TranscriptSecret>,
}

opaque_debug::implement!(Secrets);

impl Secrets {
    /// Returns the server name.
    pub fn server_name(&self) -> &ServerName {
        &self.server_name
    }

    /// Returns the transcript.
    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// Returns a server identity proof.
    pub fn identity_proof(&self) -> ServerIdentityProof {
        ServerIdentityProof::new(
            self.server_name.clone(),
            self.server_cert_opening.clone(),
            self.handshake_transcript_opening.clone(),
            self.tls13_handshake_raw_opening.clone(),
        )
    }

    /// Returns a transcript proof builder.
    pub fn transcript_proof_builder(&self) -> TranscriptProofBuilder<'_> {
        TranscriptProofBuilder::new(&self.transcript, &self.transcript_commitment_secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CryptoProvider,
        request::{Request, RequestConfig},
    };
    use rand::SeedableRng;
    use rangeset::set::RangeSet;
    use tlsn_core::{
        connection::CertBinding,
        fixtures::{ConnectionFixture, tls12_handshake_transcript_fixture},
        hash::{Blake3, Blinder},
        transcript::{
            Direction, Transcript,
            hash::{PlaintextHash, PlaintextHashSecret, hash_plaintext},
        },
        webpki::{RootCertStore, ServerCertVerifier},
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    #[test]
    fn secrets_roundtrip_and_identity_proof_verifies() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        let mut provider = CryptoProvider::default();
        let transcript = Transcript::new(GET_WITH_HEADER, OK_JSON);
        let connection = ConnectionFixture::tlsnotary(transcript.length());
        let handshake_transcript = tls12_handshake_transcript_fixture(&connection);

        let hasher = Blake3::default();
        let sent_blinder: Blinder = rand::RngExt::random(&mut rng);
        let recv_blinder: Blinder = rand::RngExt::random(&mut rng);
        let (sent_len, recv_len) = transcript.len();
        let sent_idx = RangeSet::from(0..sent_len);
        let recv_idx = RangeSet::from(0..recv_len);

        let request_config = RequestConfig::default();
        let mut builder = Request::builder(&request_config);
        builder
            .server_name(connection.server_name.clone())
            .handshake_data(connection.server_cert_data.clone())
            .handshake_transcript(handshake_transcript)
            .transcript(transcript.clone())
            .transcript_commitments(
                vec![
                    TranscriptSecret::Hash(PlaintextHashSecret {
                        direction: Direction::Sent,
                        idx: sent_idx.clone(),
                        alg: tlsn_core::hash::HashAlgId::BLAKE3,
                        blinder: sent_blinder.clone(),
                    }),
                    TranscriptSecret::Hash(PlaintextHashSecret {
                        direction: Direction::Received,
                        idx: recv_idx.clone(),
                        alg: tlsn_core::hash::HashAlgId::BLAKE3,
                        blinder: recv_blinder.clone(),
                    }),
                ],
                vec![
                    TranscriptCommitment::Hash(PlaintextHash {
                        direction: Direction::Sent,
                        idx: sent_idx,
                        hash: hash_plaintext(&hasher, transcript.sent(), &sent_blinder),
                    }),
                    TranscriptCommitment::Hash(PlaintextHash {
                        direction: Direction::Received,
                        idx: recv_idx,
                        hash: hash_plaintext(&hasher, transcript.received(), &recv_blinder),
                    }),
                ],
            );
        let (request, secrets) = builder.build(&provider).unwrap();
        assert_eq!(secrets.server_name(), &connection.server_name);
        assert_eq!(secrets.transcript().sent(), transcript.sent());
        assert_eq!(secrets.transcript().received(), transcript.received());

        let mut proof_builder = secrets.transcript_proof_builder();
        proof_builder
            .reveal(&(0..GET_WITH_HEADER.len()), Direction::Sent)
            .unwrap();
        proof_builder
            .reveal(&(0..OK_JSON.len()), Direction::Received)
            .unwrap();
        let _proof = proof_builder.build().unwrap();

        let encoded = bcs::to_bytes(&secrets).unwrap();
        let decoded: Secrets = bcs::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.server_name(), secrets.server_name());
        assert_eq!(decoded.transcript().sent(), transcript.sent());
        assert_eq!(decoded.transcript().received(), transcript.received());

        let root = connection.server_cert_data.certs.last().unwrap().clone();
        provider.cert = ServerCertVerifier::new(&RootCertStore { roots: vec![root] }).unwrap();
        let Request::Tls12(request) = request else {
            panic!("expected TLS 1.2 request");
        };
        let binding = match &connection.server_cert_data.binding {
            CertBinding::V1_2(binding) => binding,
            _ => panic!("fixture is TLS 1.2"),
        };
        let name = secrets
            .identity_proof()
            .verify_tls12_with_provider(
                &provider,
                connection.connection_info.time,
                binding,
                &request.server_cert_commitment,
                Some(&request.handshake_transcript_commitment),
                Some(&request.server_finished_transcript_hash),
            )
            .unwrap();
        assert_eq!(name, connection.server_name);
    }
}
