use std::fmt;

use semver::Version;
use serde::{Deserialize, Serialize};

use tlsn_core::{
    config::{prove::ProveRequest, tls_commit::TlsCommitConfig},
    connection::{HandshakeData, ServerName},
    tls13::Tls13HandshakeRaw,
    transcript::{PartialTranscript, Tls12HandshakeTranscript},
};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct TlsCommitRequestMsg {
    pub(crate) config: TlsCommitConfig,
    pub(crate) version: Version,
}

/// One-way message telling the verifier that the prover is done with the
/// proxy connection.
///
/// Carries how many TLS bytes the prover consumed in each direction.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ProxyFinished {
    /// Bytes the prover sent to the server.
    pub(crate) tls_sent: u64,
    /// Bytes the prover received from the server.
    pub(crate) tls_recv: u64,
}

/// Handshake transcript disclosed alongside the server identity.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum HandshakeTranscriptDisclosure {
    /// Raw TLS 1.2 handshake transcript (`ClientHello..client Finished`).
    Tls12(Tls12HandshakeTranscript),
    /// Raw TLS 1.3 handshake evidence deferred to the identity proof.
    Tls13(Tls13HandshakeRaw),
}

/// Server identity disclosure accompanying a prove request.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ServerIdentityDisclosure {
    pub(crate) name: ServerName,
    pub(crate) handshake: HandshakeData,
    /// Raw handshake transcript, included by the prover when the disclosed
    /// certificate is multi-host.
    pub(crate) handshake_transcript: Option<HandshakeTranscriptDisclosure>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ProveRequestMsg {
    pub(crate) request: ProveRequest,
    pub(crate) identity: Option<ServerIdentityDisclosure>,
    pub(crate) transcript: Option<PartialTranscript>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Response {
    pub(crate) result: Result<(), RejectionReason>,
}

impl Response {
    pub(crate) fn ok() -> Self {
        Self { result: Ok(()) }
    }

    pub(crate) fn err(msg: Option<impl Into<String>>) -> Self {
        Self {
            result: Err(RejectionReason(msg.map(Into::into))),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RejectionReason(Option<String>);

impl fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(msg) = &self.0 {
            write!(f, "{msg}")
        } else {
            write!(f, "no reason provided")
        }
    }
}

impl std::error::Error for RejectionReason {}

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_core::{
        config::prove::ProveConfig, connection::TranscriptLength, fixtures::ConnectionFixture,
        transcript::Transcript,
    };

    fn disclosure(transcript: Option<HandshakeTranscriptDisclosure>) -> ServerIdentityDisclosure {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 10,
            received: 20,
        });
        ServerIdentityDisclosure {
            name: connection.server_name,
            handshake: connection.server_cert_data,
            handshake_transcript: transcript,
        }
    }

    #[test]
    fn prove_request_msg_roundtrips_with_tls12_and_tls13_disclosures() {
        let transcript = Transcript::new(b"request", b"response");
        let request = ProveConfig::builder(&transcript)
            .build()
            .unwrap()
            .to_request();

        for handshake_transcript in [
            None,
            Some(HandshakeTranscriptDisclosure::Tls12(
                Tls12HandshakeTranscript::new(vec![1, 2, 3]),
            )),
            Some(HandshakeTranscriptDisclosure::Tls13(
                Tls13HandshakeRaw::new(vec![4], vec![5], vec![vec![6]]),
            )),
        ] {
            let msg = ProveRequestMsg {
                request: request.clone(),
                identity: Some(disclosure(handshake_transcript)),
                transcript: None,
            };
            let encoded = bincode::serialize(&msg).unwrap();
            let decoded: ProveRequestMsg = bincode::deserialize(&encoded).unwrap();
            assert_eq!(
                decoded.request.server_identity(),
                msg.request.server_identity()
            );
            let identity = decoded.identity.unwrap();
            assert_eq!(identity.name, msg.identity.as_ref().unwrap().name);
            match (
                identity.handshake_transcript,
                &msg.identity.unwrap().handshake_transcript,
            ) {
                (
                    Some(HandshakeTranscriptDisclosure::Tls12(a)),
                    Some(HandshakeTranscriptDisclosure::Tls12(b)),
                ) => {
                    assert_eq!(a, *b)
                }
                (
                    Some(HandshakeTranscriptDisclosure::Tls13(a)),
                    Some(HandshakeTranscriptDisclosure::Tls13(b)),
                ) => {
                    assert_eq!(a.sent(), b.sent());
                    assert_eq!(a.server_hello(), b.server_hello());
                    assert_eq!(a.flight(), b.flight());
                }
                (None, None) => {}
                _ => panic!("disclosure variant changed during roundtrip"),
            }
            assert!(decoded.transcript.is_none());
        }
    }

    #[test]
    fn response_and_rejection_reason_display() {
        let response = Response::ok();
        assert!(response.result.is_ok());
        let response = Response::err(Some("denied"));
        let reason = response.result.unwrap_err();
        assert_eq!(reason.to_string(), "denied");
        let wrapped: Box<dyn std::error::Error> = Box::new(reason);
        assert_eq!(wrapped.to_string(), "denied");

        let response = Response::err(None::<&str>);
        let reason = response.result.unwrap_err();
        assert_eq!(reason.to_string(), "no reason provided");
    }
}
