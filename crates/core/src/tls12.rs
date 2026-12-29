//! TLS 1.2 server identity verification.

use crate::{
    connection::{
        CertBinding, CertBindingV1_2, HandshakeData, HandshakeVerificationError, ServerName,
    },
    transcript::{ServerFinishedTranscriptHash, Tls12HandshakeTranscript, TlsTranscriptError},
    webpki::{CertificateDer, ServerCertVerifier},
};

/// Evidence used to verify a TLS 1.2 server identity.
///
/// The same verification seam is used by both interactive verifiers (which
/// supply session-derived anchors) and presentation verifiers (which supply
/// Notary-attested anchors after opening their commitments).
pub struct Tls12ServerIdentityEvidence<'a> {
    /// Connection time.
    pub time: u64,
    /// TLS 1.2 certificate binding to verify against.
    pub cert_binding: &'a CertBindingV1_2,
    /// Server identity data (certificate chain, signature, binding).
    pub identity: &'a HandshakeData,
    /// Optional disclosed TLS 1.2 handshake transcript.
    ///
    /// Required for multi-tenant certificates or when binding the identity to
    /// attested transcript/SNI evidence.
    pub handshake_transcript: Option<&'a Tls12HandshakeTranscript>,
    /// Expected server Finished transcript hash.
    pub expected_server_finished_transcript_hash: Option<&'a ServerFinishedTranscriptHash>,
    /// Expected client Finished verify data, when available from a session.
    pub expected_client_finished_vd: Option<&'a [u8]>,
    /// Certificate chain decrypted from the session, when available.
    pub session_cert_chain: Option<&'a [CertificateDer]>,
    /// SNI from the relayed ClientHello, when available from a session.
    pub session_sni: Option<&'a ServerName>,
}

/// A verified TLS 1.2 server identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTls12ServerIdentity {
    name: ServerName,
}

impl VerifiedTls12ServerIdentity {
    /// Returns the verified server name.
    pub fn name(&self) -> &ServerName {
        &self.name
    }

    /// Consumes the verified identity and returns the server name.
    pub fn into_name(self) -> ServerName {
        self.name
    }
}

/// Error returned when TLS 1.2 server identity verification fails.
#[derive(Debug, thiserror::Error)]
pub enum Tls12IdentityVerificationError {
    /// The disclosed certificate chain does not match the session's chain.
    #[error("prover certificate chain does not match the authenticated session")]
    SessionCertChainMismatch,
    /// The handshake transcript's certificate chain does not match the identity
    /// opening.
    #[error("handshake transcript certificate chain does not match identity disclosure")]
    TranscriptCertChainMismatch,
    /// The handshake transcript's binding does not match the session binding.
    #[error("handshake transcript binding does not match the session")]
    TranscriptBindingMismatch,
    /// The handshake transcript's server signature does not match the identity
    /// opening.
    #[error("handshake transcript server signature does not match identity disclosure")]
    TranscriptSignatureMismatch,
    /// A handshake transcript was provided without a server Finished hash.
    #[error("server Finished transcript hash is missing")]
    MissingServerFinishedTranscriptHash,
    /// The disclosed TLS 1.2 handshake transcript is invalid.
    #[error("invalid TLS 1.2 handshake transcript: {0}")]
    InvalidHandshakeTranscript(#[from] TlsTranscriptError),
    /// The session transcript did not provide client Finished verify data.
    #[error("client Finished verify data is unavailable for handshake transcript check")]
    MissingClientFinishedVd,
    /// The disclosed transcript's client Finished does not match the session.
    #[error("handshake transcript client Finished does not match the committed transcript")]
    ClientFinishedMismatch,
    /// The disclosed transcript is missing an SNI present in the session.
    #[error("handshake transcript is missing the SNI present in the session transcript")]
    MissingSessionSni,
    /// The claimed server name does not match the authenticated SNI.
    #[error("claimed server name does not match the relayed ClientHello SNI")]
    ServerNameMismatch,
    /// Certificate chain or server signature verification failed.
    #[error("certificate verification failed: {0}")]
    CertificateVerification(#[from] HandshakeVerificationError),
    /// Inspecting the server certificate failed.
    #[error("failed to inspect server certificate: {0}")]
    CertificateInspection(HandshakeVerificationError),
    /// A multi-tenant certificate requires server Finished transcript evidence.
    #[error("multi-tenant certificate requires server Finished transcript evidence")]
    MultiTenantRequiresServerFinishedHash,
    /// A multi-tenant certificate requires an SNI in the ClientHello.
    #[error("multi-tenant certificate requires an SNI in the ClientHello")]
    MultiTenantRequiresSni,
    /// A multi-tenant certificate requires a disclosed handshake transcript.
    #[error("multi-tenant certificate requires the TLS 1.2 handshake transcript")]
    MultiTenantRequiresTranscript,
}

impl<'a> Tls12ServerIdentityEvidence<'a> {
    /// Verifies this TLS 1.2 server identity evidence.
    pub fn verify(
        self,
        claimed_name: &ServerName,
        cert_verifier: &ServerCertVerifier,
    ) -> Result<VerifiedTls12ServerIdentity, Tls12IdentityVerificationError> {
        let Tls12ServerIdentityEvidence {
            time,
            cert_binding,
            identity,
            handshake_transcript,
            expected_server_finished_transcript_hash,
            expected_client_finished_vd,
            session_cert_chain,
            session_sni,
        } = self;

        ensure_cert_chain_matches(
            &identity.certs,
            session_cert_chain,
            Tls12IdentityVerificationError::SessionCertChainMismatch,
        )?;

        let parsed_sni = if let Some(transcript) = handshake_transcript {
            let expected_hash = expected_server_finished_transcript_hash
                .ok_or(Tls12IdentityVerificationError::MissingServerFinishedTranscriptHash)?;
            let parsed = transcript.verify(expected_hash)?;
            let parsed_handshake = parsed.handshake();

            ensure_cert_chain_matches(
                &parsed_handshake.certs,
                Some(&identity.certs),
                Tls12IdentityVerificationError::TranscriptCertChainMismatch,
            )?;
            ensure_cert_chain_matches(
                &parsed_handshake.certs,
                session_cert_chain,
                Tls12IdentityVerificationError::TranscriptCertChainMismatch,
            )?;
            match &parsed_handshake.binding {
                CertBinding::V1_2(binding) if binding == cert_binding => {}
                _ => return Err(Tls12IdentityVerificationError::TranscriptBindingMismatch),
            }
            if parsed_handshake.sig.alg != identity.sig.alg
                || parsed_handshake.sig.sig != identity.sig.sig
            {
                return Err(Tls12IdentityVerificationError::TranscriptSignatureMismatch);
            }

            if let Some(expected_cf_vd) = expected_client_finished_vd
                && expected_cf_vd != parsed.client_finished_vd().as_slice()
            {
                return Err(Tls12IdentityVerificationError::ClientFinishedMismatch);
            }

            if let Some(session_sni) = session_sni {
                match parsed.sni() {
                    Some(parsed_sni) => {
                        ensure_server_name_matches_sni(session_sni, Some(parsed_sni))?
                    }
                    None => return Err(Tls12IdentityVerificationError::MissingSessionSni),
                }
            }

            Some(parsed.sni().cloned())
        } else {
            None
        };

        ensure_server_name_matches_sni(claimed_name, session_sni)?;
        if let Some(Some(parsed_sni)) = &parsed_sni {
            ensure_server_name_matches_sni(claimed_name, Some(parsed_sni))?;
        }

        identity.verify(
            cert_verifier,
            time,
            &CertBinding::V1_2(cert_binding.clone()),
            claimed_name,
        )?;

        let is_multi_tenant = identity
            .is_multi_tenant_certificate()
            .map_err(Tls12IdentityVerificationError::CertificateInspection)?;
        if is_multi_tenant && expected_server_finished_transcript_hash.is_none() {
            return Err(Tls12IdentityVerificationError::MultiTenantRequiresServerFinishedHash);
        }
        if is_multi_tenant {
            match &parsed_sni {
                Some(Some(_)) => {}
                Some(None) => return Err(Tls12IdentityVerificationError::MultiTenantRequiresSni),
                None if session_sni.is_none() => {
                    return Err(Tls12IdentityVerificationError::MultiTenantRequiresTranscript);
                }
                None => {}
            }
        }

        Ok(VerifiedTls12ServerIdentity {
            name: claimed_name.clone(),
        })
    }
}

fn ensure_cert_chain_matches(
    prover_chain: &[CertificateDer],
    session_chain: Option<&[CertificateDer]>,
    mismatch: Tls12IdentityVerificationError,
) -> Result<(), Tls12IdentityVerificationError> {
    let Some(session_chain) = session_chain else {
        return Ok(());
    };

    let matches = prover_chain.len() == session_chain.len()
        && prover_chain
            .iter()
            .zip(session_chain)
            .all(|(prover, session)| prover.0 == session.0);

    if !matches {
        return Err(mismatch);
    }

    Ok(())
}

fn ensure_server_name_matches_sni(
    claimed: &ServerName,
    relayed_sni: Option<&ServerName>,
) -> Result<(), Tls12IdentityVerificationError> {
    let Some(sni) = relayed_sni else {
        return Ok(());
    };
    let normalize = |name: &ServerName| {
        let s = name.to_string();
        s.strip_suffix('.')
            .unwrap_or(s.as_str())
            .to_ascii_lowercase()
    };
    if normalize(claimed) != normalize(sni) {
        return Err(Tls12IdentityVerificationError::ServerNameMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        connection::CertBinding,
        fixtures::{ConnectionFixture, tls12_handshake_transcript_fixture},
        transcript::{Tls12HandshakeTranscript, Transcript},
        webpki::{CertificateDer, RootCertStore, ServerCertVerifier},
    };
    use tls_core::msgs::{
        codec::{Codec, Reader},
        enums::ProtocolVersion,
        handshake::{ClientExtension, HandshakeMessagePayload, HandshakePayload},
    };
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    fn verifier(connection: &ConnectionFixture) -> ServerCertVerifier {
        let root = connection
            .server_cert_data
            .certs
            .last()
            .expect("fixture CA certificate")
            .clone();
        ServerCertVerifier::new(&RootCertStore { roots: vec![root] }).unwrap()
    }

    fn fixture() -> (
        ConnectionFixture,
        Tls12HandshakeTranscript,
        ServerFinishedTranscriptHash,
    ) {
        let connection =
            ConnectionFixture::tlsnotary(Transcript::new(GET_WITH_HEADER, OK_JSON).length());
        let transcript = tls12_handshake_transcript_fixture(&connection);
        let hash = transcript.server_finished_hash();
        (connection, transcript, hash)
    }

    fn transcript_without_sni(connection: &ConnectionFixture) -> Tls12HandshakeTranscript {
        let original = tls12_handshake_transcript_fixture(connection);
        let mut reader = Reader::init(original.as_bytes());
        let mut hello =
            HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_2).unwrap();
        let rest = reader.rest().to_vec();
        if let HandshakePayload::ClientHello(ch) = &mut hello.payload {
            ch.extensions
                .retain(|ext| !matches!(ext, ClientExtension::ServerName(_)));
            // tls-core rejects an extension-less ClientHello; keep a benign
            // non-SNI extension so the transcript remains structurally valid.
            ch.extensions.push(ClientExtension::SupportedVersions(vec![
                ProtocolVersion::TLSv1_2,
            ]));
        } else {
            panic!("fixture does not start with ClientHello");
        }
        let mut bytes = hello.get_encoding();
        bytes.extend_from_slice(&rest);
        Tls12HandshakeTranscript::new(bytes)
    }

    fn evidence<'a>(
        connection: &'a ConnectionFixture,
        transcript: Option<&'a Tls12HandshakeTranscript>,
        hash: Option<&'a ServerFinishedTranscriptHash>,
        cf_vd: Option<&'a [u8]>,
        session_sni: Option<&'a ServerName>,
    ) -> Tls12ServerIdentityEvidence<'a> {
        let CertBinding::V1_2(binding) = &connection.server_cert_data.binding else {
            panic!("connection fixture is TLS 1.2");
        };
        Tls12ServerIdentityEvidence {
            time: connection.connection_info.time,
            cert_binding: binding,
            identity: &connection.server_cert_data,
            handshake_transcript: transcript,
            expected_server_finished_transcript_hash: hash,
            expected_client_finished_vd: cf_vd,
            session_cert_chain: Some(&connection.server_cert_data.certs),
            session_sni,
        }
    }

    #[test]
    fn accepts_valid_transcript_and_session_evidence() {
        let (connection, transcript, hash) = fixture();
        let verifier = verifier(&connection);
        let verified = evidence(
            &connection,
            Some(&transcript),
            Some(&hash),
            Some(&[0x11; 12]),
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap();
        assert_eq!(verified.name(), &connection.server_name);
        assert_eq!(verified.into_name(), connection.server_name);
    }

    #[test]
    fn accepts_multi_tenant_certificate_with_attested_hash_and_session_sni() {
        let (connection, _, hash) = fixture();
        let verifier = verifier(&connection);
        evidence(
            &connection,
            None,
            Some(&hash),
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap();
    }

    #[test]
    fn rejects_session_cert_chain_mismatch() {
        let (connection, transcript, hash) = fixture();
        let verifier = verifier(&connection);
        let other_chain = [CertificateDer(vec![0xaa])];
        let mut ev = evidence(
            &connection,
            Some(&transcript),
            Some(&hash),
            None,
            Some(&connection.server_name),
        );
        ev.session_cert_chain = Some(&other_chain);
        let err = ev.verify(&connection.server_name, &verifier).unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::SessionCertChainMismatch
        ));
    }

    #[test]
    fn rejects_missing_server_finished_hash_when_transcript_present() {
        let (connection, transcript, _) = fixture();
        let verifier = verifier(&connection);
        let err = evidence(
            &connection,
            Some(&transcript),
            None,
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::MissingServerFinishedTranscriptHash
        ));
    }

    #[test]
    fn rejects_invalid_handshake_transcript() {
        let connection =
            ConnectionFixture::tlsnotary(Transcript::new(GET_WITH_HEADER, OK_JSON).length());
        let verifier = verifier(&connection);
        let transcript = Tls12HandshakeTranscript::new(b"not a handshake".to_vec());
        let hash = transcript.server_finished_hash();
        let err = evidence(
            &connection,
            Some(&transcript),
            Some(&hash),
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::InvalidHandshakeTranscript(_)
        ));
    }

    #[test]
    fn rejects_transcript_cert_chain_mismatch() {
        let (connection, _, _) = fixture();
        let verifier = verifier(&connection);
        let mut other = connection.clone();
        other.server_cert_data.certs = vec![CertificateDer(vec![0xaa])];
        let other_transcript = tls12_handshake_transcript_fixture(&other);
        let hash = other_transcript.server_finished_hash();
        let err = evidence(
            &connection,
            Some(&other_transcript),
            Some(&hash),
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::TranscriptCertChainMismatch
        ));
    }

    #[test]
    fn rejects_transcript_binding_mismatch() {
        let (connection, _, _) = fixture();
        let verifier = verifier(&connection);
        let mut other = connection.clone();
        let CertBinding::V1_2(binding) = &mut other.server_cert_data.binding else {
            panic!("connection fixture is TLS 1.2");
        };
        binding.client_random[0] ^= 0xff;
        let other_transcript = tls12_handshake_transcript_fixture(&other);
        let hash = other_transcript.server_finished_hash();
        let err = evidence(
            &connection,
            Some(&other_transcript),
            Some(&hash),
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::TranscriptBindingMismatch
        ));
    }

    #[test]
    fn rejects_transcript_signature_mismatch() {
        let (connection, _, _) = fixture();
        let verifier = verifier(&connection);
        let mut other = connection.clone();
        other.server_cert_data.sig.sig.push(0xff);
        let other_transcript = tls12_handshake_transcript_fixture(&other);
        let hash = other_transcript.server_finished_hash();
        let err = evidence(
            &connection,
            Some(&other_transcript),
            Some(&hash),
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::TranscriptSignatureMismatch
        ));
    }

    #[test]
    fn rejects_client_finished_verify_data_mismatch() {
        let (connection, transcript, hash) = fixture();
        let verifier = verifier(&connection);
        let err = evidence(
            &connection,
            Some(&transcript),
            Some(&hash),
            Some(&[0x22; 12]),
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::ClientFinishedMismatch
        ));
    }

    #[test]
    fn rejects_missing_session_sni_and_mismatched_session_sni() {
        let (connection, _, _) = fixture();
        let verifier = verifier(&connection);
        let no_sni = transcript_without_sni(&connection);
        let hash = no_sni.server_finished_hash();
        let err = evidence(
            &connection,
            Some(&no_sni),
            Some(&hash),
            None,
            Some(&connection.server_name),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(
            matches!(err, Tls12IdentityVerificationError::MissingSessionSni),
            "unexpected error: {err}"
        );

        let (connection, transcript, hash) = fixture();
        let other_sni = ServerName::Dns("other.example.com".try_into().unwrap());
        let err = evidence(
            &connection,
            Some(&transcript),
            Some(&hash),
            None,
            Some(&other_sni),
        )
        .verify(&connection.server_name, &verifier)
        .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::ServerNameMismatch
        ));
    }

    #[test]
    fn sni_normalization_and_missing_sni_are_accepted() {
        let (connection, transcript, hash) = fixture();
        let verifier = verifier(&connection);
        let upper = ServerName::Dns("TLSNotary.ORG.".try_into().unwrap());
        // Claimed name differs only by case/trailing dot from session SNI.
        evidence(&connection, None, Some(&hash), None, Some(&upper))
            .verify(&connection.server_name, &verifier)
            .unwrap();

        // No session SNI means there is nothing to cross-check; the
        // multi-tenant certificate still needs the authenticated transcript.
        evidence(&connection, Some(&transcript), Some(&hash), None, None)
            .verify(&connection.server_name, &verifier)
            .unwrap();
    }

    #[test]
    fn multi_tenant_certificate_requires_hash_sni_and_transcript() {
        let (connection, _, hash) = fixture();
        let verifier = verifier(&connection);
        assert!(
            connection
                .server_cert_data
                .is_multi_tenant_certificate()
                .unwrap()
        );

        let err = evidence(&connection, None, None, None, None)
            .verify(&connection.server_name, &verifier)
            .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::MultiTenantRequiresServerFinishedHash
        ));

        let no_sni = transcript_without_sni(&connection);
        let no_sni_hash = no_sni.server_finished_hash();
        let err = evidence(&connection, Some(&no_sni), Some(&no_sni_hash), None, None)
            .verify(&connection.server_name, &verifier)
            .unwrap_err();
        assert!(
            matches!(err, Tls12IdentityVerificationError::MultiTenantRequiresSni),
            "unexpected error: {err}"
        );

        let err = evidence(&connection, None, Some(&hash), None, None)
            .verify(&connection.server_name, &verifier)
            .unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::MultiTenantRequiresTranscript
        ));
    }

    #[test]
    fn rejects_invalid_time_as_certificate_verification_error() {
        let (connection, transcript, hash) = fixture();
        let verifier = verifier(&connection);
        let mut ev = evidence(
            &connection,
            Some(&transcript),
            Some(&hash),
            None,
            Some(&connection.server_name),
        );
        ev.time = 0;
        let err = ev.verify(&connection.server_name, &verifier).unwrap_err();
        assert!(matches!(
            err,
            Tls12IdentityVerificationError::CertificateVerification(_)
        ));
    }
}
