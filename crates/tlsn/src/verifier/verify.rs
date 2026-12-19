use mpz_common::Context;
use mpz_memory_core::binary::Binary;
use mpz_vm_core::Vm;
use rangeset::set::RangeSet;
use tlsn_core::{
    VerifierOutput,
    config::prove::ProveRequest,
    connection::{HandshakeData, ServerName, TlsVersion},
    transcript::{
        ContentType, Direction, PartialTranscript, Record, TlsTranscript, TranscriptCommitment,
    },
    webpki::{CertificateDer, ServerCertVerifier},
};

use crate::{
    Error, Result,
    keys::TlsKeys,
    transcript_internal::{TranscriptRefs, auth::verify_plaintext, commit::hash::verify_hash},
};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify<T: Vm<Binary> + Send + Sync>(
    ctx: &mut Context,
    vm: &mut T,
    keys: &TlsKeys,
    cert_verifier: &ServerCertVerifier,
    tls_transcript: &TlsTranscript,
    request: ProveRequest,
    handshake: Option<(ServerName, HandshakeData)>,
    transcript: Option<PartialTranscript>,
) -> Result<VerifierOutput> {
    // TLS 1.3 proves the inner-type suffix of *every* app-epoch record (locked
    // classification); TLS 1.2 considers only
    // the application-data records (the Finished record is excluded).
    let is_v1_3 = tls_transcript.version() == TlsVersion::V1_3;

    // Full wire ciphertext (record-ciphertext coordinates) for the consistency
    // proof: TLS 1.2 has `inner_len == content_len`, so this also equals the
    // application-content length. For TLS 1.3 it is larger (it includes each
    // record's inner `type || padding` suffix, and the NST/KeyUpdate/alert
    // records); the transcript-length check below must therefore compare
    // against the content length, not this.
    let ciphertext_sent = collect_ciphertext(tls_transcript.sent(), is_v1_3);
    let ciphertext_recv = collect_ciphertext(tls_transcript.recv(), is_v1_3);

    // Application-content length per direction.
    let content_len_sent = content_len(tls_transcript.sent(), is_v1_3);
    let content_len_recv = content_len(tls_transcript.recv(), is_v1_3);

    let transcript = if let Some((auth_sent, auth_recv)) = request.reveal() {
        let Some(transcript) = transcript else {
            return Err(Error::internal().with_msg(
                "verification failed: prover requested to reveal data but did not send transcript",
            ));
        };

        if transcript.len_sent() != content_len_sent
            || transcript.len_received() != content_len_recv
        {
            return Err(
                Error::internal().with_msg("verification failed: transcript length mismatch")
            );
        }

        if transcript.sent_authed() != auth_sent {
            return Err(Error::internal().with_msg("verification failed: sent auth data mismatch"));
        }

        if transcript.received_authed() != auth_recv {
            return Err(
                Error::internal().with_msg("verification failed: received auth data mismatch")
            );
        }

        transcript
    } else {
        // The `PartialTranscript` is indexed in application-content coordinates.
        PartialTranscript::new(content_len_sent, content_len_recv)
    };

    let server_name = if let Some((name, cert_data)) = handshake {
        // Pin the claimed name to the SNI from the relayed ClientHello: the cert
        // SAN check below only proves the chain is valid for `name`, which a
        // multi-SAN / wildcard cert satisfies for many hosts.
        ensure_server_name_matches_sni(&name, tls_transcript.client_sni())?;

        // The prover supplies `cert_data.certs`. Require it to be the exact
        // chain the verifier decrypted from the session when it has one, so a
        // prover cannot substitute a different trusted certificate with the
        // same public key.
        ensure_cert_chain_matches(&cert_data.certs, tls_transcript.server_cert_chain())?;

        // `cert_data` is prover-supplied; `HandshakeData::verify` binds it to
        // the session the verifier authenticated via its own
        // `certificate_binding()` (derived from the tag-verified wire records
        // and disclosed handshake secrets). Otherwise a prover could attach a
        // valid `cert_data` from a different server.
        cert_data
            .verify(
                cert_verifier,
                tls_transcript.time(),
                tls_transcript.certificate_binding(),
                &name,
            )
            .map_err(|e| {
                Error::internal()
                    .with_msg("verification failed: certificate verification failed")
                    .with_source(e)
            })?;

        Some(name)
    } else {
        None
    };

    let (mut commit_sent, mut commit_recv) = (RangeSet::default(), RangeSet::default());
    if let Some(commit_config) = request.transcript_commit() {
        commit_config
            .iter_hash()
            .for_each(|(direction, idx, _)| match direction {
                Direction::Sent => commit_sent.union_mut(idx),
                Direction::Received => commit_recv.union_mut(idx),
            });
    }

    let sent_plaintext = transcript.sent_unsafe(content_len_sent).map_err(|e| {
        Error::internal()
            .with_msg("verification failed: sent transcript does not match the session")
            .with_source(e)
    })?;
    let received_plaintext = transcript.received_unsafe(content_len_recv).map_err(|e| {
        Error::internal()
            .with_msg("verification failed: received transcript does not match the session")
            .with_source(e)
    })?;

    // The version-correct cipher params (4-byte IV for 1.2, 12-byte for 1.3)
    // come from `TlsKeys`; the version dispatch lives there.
    let (sent_refs, sent_proof) = verify_plaintext(
        vm,
        keys.sent_cipher_params(),
        &sent_plaintext,
        &ciphertext_sent,
        proof_records(tls_transcript.sent(), is_v1_3),
        transcript.sent_authed(),
        &commit_sent,
    )
    .map_err(|e| {
        Error::internal()
            .with_msg("verification failed during sent plaintext verification")
            .with_source(e)
    })?;
    let (recv_refs, recv_proof) = verify_plaintext(
        vm,
        keys.recv_cipher_params(),
        &received_plaintext,
        &ciphertext_recv,
        proof_records(tls_transcript.recv(), is_v1_3),
        transcript.received_authed(),
        &commit_recv,
    )
    .map_err(|e| {
        Error::internal()
            .with_msg("verification failed during received plaintext verification")
            .with_source(e)
    })?;

    let transcript_refs = TranscriptRefs {
        sent: sent_refs,
        recv: recv_refs,
    };

    let mut transcript_commitments = Vec::new();
    let mut hash_commitments = None;
    if let Some(commit_config) = request.transcript_commit()
        && commit_config.has_hash()
    {
        hash_commitments = Some(
            verify_hash(vm, &transcript_refs, commit_config.iter_hash().cloned()).map_err(|e| {
                Error::internal()
                    .with_msg("verification failed during hash commitment setup")
                    .with_source(e)
            })?,
        );
    }

    vm.execute_all(ctx).await.map_err(|e| {
        Error::internal()
            .with_msg("verification failed during zk execution")
            .with_source(e)
    })?;

    sent_proof.verify().map_err(|e| {
        Error::internal()
            .with_msg("verification failed: sent plaintext proof invalid")
            .with_source(e)
    })?;
    recv_proof.verify().map_err(|e| {
        Error::internal()
            .with_msg("verification failed: received plaintext proof invalid")
            .with_source(e)
    })?;

    if let Some(hash_commitments) = hash_commitments {
        for commitment in hash_commitments.try_recv().map_err(|e| {
            Error::internal()
                .with_msg("verification failed during hash commitment finalization")
                .with_source(e)
        })? {
            transcript_commitments.push(TranscriptCommitment::Hash(commitment));
        }
    }

    Ok(VerifierOutput {
        server_name,
        transcript: request.reveal().is_some().then_some(transcript),
        transcript_commitments,
    })
}

/// The records fed to the plaintext proof for one direction.
///
/// * TLS 1.3: **every** app-epoch record (its inner type is proven via the
///   suffix).
/// * TLS 1.2: only the application-data records — this filters out the leading
///   Finished record, preserving the original behaviour byte-for-byte.
fn proof_records(records: &[Record], is_v1_3: bool) -> impl Iterator<Item = &Record> {
    records
        .iter()
        .filter(move |record| is_v1_3 || record.typ == ContentType::ApplicationData)
}

/// The concatenated wire ciphertext (record-ciphertext coordinates) fed to the
/// consistency proof. Must match the record set of [`proof_records`]: every
/// app-epoch record for TLS 1.3, only application-data records for TLS 1.2.
fn collect_ciphertext(records: &[Record], is_v1_3: bool) -> Vec<u8> {
    let mut ciphertext = Vec::new();
    proof_records(records, is_v1_3).for_each(|record| {
        ciphertext.extend_from_slice(&record.ciphertext);
    });
    ciphertext
}

/// Sum of application-content lengths across application-data records.
///
/// The application transcript counts only inner **content** bytes of
/// application-data records, so the transcript-length check compares against
/// this rather than the raw wire ciphertext length ([`collect_ciphertext`]).
///
/// * TLS 1.2: there is no inner `type || padding`, so `content_len ==
///   ciphertext.len()` per record and this equals the wire ciphertext length.
/// * TLS 1.3: `content_len = inner_len - 1 - padding`, taken from the framed
///   [`Record::content_len`] (set from the prover-declared metadata and
///   validated by the per-record `type || padding` suffix proof in
///   `transcript_internal::auth`). A missing `content_len` is an internal
///   invariant violation, not a fallback to ciphertext length.
///   Non-application-data records (NST / KeyUpdate / alert) are excluded from
///   the transcript.
fn content_len(records: &[Record], is_v1_3: bool) -> usize {
    records
        .iter()
        .filter(|record| record.typ == ContentType::ApplicationData)
        .map(|record| {
            if is_v1_3 {
                record
                    .content_len()
                    .expect("TLS 1.3 application-data record must have content_len")
            } else {
                record.ciphertext.len()
            }
        })
        .sum()
}

/// Ensures the prover-supplied certificate chain matches the chain decrypted by
/// the verifier for this session, when the verifier's transcript carries it.
///
/// Without this check a prover could present a different trusted certificate
/// chain for the same server name as long as the end-entity certificate has the
/// same public key, since the server signature only verifies against that key.
fn ensure_cert_chain_matches(
    prover_chain: &[CertificateDer],
    session_chain: Option<&[CertificateDer]>,
) -> Result<()> {
    let Some(session_chain) = session_chain else {
        return Ok(());
    };

    let matches = prover_chain.len() == session_chain.len()
        && prover_chain
            .iter()
            .zip(session_chain)
            .all(|(prover, session)| prover.0 == session.0);

    if !matches {
        return Err(Error::internal().with_msg(
            "verification failed: prover certificate chain does not match the authenticated session",
        ));
    }

    Ok(())
}

/// Ensures the prover's claimed server name matches the SNI it actually sent in
/// the relayed ClientHello. The certificate SAN check proves the chain is valid
/// for the claimed name, but a multi-SAN / wildcard certificate is valid for
/// many names; this stops a prover from attributing the session to a host it
/// never requested. A `None` SNI (e.g. a connection to an IP literal, which
/// sends no SNI) cannot be cross-checked, so the SAN check stands alone there.
fn ensure_server_name_matches_sni(
    claimed: &ServerName,
    relayed_sni: Option<&ServerName>,
) -> Result<()> {
    let Some(sni) = relayed_sni else {
        return Ok(());
    };
    // DNS names are case-insensitive and a trailing dot is non-significant.
    let normalize = |name: &ServerName| {
        let s = name.to_string();
        s.strip_suffix('.')
            .unwrap_or(s.as_str())
            .to_ascii_lowercase()
    };
    if normalize(claimed) != normalize(sni) {
        return Err(Error::internal().with_msg(
            "verification failed: claimed server name does not match the relayed ClientHello SNI",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        collect_ciphertext, content_len, ensure_cert_chain_matches, ensure_server_name_matches_sni,
        proof_records,
    };
    use tlsn_core::{
        connection::ServerName,
        transcript::{ContentType, Record},
        webpki::CertificateDer,
    };

    fn name(host: &str) -> ServerName {
        ServerName::Dns(host.try_into().unwrap())
    }

    fn cert(bytes: &[u8]) -> CertificateDer {
        CertificateDer(bytes.to_vec())
    }

    #[test]
    fn matching_cert_chain_is_accepted() {
        let chain = vec![cert(b"leaf"), cert(b"intermediate")];
        assert!(ensure_cert_chain_matches(&chain, Some(&chain)).is_ok());
    }

    #[test]
    fn cert_chain_differing_from_session_is_rejected() {
        // Same end entity but a different intermediate must still be rejected:
        // the whole chain is compared.
        let session = vec![cert(b"leaf"), cert(b"session-intermediate")];
        let prover = vec![cert(b"leaf"), cert(b"prover-intermediate")];
        let err = ensure_cert_chain_matches(&prover, Some(&session)).unwrap_err();
        assert!(err.to_string().contains("certificate chain does not match"));

        // A different end entity is also rejected.
        let prover = vec![cert(b"other-leaf"), cert(b"intermediate")];
        assert!(ensure_cert_chain_matches(&prover, Some(&session)).is_err());

        // Extra or missing certificates are rejected.
        let prover = vec![cert(b"leaf")];
        assert!(ensure_cert_chain_matches(&prover, Some(&session)).is_err());
    }

    #[test]
    fn cert_chain_check_is_skipped_without_session_chain() {
        // TLS 1.2 MPC transcripts do not carry the decrypted chain.
        let prover = vec![cert(b"leaf"), cert(b"intermediate")];
        assert!(ensure_cert_chain_matches(&prover, None).is_ok());
    }

    #[test]
    fn server_name_matching_sni_is_accepted() {
        assert!(
            ensure_server_name_matches_sni(
                &name("api.example.com"),
                Some(&name("api.example.com"))
            )
            .is_ok()
        );
    }

    #[test]
    fn server_name_matching_sni_is_case_insensitive() {
        // DNS names are case-insensitive; a case-only difference is the same host.
        assert!(
            ensure_server_name_matches_sni(
                &name("API.Example.com"),
                Some(&name("api.example.com"))
            )
            .is_ok()
        );
    }

    #[test]
    fn server_name_without_sni_is_accepted() {
        // A connection to an IP literal sends no SNI, so there is nothing to
        // cross-check; the certificate SAN check stands alone.
        assert!(ensure_server_name_matches_sni(&name("api.example.com"), None).is_ok());
    }

    #[test]
    fn server_name_mismatching_sni_is_rejected() {
        // A multi-SAN / wildcard cert is valid for both names, but the prover
        // sent SNI for one host and claims a different one. Reject it, or the
        // session is misattributed to a host the prover never requested.
        assert!(
            ensure_server_name_matches_sni(
                &name("evil.example.com"),
                Some(&name("api.example.com"))
            )
            .is_err(),
            "verifier must reject a claimed name that differs from the relayed SNI"
        );
    }

    #[test]
    fn server_name_trailing_dot_is_normalized() {
        assert!(
            ensure_server_name_matches_sni(
                &name("api.example.com."),
                Some(&name("api.example.com"))
            )
            .is_ok()
        );
    }

    fn tls13_record(seq: u64, typ: ContentType, content_len: usize, bytes: &[u8]) -> Record {
        Record::tls13(
            seq,
            typ,
            None,
            Some(content_len),
            bytes.to_vec(),
            Some(vec![0u8; 16]),
        )
    }

    #[test]
    fn proof_records_and_ciphertext_filter_by_version() {
        let app = tls13_record(0, ContentType::ApplicationData, 3, &[1, 2, 3]);
        let handshake = tls13_record(1, ContentType::Handshake, 0, &[4, 5]);
        let records = vec![app, handshake];

        // TLS 1.2 considers only application data.
        let v12: Vec<_> = proof_records(&records, false).collect();
        assert_eq!(v12.len(), 1);
        assert_eq!(v12[0].typ, ContentType::ApplicationData);
        assert_eq!(
            collect_ciphertext(&records, false),
            vec![1, 2, 3],
            "TLS 1.2 ciphertext only includes app-data records"
        );

        // TLS 1.3 considers every app-epoch record.
        let v13: Vec<_> = proof_records(&records, true).collect();
        assert_eq!(v13.len(), 2);
        assert_eq!(collect_ciphertext(&records, true), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn content_len_uses_inner_length_for_tls13_only() {
        let app = tls13_record(0, ContentType::ApplicationData, 2, &[1, 2, 3]);
        let handshake = tls13_record(1, ContentType::Handshake, 0, &[4, 5]);
        let records = vec![app, handshake];

        // TLS 1.2 uses ciphertext length; TLS 1.3 uses declared content_len
        // and excludes non-application-data records.
        assert_eq!(content_len(&records, false), 3);
        assert_eq!(content_len(&records, true), 2);
    }
}
