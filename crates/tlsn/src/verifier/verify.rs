use mpz_common::Context;
use mpz_memory_core::binary::Binary;
use mpz_vm_core::Vm;
use rangeset::set::RangeSet;
use tlsn_core::{
    VerifierOutput,
    config::prove::ProveRequest,
    connection::{ServerName, TlsVersion},
    transcript::{ContentType, Direction, PartialTranscript, Record, TranscriptCommitment},
};

use super::transcript::{AuthenticatedRecords, content_len};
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
    tls_transcript: &AuthenticatedRecords,
    request: ProveRequest,
    transcript: Option<PartialTranscript>,
    server_name: Option<ServerName>,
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

#[cfg(test)]
mod tests {
    use super::{collect_ciphertext, content_len, proof_records};
    use tlsn_core::transcript::{ContentType, Record};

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
