//! TLS 1.3 transcript construction: handshake-flight decryption/validation,
//! certificate binding extraction, transcript hashes, and application-epoch
//! record framing.

use tls_core::{
    cipher::TAG_LEN,
    msgs::{
        codec::Reader,
        enums::{
            CipherSuite, ContentType as TlsContentType, HandshakeType, ProtocolVersion,
            SignatureScheme,
        },
        handshake::{HandshakeMessagePayload, HandshakePayload},
        message::OpaqueMessage,
    },
};

use crate::{
    connection::{
        CertBinding, CertBindingV1_3, ServerSignature, SignatureAlgorithm, SignatureScheme13,
    },
    tls13::Tls13HandshakeRaw,
    webpki::CertificateDer,
};

use super::super::{
    ContentType, Record, Tls13HandshakeTranscript, Tls13RecordMeta, Tls13Transcript, TlsTranscript,
    TlsTranscriptBody, TlsTranscriptBuilder, TlsTranscriptError,
    tls13_crypto::{decrypt_record, decrypt_record_inner, finished_key, traffic_keys, verify_data},
};
use super::common::{
    extract_client_sni, leading_handshake_bytes, parse_single_handshake, scan_handshake_messages,
    sha256_concat, validate_seq,
};

/// Inner content type of a TLS 1.3 handshake record (RFC 8446 §5).
const HANDSHAKE_INNER_TYPE: u8 = 0x16;

/// Skips middlebox-compatibility ChangeCipherSpec records starting at `idx`.
fn skip_ccs(records: &[OpaqueMessage], mut idx: usize) -> usize {
    while let Some(record) = records.get(idx) {
        if record.typ == TlsContentType::ChangeCipherSpec {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

/// Where the application epoch begins in each direction after the TLS 1.3
/// handshake-epoch records have been consumed, plus the key-schedule transcript
/// hashes derived from the cleartext handshake.
struct Handshake13Output {
    sent_app_start: usize,
    recv_app_start: usize,
    /// `h2 = H(ClientHello..ServerHello)` — the `set_sh_hash` input.
    h2: [u8; 32],
    /// `h3 = H(ClientHello..server Finished)` — the `set_sf_hash` input.
    h3: [u8; 32],
    /// Canonical plaintext handshake transcript (`ClientHello..server Finished`).
    handshake_transcript: Vec<u8>,
    /// Raw TLS 1.3 handshake evidence for server identity disclosure.
    handshake_raw: Tls13HandshakeRaw,
}

/// Validates TLS 1.3 application-epoch records. Each direction starts a new
/// record epoch, so the first record must have sequence number 0 and the
/// remaining records must be strictly increasing.
fn validate_tls13_seq(records: &[Record]) -> Result<(), TlsTranscriptError> {
    if let Some(first) = records.first()
        && first.seq != 0
    {
        return Err(TlsTranscriptError::validation(format!(
            "first TLS 1.3 app-epoch record should have sequence number 0, but has {}",
            first.seq
        )));
    }

    validate_seq(records)
}

impl<'a> TlsTranscriptBuilder<'a> {
    /// Builds a TLS 1.3 [`TlsTranscript`].
    ///
    /// With `tls_sent`/`tls_recv` and
    /// [`handshake_secrets`](Self::handshake_secrets) available, decrypts
    /// and verifies the handshake flight in the clear (cert chain
    /// extraction, CertificateVerify and both Finished checks),
    /// derives [`CertBinding::V1_3`], and frames the application-epoch records.
    /// Otherwise it falls back to pre-supplied records + binding.
    pub(super) fn build_v1_3(
        mut self,
        time: u64,
        sent_raw: Option<Vec<OpaqueMessage>>,
        recv_raw: Option<Vec<OpaqueMessage>>,
    ) -> Result<
        (
            TlsTranscript,
            Option<Tls13HandshakeTranscript>,
            Option<Tls13HandshakeRaw>,
        ),
        TlsTranscriptError,
    > {
        let client_sni = extract_client_sni(sent_raw.as_deref())?;
        let mut tls13_sh_hash = None;
        let mut tls13_sf_hash = None;
        let mut tls13_handshake_transcript = None;
        let mut tls13_handshake_raw = None;
        let (sent, recv) = if let (Some(sent_raw), Some(recv_raw), Some((c_hs, s_hs))) =
            (&sent_raw, &recv_raw, self.handshake_secrets)
        {
            let out = self.parse_handshake_components_v1_3(sent_raw, recv_raw, &c_hs, &s_hs)?;
            tls13_handshake_transcript = Some(Tls13HandshakeTranscript::new(
                out.handshake_transcript.clone(),
            ));
            tls13_handshake_raw = Some(out.handshake_raw);
            // `h2`/`h3` feed the ZK key schedule's `set_sh_hash`/`set_sf_hash`
            // in the proxy finalize flow.
            tls13_sh_hash = Some(out.h2);
            tls13_sf_hash = Some(out.h3);

            // Per-direction framing:
            //   1. application traffic secrets -> decrypt in the builder (the prover; the
            //      single source of truth for inner framing);
            //   2. prover-declared metadata -> frame without keys (the verifier).
            // One of these is required to frame the application-epoch records.
            let (c_ap_keys, s_ap_keys) = match self.app_traffic_secrets {
                Some((c_ap, s_ap)) => (Some(traffic_keys(&c_ap)), Some(traffic_keys(&s_ap))),
                None => (None, None),
            };

            // Pre-supplied records need no application framing.
            let sent = if let Some(records_sent) = self.records_sent.take() {
                records_sent
            } else {
                let sent_framing = if let Some((key, iv)) = c_ap_keys {
                    Tls13Framing::Decrypt { key, iv }
                } else if let Some(meta) = &self.tls13_record_meta {
                    Tls13Framing::Meta(&meta.sent)
                } else {
                    return Err(TlsTranscriptError::missing(
                        "TLS 1.3 application framing requires application traffic secrets or record metadata",
                    ));
                };

                parse_records_tls13(sent_raw, sent_framing, out.sent_app_start)?
            };
            let recv = if let Some(records_recv) = self.records_recv.take() {
                records_recv
            } else {
                let recv_framing = if let Some((key, iv)) = s_ap_keys {
                    Tls13Framing::Decrypt { key, iv }
                } else if let Some(meta) = &self.tls13_record_meta {
                    Tls13Framing::Meta(&meta.recv)
                } else {
                    return Err(TlsTranscriptError::missing(
                        "TLS 1.3 application framing requires application traffic secrets or record metadata",
                    ));
                };

                parse_records_tls13(recv_raw, recv_framing, out.recv_app_start)?
            };
            (sent, recv)
        } else {
            // Reconstruction path: the handshake was verified elsewhere; the
            // app-epoch records and the binding are supplied directly.
            let sent = self.records_sent.take().ok_or_else(|| {
                TlsTranscriptError::missing(
                    "sent records (TLS 1.3 needs tls_sent + handshake_secrets, or pre-built records)",
                )
            })?;
            let recv = self
                .records_recv
                .take()
                .ok_or_else(|| TlsTranscriptError::missing("recv records"))?;
            (sent, recv)
        };
        // Per-epoch sequence numbers start at 0 for each direction.
        validate_tls13_seq(&sent)?;
        validate_tls13_seq(&recv)?;

        let certificate_binding = self
            .certificate_binding
            .ok_or_else(|| TlsTranscriptError::missing("certificate binding"))?;

        Ok((
            TlsTranscript {
                time,
                server_signature: self.server_signature,
                server_cert_chain: self.server_cert_chain,
                client_sni,
                sent,
                recv,
                body: TlsTranscriptBody::Tls13(Tls13Transcript {
                    certificate_binding,
                    sh_hash: tls13_sh_hash,
                    sf_hash: tls13_sf_hash,
                }),
            },
            tls13_handshake_transcript,
            tls13_handshake_raw,
        ))
    }

    /// Decrypts and verifies the TLS 1.3 handshake flight in the clear and
    /// populates the certificate binding, chain and signature. Returns where
    /// the application epoch begins in each direction.
    fn parse_handshake_components_v1_3(
        &mut self,
        sent_records: &[OpaqueMessage],
        recv_records: &[OpaqueMessage],
        c_hs: &[u8; 32],
        s_hs: &[u8; 32],
    ) -> Result<Handshake13Output, TlsTranscriptError> {
        // 1. Plaintext ClientHello / ServerHello (leading handshake records).
        let (ch_bytes, sent_hs_end) = leading_handshake_bytes(sent_records);
        let (sh_bytes, recv_hs_end) = leading_handshake_bytes(recv_records);
        if ch_bytes.is_empty() {
            return Err(TlsTranscriptError::parse("missing plaintext ClientHello"));
        }
        if sh_bytes.is_empty() {
            return Err(TlsTranscriptError::parse("missing plaintext ServerHello"));
        }

        // Validate ServerHello: TLS 1.3, supported suite, no PSK, no HRR.
        let server_hello = parse_single_handshake(&sh_bytes, "ServerHello")?;
        match &server_hello.payload {
            HandshakePayload::ServerHello(sh) => {
                if sh.cipher_suite != CipherSuite::TLS13_AES_128_GCM_SHA256 {
                    return Err(TlsTranscriptError::validation(format!(
                        "unsupported TLS 1.3 cipher suite: {:?} (only TLS13_AES_128_GCM_SHA256)",
                        sh.cipher_suite
                    )));
                }
                if sh.get_psk_index().is_some() {
                    return Err(TlsTranscriptError::validation(
                        "TLS 1.3 pre_shared_key (PSK) handshakes are not supported",
                    ));
                }
            }
            HandshakePayload::HelloRetryRequest(_) => {
                return Err(TlsTranscriptError::validation(
                    "TLS 1.3 HelloRetryRequest is not supported",
                ));
            }
            _ => {
                return Err(TlsTranscriptError::parse(
                    "first received handshake message is not ServerHello",
                ));
            }
        }

        // Sanity check the ClientHello.
        let client_hello = parse_single_handshake(&ch_bytes, "ClientHello")?;
        if !matches!(client_hello.payload, HandshakePayload::ClientHello(_)) {
            return Err(TlsTranscriptError::parse(
                "first sent handshake message is not ClientHello",
            ));
        }

        // 2. Decrypt the server handshake-epoch records with `s_hs` and
        // reassemble the EncryptedExtensions..Finished message stream. `h2 =
        // H(CH..SH)` is the `set_sh_hash` input of the ZK key schedule; it is
        // returned for the finalize flow.
        let h2 = sha256_concat(&[&ch_bytes, &sh_bytes]);
        let (s_key, s_iv) = traffic_keys(s_hs);
        let mut server_stream = Vec::new();
        let mut server_seq = 0u64;
        let flight_start = skip_ccs(recv_records, recv_hs_end);
        let mut recv_idx = flight_start;
        let mut flight_scan = 0usize;
        loop {
            let record = recv_records.get(recv_idx).ok_or_else(|| {
                TlsTranscriptError::parse("server handshake flight ended before Finished")
            })?;
            let (inner_type, content) =
                decrypt_record(&s_key, &s_iv, server_seq, &record.payload.0)?;
            if inner_type != HANDSHAKE_INNER_TYPE {
                return Err(TlsTranscriptError::validation(format!(
                    "unexpected inner content type {inner_type} in server handshake flight",
                )));
            }
            server_stream.extend_from_slice(&content);
            server_seq += 1;
            recv_idx += 1;
            if handshake_flight_complete(&server_stream, &mut flight_scan) {
                break;
            }
        }
        let recv_app_start = recv_idx;

        // 3. Parse and validate the server flight messages.
        let mut reader = Reader::init(&server_stream);
        let mut msgs = Vec::new();
        while reader.any_left() {
            let msg = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_3)
                .ok_or_else(|| {
                    TlsTranscriptError::parse("failed to parse server handshake message")
                })?;
            msgs.push(msg);
        }

        if !msgs
            .iter()
            .any(|m| matches!(m.payload, HandshakePayload::EncryptedExtensions(_)))
        {
            return Err(TlsTranscriptError::parse(
                "missing EncryptedExtensions in server flight",
            ));
        }
        let certificate_request_context = match msgs.iter().find_map(|m| match &m.payload {
            HandshakePayload::CertificateRequestTLS13(req) => Some(req),
            _ => None,
        }) {
            Some(req) => {
                let count = msgs
                    .iter()
                    .filter(|m| matches!(m.payload, HandshakePayload::CertificateRequestTLS13(_)))
                    .count();
                if count != 1 {
                    return Err(TlsTranscriptError::validation(
                        "duplicate CertificateRequest in server handshake flight",
                    ));
                }
                if !req.context.0.is_empty() {
                    return Err(TlsTranscriptError::validation(
                        "TLS 1.3 handshake CertificateRequest context must be empty",
                    ));
                }
                Some(req.context.0.clone())
            }
            None => {
                if msgs
                    .iter()
                    .any(|m| matches!(m.payload, HandshakePayload::CertificateRequest(_)))
                {
                    return Err(TlsTranscriptError::validation(
                        "TLS 1.3 server sent a TLS 1.2 CertificateRequest",
                    ));
                }
                None
            }
        };
        let cert_entries = msgs
            .iter()
            .find_map(|m| match &m.payload {
                HandshakePayload::CertificateTLS13(c) => Some(&c.entries),
                _ => None,
            })
            .ok_or_else(|| TlsTranscriptError::parse("missing Certificate in server flight"))?;
        let cert_verify = msgs
            .iter()
            .find_map(|m| match &m.payload {
                HandshakePayload::CertificateVerify(cv) => Some(cv),
                _ => None,
            })
            .ok_or_else(|| {
                TlsTranscriptError::parse("missing CertificateVerify in server flight")
            })?;
        let server_finished_vd = msgs
            .iter()
            .find_map(|m| match &m.payload {
                HandshakePayload::Finished(f) => Some(&f.0),
                _ => None,
            })
            .ok_or_else(|| TlsTranscriptError::parse("missing server Finished"))?;

        // 4. Transcript hashes over the concatenated handshake messages.
        let infos = scan_handshake_messages(&server_stream)?;
        let cert_end = infos
            .iter()
            .find(|m| m.typ == HandshakeType::Certificate)
            .map(|m| m.end)
            .ok_or_else(|| TlsTranscriptError::parse("missing Certificate offset"))?;
        let cv_end = infos
            .iter()
            .find(|m| m.typ == HandshakeType::CertificateVerify)
            .map(|m| m.end)
            .ok_or_else(|| TlsTranscriptError::parse("missing CertificateVerify offset"))?;
        let finished_end = infos
            .iter()
            .find(|m| m.typ == HandshakeType::Finished)
            .map(|m| m.end)
            .ok_or_else(|| TlsTranscriptError::parse("missing Finished offset"))?;

        // Finished is the terminal message of the server handshake flight.
        // Reject any trailing handshake data (duplicate Finished, post-Finished
        // messages in the handshake epoch, or a partial message), rather than
        // silently ignoring it and using the first Finished for `h3`.
        if finished_end != server_stream.len() {
            return Err(TlsTranscriptError::validation(
                "trailing handshake data after server Finished",
            ));
        }

        // cv_transcript_hash = H(CH..Certificate) — the CertificateVerify input.
        let cv_transcript_hash = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream[..cert_end]]);
        // H(CH..CertificateVerify) — the server Finished input.
        let sf_input_hash = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream[..cv_end]]);
        // h3 = H(CH..server Finished) — the client Finished input.
        let h3 = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream[..finished_end]]);

        // 5. Verify the server Finished.
        let expected_sf = verify_data(&finished_key(s_hs), &sf_input_hash);
        if server_finished_vd.as_slice() != expected_sf.as_slice() {
            return Err(TlsTranscriptError::crypto(
                "server Finished verify_data mismatch",
            ));
        }

        // 6. Decrypt the client handshake-epoch records with `c_hs` and
        // reassemble the client flight. Without client auth this is only
        // Finished; when the server requested client authentication it is
        // Certificate, an optional CertificateVerify (absent for an empty
        // Certificate), and Finished.
        let (c_key, c_iv) = traffic_keys(c_hs);
        let mut client_stream = Vec::new();
        let mut client_seq = 0u64;
        let mut sent_idx = skip_ccs(sent_records, sent_hs_end);
        let mut client_scan = 0usize;
        loop {
            let record = sent_records.get(sent_idx).ok_or_else(|| {
                TlsTranscriptError::parse("client handshake flight ended before Finished")
            })?;
            let (inner_type, content) =
                decrypt_record(&c_key, &c_iv, client_seq, &record.payload.0)?;
            if inner_type != HANDSHAKE_INNER_TYPE {
                return Err(TlsTranscriptError::validation(format!(
                    "unexpected inner content type {inner_type} in client handshake flight",
                )));
            }
            client_stream.extend_from_slice(&content);
            client_seq += 1;
            sent_idx += 1;
            if handshake_flight_complete(&client_stream, &mut client_scan) {
                break;
            }
        }
        let sent_app_start = sent_idx;

        let mut reader = Reader::init(&client_stream);
        let mut client_msgs = Vec::new();
        while reader.any_left() {
            let msg = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_3)
                .ok_or_else(|| {
                    TlsTranscriptError::parse("failed to parse client handshake message")
                })?;
            client_msgs.push(msg);
        }
        let client_infos = scan_handshake_messages(&client_stream)?;
        if client_infos.last().map(|m| m.typ) != Some(HandshakeType::Finished) {
            return Err(TlsTranscriptError::validation(
                "trailing handshake data after client Finished",
            ));
        }
        let client_finished_vd = match client_msgs.last().map(|m| &m.payload) {
            Some(HandshakePayload::Finished(vd)) => vd,
            _ => {
                return Err(TlsTranscriptError::validation(
                    "expected client Finished message",
                ));
            }
        };

        let client_finished_hash = if let Some(context) = certificate_request_context {
            let Some(HandshakePayload::CertificateTLS13(client_cert)) =
                client_msgs.first().map(|m| &m.payload)
            else {
                return Err(TlsTranscriptError::parse(
                    "expected client Certificate after CertificateRequest",
                ));
            };
            if client_cert.context.0 != context {
                return Err(TlsTranscriptError::validation(
                    "client Certificate context does not match CertificateRequest",
                ));
            }

            let mut cert_verify_idx = None;
            if !client_cert.entries.is_empty() {
                match client_msgs.get(1).map(|m| &m.payload) {
                    Some(HandshakePayload::CertificateVerify(_)) => cert_verify_idx = Some(1),
                    _ => {
                        return Err(TlsTranscriptError::parse(
                            "expected client CertificateVerify after non-empty client Certificate",
                        ));
                    }
                }
            }
            let expected_messages = if cert_verify_idx.is_some() { 3 } else { 2 };
            if client_msgs.len() != expected_messages {
                return Err(TlsTranscriptError::validation(
                    "unexpected message in client handshake flight",
                ));
            }

            let client_auth_end = match cert_verify_idx {
                Some(idx) => client_infos[idx].end,
                None => client_infos[0].end,
            };
            sha256_concat(&[
                &ch_bytes,
                &sh_bytes,
                &server_stream[..finished_end],
                &client_stream[..client_auth_end],
            ])
        } else {
            if client_msgs.len() != 1 {
                return Err(TlsTranscriptError::validation(
                    "unexpected client handshake message without CertificateRequest",
                ));
            }
            h3
        };

        let expected_cf = verify_data(&finished_key(c_hs), &client_finished_hash);
        if client_finished_vd.0.as_slice() != expected_cf.as_slice() {
            return Err(TlsTranscriptError::crypto(
                "client Finished verify_data mismatch",
            ));
        }

        // 7. Build the certificate binding, chain and signature.
        let certs: Vec<CertificateDer> = cert_entries
            .iter()
            .map(|e| CertificateDer(e.cert.0.clone()))
            .collect();

        let sig_scheme = match cert_verify.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => SignatureScheme13::EcdsaSecp256r1Sha256,
            SignatureScheme::ECDSA_NISTP384_SHA384 => SignatureScheme13::EcdsaSecp384r1Sha384,
            SignatureScheme::RSA_PSS_SHA256 => SignatureScheme13::RsaPssRsaeSha256,
            other => {
                return Err(TlsTranscriptError::validation(format!(
                    "unsupported TLS 1.3 CertificateVerify signature scheme: {other:?}",
                )));
            }
        };
        // `alg` is informational for TLS 1.3 — verification keys off
        // `sig_scheme` and uses the non-legacy RSA-PSS alg (see
        // `HandshakeData::verify`).
        let alg = match sig_scheme {
            SignatureScheme13::EcdsaSecp256r1Sha256 => SignatureAlgorithm::ECDSA_NISTP256_SHA256,
            SignatureScheme13::EcdsaSecp384r1Sha384 => SignatureAlgorithm::ECDSA_NISTP384_SHA384,
            SignatureScheme13::RsaPssRsaeSha256 => {
                SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY
            }
        };
        let signature = ServerSignature {
            alg,
            sig: cert_verify.sig.0.clone(),
        };
        let binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash,
            sig_scheme,
        });

        if self.server_signature.is_none() {
            self.server_signature = Some(signature);
        }
        if self.server_cert_chain.is_none() {
            self.server_cert_chain = Some(certs);
        }
        if self.certificate_binding.is_none() {
            self.certificate_binding = Some(binding);
        }

        let handshake_transcript = [
            ch_bytes.as_slice(),
            sh_bytes.as_slice(),
            &server_stream[..finished_end],
        ]
        .concat();

        let encode_records = |records: &[OpaqueMessage]| -> Vec<u8> {
            let mut bytes = Vec::new();
            for record in records {
                bytes.extend_from_slice(&record.clone().encode());
            }
            bytes
        };
        let handshake_raw = Tls13HandshakeRaw::new(
            encode_records(&sent_records[..sent_app_start]),
            encode_records(&recv_records[..recv_hs_end]),
            recv_records[flight_start..recv_app_start]
                .iter()
                .map(|record| record.clone().encode())
                .collect(),
        );

        Ok(Handshake13Output {
            sent_app_start,
            recv_app_start,
            h2,
            h3,
            handshake_transcript,
            handshake_raw,
        })
    }
}

/// Returns whether `stream` contains a fully-assembled Finished message,
/// tolerating a trailing partial message split across record boundaries.
///
/// `scan_pos` is the offset of the first not-yet-completed handshake message
/// and only advances past complete messages, so the stream is scanned once
/// overall — O(total), not O(records²). A server fragmenting its flight across
/// many records cannot force a quadratic re-scan.
fn handshake_flight_complete(stream: &[u8], scan_pos: &mut usize) -> bool {
    while stream.len() >= *scan_pos + 4 {
        let typ = stream[*scan_pos];
        let len = u32::from_be_bytes([
            0,
            stream[*scan_pos + 1],
            stream[*scan_pos + 2],
            stream[*scan_pos + 3],
        ]) as usize;
        let end = *scan_pos + 4 + len;
        if end > stream.len() {
            // Message incomplete; resume here when more bytes arrive.
            return false;
        }
        if typ == HandshakeType::Finished.get_u8() {
            return true;
        }
        *scan_pos = end;
    }
    false
}

/// Maps a TLS 1.3 inner content-type byte to a [`ContentType`].
fn inner_content_type(value: u8) -> ContentType {
    match value {
        0x14 => ContentType::ChangeCipherSpec,
        0x15 => ContentType::Alert,
        0x16 => ContentType::Handshake,
        0x17 => ContentType::ApplicationData,
        0x18 => ContentType::Heartbeat,
        other => ContentType::Unknown(other),
    }
}

/// How the TLS 1.3 application-epoch records are framed (`typ`, `plaintext`,
/// `content_len`) by [`parse_records_tls13`].
enum Tls13Framing<'a> {
    /// **Prover** path: decrypt each record with the
    /// application write key/iv to recover its full inner plaintext
    /// (`content || type || padding`), then frame from it. This is the
    /// recommended path — the builder is the single source of truth for the
    /// inner-plaintext stream and the content boundary.
    Decrypt { key: [u8; 16], iv: [u8; 12] },
    /// **Verifier** path: the prover-declared per-record
    /// `(inner_type, content_len)` metadata, one entry per app-epoch record in
    /// order. `plaintext` stays `None` (the verifier cannot decrypt); the
    /// declared values are a *hint* validated by the `type || padding` suffix
    /// proof.
    Meta(&'a [Tls13RecordMeta]),
}

/// Frames the TLS 1.3 application-epoch records.
///
/// Records before `app_start` (the plaintext ClientHello/ServerHello, the
/// ignored CCS, and the encrypted handshake flight) are skipped; `seq`
/// restarts at 0 for the application epoch. Unlike TLS 1.2 there is no 8-byte
/// explicit nonce, and `ciphertext` covers the full inner ciphertext (so
/// `ciphertext.len() == inner_plaintext.len()`); the trailing 16 bytes are the
/// tag.
///
/// The inner [`Record::typ`], [`Record::plaintext`] and [`Record::content_len`]
/// are derived from `framing` (see [`Tls13Framing`]). For the prover path the
/// inner type is the last non-zero byte of the inner plaintext, `content` is
/// what precedes it, and `content_len = inner_len - 1 - padding`. For the
/// verifier path they come from the prover-declared metadata (validated later
/// by the suffix proof).
fn parse_records_tls13(
    records: &[OpaqueMessage],
    framing: Tls13Framing<'_>,
    app_start: usize,
) -> Result<Vec<Record>, TlsTranscriptError> {
    let app_records: Vec<&OpaqueMessage> = records.iter().skip(app_start).collect();

    // The verifier-supplied metadata must cover exactly the app-epoch records.
    if let Tls13Framing::Meta(metas) = &framing
        && metas.len() != app_records.len()
    {
        return Err(TlsTranscriptError::parse(
            "TLS 1.3 record metadata count does not match the app-epoch records",
        ));
    }

    let mut parsed = Vec::new();

    for (i, (seq, record)) in (0u64..).zip(app_records).enumerate() {
        let body = &record.payload.0;
        if body.len() < TAG_LEN {
            return Err(TlsTranscriptError::parse(
                "TLS 1.3 encrypted record shorter than the AEAD tag",
            ));
        }
        let ct_len = body.len() - TAG_LEN;
        let ciphertext = body[..ct_len].to_vec();
        let tag = body[ct_len..].to_vec();

        // Frames one record from its recovered inner plaintext
        // (`content || type || padding`): the inner type is the last non-zero
        // byte, `content` is what precedes it.
        let frame_from_inner = |inner: &[u8]| -> Result<_, TlsTranscriptError> {
            let type_pos = inner.iter().rposition(|&b| b != 0).ok_or_else(|| {
                TlsTranscriptError::parse("TLS 1.3 inner plaintext is all zero padding")
            })?;
            Ok((
                inner_content_type(inner[type_pos]),
                Some(inner[..type_pos].to_vec()),
                Some(type_pos),
            ))
        };

        let (typ, plaintext, content_len) = match &framing {
            Tls13Framing::Decrypt { key, iv } => {
                let inner = decrypt_record_inner(key, iv, seq, body)?;
                frame_from_inner(&inner)?
            }
            Tls13Framing::Meta(metas) => {
                let m = metas[i];
                // Validate the declared inner type and content boundary. The
                // suffix proof later pins them against the wire ciphertext; the
                // checks here prevent a zero type (hiding a record) or an
                // out-of-range content length from reaching the proof.
                m.validate(ct_len)?;
                (
                    inner_content_type(m.typ),
                    None,
                    Some(m.content_len as usize),
                )
            }
        };

        parsed.push(Record::tls13(
            seq,
            typ,
            plaintext,
            content_len,
            ciphertext,
            Some(tag),
        ));
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::super::Tls13Metadata;
    use super::super::common::parse_raw_records;
    use super::super::peek_tls_version_and_sh_hash;
    use super::*;
    use crate::{
        connection::TlsVersion, tls13::Tls13HandshakeEvidence, transcript::seal_record_inner,
    };

    const SENT: &[u8] = include_bytes!("../../fixtures/tls_sent.bin");
    const RECV: &[u8] = include_bytes!("../../fixtures/tls_recv.bin");
    const APP_SENT: &[u8] = include_bytes!("../../fixtures/tls_app_sent.bin");
    const APP_RECV: &[u8] = include_bytes!("../../fixtures/tls_app_recv.bin");

    // ---- TLS 1.3 builder integration (RFC 8448 "simple 1-RTT handshake") ----
    //
    // We assemble a synthetic wire transcript from the published RFC 8448
    // records and disclosed traffic secrets. This exercises the full 1.3 path:
    // version detection, handshake-flight decryption + reassembly, server and
    // client Finished verification, CertBinding::V1_3 extraction, and
    // application-epoch record framing. The certificate-chain webpki check
    // lives in `HandshakeData::verify` (deferred to a real fixture) —
    // RFC 8448's 1024-bit, SAN-less cert is rejected by webpki — so it is not
    // exercised here.
    use super::super::super::tls13_crypto::rfc8448;
    use tls_core::{
        key::Certificate,
        msgs::{
            base::{Payload, PayloadU8},
            codec::Codec,
            handshake::{
                CertReqExtension, CertificateEntry, CertificatePayloadTLS13,
                CertificateRequestPayloadTLS13, DigitallySignedStruct,
            },
        },
    };

    /// Builds a synthetic TLS 1.3 handshake wire transcript with or without
    /// client authentication.
    struct SyntheticWire {
        tls_sent: Vec<u8>,
        tls_recv: Vec<u8>,
        c_hs: [u8; 32],
        s_hs: [u8; 32],
        server_cert: Vec<u8>,
        cv_transcript_hash: [u8; 32],
        sh_hash: [u8; 32],
        sf_hash: [u8; 32],
    }

    fn handshake_message(typ: HandshakeType, payload: HandshakePayload) -> Vec<u8> {
        HandshakeMessagePayload { typ, payload }.get_encoding()
    }

    fn synthetic_tls13_wire(
        with_certificate_request: bool,
        client_cert_nonempty: bool,
    ) -> SyntheticWire {
        let ch_bytes = rfc8448::hex(rfc8448::CLIENT_HELLO_MSG);
        let sh_bytes = rfc8448::hex(rfc8448::SERVER_HELLO_MSG);
        let c_hs = [0x11; 32];
        let s_hs = [0x22; 32];

        let mut server_stream = Vec::new();
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::EncryptedExtensions,
            HandshakePayload::EncryptedExtensions(Vec::new()),
        ));
        if with_certificate_request {
            server_stream.extend_from_slice(&handshake_message(
                HandshakeType::CertificateRequest,
                HandshakePayload::CertificateRequestTLS13(CertificateRequestPayloadTLS13 {
                    context: PayloadU8::new(Vec::new()),
                    extensions: vec![CertReqExtension::SignatureAlgorithms(vec![
                        SignatureScheme::RSA_PSS_SHA256,
                    ])],
                }),
            ));
        }

        let server_cert = vec![0x30, 0x82, 0x01, 0x00];
        let server_cert_msg = handshake_message(
            HandshakeType::Certificate,
            HandshakePayload::CertificateTLS13(CertificatePayloadTLS13 {
                context: PayloadU8::new(Vec::new()),
                entries: vec![CertificateEntry::new(Certificate(server_cert.clone()))],
            }),
        );
        server_stream.extend_from_slice(&server_cert_msg);
        let cv_transcript_hash = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream]);

        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::CertificateVerify,
            HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                SignatureScheme::RSA_PSS_SHA256,
                vec![0xaa; 8],
            )),
        ));
        let sf_input_hash = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream]);
        let server_finished = verify_data(&finished_key(&s_hs), &sf_input_hash);
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::Finished,
            HandshakePayload::Finished(Payload::new(server_finished.to_vec())),
        ));
        let sf_hash = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream]);
        let sh_hash = sha256_concat(&[&ch_bytes, &sh_bytes]);

        let (s_key, s_iv) = traffic_keys(&s_hs);
        let mut server_inner = server_stream.clone();
        server_inner.push(HANDSHAKE_INNER_TYPE);
        let server_record =
            rfc8448::record(0x17, &seal_record_inner(&s_key, &s_iv, 0, &server_inner));

        let mut client_messages = Vec::new();
        let client_finished_hash = if with_certificate_request {
            let entries = if client_cert_nonempty {
                vec![CertificateEntry::new(Certificate(vec![0xcc; 4]))]
            } else {
                Vec::new()
            };
            client_messages.push(handshake_message(
                HandshakeType::Certificate,
                HandshakePayload::CertificateTLS13(CertificatePayloadTLS13 {
                    context: PayloadU8::new(Vec::new()),
                    entries,
                }),
            ));
            if client_cert_nonempty {
                client_messages.push(handshake_message(
                    HandshakeType::CertificateVerify,
                    HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                        SignatureScheme::RSA_PSS_SHA256,
                        vec![0xbb; 8],
                    )),
                ));
            }
            sha256_concat(&[
                &ch_bytes,
                &sh_bytes,
                &server_stream,
                &client_messages.concat(),
            ])
        } else {
            sf_hash
        };
        let client_finished = verify_data(&finished_key(&c_hs), &client_finished_hash);
        client_messages.push(handshake_message(
            HandshakeType::Finished,
            HandshakePayload::Finished(Payload::new(client_finished.to_vec())),
        ));

        let (c_key, c_iv) = traffic_keys(&c_hs);
        let mut tls_sent = rfc8448::record(0x16, &ch_bytes);
        for (seq, message) in client_messages.iter().enumerate() {
            let mut inner = message.clone();
            inner.push(HANDSHAKE_INNER_TYPE);
            let body = seal_record_inner(&c_key, &c_iv, seq as u64, &inner);
            tls_sent.extend_from_slice(&rfc8448::record(0x17, &body));
        }

        let mut tls_recv = rfc8448::record(0x16, &sh_bytes);
        tls_recv.extend_from_slice(&server_record);

        SyntheticWire {
            tls_sent,
            tls_recv,
            c_hs,
            s_hs,
            server_cert,
            cv_transcript_hash,
            sh_hash,
            sf_hash,
        }
    }

    /// Synthetic RFC 8448 wire transcript plus the disclosed handshake secrets.
    struct Rfc8448Wire {
        tls_sent: Vec<u8>,
        tls_recv: Vec<u8>,
        c_hs: [u8; 32],
        s_hs: [u8; 32],
    }

    /// Assembles the RFC 8448 wire transcript.
    fn rfc8448_wire() -> Rfc8448Wire {
        let ch = rfc8448::record(0x16, &rfc8448::hex(rfc8448::CLIENT_HELLO_MSG));
        let sh = rfc8448::record(0x16, &rfc8448::hex(rfc8448::SERVER_HELLO_MSG));
        let flight = rfc8448::record(0x17, &rfc8448::hex(rfc8448::SERVER_FLIGHT_RECORD));
        let client_fin = rfc8448::record(0x17, &rfc8448::hex(rfc8448::CLIENT_FINISHED_RECORD));
        let ticket = rfc8448::record(0x17, &rfc8448::hex(rfc8448::SERVER_TICKET_RECORD));
        let client_app = rfc8448::record(0x17, &rfc8448::hex(rfc8448::CLIENT_APP_RECORD));

        let mut tls_sent = ch;
        tls_sent.extend_from_slice(&client_fin);
        tls_sent.extend_from_slice(&client_app);

        let mut tls_recv = sh;
        tls_recv.extend_from_slice(&flight);
        tls_recv.extend_from_slice(&ticket);

        Rfc8448Wire {
            tls_sent,
            tls_recv,
            c_hs: rfc8448::hex_arr::<32>(rfc8448::C_HS),
            s_hs: rfc8448::hex_arr::<32>(rfc8448::S_HS),
        }
    }

    #[test]
    fn test_tls13_build_decrypts_and_verifies_handshake() {
        let w = rfc8448_wire();

        let transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(
                rfc8448::hex_arr::<32>(rfc8448::C_AP),
                rfc8448::hex_arr::<32>(rfc8448::S_AP),
            )
            .build()
            .unwrap();

        // Version detected from ServerHello supported_versions.
        assert_eq!(transcript.version(), TlsVersion::V1_3);
        assert!(transcript.client_finished().is_none());
        assert!(transcript.server_finished().is_none());
        assert!(transcript.cf_vd().is_none());
        assert!(transcript.sf_vd().is_none());

        // The 1.3-only key-schedule transcript hashes are populated: `h2`
        // (set_sh_hash input) is the published RFC 8448 value, and `h3`
        // (set_sf_hash input, the `c ap traffic` derive hash) matches too.
        // These are `None` for TLS 1.2 (asserted in `test_parse_into_transcript`
        // implicitly: the 1.2 path leaves them unset).
        const RFC8448_H3: &str = "9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13";
        assert_eq!(
            transcript.tls13_sh_hash(),
            Some(rfc8448::hex_arr::<32>(rfc8448::H2))
        );
        assert_eq!(
            transcript.tls13_sf_hash(),
            Some(rfc8448::hex_arr::<32>(RFC8448_H3))
        );

        // The certificate chain was extracted from the decrypted flight.
        let certs = transcript.server_cert_chain().expect("cert chain parsed");
        assert_eq!(certs.len(), 1);
        assert!(!certs[0].0.is_empty());

        // The binding is V1_3 with a non-zero transcript hash and the RFC 8448
        // CertificateVerify scheme (rsa_pss_rsae_sha256).
        let CertBinding::V1_3(binding) = transcript.certificate_binding() else {
            panic!("expected a TLS 1.3 certificate binding");
        };
        assert_ne!(binding.cv_transcript_hash, [0u8; 32]);
        assert_eq!(binding.sig_scheme, SignatureScheme13::RsaPssRsaeSha256);

        // App epoch: exactly one record per direction, sequence restarts at 0,
        // no explicit nonce, 16-byte tag, and the full inner ciphertext.
        assert_eq!(transcript.sent().len(), 1);
        assert_eq!(transcript.recv().len(), 1);
        let sent0 = &transcript.sent()[0];
        assert_eq!(sent0.seq, 0);
        assert!(sent0.explicit_nonce().is_none());
        assert_eq!(sent0.tag.as_ref().unwrap().len(), 16);
        assert_eq!(sent0.typ, ContentType::ApplicationData);
        // The recv app-epoch record is the NewSessionTicket (inner type
        // handshake), decrypted with the application traffic secrets.
        assert_eq!(transcript.recv()[0].typ, ContentType::Handshake);

        // The plaintext transcript holds the 50-byte client payload; the server
        // NewSessionTicket is filtered out (handshake, not application data).
        let app = transcript.to_transcript().unwrap();
        let expected_sent: Vec<u8> = (0u8..=0x31).collect();
        assert_eq!(app.sent(), expected_sent.as_slice());
        assert!(app.received().is_empty());
    }

    #[test]
    fn test_tls13_client_auth_with_certificate() {
        let w = synthetic_tls13_wire(true, true);
        let (transcript, handshake_transcript, handshake_raw) = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets([0x33; 32], [0x44; 32])
            .build_with_tls13_evidence()
            .unwrap();

        assert_eq!(transcript.version(), TlsVersion::V1_3);
        assert_eq!(transcript.server_cert_chain().unwrap()[0].0, w.server_cert);
        let CertBinding::V1_3(binding) = transcript.certificate_binding() else {
            panic!("expected TLS 1.3 certificate binding");
        };
        assert_eq!(binding.cv_transcript_hash, w.cv_transcript_hash);
        assert_eq!(binding.sig_scheme, SignatureScheme13::RsaPssRsaeSha256);
        assert_eq!(transcript.tls13_sh_hash(), Some(w.sh_hash));
        assert_eq!(transcript.tls13_sf_hash(), Some(w.sf_hash));
        assert_eq!(
            handshake_transcript.unwrap().server_finished_hash(),
            w.sf_hash
        );

        // The disclosed raw handshake retains the full client flight,
        // including the client Certificate and CertificateVerify, for the
        // presentation verifier to open later.
        let raw = handshake_raw.unwrap();
        assert_eq!(raw.sent(), w.tls_sent.as_slice());
        let binding =
            crate::tls13::Tls13KeyExchangeBinding::from_raw(raw.sent(), raw.server_hello())
                .unwrap();
        Tls13HandshakeEvidence {
            time: 0,
            sent: raw.sent(),
            server_hello: raw.server_hello(),
            flight: raw.flight(),
            key_exchange_binding: &binding,
            c_hs: w.c_hs,
            s_hs: w.s_hs,
            expected_sh_hash: w.sh_hash,
            expected_sf_hash: w.sf_hash,
            expected_flight_commitment: raw.flight_commitment(),
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap();
    }

    #[test]
    fn test_tls13_client_auth_accepts_empty_client_certificate() {
        let w = synthetic_tls13_wire(true, false);
        let transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets([0x33; 32], [0x44; 32])
            .build()
            .unwrap();
        assert_eq!(transcript.version(), TlsVersion::V1_3);
    }

    #[test]
    fn test_tls13_client_auth_rejects_missing_client_certificate() {
        let w = synthetic_tls13_wire(true, true);
        let records = parse_raw_records(&w.tls_sent).unwrap();
        assert_eq!(records.len(), 4); // ClientHello + Certificate + CV + Finished
        let (c_key, c_iv) = traffic_keys(&w.c_hs);

        // Drop the client Certificate, re-sealing the remaining CV and
        // Finished records at sequence numbers 0 and 1 so they decrypt.
        let cv_inner = decrypt_record_inner(&c_key, &c_iv, 1, &records[2].payload.0).unwrap();
        let fin_inner = decrypt_record_inner(&c_key, &c_iv, 2, &records[3].payload.0).unwrap();
        let mut stripped = records[0].clone().encode();
        stripped.extend_from_slice(&rfc8448::record(
            0x17,
            &seal_record_inner(&c_key, &c_iv, 0, &cv_inner),
        ));
        stripped.extend_from_slice(&rfc8448::record(
            0x17,
            &seal_record_inner(&c_key, &c_iv, 1, &fin_inner),
        ));

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&stripped)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets([0x33; 32], [0x44; 32])
            .build()
            .unwrap_err();
        assert!(
            err.to_string().contains("expected client Certificate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_tls13_client_auth_rejects_wrong_client_finished_hash() {
        // Rebuild a client auth wire whose client Finished is computed over h3
        // (ignoring the client auth messages), which must be rejected.
        use tls_core::msgs::handshake::CertificateRequestPayloadTLS13;
        let ch_bytes = rfc8448::hex(rfc8448::CLIENT_HELLO_MSG);
        let sh_bytes = rfc8448::hex(rfc8448::SERVER_HELLO_MSG);
        let c_hs = [0x11; 32];
        let s_hs = [0x22; 32];
        let (s_key, s_iv) = traffic_keys(&s_hs);
        let mut server_stream = Vec::new();
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::EncryptedExtensions,
            HandshakePayload::EncryptedExtensions(Vec::new()),
        ));
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::CertificateRequest,
            HandshakePayload::CertificateRequestTLS13(CertificateRequestPayloadTLS13 {
                context: PayloadU8::new(Vec::new()),
                extensions: vec![CertReqExtension::SignatureAlgorithms(vec![
                    SignatureScheme::RSA_PSS_SHA256,
                ])],
            }),
        ));
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::Certificate,
            HandshakePayload::CertificateTLS13(CertificatePayloadTLS13 {
                context: PayloadU8::new(Vec::new()),
                entries: vec![CertificateEntry::new(Certificate(vec![1, 2, 3]))],
            }),
        ));
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::CertificateVerify,
            HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                SignatureScheme::RSA_PSS_SHA256,
                vec![0xaa; 8],
            )),
        ));
        let sf_input_hash = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream]);
        server_stream.extend_from_slice(&handshake_message(
            HandshakeType::Finished,
            HandshakePayload::Finished(Payload::new(
                verify_data(&finished_key(&s_hs), &sf_input_hash).to_vec(),
            )),
        ));
        let h3 = sha256_concat(&[&ch_bytes, &sh_bytes, &server_stream]);

        let mut client_records = Vec::new();
        let (c_key, c_iv) = traffic_keys(&c_hs);
        let mut seq = 0u64;
        let mut push = |message: Vec<u8>| {
            let mut inner = message;
            inner.push(HANDSHAKE_INNER_TYPE);
            let body = seal_record_inner(&c_key, &c_iv, seq, &inner);
            seq += 1;
            client_records.extend_from_slice(&rfc8448::record(0x17, &body));
        };
        push(handshake_message(
            HandshakeType::Certificate,
            HandshakePayload::CertificateTLS13(CertificatePayloadTLS13 {
                context: PayloadU8::new(Vec::new()),
                entries: vec![CertificateEntry::new(Certificate(vec![1, 2, 3]))],
            }),
        ));
        push(handshake_message(
            HandshakeType::CertificateVerify,
            HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                SignatureScheme::RSA_PSS_SHA256,
                vec![0xbb; 8],
            )),
        ));
        push(handshake_message(
            HandshakeType::Finished,
            HandshakePayload::Finished(Payload::new(
                verify_data(&finished_key(&c_hs), &h3).to_vec(),
            )),
        ));

        let mut tls_sent = rfc8448::record(0x16, &ch_bytes);
        tls_sent.extend_from_slice(&client_records);
        let mut server_inner = server_stream;
        server_inner.push(HANDSHAKE_INNER_TYPE);
        let server_record =
            rfc8448::record(0x17, &seal_record_inner(&s_key, &s_iv, 0, &server_inner));
        let mut tls_recv = rfc8448::record(0x16, &sh_bytes);
        tls_recv.extend_from_slice(&server_record);

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&tls_sent)
            .tls_recv(&tls_recv)
            .handshake_secrets(c_hs, s_hs)
            .tls13_app_secrets([0x33; 32], [0x44; 32])
            .build()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("client Finished verify_data mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_tls13_handshake_transcript_disclosure() {
        let w = rfc8448_wire();

        let (transcript, handshake_transcript) = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(
                rfc8448::hex_arr::<32>(rfc8448::C_AP),
                rfc8448::hex_arr::<32>(rfc8448::S_AP),
            )
            .build_with_handshake_transcript()
            .unwrap();

        let handshake_transcript = handshake_transcript.expect("TLS 1.3 transcript is available");
        let expected_hash = transcript.tls13_sf_hash().unwrap();
        assert_eq!(handshake_transcript.server_finished_hash(), expected_hash);
    }

    #[test]
    fn test_tls13_builder_exposes_handshake_evidence() {
        use crate::{
            tls13::{Tls13HandshakeEvidence, Tls13KeyExchangeBinding},
            transcript::tls13_flight_commitment,
        };

        let w = rfc8448_wire();
        let (transcript, handshake_transcript, handshake_raw) = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(
                rfc8448::hex_arr::<32>(rfc8448::C_AP),
                rfc8448::hex_arr::<32>(rfc8448::S_AP),
            )
            .build_with_tls13_evidence()
            .unwrap();

        let handshake_transcript = handshake_transcript.expect("transcript is available");
        let raw = handshake_raw.expect("raw handshake evidence is available");
        let expected_hash = transcript.tls13_sf_hash().unwrap();
        assert_eq!(handshake_transcript.server_finished_hash(), expected_hash);

        // Raw evidence excludes application-epoch records and separates the
        // plaintext ServerHello from the encrypted server flight.
        let ch = rfc8448::record(0x16, &rfc8448::hex(rfc8448::CLIENT_HELLO_MSG));
        let sh = rfc8448::record(0x16, &rfc8448::hex(rfc8448::SERVER_HELLO_MSG));
        let flight = rfc8448::record(0x17, &rfc8448::hex(rfc8448::SERVER_FLIGHT_RECORD));
        let client_fin = rfc8448::record(0x17, &rfc8448::hex(rfc8448::CLIENT_FINISHED_RECORD));
        assert_eq!(raw.sent(), [ch, client_fin].concat().as_slice());
        assert_eq!(raw.server_hello(), sh.as_slice());
        assert_eq!(raw.flight(), &[flight]);
        assert_eq!(
            raw.flight_commitment(),
            tls13_flight_commitment(raw.flight())
        );

        // The extracted raw evidence is sufficient for the shared verification
        // seam to reconstruct the same transcript and identity binding.
        let binding = Tls13KeyExchangeBinding::from_raw(raw.sent(), raw.server_hello()).unwrap();
        let verified = Tls13HandshakeEvidence {
            time: 0,
            sent: raw.sent(),
            server_hello: raw.server_hello(),
            flight: raw.flight(),
            key_exchange_binding: &binding,
            c_hs: w.c_hs,
            s_hs: w.s_hs,
            expected_sh_hash: transcript.tls13_sh_hash().unwrap(),
            expected_sf_hash: expected_hash,
            expected_flight_commitment: raw.flight_commitment(),
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap();
        assert_eq!(
            verified.transcript().certificate_binding(),
            transcript.certificate_binding()
        );
    }

    #[test]
    fn test_tls13_build_requires_application_framing() {
        let w = rfc8448_wire();

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .build()
            .unwrap_err();

        assert!(
            err.to_string().contains("application framing requires"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_tls13_seq_must_start_at_zero() {
        let record = |seq| {
            Record::tls13(
                seq,
                ContentType::ApplicationData,
                None,
                Some(0),
                Vec::new(),
                None,
            )
        };

        assert!(validate_tls13_seq(&[]).is_ok());
        assert!(validate_tls13_seq(&[record(0), record(1)]).is_ok());
        assert!(validate_tls13_seq(&[record(1)]).is_err());
        assert!(validate_tls13_seq(&[record(0), record(0)]).is_err());
    }

    #[test]
    fn test_peek_tls_version_and_sh_hash_tls13() {
        let w = rfc8448_wire();

        // The pre-parse learns the negotiated version and `h2` from the
        // plaintext wire records alone (no handshake secrets needed) — the
        // verifier's entry point into the 1.3 finalize flow.
        let (version, h2) = peek_tls_version_and_sh_hash(&w.tls_sent, &w.tls_recv).unwrap();
        assert_eq!(version, TlsVersion::V1_3);
        assert_eq!(h2, rfc8448::hex_arr::<32>(rfc8448::H2));
    }

    #[test]
    fn test_tls13_build_rejects_wrong_handshake_secret() {
        let mut w = rfc8448_wire();
        // Corrupt the server handshake secret: the AEAD tag must fail.
        w.s_hs[0] ^= 0x01;

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .build();

        assert!(err.is_err());
    }

    #[test]
    fn test_tls13_build_rejects_tampered_finished() {
        let mut w = rfc8448_wire();
        // Flip a byte inside the server flight ciphertext (after the SH record
        // and the 5-byte flight header): the AEAD tag check must fail.
        let sh_len = 5 + rfc8448::hex(rfc8448::SERVER_HELLO_MSG).len();
        let target = sh_len + 5 + 10;
        w.tls_recv[target] ^= 0x01;

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .build();

        assert!(err.is_err());
    }

    #[test]
    fn test_tls13_build_rejects_trailing_handshake_data_after_finished() {
        let w = rfc8448_wire();

        // Rebuild the server flight record with an extra, structurally valid
        // handshake message inserted after Finished, but before the inner
        // content type. Finished must be terminal; the builder must reject it
        // instead of using the first Finished for `h3` and ignoring the rest.
        let (s_key, s_iv) = traffic_keys(&rfc8448::hex_arr::<32>(rfc8448::S_HS));
        let flight_body = rfc8448::hex(rfc8448::SERVER_FLIGHT_RECORD);
        let inner =
            super::super::super::tls13_crypto::decrypt_record_inner(&s_key, &s_iv, 0, &flight_body)
                .expect("decrypt RFC 8448 server flight");

        let type_pos = inner
            .iter()
            .rposition(|&b| b != 0)
            .expect("inner content type");
        assert_eq!(inner[type_pos], 0x16);

        // HandshakeType::EncryptedExtensions (0x08), body = empty u16
        // extension list.
        let trailing = [0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
        let mut tampered_inner = inner[..type_pos].to_vec();
        tampered_inner.extend_from_slice(&trailing);
        tampered_inner.extend_from_slice(&inner[type_pos..]);

        let tampered_body =
            super::super::super::tls13_crypto::seal_record_inner(&s_key, &s_iv, 0, &tampered_inner);

        let sh_len = 5 + rfc8448::hex(rfc8448::SERVER_HELLO_MSG).len();
        let flight_len = 5 + flight_body.len();
        let mut tls_recv = Vec::new();
        tls_recv.extend_from_slice(&w.tls_recv[..sh_len]);
        tls_recv.extend_from_slice(&rfc8448::record(0x17, &tampered_body));
        tls_recv.extend_from_slice(&w.tls_recv[sh_len + flight_len..]);

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .build()
            .expect_err("trailing handshake data after Finished must be rejected");

        assert!(
            err.to_string()
                .contains("trailing handshake data after server Finished"),
            "unexpected error: {err}"
        );
    }

    /// Prover inner-plaintext recovery: given
    /// the application traffic secrets, the builder decrypts the app-epoch
    /// records and frames each one's `typ`/`plaintext`/`content_len` from its
    /// recovered inner plaintext — an application-data record (sent) and a
    /// NewSessionTicket (recv, excluded from the application transcript).
    #[test]
    fn test_tls13_prover_recovers_inner_plaintext() {
        let w = rfc8448_wire();
        let c_ap = rfc8448::hex_arr::<32>(rfc8448::C_AP);
        let s_ap = rfc8448::hex_arr::<32>(rfc8448::S_AP);

        let transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(c_ap, s_ap)
            .build()
            .unwrap();

        // Sent: one application_data record, content `0x00..=0x31` (50 bytes),
        // no padding -> content_len == inner ciphertext length minus the type.
        assert_eq!(transcript.sent().len(), 1);
        let sent0 = &transcript.sent()[0];
        assert_eq!(sent0.typ, ContentType::ApplicationData);
        let expected_sent: Vec<u8> = (0u8..=0x31).collect();
        assert_eq!(sent0.content_len(), Some(expected_sent.len()));
        assert_eq!(sent0.plaintext.as_deref(), Some(expected_sent.as_slice()));
        assert_eq!(sent0.content_len(), Some(sent0.ciphertext.len() - 1));

        // Recv: the NewSessionTicket, classified as handshake (inner 0x16) and
        // recovered, but excluded from the application transcript.
        assert_eq!(transcript.recv().len(), 1);
        let recv0 = &transcript.recv()[0];
        assert_eq!(recv0.typ, ContentType::Handshake);
        assert!(recv0.content_len().is_some());
        assert!(recv0.plaintext.is_some());

        let app = transcript.to_transcript().unwrap();
        assert_eq!(app.sent(), expected_sent.as_slice());
        assert!(app.received().is_empty());
    }

    /// Metadata channel round-trip + verifier framing: the
    /// prover exports the per-record metadata, it round-trips through the wire
    /// codec, and the verifier (with no application keys) frames its transcript
    /// to the *same* `typ`/`content_len` as the prover — holding no plaintext.
    #[test]
    fn test_tls13_verifier_frames_from_metadata() {
        let w = rfc8448_wire();
        let c_ap = rfc8448::hex_arr::<32>(rfc8448::C_AP);
        let s_ap = rfc8448::hex_arr::<32>(rfc8448::S_AP);

        let prover = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(c_ap, s_ap)
            .build()
            .unwrap();
        let metadata = prover.tls13_record_metadata().unwrap();

        // Round-trip through bincode (the serio mux codec used by the seam).
        let bytes = bincode::serialize(&metadata).unwrap();
        let metadata: Tls13Metadata = bincode::deserialize(&bytes).unwrap();

        let verifier = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_record_meta(metadata)
            .build()
            .unwrap();

        for (p, v) in prover.sent().iter().zip(verifier.sent()) {
            assert_eq!(v.typ, p.typ);
            assert_eq!(v.content_len(), p.content_len());
            assert!(v.plaintext.is_none());
            assert_eq!(v.ciphertext, p.ciphertext);
        }
        for (p, v) in prover.recv().iter().zip(verifier.recv()) {
            assert_eq!(v.typ, p.typ);
            assert_eq!(v.content_len(), p.content_len());
            assert!(v.plaintext.is_none());
            assert_eq!(v.ciphertext, p.ciphertext);
        }
    }

    #[test]
    fn test_tls13_record_metadata_rejects_tls12_transcript() {
        let transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(SENT)
            .tls_recv(RECV)
            .app_sent(APP_SENT)
            .app_recv(APP_RECV)
            .build()
            .unwrap();
        assert_eq!(transcript.version(), TlsVersion::V1_2);

        let err = transcript.tls13_record_metadata().unwrap_err();
        assert!(
            err.to_string()
                .contains("only valid for a TLS 1.3 transcript"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_tls13_record_metadata_requires_content_len() {
        let w = rfc8448_wire();
        let c_ap = rfc8448::hex_arr::<32>(rfc8448::C_AP);
        let s_ap = rfc8448::hex_arr::<32>(rfc8448::S_AP);

        let mut transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(c_ap, s_ap)
            .build()
            .unwrap();

        // A built 1.3 transcript always has this set; clear it to exercise the
        // explicit invariant check instead of the old silent fallback.
        transcript.recv[0].body =
            crate::transcript::record::RecordBody::Tls13 { content_len: None };

        let err = transcript.tls13_record_metadata().unwrap_err();
        assert!(
            err.to_string().contains("TLS 1.3 content_len"),
            "unexpected error: {err}"
        );
    }

    /// `parse_records_tls13` framing on synthetic, self-sealed records that
    /// include *padding* and a non-application-data inner type, across the
    /// three framing modes. The `Decrypt` (prover) and `Inner` (pre-decrypted)
    /// modes recover the content + boundary; the `Meta` (verifier) mode frames
    /// the same `typ`/`content_len` from the declared metadata without keys.
    #[test]
    fn test_tls13_parse_records_framing_synthetic() {
        let (key, iv) = traffic_keys(&rfc8448::hex_arr::<32>(rfc8448::C_AP));

        // (inner type, content_len, padding) per app-epoch record.
        let specs = [(0x17u8, 40usize, 5usize), (0x16u8, 20usize, 3usize)];

        let mut wire = Vec::new();
        let mut metas = Vec::new();
        for (seq, &(typ, content_len, pad)) in specs.iter().enumerate() {
            let content: Vec<u8> = (0..content_len).map(|i| (seq * 100 + i) as u8).collect();
            let mut inner = content.clone();
            inner.push(typ);
            inner.resize(content_len + 1 + pad, 0u8);
            let body =
                super::super::super::tls13_crypto::seal_record_inner(&key, &iv, seq as u64, &inner);
            wire.extend_from_slice(&rfc8448::record(0x17, &body));
            metas.push(Tls13RecordMeta {
                typ,
                content_len: content_len as u16,
            });
        }

        let records = parse_raw_records(&wire).unwrap();

        // Prover (decrypt) and verifier (metadata) framing must agree on
        // `typ`/`content_len`; only the prover recovers the plaintext.
        let by_decrypt =
            parse_records_tls13(&records, Tls13Framing::Decrypt { key, iv }, 0).unwrap();
        let by_meta = parse_records_tls13(&records, Tls13Framing::Meta(&metas), 0).unwrap();

        for (i, &(typ, content_len, _pad)) in specs.iter().enumerate() {
            let expected_typ = inner_content_type(typ);
            assert_eq!(by_decrypt[i].typ, expected_typ);
            assert_eq!(by_decrypt[i].content_len(), Some(content_len));
            assert_eq!(
                by_decrypt[i].plaintext.as_ref().map(|p| p.len()),
                Some(content_len)
            );

            assert_eq!(by_meta[i].typ, expected_typ);
            assert_eq!(by_meta[i].content_len(), Some(content_len));
            assert!(by_meta[i].plaintext.is_none());
        }

        // A metadata list whose length disagrees with the records is rejected.
        let short = [metas[0]];
        assert!(parse_records_tls13(&records, Tls13Framing::Meta(&short), 0).is_err());

        // A declared content length that exceeds the inner plaintext is rejected.
        let bad = [
            metas[0],
            Tls13RecordMeta {
                typ: 0x16,
                content_len: 10_000,
            },
        ];
        assert!(parse_records_tls13(&records, Tls13Framing::Meta(&bad), 0).is_err());
    }

    #[test]
    fn test_tls13_parse_records_rejects_short_and_zero_inner_plaintext() {
        let (key, iv) = traffic_keys(&rfc8448::hex_arr::<32>(rfc8448::C_AP));

        // A record body shorter than the 16-byte tag is rejected before framing.
        let short_wire = rfc8448::record(0x17, &[0u8; 15]);
        let short_records = parse_raw_records(&short_wire).unwrap();
        let meta = [Tls13RecordMeta {
            typ: 0x17,
            content_len: 0,
        }];
        assert!(parse_records_tls13(&short_records, Tls13Framing::Meta(&meta), 0).is_err());

        // Decrypted inner plaintext that is all zero padding has no inner type.
        let body = super::super::super::tls13_crypto::seal_record_inner(&key, &iv, 0, &[0u8; 8]);
        let wire = rfc8448::record(0x17, &body);
        let records = parse_raw_records(&wire).unwrap();
        let err = parse_records_tls13(&records, Tls13Framing::Decrypt { key, iv }, 0).unwrap_err();
        assert!(err.to_string().contains("all zero padding"));
    }

    #[test]
    fn test_tls13_parse_records_meta_accepts_exact_content_boundary() {
        let (key, iv) = traffic_keys(&rfc8448::hex_arr::<32>(rfc8448::C_AP));

        // No padding: inner = 4 content bytes || 0x17, so inner_len == 5.
        let content = [1u8, 2, 3, 4];
        let mut inner = content.to_vec();
        inner.push(0x17);
        let body = super::super::super::tls13_crypto::seal_record_inner(&key, &iv, 0, &inner);
        let wire = rfc8448::record(0x17, &body);
        let records = parse_raw_records(&wire).unwrap();

        let ok = [Tls13RecordMeta {
            typ: 0x17,
            content_len: 4,
        }];
        let framed = parse_records_tls13(&records, Tls13Framing::Meta(&ok), 0).unwrap();
        assert_eq!(framed[0].content_len(), Some(4));
        assert_eq!(framed[0].typ, ContentType::ApplicationData);

        // content_len == inner_len would leave no room for the inner type.
        let bad = [Tls13RecordMeta {
            typ: 0x17,
            content_len: 5,
        }];
        assert!(parse_records_tls13(&records, Tls13Framing::Meta(&bad), 0).is_err());
    }

    #[test]
    fn test_tls13_build_rejects_tampered_app_record() {
        let mut w = rfc8448_wire();
        // Flip a byte in the client application record (the last record sent).
        let last = w.tls_sent.len() - 1;
        w.tls_sent[last] ^= 0x01;

        let err = TlsTranscript::builder()
            .time(0)
            .tls_sent(&w.tls_sent)
            .tls_recv(&w.tls_recv)
            .handshake_secrets(w.c_hs, w.s_hs)
            .tls13_app_secrets(
                rfc8448::hex_arr::<32>(rfc8448::C_AP),
                rfc8448::hex_arr::<32>(rfc8448::S_AP),
            )
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("crypto error") || err.to_string().contains("tag"));
    }

    /// Record-hiding via a zero inner type: a prover declares `typ = 0x00` and
    /// a `content_len` pointing into a real application-data record's zero
    /// padding. The byte at that boundary is `0x00`, so the `type ||
    /// padding` suffix proof passes, yet the record is classified
    /// non-application-data and dropped from the transcript with no gap,
    /// hiding server-sent bytes. The verifier must reject a zero inner
    /// type.
    #[test]
    fn test_tls13_meta_rejects_zero_inner_type() {
        let (key, iv) = traffic_keys(&rfc8448::hex_arr::<32>(rfc8448::C_AP));

        // One genuine application-data record: 40 content bytes, 0x17 type, 5
        // bytes of zero padding. Inner = content || 0x17 || 0x00*5 (len 46).
        let content_len = 40usize;
        let mut inner: Vec<u8> = (0..content_len as u8).collect();
        inner.push(0x17);
        inner.resize(content_len + 1 + 5, 0u8);
        let body = super::super::super::tls13_crypto::seal_record_inner(&key, &iv, 0, &inner);
        let wire = rfc8448::record(0x17, &body);
        let records = parse_raw_records(&wire).unwrap();

        // Honest metadata frames it as application_data at the true boundary.
        let honest = [Tls13RecordMeta {
            typ: 0x17,
            content_len: content_len as u16,
        }];
        let framed = parse_records_tls13(&records, Tls13Framing::Meta(&honest), 0).unwrap();
        assert_eq!(framed[0].typ, ContentType::ApplicationData);

        // Attack: typ = 0x00, content_len one byte past the real 0x17 marker
        // (into the zero padding). 41 <= inner_len - 1, so the existing
        // upper-bound check does not catch it.
        let attack = [Tls13RecordMeta {
            typ: 0x00,
            content_len: (content_len + 1) as u16,
        }];
        assert!(
            parse_records_tls13(&records, Tls13Framing::Meta(&attack), 0).is_err(),
            "verifier must reject inner type 0x00 (record-hiding attack)"
        );
    }

    /// The resumable (O(total)) `handshake_flight_complete` must return the
    /// same result as a from-scratch scan at every prefix of an
    /// incrementally-grown flight — the cursor changes complexity, not
    /// behavior.
    #[test]
    fn handshake_flight_complete_resumable_matches_full_scan() {
        fn msg(typ: u8, body_len: usize) -> Vec<u8> {
            let mut m = vec![typ];
            m.extend_from_slice(&(body_len as u32).to_be_bytes()[1..]); // 3-byte length
            m.resize(4 + body_len, 0u8);
            m
        }
        let fin = HandshakeType::Finished.get_u8();
        let mut flight = Vec::new();
        flight.extend(msg(0x0b, 30)); // Certificate
        flight.extend(msg(0x0f, 20)); // CertificateVerify
        flight.extend(msg(fin, 12)); // Finished

        // Feed byte by byte; the persistent cursor must agree with a fresh scan
        // at every prefix.
        let mut cursor = 0usize;
        for end in 0..=flight.len() {
            let prefix = &flight[..end];
            let mut fresh = 0usize;
            assert_eq!(
                handshake_flight_complete(prefix, &mut cursor),
                handshake_flight_complete(prefix, &mut fresh),
                "resumable scan diverges from full scan at prefix len {end}"
            );
        }
        // Only true once Finished is fully present.
        assert!(handshake_flight_complete(&flight, &mut cursor));
        assert!(!handshake_flight_complete(
            &flight[..flight.len() - 1],
            &mut 0
        ));
    }
}
