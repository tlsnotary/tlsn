//! TLS 1.2 transcript construction.

use const_oid::db::rfc5912;
use rustls_pki_types as pki_types;
use sha2::{Digest, Sha256};
use spki::der::{Decode, oid::ObjectIdentifier};
use tls_core::{
    cipher::TAG_LEN,
    msgs::{
        codec::Reader,
        enums::{
            CipherSuite, ContentType as TlsContentType, HandshakeType, NamedGroup, ProtocolVersion,
            SignatureScheme,
        },
        handshake::{HandshakeMessagePayload, HandshakePayload, KeyExchangeAlgorithm},
        message::OpaqueMessage,
    },
};

use crate::{
    connection::{
        CertBinding, CertBindingV1_2, HandshakeData, KeyType, ServerEphemKey, ServerSignature,
        SignatureAlgorithm, TlsVersion,
    },
    webpki::CertificateDer,
};

use super::super::{
    ContentType, ParsedTls12Handshake, Record, Tls12Transcript, TlsTranscript, TlsTranscriptBody,
    TlsTranscriptBuilder, TlsTranscriptError,
};
use super::common::{
    HandshakeMsgInfo, extract_client_sni, extract_client_sni_from_client_hello,
    scan_handshake_messages, validate_seq,
};

#[derive(Debug, Clone)]
pub(crate) struct SfHashInput {
    pub(crate) sent_hs_bytes: Vec<u8>,
    pub(crate) recv_hs_bytes: Vec<u8>,
    pub(crate) sent_ch_end: usize,
    pub(crate) recv_shd_end: usize,
}

const NONCE_LEN: usize = 8;

/// Collect the pre-CCS handshake byte stream and decode it into
/// individual handshake messages.
fn parse_handshake_stream(
    records: &[OpaqueMessage],
) -> Result<(Vec<u8>, Vec<HandshakeMessagePayload>), TlsTranscriptError> {
    let handshake_bytes = collect_handshake_bytes_pre_ccs(records);

    let mut reader = Reader::init(&handshake_bytes);
    let mut messages = Vec::new();
    while reader.any_left() {
        let msg = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_2)
            .ok_or_else(|| TlsTranscriptError::parse("failed to parse handshake message"))?;
        messages.push(msg);
    }
    Ok((handshake_bytes, messages))
}

fn read_handshake_message(
    reader: &mut Reader,
    what: &str,
) -> Result<HandshakeMessagePayload, TlsTranscriptError> {
    HandshakeMessagePayload::read_version(reader, ProtocolVersion::TLSv1_2).ok_or_else(|| {
        TlsTranscriptError::parse(format!(
            "failed to parse {what} in TLS 1.2 handshake transcript"
        ))
    })
}

/// Strictly parses a canonical TLS 1.2 handshake transcript
/// (`ClientHello..client Finished`) into its authenticated facts.
pub(crate) fn parse_tls12_handshake_transcript(
    bytes: &[u8],
) -> Result<ParsedTls12Handshake, TlsTranscriptError> {
    if bytes.is_empty() {
        return Err(TlsTranscriptError::parse(
            "empty TLS 1.2 handshake transcript",
        ));
    }

    let mut reader = Reader::init(bytes);
    let mut sent = Vec::new();
    let mut recv = Vec::new();

    let client_hello = read_handshake_message(&mut reader, "ClientHello")?;
    let sni = match &client_hello.payload {
        HandshakePayload::ClientHello(ch) => extract_client_sni_from_client_hello(ch)?,
        _ => {
            return Err(TlsTranscriptError::parse(
                "first TLS 1.2 handshake message is not ClientHello",
            ));
        }
    };
    sent.push(client_hello);

    let server_hello = read_handshake_message(&mut reader, "ServerHello")?;
    let server_hello_payload = match &server_hello.payload {
        HandshakePayload::ServerHello(sh) => sh,
        _ => {
            return Err(TlsTranscriptError::parse(
                "expected ServerHello after ClientHello",
            ));
        }
    };
    if server_hello_payload.legacy_version != ProtocolVersion::TLSv1_2 {
        return Err(TlsTranscriptError::parse(
            "ServerHello does not select TLS 1.2",
        ));
    }
    if !matches!(
        server_hello_payload.cipher_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    ) {
        return Err(TlsTranscriptError::parse(format!(
            "unsupported TLS 1.2 cipher suite: {:?}",
            server_hello_payload.cipher_suite
        )));
    }
    recv.push(server_hello);

    let certificate = read_handshake_message(&mut reader, "Certificate")?;
    let has_certs = match &certificate.payload {
        HandshakePayload::Certificate(certs) => !certs.is_empty(),
        _ => {
            return Err(TlsTranscriptError::parse(
                "expected Certificate after ServerHello",
            ));
        }
    };
    if !has_certs {
        return Err(TlsTranscriptError::parse(
            "server Certificate chain is empty",
        ));
    }
    recv.push(certificate);

    let next = read_handshake_message(&mut reader, "CertificateStatus or ServerKeyExchange")?;
    let next = if matches!(&next.payload, HandshakePayload::CertificateStatus(_)) {
        recv.push(next);
        read_handshake_message(&mut reader, "ServerKeyExchange")?
    } else {
        next
    };
    if !matches!(&next.payload, HandshakePayload::ServerKeyExchange(_)) {
        return Err(TlsTranscriptError::parse(
            "expected ServerKeyExchange in TLS 1.2 handshake transcript",
        ));
    }
    recv.push(next);

    let next = read_handshake_message(&mut reader, "CertificateRequest or ServerHelloDone")?;
    let (next, certificate_requested) =
        if matches!(&next.payload, HandshakePayload::CertificateRequest(_)) {
            recv.push(next);
            (
                read_handshake_message(&mut reader, "ServerHelloDone")?,
                true,
            )
        } else {
            (next, false)
        };
    if !matches!(&next.payload, HandshakePayload::ServerHelloDone) {
        return Err(TlsTranscriptError::parse(
            "expected ServerHelloDone in TLS 1.2 handshake transcript",
        ));
    }
    recv.push(next);

    if certificate_requested {
        let client_certificate = read_handshake_message(&mut reader, "client Certificate")?;
        let client_cert_nonempty = match &client_certificate.payload {
            HandshakePayload::Certificate(certs) => !certs.is_empty(),
            _ => {
                return Err(TlsTranscriptError::parse(
                    "expected client Certificate after CertificateRequest",
                ));
            }
        };
        sent.push(client_certificate);

        if client_cert_nonempty {
            let certificate_verify = read_handshake_message(&mut reader, "CertificateVerify")?;
            if !matches!(
                &certificate_verify.payload,
                HandshakePayload::CertificateVerify(_)
            ) {
                return Err(TlsTranscriptError::parse(
                    "expected CertificateVerify after client Certificate",
                ));
            }
            sent.push(certificate_verify);
        }
    }

    let client_key_exchange = read_handshake_message(&mut reader, "ClientKeyExchange")?;
    match &client_key_exchange.payload {
        HandshakePayload::ClientKeyExchange(payload) if !payload.0.is_empty() => {
            sent.push(client_key_exchange);
        }
        _ => {
            return Err(TlsTranscriptError::parse(
                "expected non-empty ClientKeyExchange in TLS 1.2 handshake transcript",
            ));
        }
    }

    let client_finished = read_handshake_message(&mut reader, "client Finished")?;
    let client_finished_vd: [u8; 12] = match &client_finished.payload {
        HandshakePayload::Finished(verify_data) => {
            verify_data.0.as_slice().try_into().map_err(|_| {
                TlsTranscriptError::parse("TLS 1.2 client Finished verify data must be 12 bytes")
            })?
        }
        _ => {
            return Err(TlsTranscriptError::parse(
                "expected client Finished as last handshake message in TLS 1.2 transcript",
            ));
        }
    };
    sent.push(client_finished);

    if reader.any_left() {
        return Err(TlsTranscriptError::parse(
            "trailing bytes after client Finished in TLS 1.2 handshake transcript",
        ));
    }

    let (version, handshake) = extract_handshake(&sent, &recv)?;
    if version != TlsVersion::V1_2 {
        return Err(TlsTranscriptError::parse(
            "TLS 1.2 handshake transcript does not select TLS 1.2",
        ));
    }

    Ok(ParsedTls12Handshake {
        sni,
        handshake,
        client_finished_vd,
    })
}

/// Validate handshake-message bounds and compute the two
/// digests `cf_hash` and `session_hash`, and the cached
/// inputs needed to derive `sf_hash` later from `cf_vd`.
fn compute_handshake_hashes(
    sent_hs_bytes: Vec<u8>,
    recv_hs_bytes: Vec<u8>,
    sent_msgs: &[HandshakeMsgInfo],
    recv_msgs: &[HandshakeMsgInfo],
) -> Result<([u8; 32], [u8; 32], SfHashInput), TlsTranscriptError> {
    let client_hello = sent_msgs
        .first()
        .ok_or_else(|| TlsTranscriptError::parse("missing ClientHello in sent handshake stream"))?;
    if client_hello.typ != HandshakeType::ClientHello {
        return Err(TlsTranscriptError::parse(
            "first sent handshake message is not ClientHello",
        ));
    }
    let ckx = sent_msgs
        .iter()
        .find(|m| m.typ == HandshakeType::ClientKeyExchange)
        .ok_or_else(|| TlsTranscriptError::parse("missing ClientKeyExchange"))?;
    if !recv_msgs
        .iter()
        .any(|m| m.typ == HandshakeType::ServerHello)
    {
        return Err(TlsTranscriptError::parse("missing ServerHello"));
    }
    let shd = recv_msgs
        .iter()
        .find(|m| m.typ == HandshakeType::ServerHelloDone)
        .ok_or_else(|| TlsTranscriptError::parse("missing ServerHelloDone"))?;

    let sent_ch_end = client_hello.end;
    let recv_shd_end = shd.end;

    // session_hash: ClientHello → server flight (ServerHello..ServerHelloDone)
    // → client flight up to and including ClientKeyExchange.
    let mut hasher = Sha256::new();
    hasher.update(&sent_hs_bytes[..sent_ch_end]);
    hasher.update(&recv_hs_bytes);
    hasher.update(&sent_hs_bytes[sent_ch_end..ckx.end]);
    let session_hash: [u8; 32] = hasher.finalize().into();

    // cf_hash: ClientHello → server first flight (..ServerHelloDone)
    // → remaining client flight (ClientKeyExchange and, when client
    // auth is active, CertificateVerify).
    let mut hasher = Sha256::new();
    hasher.update(&sent_hs_bytes[..sent_ch_end]);
    hasher.update(&recv_hs_bytes[..recv_shd_end]);
    hasher.update(&sent_hs_bytes[sent_ch_end..]);
    let cf_hash: [u8; 32] = hasher.finalize().into();

    Ok((
        cf_hash,
        session_hash,
        SfHashInput {
            sent_hs_bytes,
            recv_hs_bytes,
            sent_ch_end,
            recv_shd_end,
        },
    ))
}

/// Concatenate the payload bytes of all handshake records appearing
/// before the first ChangeCipherSpec. These are the plaintext
/// handshake bytes as they appeared on the wire.
fn collect_handshake_bytes_pre_ccs(records: &[OpaqueMessage]) -> Vec<u8> {
    let mut handshake_bytes = Vec::new();
    for record in records {
        if record.typ == TlsContentType::ChangeCipherSpec {
            break;
        }
        if record.typ == TlsContentType::Handshake {
            handshake_bytes.extend_from_slice(&record.payload.0);
        }
    }
    handshake_bytes
}

/// Split an encrypted TLS record payload into nonce / ciphertext / tag.
fn split_into_record(
    seq: u64,
    payload: &[u8],
    typ: TlsContentType,
) -> Result<Record, TlsTranscriptError> {
    let typ = ContentType::from(typ);

    if payload.len() < NONCE_LEN + TAG_LEN {
        return Err(TlsTranscriptError::parse("encrypted record too short"));
    }

    Ok(Record::tls12(
        seq,
        typ,
        None,
        payload[..NONCE_LEN].to_vec(),
        payload[NONCE_LEN..payload.len() - TAG_LEN].to_vec(),
        Some(payload[payload.len() - TAG_LEN..].to_vec()),
    ))
}

/// Extract the full handshake data from parsed handshake messages.
fn extract_handshake(
    sent_hs: &[HandshakeMessagePayload],
    recv_hs: &[HandshakeMessagePayload],
) -> Result<(TlsVersion, HandshakeData), TlsTranscriptError> {
    let (version, server_random) = extract_server_hello_data(recv_hs)?;
    let client_random = extract_client_random(sent_hs)?;
    let certs = extract_certs(recv_hs)?;
    let (server_ephemeral_key, sig) = extract_server_key_exchange(recv_hs, &certs)?;

    let binding = CertBinding::V1_2(CertBindingV1_2 {
        client_random,
        server_random,
        server_ephemeral_key,
    });

    let handshake = HandshakeData {
        certs,
        sig,
        binding,
    };

    Ok((version, handshake))
}

/// Extract the TLS version and server random from the ServerHello message.
fn extract_server_hello_data(
    recv_hs: &[HandshakeMessagePayload],
) -> Result<(TlsVersion, [u8; 32]), TlsTranscriptError> {
    let server_hello = recv_hs
        .iter()
        .find_map(|msg| match &msg.payload {
            HandshakePayload::ServerHello(sh) => Some(sh),
            _ => None,
        })
        .ok_or_else(|| TlsTranscriptError::parse("missing ServerHello"))?;

    let version = TlsVersion::try_from(server_hello.legacy_version)
        .map_err(|e| TlsTranscriptError::parse(format!("unsupported TLS version: {e}")))?;

    Ok((version, server_hello.random.0))
}

fn extract_client_random(
    sent_hs: &[HandshakeMessagePayload],
) -> Result<[u8; 32], TlsTranscriptError> {
    let client_hello = sent_hs
        .iter()
        .find_map(|msg| match &msg.payload {
            HandshakePayload::ClientHello(ch) => Some(ch),
            _ => None,
        })
        .ok_or_else(|| TlsTranscriptError::parse("missing ClientHello"))?;

    Ok(client_hello.random.0)
}

fn extract_certs(
    recv_hs: &[HandshakeMessagePayload],
) -> Result<Vec<CertificateDer>, TlsTranscriptError> {
    let cert_payload = recv_hs
        .iter()
        .find_map(|msg| match &msg.payload {
            HandshakePayload::Certificate(certs) => Some(certs),
            _ => None,
        })
        .ok_or_else(|| TlsTranscriptError::parse("missing Certificate"))?;

    Ok(cert_payload
        .iter()
        .map(|cert| CertificateDer(cert.0.clone()))
        .collect())
}

fn extract_server_key_exchange(
    recv_hs: &[HandshakeMessagePayload],
    certs: &[CertificateDer],
) -> Result<(ServerEphemKey, ServerSignature), TlsTranscriptError> {
    let ske = recv_hs
        .iter()
        .find_map(|msg| match &msg.payload {
            HandshakePayload::ServerKeyExchange(ske) => Some(ske),
            _ => None,
        })
        .ok_or_else(|| TlsTranscriptError::parse("missing ServerKeyExchange"))?;

    let ecdhe = ske
        .unwrap_given_kxa(&KeyExchangeAlgorithm::ECDHE)
        .ok_or_else(|| TlsTranscriptError::parse("failed to parse ECDHE ServerKeyExchange"))?;

    let typ = match ecdhe.params.curve_params.named_group {
        NamedGroup::secp256r1 => KeyType::SECP256R1,
        NamedGroup::secp384r1 => KeyType::SECP384R1,
        group => {
            return Err(TlsTranscriptError::parse(format!(
                "unsupported key exchange group: {group:?}"
            )));
        }
    };

    let key = ServerEphemKey {
        typ,
        key: ecdhe.params.public.0.clone(),
    };

    let alg = map_signature_scheme(ecdhe.dss.scheme, certs)?;
    let sig = ServerSignature {
        alg,
        sig: ecdhe.dss.sig.0.clone(),
    };

    Ok((key, sig))
}

/// Map a TLS `SignatureScheme` to our `SignatureAlgorithm`.
///
/// For ECDSA in TLS 1.2 the scheme only specifies the hash, not the curve.
/// The curve is determined from the end-entity certificate's public key.
fn map_signature_scheme(
    scheme: SignatureScheme,
    certs: &[CertificateDer],
) -> Result<SignatureAlgorithm, TlsTranscriptError> {
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => Ok(SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256),
        SignatureScheme::RSA_PKCS1_SHA384 => Ok(SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384),
        SignatureScheme::RSA_PKCS1_SHA512 => Ok(SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512),
        SignatureScheme::RSA_PSS_SHA256 => {
            Ok(SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY)
        }
        SignatureScheme::RSA_PSS_SHA384 => {
            Ok(SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY)
        }
        SignatureScheme::RSA_PSS_SHA512 => {
            Ok(SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY)
        }
        SignatureScheme::ED25519 => Ok(SignatureAlgorithm::ED25519),
        // In TLS 1.2, ECDSA schemes specify only the hash — the curve
        // comes from the server certificate's public key.
        SignatureScheme::ECDSA_NISTP256_SHA256 => {
            let curve_oid = extract_ec_curve_oid(certs)?;
            match curve_oid {
                oid if oid == rfc5912::SECP_256_R_1 => {
                    Ok(SignatureAlgorithm::ECDSA_NISTP256_SHA256)
                }
                oid if oid == rfc5912::SECP_384_R_1 => {
                    Ok(SignatureAlgorithm::ECDSA_NISTP384_SHA256)
                }
                _ => Err(TlsTranscriptError::parse(format!(
                    "unsupported EC curve: {curve_oid}"
                ))),
            }
        }
        SignatureScheme::ECDSA_NISTP384_SHA384 => {
            let curve_oid = extract_ec_curve_oid(certs)?;
            match curve_oid {
                oid if oid == rfc5912::SECP_256_R_1 => {
                    Ok(SignatureAlgorithm::ECDSA_NISTP256_SHA384)
                }
                oid if oid == rfc5912::SECP_384_R_1 => {
                    Ok(SignatureAlgorithm::ECDSA_NISTP384_SHA384)
                }
                _ => Err(TlsTranscriptError::parse(format!(
                    "unsupported EC curve: {curve_oid}"
                ))),
            }
        }
        _ => Err(TlsTranscriptError::parse(format!(
            "unsupported signature scheme: {scheme:?}"
        ))),
    }
}

/// Extract the EC curve OID from the end-entity certificate's SPKI.
fn extract_ec_curve_oid(certs: &[CertificateDer]) -> Result<ObjectIdentifier, TlsTranscriptError> {
    let ee_cert = certs
        .first()
        .ok_or_else(|| TlsTranscriptError::parse("missing end-entity certificate"))?;

    let cert = pki_types::CertificateDer::from(ee_cert.0.as_slice());
    let ee = webpki::EndEntityCert::try_from(&cert)
        .map_err(|e| TlsTranscriptError::parse(format!("invalid end-entity certificate: {e}")))?;
    let spki_der = ee.subject_public_key_info();
    let spki = spki::SubjectPublicKeyInfoRef::from_der(spki_der.as_ref())
        .map_err(|e| TlsTranscriptError::parse(format!("invalid SPKI: {e}")))?;
    spki.algorithm
        .parameters
        .ok_or_else(|| TlsTranscriptError::parse("missing EC curve parameters in SPKI"))?
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| TlsTranscriptError::parse(format!("failed to decode EC curve OID: {e}")))
}

fn validate_finished_record(value: &Record) -> Result<(), TlsTranscriptError> {
    if !matches!(value.typ, ContentType::Handshake) {
        return Err(TlsTranscriptError::validation(format!(
            "first record expected to be a handshake finished message, but has type {:?}",
            value.typ
        )));
    }
    if value.seq != 0 {
        return Err(TlsTranscriptError::validation(format!(
            "first record should have sequence number 0, but has {}",
            value.seq
        )));
    }

    if let Some(payload) = &value.plaintext {
        let mut reader = Reader::init(payload);
        let payload = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_2)
            .ok_or_else(|| {
                TlsTranscriptError::validation("expected finished record but record is malformed")
            })?;

        if !matches!(payload.payload, HandshakePayload::Finished(_)) {
            return Err(TlsTranscriptError::validation("expected finished record"));
        }
    }

    Ok(())
}

/// Parses records and adds plaintext to application data records.
fn parse_records(
    records: &[OpaqueMessage],
    app_data: Option<&[u8]>,
) -> Result<Vec<Record>, TlsTranscriptError> {
    let mut parsed = Vec::new();

    // Parse finished record.
    let ccs = records
        .iter()
        .position(|r| r.typ == TlsContentType::ChangeCipherSpec)
        .ok_or_else(|| TlsTranscriptError::missing("ccs record is missing"))?;
    let raw_finished = records
        .get(ccs + 1)
        .ok_or_else(|| TlsTranscriptError::parse("missing Finished record after CCS"))?;

    let payload = &raw_finished.payload.0;
    if payload.len() < NONCE_LEN + TAG_LEN {
        return Err(TlsTranscriptError::parse("encrypted record too short"));
    }

    let typ = raw_finished.typ.into();
    if !matches!(typ, ContentType::Handshake) {
        return Err(TlsTranscriptError::validation(format!(
            "expected content type handshake for finished record, but got {typ:?}"
        )));
    }

    let finished_record = Record::tls12(
        0,
        ContentType::Handshake,
        None,
        payload[..NONCE_LEN].to_vec(),
        payload[NONCE_LEN..payload.len() - TAG_LEN].to_vec(),
        Some(payload[payload.len() - TAG_LEN..].to_vec()),
    );
    parsed.push(finished_record);

    // Now parse app data and skip CCS and the Finished record.
    let mut consumed = 0;
    for (seq, record) in (1u64..).zip(records.iter().skip(ccs + 2)) {
        let mut rec = split_into_record(seq, &record.payload.0, record.typ)?;

        if rec.typ == ContentType::ApplicationData
            && let Some(app_data) = app_data
        {
            let cipher_len = rec.ciphertext.len();
            if app_data[consumed..].len() >= cipher_len {
                rec.plaintext = Some(app_data[consumed..consumed + cipher_len].to_vec());
                consumed += cipher_len;
            } else {
                return Err(TlsTranscriptError::parse(
                    "insufficient plaintext application data",
                ));
            }
        }
        parsed.push(rec);
    }

    Ok(parsed)
}

impl<'a> TlsTranscriptBuilder<'a> {
    /// Builds a TLS 1.2 [`TlsTranscript`].
    pub(super) fn build_v1_2(
        mut self,
        time: u64,
        sent_raw: Option<Vec<OpaqueMessage>>,
        recv_raw: Option<Vec<OpaqueMessage>>,
    ) -> Result<TlsTranscript, TlsTranscriptError> {
        let client_sni = extract_client_sni(sent_raw.as_deref())?;
        let (cf_hash, session_hash, sf_hash) = if let Some(sent_raw) = &sent_raw
            && let Some(recv_raw) = &recv_raw
        {
            let (cf_hash, session_hash, sf_hash) =
                self.parse_handshake_components(sent_raw, recv_raw)?;
            (Some(cf_hash), Some(session_hash), Some(sf_hash))
        } else {
            (None, None, None)
        };

        let sent = if let Some(records_sent) = self.records_sent {
            let client_finished = records_sent
                .first()
                .expect("client finished record should be available");
            validate_finished_record(client_finished)?;
            records_sent
        } else if let Some(sent_raw) = sent_raw {
            parse_records(&sent_raw, self.app_sent)?
        } else {
            return Err(TlsTranscriptError::missing("sent records"));
        };
        validate_seq(&sent)?;

        let recv = if let Some(records_recv) = self.records_recv {
            let server_finished = records_recv
                .first()
                .expect("server finished record should be available");
            validate_finished_record(server_finished)?;
            records_recv
        } else if let Some(recv_raw) = recv_raw {
            parse_records(&recv_raw, self.app_recv)?
        } else {
            return Err(TlsTranscriptError::missing("recv records"));
        };
        validate_seq(&recv)?;

        if self.version.is_none() {
            return Err(TlsTranscriptError::missing("version"));
        }
        let certificate_binding = self
            .certificate_binding
            .ok_or_else(|| TlsTranscriptError::missing("certificate binding"))?;

        let transcript = TlsTranscript {
            time,
            server_signature: self.server_signature,
            server_cert_chain: self.server_cert_chain,
            client_sni,
            sent,
            recv,
            body: TlsTranscriptBody::Tls12(Tls12Transcript {
                certificate_binding,
                cf_hash,
                session_hash,
                sf_hash,
                server_finished_transcript_hash: self.server_finished_transcript_hash,
            }),
        };

        Ok(transcript)
    }
    /// Parse the pre-CCS handshake from both directions.
    fn parse_handshake_components(
        &mut self,
        sent_records: &[OpaqueMessage],
        recv_records: &[OpaqueMessage],
    ) -> Result<([u8; 32], [u8; 32], SfHashInput), TlsTranscriptError> {
        let (sent_hs_bytes, sent_hs) = parse_handshake_stream(sent_records)?;
        let (recv_hs_bytes, recv_hs) = parse_handshake_stream(recv_records)?;

        let (version, handshake) = extract_handshake(&sent_hs, &recv_hs)?;

        let sent_msgs = scan_handshake_messages(&sent_hs_bytes)?;
        let recv_msgs = scan_handshake_messages(&recv_hs_bytes)?;
        let (cf_hash, session_hash, sf_hash_input) =
            compute_handshake_hashes(sent_hs_bytes, recv_hs_bytes, &sent_msgs, &recv_msgs)?;

        if self.version.is_none() {
            self.version = Some(version);
        }
        if self.server_signature.is_none() {
            self.server_signature = Some(handshake.sig);
        }
        if self.server_cert_chain.is_none() {
            self.server_cert_chain = Some(handshake.certs);
        }
        if self.certificate_binding.is_none() {
            self.certificate_binding = Some(handshake.binding);
        }

        Ok((cf_hash, session_hash, sf_hash_input))
    }
}

#[cfg(test)]
mod tests {
    use super::super::common::parse_raw_records;
    use super::*;
    use crate::transcript::{ServerFinishedTranscriptHash, Tls12HandshakeTranscript};
    use tls_core::{
        key,
        msgs::{
            base::Payload,
            codec::Codec,
            enums::{CipherSuite, Compression, HandshakeType, ProtocolVersion},
            handshake::{
                ClientExtension, ClientHelloPayload, DigitallySignedStruct, ECDHEServerKeyExchange,
                Random, ServerECDHParams, ServerHelloPayload, ServerKeyExchangePayload, SessionID,
            },
        },
    };
    use tls_server_fixture::SERVER_CERT_DER;

    // Pre-generated TLS 1.2 transcript fixtures. Captured once from a real
    // handshake against `tls_server_fixture::bind_test_server` followed by
    // four `msgN` records (each padded to 1024 bytes) echoed as "hello".
    // The server certificate is `tls_server_fixture::SERVER_CERT_DER`, so
    // regenerate these files if that cert ever changes.
    const SENT: &[u8] = include_bytes!("../../fixtures/tls_sent.bin");
    const RECV: &[u8] = include_bytes!("../../fixtures/tls_recv.bin");
    const APP_SENT: &[u8] = include_bytes!("../../fixtures/tls_app_sent.bin");
    const APP_RECV: &[u8] = include_bytes!("../../fixtures/tls_app_recv.bin");
    const MSG_COUNT: usize = 4;

    fn server_key_exchange_message(group: NamedGroup, pubkey: Vec<u8>) -> HandshakeMessagePayload {
        let ecdhe = ECDHEServerKeyExchange {
            params: ServerECDHParams::new(group, &pubkey),
            dss: DigitallySignedStruct::new(SignatureScheme::RSA_PKCS1_SHA256, vec![1, 2, 3]),
        };
        let mut bytes = Vec::new();
        ecdhe.encode(&mut bytes);

        HandshakeMessagePayload {
            typ: HandshakeType::ServerKeyExchange,
            payload: HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Unknown(
                Payload::new(bytes),
            )),
        }
    }

    #[test]
    fn test_parse_tls12_handshake_transcript() {
        use crate::transcript::{ServerFinishedTranscriptHash, Tls12HandshakeTranscript};
        use tls_core::{
            key::Certificate,
            msgs::{
                enums::{CipherSuite, Compression, ProtocolVersion},
                handshake::{
                    ClientExtension, ClientHelloPayload, Random, ServerHelloPayload, SessionID,
                },
            },
        };

        let client_hello = HandshakeMessagePayload {
            typ: HandshakeType::ClientHello,
            payload: HandshakePayload::ClientHello(ClientHelloPayload {
                client_version: ProtocolVersion::TLSv1_2,
                random: Random([1; 32]),
                session_id: SessionID::empty(),
                cipher_suites: vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                compression_methods: vec![Compression::Null],
                extensions: vec![ClientExtension::make_sni(
                    pki_types::DnsName::try_from("example.com")
                        .unwrap()
                        .to_owned(),
                )],
            }),
        };
        let server_hello = HandshakeMessagePayload {
            typ: HandshakeType::ServerHello,
            payload: HandshakePayload::ServerHello(ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random([2; 32]),
                session_id: SessionID::empty(),
                cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                compression_method: Compression::Null,
                extensions: vec![],
            }),
        };
        let certificate = HandshakeMessagePayload {
            typ: HandshakeType::Certificate,
            payload: HandshakePayload::Certificate(vec![Certificate(SERVER_CERT_DER.to_vec())]),
        };
        let server_key_exchange =
            server_key_exchange_message(NamedGroup::secp256r1, vec![0x04; 65]);
        let server_hello_done = HandshakeMessagePayload {
            typ: HandshakeType::ServerHelloDone,
            payload: HandshakePayload::ServerHelloDone,
        };
        let client_key_exchange = HandshakeMessagePayload {
            typ: HandshakeType::ClientKeyExchange,
            payload: HandshakePayload::ClientKeyExchange(Payload::new(vec![0x04; 65])),
        };
        let client_finished = HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: HandshakePayload::Finished(Payload::new(vec![0xAA; 12])),
        };

        let messages = [
            client_hello,
            server_hello,
            certificate,
            server_key_exchange,
            server_hello_done,
            client_key_exchange,
            client_finished,
        ];
        let mut transcript_bytes = Vec::new();
        for message in &messages {
            transcript_bytes.extend_from_slice(&message.get_encoding());
        }

        let expected_hash =
            ServerFinishedTranscriptHash::new(Sha256::digest(&transcript_bytes).into());
        let parsed = Tls12HandshakeTranscript::new(transcript_bytes.clone())
            .verify(&expected_hash)
            .unwrap();
        assert_eq!(parsed.sni().unwrap().to_string(), "example.com");
        assert_eq!(parsed.handshake().certs.len(), 1);
        assert_eq!(parsed.handshake().certs[0].0, SERVER_CERT_DER);
        assert_eq!(parsed.handshake().sig.sig, vec![1, 2, 3]);
        assert_eq!(parsed.client_finished_vd(), &[0xAA; 12]);
        let CertBinding::V1_2(binding) = &parsed.handshake().binding else {
            panic!("expected TLS 1.2 binding");
        };
        assert_eq!(binding.client_random, [1; 32]);
        assert_eq!(binding.server_random, [2; 32]);

        let wrong_hash = ServerFinishedTranscriptHash::new([0; 32]);
        assert!(
            Tls12HandshakeTranscript::new(transcript_bytes.clone())
                .verify(&wrong_hash)
                .is_err()
        );

        transcript_bytes.push(0);
        let trailing_hash =
            ServerFinishedTranscriptHash::new(Sha256::digest(&transcript_bytes).into());
        assert!(
            Tls12HandshakeTranscript::new(transcript_bytes)
                .verify(&trailing_hash)
                .is_err()
        );
    }

    #[test]
    fn test_extract_server_key_exchange_p384() {
        let pubkey = vec![0x04; 97];
        let certs = vec![CertificateDer(SERVER_CERT_DER.to_vec())];

        let (key, sig) = extract_server_key_exchange(
            &[server_key_exchange_message(
                NamedGroup::secp384r1,
                pubkey.clone(),
            )],
            &certs,
        )
        .unwrap();

        assert_eq!(key.typ, KeyType::SECP384R1);
        assert_eq!(key.key, pubkey);
        assert_eq!(sig.alg, SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256);
        assert_eq!(sig.sig, vec![1, 2, 3]);
    }

    #[test]
    fn test_extract_server_key_exchange_rejects_unsupported_group() {
        let certs = vec![CertificateDer(SERVER_CERT_DER.to_vec())];
        let err = extract_server_key_exchange(
            &[server_key_exchange_message(
                NamedGroup::secp521r1,
                vec![0x04; 133],
            )],
            &certs,
        )
        .unwrap_err();

        assert!(err.to_string().contains("unsupported key exchange group"));
    }

    #[test]
    fn test_parse_handshake() {
        let transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(SENT)
            .tls_recv(RECV)
            .build()
            .unwrap();

        assert_eq!(transcript.version(), TlsVersion::V1_2);

        // Certificate chain should contain the server cert.
        let certs = transcript.server_cert_chain().expect("cert chain parsed");
        assert_eq!(certs[0].0, SERVER_CERT_DER);

        // Signature algorithm should be an RSA variant.
        let alg = &transcript.server_signature().expect("signature parsed").alg;
        assert!(
            matches!(
                alg,
                SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256
                    | SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384
                    | SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512
                    | SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY
                    | SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY
                    | SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY
            ),
            "expected RSA signature algorithm, got {alg:?}"
        );

        // CertBinding should be V1_2 with valid values.
        let CertBinding::V1_2(binding) = transcript.certificate_binding() else {
            panic!("expected a TLS 1.2 certificate binding");
        };

        assert_ne!(binding.client_random, [0u8; 32]);
        assert_ne!(binding.server_random, [0u8; 32]);
        assert_eq!(binding.server_ephemeral_key.typ, KeyType::SECP256R1);
        // Uncompressed EC point: 65 bytes, starts with 0x04.
        assert_eq!(binding.server_ephemeral_key.key.len(), 65);
        assert_eq!(binding.server_ephemeral_key.key[0], 0x04);
    }

    #[test]
    fn test_parse_app_records() {
        let sent_raw = parse_raw_records(SENT).unwrap();
        let recv_raw = parse_raw_records(RECV).unwrap();
        let sent_records = parse_records(&sent_raw, Some(APP_SENT)).unwrap();
        let recv_records = parse_records(&recv_raw, Some(APP_RECV)).unwrap();

        // Sent records: 5 messages, finshed record and 4 app records
        assert_eq!(sent_records.len(), MSG_COUNT + 1);
        for (i, record) in sent_records.iter().enumerate() {
            let expected_seq = (i) as u64;
            if i == 0 {
                assert_eq!(record.typ, ContentType::Handshake);
            } else {
                assert_eq!(record.typ, ContentType::ApplicationData);
            }
            assert_eq!(record.seq, expected_seq);
            assert_eq!(record.explicit_nonce().unwrap().len(), 8);
            assert!(!record.ciphertext.is_empty());
            assert_eq!(record.tag.as_ref().unwrap().len(), 16);
        }

        // Recv records: 5 messages, finshed record and 4 app records
        assert_eq!(recv_records.len(), MSG_COUNT + 1);
        for (i, record) in recv_records.iter().enumerate() {
            let expected_seq = (i) as u64;
            assert_eq!(record.seq, expected_seq);
            if i == 0 {
                assert_eq!(record.typ, ContentType::Handshake);
            } else {
                assert_eq!(record.typ, ContentType::ApplicationData);
            }
            assert_eq!(record.explicit_nonce().unwrap().len(), 8);
            assert!(!record.ciphertext.is_empty());
            assert_eq!(record.tag.as_ref().unwrap().len(), 16);
        }
    }

    #[test]
    fn test_parse_into_transcript() {
        let transcript = TlsTranscript::builder()
            .time(0)
            .tls_sent(SENT)
            .tls_recv(RECV)
            .app_sent(APP_SENT)
            .app_recv(APP_RECV)
            .build()
            .unwrap();

        assert_eq!(transcript.version(), TlsVersion::V1_2);
        assert!(transcript.server_cert_chain().is_some());
        assert!(transcript.server_signature().is_some());

        // Finished verify-data records have content type Handshake.
        assert!(
            !transcript
                .client_finished()
                .expect("client finished record should be present")
                .ciphertext
                .is_empty()
        );
        assert!(
            !transcript
                .server_finished()
                .expect("server finished record should be present")
                .ciphertext
                .is_empty()
        );

        // 1 finished record and 4 app data records each
        assert_eq!(transcript.sent().len(), MSG_COUNT + 1);
        assert_eq!(transcript.recv().len(), MSG_COUNT + 1);
        assert_eq!(transcript.sent()[0].seq, 0);
        assert_eq!(transcript.recv()[0].seq, 0);
    }

    fn client_hello(sni: bool) -> HandshakeMessagePayload {
        let extensions = if sni {
            vec![ClientExtension::make_sni(
                pki_types::DnsName::try_from("example.com")
                    .unwrap()
                    .to_owned(),
            )]
        } else {
            vec![]
        };
        HandshakeMessagePayload {
            typ: HandshakeType::ClientHello,
            payload: HandshakePayload::ClientHello(ClientHelloPayload {
                client_version: ProtocolVersion::TLSv1_2,
                random: Random([1; 32]),
                session_id: SessionID::empty(),
                cipher_suites: vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                compression_methods: vec![Compression::Null],
                extensions,
            }),
        }
    }

    fn server_hello(version: ProtocolVersion, suite: CipherSuite) -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::ServerHello,
            payload: HandshakePayload::ServerHello(ServerHelloPayload {
                legacy_version: version,
                random: Random([2; 32]),
                session_id: SessionID::empty(),
                cipher_suite: suite,
                compression_method: Compression::Null,
                extensions: vec![],
            }),
        }
    }

    fn certificate(certs: Vec<key::Certificate>) -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::Certificate,
            payload: HandshakePayload::Certificate(certs),
        }
    }

    fn server_hello_done() -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::ServerHelloDone,
            payload: HandshakePayload::ServerHelloDone,
        }
    }

    fn client_key_exchange(bytes: Vec<u8>) -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::ClientKeyExchange,
            payload: HandshakePayload::ClientKeyExchange(Payload::new(bytes)),
        }
    }

    fn client_finished(vd: Vec<u8>) -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: HandshakePayload::Finished(Payload::new(vd)),
        }
    }

    fn encode(messages: &[HandshakeMessagePayload]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for message in messages {
            bytes.extend_from_slice(&message.get_encoding());
        }
        bytes
    }

    fn base_messages() -> Vec<HandshakeMessagePayload> {
        vec![
            client_hello(true),
            server_hello(
                ProtocolVersion::TLSv1_2,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ),
            certificate(vec![key::Certificate(SERVER_CERT_DER.to_vec())]),
            server_key_exchange_message(NamedGroup::secp256r1, vec![0x04; 65]),
            server_hello_done(),
            client_key_exchange(vec![0x04; 65]),
            client_finished(vec![0xAA; 12]),
        ]
    }

    fn parse(bytes: &[u8]) -> Result<ParsedTls12Handshake, TlsTranscriptError> {
        let hash = ServerFinishedTranscriptHash::new(Sha256::digest(bytes).into());
        Tls12HandshakeTranscript::new(bytes.to_vec()).verify(&hash)
    }

    #[test]
    fn tls12_parser_accepts_certificate_status_and_client_auth() {
        let mut messages = base_messages();
        // Insert CertificateStatus after Certificate and CertificateRequest
        // before ServerHelloDone, plus client Certificate/CertificateVerify.
        messages.insert(
            3,
            HandshakeMessagePayload {
                typ: HandshakeType::CertificateStatus,
                payload: HandshakePayload::CertificateStatus(
                    tls_core::msgs::handshake::CertificateStatus::new(vec![1, 2, 3]),
                ),
            },
        );
        messages.insert(
            5,
            HandshakeMessagePayload {
                typ: HandshakeType::CertificateRequest,
                payload: HandshakePayload::CertificateRequest(
                    tls_core::msgs::handshake::CertificateRequestPayload {
                        certtypes: vec![],
                        sigschemes: vec![SignatureScheme::RSA_PKCS1_SHA256],
                        canames: vec![],
                    },
                ),
            },
        );
        let cke_pos = messages
            .iter()
            .position(|m| matches!(m.payload, HandshakePayload::ClientKeyExchange(_)))
            .unwrap();
        messages.insert(
            cke_pos,
            HandshakeMessagePayload {
                typ: HandshakeType::CertificateVerify,
                payload: HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                    SignatureScheme::RSA_PKCS1_SHA256,
                    vec![9, 9],
                )),
            },
        );
        messages.insert(
            cke_pos,
            certificate(vec![key::Certificate(SERVER_CERT_DER.to_vec())]),
        );

        let bytes = encode(&messages);
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.handshake().certs[0].0, SERVER_CERT_DER);
        assert_eq!(parsed.client_finished_vd(), &[0xAA; 12]);
    }

    #[test]
    fn tls12_parser_accepts_empty_client_certificate_without_verify() {
        let messages = base_messages();
        let shd_pos = messages
            .iter()
            .position(|m| matches!(m.payload, HandshakePayload::ServerHelloDone))
            .unwrap();
        let mut with_cert_request = base_messages();
        with_cert_request.insert(
            shd_pos,
            HandshakeMessagePayload {
                typ: HandshakeType::CertificateRequest,
                payload: HandshakePayload::CertificateRequest(
                    tls_core::msgs::handshake::CertificateRequestPayload {
                        certtypes: vec![],
                        sigschemes: vec![SignatureScheme::RSA_PKCS1_SHA256],
                        canames: vec![],
                    },
                ),
            },
        );
        let cke_pos = with_cert_request
            .iter()
            .position(|m| matches!(m.payload, HandshakePayload::ClientKeyExchange(_)))
            .unwrap();
        with_cert_request.insert(cke_pos, certificate(vec![]));
        parse(&encode(&with_cert_request)).unwrap();

        // Removing the client Certificate when requested is rejected.
        let mut missing = base_messages();
        let shd_pos = missing
            .iter()
            .position(|m| matches!(m.payload, HandshakePayload::ServerHelloDone))
            .unwrap();
        missing.insert(
            shd_pos,
            HandshakeMessagePayload {
                typ: HandshakeType::CertificateRequest,
                payload: HandshakePayload::CertificateRequest(
                    tls_core::msgs::handshake::CertificateRequestPayload {
                        certtypes: vec![],
                        sigschemes: vec![SignatureScheme::RSA_PKCS1_SHA256],
                        canames: vec![],
                    },
                ),
            },
        );
        assert!(parse(&encode(&missing)).is_err());
    }

    #[test]
    fn tls12_parser_rejects_invalid_handshake_shapes() {
        assert!(parse(&[]).is_err());

        let mut messages = base_messages();
        messages.swap(0, 1);
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages[1] = server_hello(
            ProtocolVersion::TLSv1_1,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        );
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages[1] = server_hello(
            ProtocolVersion::TLSv1_2,
            CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        );
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages[2] = certificate(vec![]);
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages.remove(3);
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages[4] = client_key_exchange(vec![]);
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages[5] = client_finished(vec![0xAA; 11]);
        assert!(parse(&encode(&messages)).is_err());

        let mut messages = base_messages();
        messages[4] = client_finished(vec![0xAA; 12]);
        assert!(parse(&encode(&messages)).is_err());

        let mut bytes = encode(&base_messages());
        bytes.push(0);
        assert!(parse(&bytes).is_err());
    }
}
