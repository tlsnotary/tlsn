//! Version-neutral TLS transcript parsing helpers shared by the builder
//! implementations.

use sha2::{Digest, Sha256};
use tls_core::msgs::{
    codec::Reader,
    enums::{ContentType as TlsContentType, HandshakeType, ProtocolVersion},
    handshake::{
        ClientHelloPayload, ConvertServerNameList, HandshakeMessagePayload, HandshakePayload,
    },
    message::OpaqueMessage,
};

use crate::connection::{DnsName, ServerName, TlsVersion};

use super::super::{Record, TlsTranscriptError};

/// Parse raw TLS record frames from a byte slice.
pub(super) fn parse_raw_records(bytes: &[u8]) -> Result<Vec<OpaqueMessage>, TlsTranscriptError> {
    let mut reader = Reader::init(bytes);
    let mut records = Vec::new();
    while reader.any_left() {
        let msg = OpaqueMessage::read(&mut reader)
            .map_err(|e| TlsTranscriptError::parse(format!("failed to read TLS record: {e:?}")))?;
        records.push(msg);
    }
    Ok(records)
}

/// Position information for a single handshake message inside a
/// concatenated handshake byte stream.
pub(super) struct HandshakeMsgInfo {
    pub(super) typ: HandshakeType,
    /// Exclusive end offset of the message (header + body) in the
    /// scanned byte stream.
    pub(super) end: usize,
}

/// Walk a concatenated handshake byte stream and return the
/// [`HandshakeMsgInfo`].
pub(super) fn scan_handshake_messages(
    bytes: &[u8],
) -> Result<Vec<HandshakeMsgInfo>, TlsTranscriptError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes.len() - pos < 4 {
            return Err(TlsTranscriptError::parse("truncated handshake header"));
        }
        let typ = HandshakeType::from(bytes[pos]);
        let len = u32::from_be_bytes([0, bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        let msg_end = pos + 4 + len;
        if msg_end > bytes.len() {
            return Err(TlsTranscriptError::parse(
                "handshake message length overflows buffer",
            ));
        }
        out.push(HandshakeMsgInfo { typ, end: msg_end });
        pos = msg_end;
    }
    Ok(out)
}

pub(super) fn validate_seq(records: &[Record]) -> Result<(), TlsTranscriptError> {
    for pair in records.windows(2) {
        if pair[1].seq <= pair[0].seq {
            return Err(TlsTranscriptError::validation(format!(
                "records must have strictly increasing sequence numbers, but got {} after {}",
                pair[1].seq, pair[0].seq,
            )));
        }
    }
    Ok(())
}

/// Peeks the negotiated TLS version and the TLS 1.3 ServerHello transcript
/// hash `h2 = H(ClientHello..ServerHello)` from the **plaintext** wire records,
/// without needing the handshake secrets.
///
/// This is the pre-parse the proxy finalize flow runs before building the full
/// transcript: the ZK key schedule must disclose `c_hs`/`s_hs` (which need
/// `h2`) before the handshake flight can be decrypted. The
/// verifier — which has no rustls connection — relies on this for both the
/// version and `h2`; the prover may instead take the version from
/// `conn.protocol_version()` and use this only for `h2`.
///
/// `h2` is the SHA-256 over the leading run of plaintext handshake records in
/// each direction (the ClientHello and the ServerHello). For a TLS 1.2
/// connection the returned hash is not meaningful (the recv leading run spans
/// ServerHello..ServerHelloDone); callers dispatch on the returned version and
/// only consume `h2` for TLS 1.3.
pub fn peek_tls_version_and_sh_hash(
    tls_sent: &[u8],
    tls_recv: &[u8],
) -> Result<(TlsVersion, [u8; 32]), TlsTranscriptError> {
    let sent_raw = parse_raw_records(tls_sent)?;
    let recv_raw = parse_raw_records(tls_recv)?;

    let version = detect_tls_version(&recv_raw)?
        .ok_or_else(|| TlsTranscriptError::parse("missing plaintext ServerHello"))?;

    let (ch_bytes, _) = leading_handshake_bytes(&sent_raw);
    let (sh_bytes, _) = leading_handshake_bytes(&recv_raw);
    if ch_bytes.is_empty() {
        return Err(TlsTranscriptError::parse("missing plaintext ClientHello"));
    }
    if sh_bytes.is_empty() {
        return Err(TlsTranscriptError::parse("missing plaintext ServerHello"));
    }

    let h2 = sha256_concat(&[&ch_bytes, &sh_bytes]);

    Ok((version, h2))
}

/// Detects the negotiated TLS version from the ServerHello.
///
/// Keys off the `supported_versions` extension (the `legacy_version` field is
/// `0x0303` even for TLS 1.3). Returns `Ok(None)` if no plaintext ServerHello
/// is present. A HelloRetryRequest is rejected.
pub(super) fn detect_tls_version(
    records: &[OpaqueMessage],
) -> Result<Option<TlsVersion>, TlsTranscriptError> {
    let Some(record) = records.iter().find(|r| r.typ == TlsContentType::Handshake) else {
        return Ok(None);
    };
    let mut reader = Reader::init(&record.payload.0);
    let Some(msg) = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_3)
    else {
        return Ok(None);
    };
    match msg.payload {
        HandshakePayload::ServerHello(sh) => {
            let version = sh.get_supported_versions().unwrap_or(sh.legacy_version);
            TlsVersion::try_from(version)
                .map(Some)
                .map_err(|e| TlsTranscriptError::parse(format!("unsupported TLS version: {e}")))
        }
        HandshakePayload::HelloRetryRequest(_) => Err(TlsTranscriptError::validation(
            "TLS 1.3 HelloRetryRequest is not supported",
        )),
        _ => Ok(None),
    }
}

/// Extracts the SNI hostname the client sent in the relayed ClientHello.
///
/// Returns `Ok(None)` only when no SNI was sent: no ClientHello to inspect, or
/// a ClientHello carrying no SNI extension (e.g. a connection to an IP literal,
/// which sends none). A ClientHello or SNI extension that is present but
/// unparseable is an anomaly an honest rustls client never produces, so it
/// fails closed (`Err`) rather than yielding `None`. Silently treating a
/// malformed ClientHello as "no SNI" would let a prover with a multi-SAN cert
/// skip the verifier's server-name binding. Derived from the wire bytes the
/// verifier relayed, so it is trustworthy (not prover-supplied metadata).
pub(super) fn extract_client_sni(
    sent_raw: Option<&[OpaqueMessage]>,
) -> Result<Option<ServerName>, TlsTranscriptError> {
    let Some(sent_raw) = sent_raw else {
        return Ok(None);
    };
    let (ch_bytes, _) = leading_handshake_bytes(sent_raw);
    if ch_bytes.is_empty() {
        return Ok(None);
    }
    let HandshakePayload::ClientHello(ch) =
        parse_single_handshake(&ch_bytes, "ClientHello")?.payload
    else {
        return Err(TlsTranscriptError::parse(
            "first relayed handshake message is not a ClientHello",
        ));
    };
    extract_client_sni_from_client_hello(&ch)
}

/// Extracts the SNI hostname from a parsed ClientHello.
pub(super) fn extract_client_sni_from_client_hello(
    ch: &ClientHelloPayload,
) -> Result<Option<ServerName>, TlsTranscriptError> {
    let Some(sni) = ch.get_sni_extension() else {
        // No SNI extension: an IP-literal connection sends none, so there is
        // nothing to bind. A present-but-malformed extension is rejected below.
        return Ok(None);
    };
    let dns = sni
        .get_single_hostname()
        .ok_or_else(|| TlsTranscriptError::parse("malformed ClientHello SNI extension"))?;
    let name = DnsName::try_from(dns.as_ref())
        .map_err(|_| TlsTranscriptError::parse("invalid SNI hostname"))?;
    Ok(Some(ServerName::Dns(name)))
}

/// Concatenates the payloads of the leading run of plaintext handshake records,
/// returning the bytes and the index of the first following record.
pub(super) fn leading_handshake_bytes(records: &[OpaqueMessage]) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let mut idx = 0;
    while let Some(record) = records.get(idx) {
        if record.typ != TlsContentType::Handshake {
            break;
        }
        bytes.extend_from_slice(&record.payload.0);
        idx += 1;
    }
    (bytes, idx)
}

/// Parses exactly one TLS 1.3 handshake message from `bytes`.
pub(super) fn parse_single_handshake(
    bytes: &[u8],
    what: &str,
) -> Result<HandshakeMessagePayload, TlsTranscriptError> {
    let mut reader = Reader::init(bytes);
    HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_3)
        .ok_or_else(|| TlsTranscriptError::parse(format!("failed to parse {what}")))
}

/// SHA-256 over the concatenation of `parts`.
pub(super) fn sha256_concat(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENT: &[u8] = include_bytes!("../../fixtures/tls_sent.bin");
    const RECV: &[u8] = include_bytes!("../../fixtures/tls_recv.bin");

    #[test]
    fn extract_client_sni_reads_relayed_sni() {
        use super::super::super::tls13_crypto::rfc8448;
        // The RFC 8448 §3 ClientHello carries SNI = "server".
        let ch = rfc8448::record(0x16, &rfc8448::hex(rfc8448::CLIENT_HELLO_MSG));
        let records = parse_raw_records(&ch).expect("parse ClientHello record");
        assert_eq!(
            extract_client_sni(Some(&records)).unwrap(),
            Some(ServerName::Dns("server".try_into().unwrap())),
        );
    }

    #[test]
    fn extract_client_sni_from_parsed_client_hello() {
        use super::super::super::tls13_crypto::rfc8448;
        use tls_core::msgs::{
            enums::{CipherSuite, Compression, ProtocolVersion},
            handshake::{ClientHelloPayload, Random, SessionID},
        };

        let bytes = rfc8448::hex(rfc8448::CLIENT_HELLO_MSG);
        let parsed = parse_single_handshake(&bytes, "ClientHello").unwrap();
        let HandshakePayload::ClientHello(hello) = parsed.payload else {
            panic!("expected ClientHello");
        };
        assert_eq!(
            extract_client_sni_from_client_hello(&hello).unwrap(),
            Some(ServerName::Dns("server".try_into().unwrap()))
        );

        let no_sni = ClientHelloPayload {
            client_version: ProtocolVersion::TLSv1_2,
            random: Random([0; 32]),
            session_id: SessionID::empty(),
            cipher_suites: vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            compression_methods: vec![Compression::Null],
            extensions: vec![],
        };
        assert_eq!(extract_client_sni_from_client_hello(&no_sni).unwrap(), None);
    }

    #[test]
    fn extract_client_sni_is_none_without_records() {
        assert_eq!(extract_client_sni(None).unwrap(), None);
    }

    #[test]
    fn extract_client_sni_rejects_unparseable_clienthello() {
        use super::super::super::tls13_crypto::rfc8448;
        // A handshake record whose ClientHello body is truncated (declares 255
        // bytes, carries none): an honest client never sends this. Failing open
        // (treating it as "no SNI") would let a prover skip the verifier's
        // server-name binding, so the builder must reject it.
        let ch = rfc8448::record(0x16, &[0x01, 0x00, 0x00, 0xFF]);
        let records = parse_raw_records(&ch).expect("parse handshake record");
        assert!(extract_client_sni(Some(&records)).is_err());
    }

    #[test]
    fn test_peek_tls_version_and_sh_hash_tls12() {
        // The pre-parse reports the TLS 1.2 version from a real 1.2 transcript;
        // the returned hash is not consumed for 1.2 (only the version is).
        let (version, _h2) = peek_tls_version_and_sh_hash(SENT, RECV).unwrap();
        assert_eq!(version, TlsVersion::V1_2);
    }

    #[test]
    fn parse_raw_records_rejects_malformed_streams() {
        let cases: &[(&str, &[u8])] = &[
            // Truncated 5-byte record header.
            ("short header", &[0x17, 0x03, 0x03, 0x00]),
            // Header length exceeds available payload.
            ("short payload", &[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2]),
            // Unknown content type.
            ("unknown type", &[0xff, 0x03, 0x03, 0x00, 0x01, 0]),
            // Zero-length non-application-data record is illegal.
            ("empty handshake", &[0x16, 0x03, 0x03, 0x00, 0x00]),
            // Protocol version major byte must be 0x03.
            ("bad version", &[0x17, 0x04, 0x00, 0x00, 0x01, 0]),
            // Oversized record length (>= MAX_PAYLOAD).
            ("oversized", &[0x17, 0x03, 0x03, 0x48, 0x00]),
            // One valid record followed by a truncated header.
            (
                "trailing garbage",
                &[0x17, 0x03, 0x03, 0x00, 0x01, 0, 0x17, 0x03],
            ),
        ];

        for (name, bytes) in cases {
            let err = parse_raw_records(bytes).expect_err(name);
            assert!(
                err.to_string().contains("failed to read TLS record"),
                "{name}: {err}"
            );
        }
    }

    #[test]
    fn parse_raw_records_accepts_empty_application_data_record() {
        let records = parse_raw_records(&[0x17, 0x03, 0x03, 0x00, 0x00]).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].typ,
            tls_core::msgs::enums::ContentType::ApplicationData
        );
        assert!(records[0].payload.0.is_empty());
    }

    #[test]
    fn builder_and_peek_reject_malformed_raw_streams() {
        let malformed = [0x16, 0x03, 0x03, 0x00, 0x05, 1];
        let valid_empty = [0x17, 0x03, 0x03, 0x00, 0x00];

        // The builder fails while parsing the malformed sent side.
        assert!(
            crate::transcript::TlsTranscript::builder()
                .time(0)
                .tls_sent(&malformed)
                .tls_recv(&valid_empty)
                .build()
                .is_err()
        );

        // The peek helper fails on either malformed direction.
        assert!(peek_tls_version_and_sh_hash(&malformed, &valid_empty).is_err());
        assert!(peek_tls_version_and_sh_hash(&valid_empty, &malformed).is_err());
    }
}
