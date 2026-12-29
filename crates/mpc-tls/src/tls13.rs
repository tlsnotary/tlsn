//! TLS 1.3 helpers shared by the MPC-TLS roles.
//!
//! TLS 1.3 keeps the handshake epoch out of the MPC record layer:
//!
//! * the parties derive the handshake traffic secrets jointly
//!   ([`KeySchedule13`](hmac_sha256::KeySchedule13));
//! * the prover alone learns `c_hs`/`s_hs`, finishes the handshake locally
//!   using this module's [`RecordProtection13`], and sends its Finished;
//! * the verifier keeps the flight commitment and DEAP-derived handshake
//!   secrets in a [`PendingTls13Transcript`]; the flight is disclosed and
//!   authenticated later with the server identity proof.
//!
//! Only the application epoch runs through the MPC record layer. Its keys are
//! exposed to `tlsn` through [`SessionKeys13`].

use hmac_sha256::{KeySchedule13, ScheduleOutput13};
use key_exchange::{KeyExchange, PublicKey as KePublicKey};
use mpz_common::Context;
use mpz_memory_core::{
    Array,
    binary::{Binary, U8},
};
use mpz_vm_core::{CallableExt, Vm};
use tls_core::msgs::{
    base::Payload,
    enums::{ContentType, HandshakeType, ProtocolVersion},
    message::PlainMessage,
};
#[cfg(test)]
use tls_core::msgs::{
    codec::Reader,
    enums::NamedGroup,
    handshake::{ClientExtension, HandshakeMessagePayload, HandshakePayload, HasServerExtensions},
    message::OpaqueMessage,
};
pub use tlsn_core::tls13::Tls13HandshakeRaw;
use tlsn_core::{
    connection::TlsVersion,
    tls13::Tls13KeyExchangeBinding,
    transcript::{
        Record, TlsTranscript, TlsTranscriptError, decrypt_record, finished_key, seal_record_inner,
        traffic_keys, verify_data,
    },
};

use crate::{
    Config, MpcTlsError, SessionKeysVersion, config::named_group_from_curve, msg::ServerHello,
    record_layer::RecordLayer,
};

/// TLS 1.3 application-epoch session keys.
///
/// IVs are 12 bytes (RFC 8446 §5.3), unlike the 4-byte TLS 1.2
/// [`SessionKeys`](crate::SessionKeys).
#[derive(Debug, Clone, Copy)]
pub struct SessionKeys13 {
    /// Client write key.
    pub client_write_key: Array<U8, 16>,
    /// Client write IV.
    pub client_write_iv: Array<U8, 12>,
    /// Server write key.
    pub server_write_key: Array<U8, 16>,
    /// Server write IV.
    pub server_write_iv: Array<U8, 12>,
    /// GHASH key `H = AES_serverkey(0^16)` for the received-record tags.
    pub server_write_mac_key: Array<U8, 16>,
}

/// The TLS 1.3 handshake traffic secrets, revealed to the prover only.
///
/// These are one-way descendants of the handshake secret: learning them does
/// not reveal the master secret or the application traffic keys.
#[derive(Clone, Copy)]
pub struct HandshakeTrafficSecrets {
    /// `c_hs`: client handshake traffic secret.
    pub client: [u8; 32],
    /// `s_hs`: server handshake traffic secret.
    pub server: [u8; 32],
}

opaque_debug::implement!(HandshakeTrafficSecrets);

impl HandshakeTrafficSecrets {
    /// Computes the client Finished `verify_data` over `transcript_hash`.
    pub fn client_finished(&self, transcript_hash: &[u8; 32]) -> [u8; 32] {
        verify_data(&finished_key(&self.client), transcript_hash)
    }

    /// Computes the server Finished `verify_data` over `transcript_hash`.
    pub fn server_finished(&self, transcript_hash: &[u8; 32]) -> [u8; 32] {
        verify_data(&finished_key(&self.server), transcript_hash)
    }
}

/// Verifier-side TLS 1.3 session state after the commitment phase.
///
/// The encrypted server handshake flight is deliberately not part of the
/// session close; the verifier keeps the transcript hashes, app records and
/// DEAP-derived handshake keys here until the prover discloses the flight with
/// its server identity proof.
#[derive(Clone)]
pub struct PendingTls13Transcript {
    pub(crate) time: u64,
    pub(crate) expected_server_hello: ServerHello,
    pub(crate) joint_client_key: KePublicKey,
    pub(crate) records_sent: Vec<Record>,
    pub(crate) records_recv: Vec<Record>,
    pub(crate) c_hs: [u8; 32],
    pub(crate) s_hs: [u8; 32],
    pub(crate) sh_hash: [u8; 32],
    pub(crate) sf_hash: [u8; 32],
    pub(crate) flight_commitment: [u8; 32],
}

opaque_debug::implement!(PendingTls13Transcript);

impl PendingTls13Transcript {
    /// Returns the TLS version (always TLS 1.3).
    pub fn version(&self) -> TlsVersion {
        TlsVersion::V1_3
    }

    /// Returns the connection start time.
    pub fn time(&self) -> u64 {
        self.time
    }

    /// Returns the committed application-epoch records sent by the client.
    pub fn sent(&self) -> &[Record] {
        &self.records_sent
    }

    /// Returns the committed application-epoch records received from the server.
    pub fn recv(&self) -> &[Record] {
        &self.records_recv
    }

    /// Returns the commitment to the raw encrypted server handshake flight.
    pub fn flight_commitment(&self) -> [u8; 32] {
        self.flight_commitment
    }

    /// Returns `h2 = H(ClientHello..ServerHello)`, the transcript hash used
    /// for the handshake traffic-secret derivation.
    pub fn server_hello_transcript_hash(&self) -> [u8; 32] {
        self.sh_hash
    }

    /// Returns `h3 = H(ClientHello..server Finished)`, the transcript hash
    /// attested by the TLS 1.3 key schedule.
    pub fn server_finished_transcript_hash(&self) -> [u8; 32] {
        self.sf_hash
    }

    /// Returns the client handshake traffic secret.
    pub fn client_handshake_traffic_secret(&self) -> [u8; 32] {
        self.c_hs
    }

    /// Returns the server handshake traffic secret.
    pub fn server_handshake_traffic_secret(&self) -> [u8; 32] {
        self.s_hs
    }

    /// Returns the expected key-exchange binding for the disclosed hellos.
    pub fn key_exchange_binding(&self) -> Tls13KeyExchangeBinding {
        let joint_client_key = tls_core::key::PublicKey::new(
            named_group_from_curve(self.joint_client_key.curve()),
            self.joint_client_key.sec1(),
        );
        Tls13KeyExchangeBinding::new(
            self.expected_server_hello.random,
            self.expected_server_hello.key.clone(),
            joint_client_key,
        )
    }

    /// Opens the deferred handshake evidence and builds the complete
    /// transcript.
    ///
    /// Checks the raw encrypted server flight against the stored commitment,
    /// verifies that the disclosed ClientHello/ServerHello match the key
    /// exchange inputs, then decrypts and verifies the handshake,
    /// CertificateVerify and Finished using the verifier's stored
    /// DEAP-derived handshake traffic secrets. The resulting transcript's
    /// `h2`/`h3` must match the values used in the key schedule.
    pub fn open(
        self,
        sent: &[u8],
        server_hello: &[u8],
        flight: &[Vec<u8>],
    ) -> Result<TlsTranscript, MpcTlsError> {
        let key_exchange_binding = self.key_exchange_binding();
        let verified = tlsn_core::tls13::Tls13HandshakeEvidence {
            time: self.time,
            sent,
            server_hello,
            flight,
            key_exchange_binding: &key_exchange_binding,
            c_hs: self.c_hs,
            s_hs: self.s_hs,
            expected_sh_hash: self.sh_hash,
            expected_sf_hash: self.sf_hash,
            expected_flight_commitment: self.flight_commitment,
            records_sent: &self.records_sent,
            records_recv: &self.records_recv,
        }
        .verify()
        .map_err(|err| match err {
            tlsn_core::tls13::Tls13HandshakeVerificationError::FlightCommitmentMismatch => {
                MpcTlsError::peer("TLS 1.3 server flight does not match the commitment")
            }
            tlsn_core::tls13::Tls13HandshakeVerificationError::ServerHelloKeyExchangeMismatch => {
                MpcTlsError::peer(
                    "TLS 1.3 ServerHello in the transcript does not match the key exchange",
                )
            }
            tlsn_core::tls13::Tls13HandshakeVerificationError::ClientHelloKeyExchangeMismatch => {
                MpcTlsError::peer(
                    "TLS 1.3 ClientHello key share does not match the joint client key",
                )
            }
            tlsn_core::tls13::Tls13HandshakeVerificationError::InvalidHandshake(err) => {
                MpcTlsError::other(err)
            }
            tlsn_core::tls13::Tls13HandshakeVerificationError::ShHashMismatch => {
                MpcTlsError::peer("TLS 1.3 transcript hash h2 does not match the key schedule")
            }
            tlsn_core::tls13::Tls13HandshakeVerificationError::SfHashMismatch => {
                MpcTlsError::peer("TLS 1.3 transcript hash h3 does not match the key schedule")
            }
        })?;

        Ok(verified.into_transcript())
    }
}

/// Splits a raw record into its header fields and body.
///
/// The returned body excludes the 5-byte record header and is what
/// [`RecordProtection13::decrypt`] expects.
pub(crate) fn split_raw_record(record: &[u8]) -> Result<(u8, u16, &[u8]), MpcTlsError> {
    if record.len() < 5 {
        return Err(MpcTlsError::peer("TLS record shorter than its header"));
    }

    let typ = record[0];
    let version = u16::from_be_bytes([record[1], record[2]]);
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let body = &record[5..];

    if body.len() != len {
        return Err(MpcTlsError::peer(
            "TLS record length does not match its header",
        ));
    }

    Ok((typ, version, body))
}

/// Splits a TLS 1.3 inner plaintext into its content type and content.
///
/// The inner plaintext is `content || type || 0*` (RFC 8446 §5.4): the type is
/// the last non-zero byte, and every byte after it is padding.
pub(crate) fn strip_inner_plaintext(inner: &[u8]) -> Result<(u8, &[u8]), MpcTlsError> {
    let pos = inner
        .iter()
        .rposition(|&byte| byte != 0)
        .ok_or_else(|| MpcTlsError::peer("TLS 1.3 inner plaintext is all zero padding"))?;

    Ok((inner[pos], &inner[..pos]))
}

/// Decrypts a buffered server handshake flight.
///
/// Records are processed in order with the server handshake traffic secret.
pub(crate) fn decrypt_server_flight(
    flight: &[Vec<u8>],
    secret: &[u8; 32],
) -> Result<Vec<PlainMessage>, MpcTlsError> {
    let mut protection = RecordProtection13::from_secret(secret);
    let mut messages = Vec::with_capacity(flight.len());

    for record in flight {
        let (typ, _wire_version, body) = split_raw_record(record)?;

        // The handshake epoch carries encrypted records, whose outer type is
        // always application_data (RFC 8446 §5.2).
        if typ != ContentType::ApplicationData.get_u8() {
            return Err(MpcTlsError::peer(
                "unexpected record type in TLS 1.3 server flight",
            ));
        }

        let (inner_type, content) = protection.decrypt(body).map_err(MpcTlsError::peer)?;

        // Handshake messages must be tagged with the negotiated version:
        // parsing selects the TLS 1.3 Certificate layout from it.
        messages.push(PlainMessage {
            typ: ContentType::from(inner_type),
            version: ProtocolVersion::TLSv1_3,
            payload: Payload::new(content),
        });
    }

    Ok(messages)
}

/// Returns whether the decrypted flight contains a server Finished message.
///
/// Handshake messages may span or share records, so the handshake byte stream
/// is reassembled before scanning it.
pub(crate) fn contains_server_finished(messages: &[PlainMessage]) -> bool {
    let mut stream = Vec::new();
    for message in messages {
        if message.typ == ContentType::Handshake {
            stream.extend_from_slice(&message.payload.0);
        }
    }

    let mut rest = stream.as_slice();
    while rest.len() >= 4 {
        // Handshake messages carry a 24-bit length.
        let len = u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
        if rest.len() < 4 + len {
            return false;
        }
        if rest[0] == HandshakeType::Finished.get_u8() && len == 32 {
            return true;
        }
        rest = &rest[4 + len..];
    }

    false
}

/// Parses the first plaintext handshake message from raw TLS records.
#[cfg(test)]
fn parse_leading_handshake(raw: &[u8], what: &str) -> Result<HandshakeMessagePayload, MpcTlsError> {
    let mut reader = Reader::init(raw);
    let mut handshake_bytes = Vec::new();
    while reader.any_left() {
        let record = OpaqueMessage::read(&mut reader)
            .map_err(|e| MpcTlsError::peer(format!("failed to read {what} record: {e:?}")))?;
        if record.typ != ContentType::Handshake {
            break;
        }
        handshake_bytes.extend_from_slice(&record.payload.0);
    }

    if handshake_bytes.is_empty() {
        return Err(MpcTlsError::peer(format!("missing {what}")));
    }

    let mut reader = Reader::init(&handshake_bytes);
    let message = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_3)
        .ok_or_else(|| MpcTlsError::peer(format!("failed to parse {what}")))?;
    if reader.any_left() {
        return Err(MpcTlsError::peer(format!(
            "trailing bytes after plaintext {what} message"
        )));
    }

    Ok(message)
}

/// Parses the plaintext ServerHello from its raw wire records.
#[cfg(test)]
pub(crate) fn parse_server_hello(raw: &[u8]) -> Result<crate::msg::ServerHello, MpcTlsError> {
    let message = parse_leading_handshake(raw, "ServerHello")?;
    let HandshakePayload::ServerHello(hello) = message.payload else {
        return Err(MpcTlsError::peer(
            "first plaintext handshake message is not a ServerHello",
        ));
    };
    if hello.has_duplicate_extension() {
        return Err(MpcTlsError::peer(
            "TLS 1.3 ServerHello has duplicate extensions",
        ));
    }
    let key_share = hello
        .get_key_share()
        .ok_or_else(|| MpcTlsError::peer("TLS 1.3 ServerHello is missing key share"))?;

    Ok(crate::msg::ServerHello {
        random: hello.random.0,
        key: tls_core::key::PublicKey::from(key_share.clone()),
    })
}

/// Extracts the ClientHello key share for `group` from its raw wire records.
#[cfg(test)]
pub(crate) fn parse_client_hello_key_share(
    raw: &[u8],
    group: NamedGroup,
) -> Result<tls_core::key::PublicKey, MpcTlsError> {
    let message = parse_leading_handshake(raw, "ClientHello")?;
    let HandshakePayload::ClientHello(hello) = message.payload else {
        return Err(MpcTlsError::peer(
            "first plaintext handshake message is not a ClientHello",
        ));
    };
    if hello.has_duplicate_extension() {
        return Err(MpcTlsError::peer(
            "TLS 1.3 ClientHello has duplicate extensions",
        ));
    }

    let mut key_share = None;
    for ext in &hello.extensions {
        let ClientExtension::KeyShare(entries) = ext else {
            continue;
        };
        for entry in entries {
            if entry.group != group {
                continue;
            }
            if key_share.is_some() {
                return Err(MpcTlsError::peer(
                    "duplicate TLS 1.3 ClientHello key share for selected group",
                ));
            }
            key_share = Some(tls_core::key::PublicKey::from(entry.clone()));
        }
    }

    key_share.ok_or_else(|| {
        MpcTlsError::peer("TLS 1.3 ClientHello is missing key share for selected group")
    })
}

/// Hash commitment over the raw server handshake-epoch records.
///
/// The domain separator and per-record length prefixes make the commitment
/// unambiguous about record boundaries.
pub(crate) fn flight_commitment(records: &[Vec<u8>]) -> [u8; 32] {
    tlsn_core::transcript::tls13_flight_commitment(records)
}

/// Local (non-MPC) record protection for one TLS 1.3 handshake direction.
///
/// Used only by the prover, after the handshake traffic secrets have been
/// revealed. Sequence numbers start at zero for the epoch and advance per
/// record (RFC 8446 §5.3).
#[derive(Debug, Clone)]
pub(crate) struct RecordProtection13 {
    key: [u8; 16],
    iv: [u8; 12],
    seq: u64,
}

impl RecordProtection13 {
    /// Creates the protection for a handshake traffic secret.
    pub(crate) fn from_secret(secret: &[u8; 32]) -> Self {
        let (key, iv) = traffic_keys(secret);
        Self { key, iv, seq: 0 }
    }

    /// Decrypts a record body (`ciphertext || tag`), returning the inner
    /// content type and the content with padding stripped.
    pub(crate) fn decrypt(&mut self, body: &[u8]) -> Result<(u8, Vec<u8>), TlsTranscriptError> {
        let out = decrypt_record(&self.key, &self.iv, self.seq, body)?;
        self.seq += 1;
        Ok(out)
    }

    /// Seals `content` as a record with the given inner content type,
    /// returning the record body (`ciphertext || tag`).
    pub(crate) fn seal(&mut self, inner_type: u8, content: &[u8]) -> Vec<u8> {
        let mut inner = Vec::with_capacity(content.len() + 1);
        inner.extend_from_slice(content);
        inner.push(inner_type);

        let body = seal_record_inner(&self.key, &self.iv, self.seq, &inner);
        self.seq += 1;
        body
    }
}

pub(crate) fn alloc_session13(
    vm: &mut (dyn Vm<Binary> + Send + Sync),
    config: &Config,
    ke: &mut (dyn KeyExchange<Key = KePublicKey> + Send + Sync),
    ks13: &mut KeySchedule13,
    record_layer: &mut RecordLayer,
) -> Result<(SessionKeysVersion, ScheduleOutput13, Array<U8, 64>), MpcTlsError> {
    ke.alloc_mpc()?;
    let pms_out: Array<U8, 64> = vm.alloc_output().map_err(MpcTlsError::alloc)?;

    let tls13 = ks13.alloc_from_padded_shared_secret(&mut *vm, pms_out)?;

    record_layer.set_keys13(
        tls13.keys.client_write_key,
        tls13.keys.client_iv,
        tls13.keys.server_write_key,
        tls13.keys.server_iv,
    )?;

    let server_write_mac_key = record_layer.alloc(
        &mut *vm,
        config.max_sent_records,
        config.max_recv_records_online,
        config.max_sent,
        config.max_recv_online,
        config.max_recv,
    )?;

    let keys = SessionKeysVersion::V1_3(SessionKeys13 {
        client_write_key: tls13.keys.client_write_key,
        client_write_iv: tls13.keys.client_iv,
        server_write_key: tls13.keys.server_write_key,
        server_write_iv: tls13.keys.server_iv,
        server_write_mac_key,
    });

    Ok((keys, tls13, pms_out))
}

/// Flushes the TLS 1.3 key schedule, executing the VM until it has no more
/// work.
pub(crate) async fn flush_ks13(
    ks: &mut KeySchedule13,
    vm: &mut (dyn Vm<Binary> + Send + Sync),
    ctx: &mut Context,
) -> Result<(), MpcTlsError> {
    while ks.wants_flush() {
        ks.flush(&mut *vm).map_err(MpcTlsError::hs)?;
        vm.execute_all(ctx).await.map_err(MpcTlsError::hs)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls_core::msgs::message::OpaqueMessage;

    const SECRET: [u8; 32] = [0x42; 32];

    /// Encodes a TLS record as it appears on the wire.
    fn wire_record(typ: ContentType, version: ProtocolVersion, payload: &[u8]) -> Vec<u8> {
        OpaqueMessage {
            typ,
            version,
            payload: Payload::new(payload.to_vec()),
        }
        .encode()
    }

    #[test]
    fn record_protection_roundtrip() {
        let mut sealer = RecordProtection13::from_secret(&SECRET);
        let mut opener = RecordProtection13::from_secret(&SECRET);

        let body = sealer.seal(0x16, b"hello handshake");

        let (typ, content) = opener.decrypt(&body).unwrap();
        assert_eq!(typ, 0x16);
        assert_eq!(content, b"hello handshake");
    }

    #[test]
    fn record_protection_advances_sequence_number() {
        let mut sealer = RecordProtection13::from_secret(&SECRET);
        let first = sealer.seal(0x16, b"first");
        let second = sealer.seal(0x16, b"second");

        // Records are only accepted in sequence order.
        let mut out_of_order = RecordProtection13::from_secret(&SECRET);
        assert!(out_of_order.decrypt(&second).is_err());

        let mut opener = RecordProtection13::from_secret(&SECRET);
        assert_eq!(opener.decrypt(&first).unwrap(), (0x16, b"first".to_vec()));
        assert_eq!(opener.decrypt(&second).unwrap(), (0x16, b"second".to_vec()));
    }

    #[test]
    fn record_protection_rejects_tampering() {
        let mut sealer = RecordProtection13::from_secret(&SECRET);
        let mut opener = RecordProtection13::from_secret(&SECRET);

        let mut body = sealer.seal(0x17, b"application");
        let last = body.len() - 1;
        body[last] ^= 0x01;

        assert!(opener.decrypt(&body).is_err());
    }

    #[test]
    fn record_protection_is_directional() {
        let mut sealer = RecordProtection13::from_secret(&SECRET);
        let other = RecordProtection13::from_secret(&[0x24; 32]);
        let mut opener = other;

        let body = sealer.seal(0x16, b"handshake");
        assert!(opener.decrypt(&body).is_err());
    }

    #[test]
    fn finished_verify_data_matches() {
        let secrets = HandshakeTrafficSecrets {
            client: SECRET,
            server: [0x24; 32],
        };
        let transcript_hash = [0x11; 32];

        let cf = secrets.client_finished(&transcript_hash);
        let sf = secrets.server_finished(&transcript_hash);
        assert_eq!(cf.len(), 32);
        assert_ne!(cf, [0u8; 32]);
        assert_ne!(sf, [0u8; 32]);
        assert_ne!(cf, sf);
    }

    #[test]
    fn client_finished_record_roundtrips() {
        let secrets = HandshakeTrafficSecrets {
            client: SECRET,
            server: [0x24; 32],
        };
        let finished = finished_message();

        let mut client = RecordProtection13::from_secret(&secrets.client);
        let body = client.seal(ContentType::Handshake.get_u8(), &finished);

        assert_eq!(body.len(), 4 + 32 + 1 + 16);

        let mut server = RecordProtection13::from_secret(&secrets.client);
        let (typ, content) = server.decrypt(&body).unwrap();
        assert_eq!(typ, ContentType::Handshake.get_u8());
        assert_eq!(content, finished);
    }

    #[test]
    fn wire_record_frames_the_wire_header() {
        let record = wire_record(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            b"abc",
        );

        assert_eq!(record, [0x17, 0x03, 0x03, 0x00, 0x03, b'a', b'b', b'c']);
    }

    #[test]
    fn flight_commitment_is_deterministic_and_boundary_sensitive() {
        let a = wire_record(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, b"a");
        let b = wire_record(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, b"b");

        assert_eq!(
            flight_commitment(std::slice::from_ref(&a)),
            flight_commitment(std::slice::from_ref(&a))
        );
        assert_ne!(
            flight_commitment(std::slice::from_ref(&a)),
            flight_commitment(&[b])
        );

        // Two records are not the same as their concatenation.
        assert_ne!(
            flight_commitment(&[a.clone(), a.clone()]),
            flight_commitment(&[wire_record(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                b"aa",
            )])
        );
    }

    /// Builds a sealed handshake record as it appears on the wire.
    fn sealed_record(protection: &mut RecordProtection13, handshake: &[u8]) -> Vec<u8> {
        let body = protection.seal(ContentType::Handshake.get_u8(), handshake);
        wire_record(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &body,
        )
    }

    /// Encodes a handshake message with its 4-byte header.
    fn handshake_message(typ: HandshakeType, body: &[u8]) -> Vec<u8> {
        assert!(body.len() <= 255);

        let mut message = vec![typ.get_u8(), 0x00, 0x00, body.len() as u8];
        message.extend_from_slice(body);
        message
    }

    /// A minimally valid Finished handshake message.
    fn finished_message() -> Vec<u8> {
        handshake_message(HandshakeType::Finished, &[0x5a; 32])
    }

    #[test]
    fn split_raw_record_roundtrips_and_rejects_malformed() {
        let record = wire_record(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            b"abc",
        );
        let (typ, version, body) = split_raw_record(&record).unwrap();

        assert_eq!(typ, 0x17);
        assert_eq!(version, 0x0303);
        assert_eq!(body, b"abc");

        // Truncated header.
        assert!(split_raw_record(&record[..4]).is_err());

        // Header length disagrees with the body.
        let mut bad_len = record.clone();
        bad_len[4] += 1;
        assert!(split_raw_record(&bad_len).is_err());

        // Extra trailing bytes are also rejected.
        let mut trailing = record.clone();
        trailing.push(0);
        assert!(split_raw_record(&trailing).is_err());
    }

    #[test]
    fn strip_inner_plaintext_strips_padding_and_preserves_zero_content() {
        // Content may itself contain zeros; only trailing padding is stripped.
        let (typ, content) = strip_inner_plaintext(&[b'a', 0, b'b', 0x17, 0, 0]).unwrap();
        assert_eq!(typ, 0x17);
        assert_eq!(content, &[b'a', 0, b'b']);

        let (typ, content) = strip_inner_plaintext(&[0x16]).unwrap();
        assert_eq!(typ, 0x16);
        assert!(content.is_empty());
    }

    #[test]
    fn strip_inner_plaintext_rejects_all_zero() {
        assert!(strip_inner_plaintext(&[]).is_err());
        assert!(strip_inner_plaintext(&[0, 0, 0]).is_err());
    }

    #[test]
    fn decrypts_a_server_flight_in_order() {
        let mut sealer = RecordProtection13::from_secret(&SECRET);

        let extensions = handshake_message(HandshakeType::EncryptedExtensions, &[0x00, 0x00]);
        let finished = finished_message();

        let flight = vec![
            sealed_record(&mut sealer, &extensions),
            sealed_record(&mut sealer, &finished),
        ];

        let messages = decrypt_server_flight(&flight, &SECRET).unwrap();

        assert_eq!(messages.len(), 2);
        assert!(messages.iter().all(|m| m.typ == ContentType::Handshake));
        // Handshake parsing needs the negotiated version, not the wire one.
        assert!(
            messages
                .iter()
                .all(|m| m.version == ProtocolVersion::TLSv1_3)
        );
        assert_eq!(messages[0].payload.0, extensions);
        assert_eq!(messages[1].payload.0, finished);
        assert!(contains_server_finished(&messages));
    }

    #[test]
    fn flight_decryption_rejects_tampering_and_plaintext_records() {
        let mut sealer = RecordProtection13::from_secret(&SECRET);
        let extensions_bytes = handshake_message(HandshakeType::EncryptedExtensions, &[]);
        let extensions = sealed_record(&mut sealer, &extensions_bytes);
        let mut finished = sealed_record(&mut sealer, &finished_message());

        let last = finished.len() - 1;
        finished[last] ^= 0x01;
        assert!(decrypt_server_flight(&[extensions.clone(), finished], &SECRET).is_err());

        // Handshake-epoch records are always encrypted; a cleartext handshake
        // record is not part of a server flight.
        let plaintext = wire_record(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &finished_message(),
        );
        assert!(decrypt_server_flight(&[plaintext], &SECRET).is_err());

        // Wrong secret.
        let mut sealer = RecordProtection13::from_secret(&SECRET);
        let flight = vec![sealed_record(&mut sealer, &finished_message())];
        assert!(decrypt_server_flight(&flight, &[0x24; 32]).is_err());

        // Empty flight parses to no messages.
        assert!(decrypt_server_flight(&[], &SECRET).unwrap().is_empty());

        // Malformed raw record framing is rejected.
        assert!(decrypt_server_flight(&[vec![0x17, 0x03]], &SECRET).is_err());
    }

    #[test]
    fn detects_finished_inside_coalesced_messages() {
        let mut coalesced = handshake_message(HandshakeType::CertificateVerify, &[1, 2, 3]);
        coalesced.extend_from_slice(&finished_message());

        let messages = vec![PlainMessage {
            typ: ContentType::Handshake,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(coalesced),
        }];
        assert!(contains_server_finished(&messages));

        let messages = vec![PlainMessage {
            typ: ContentType::Handshake,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(handshake_message(HandshakeType::Certificate, &[0x00])),
        }];
        assert!(!contains_server_finished(&messages));
    }

    #[test]
    fn contains_server_finished_rejects_truncated_and_wrong_length() {
        let msg = |bytes: &[u8]| {
            vec![PlainMessage {
                typ: ContentType::Handshake,
                version: ProtocolVersion::TLSv1_2,
                payload: Payload::new(bytes.to_vec()),
            }]
        };

        // Truncated header and truncated message body.
        assert!(!contains_server_finished(&msg(&[0x14, 0x00, 0x00])));
        let mut truncated = vec![HandshakeType::Finished.get_u8(), 0x00, 0x00, 32];
        truncated.extend_from_slice(&[0x5a; 31]);
        assert!(!contains_server_finished(&msg(&truncated)));

        // A Finished message must be exactly 32 bytes.
        let mut wrong_len = vec![HandshakeType::Finished.get_u8(), 0x00, 0x00, 31];
        wrong_len.extend_from_slice(&[0x5a; 31]);
        assert!(!contains_server_finished(&msg(&wrong_len)));
    }

    use tls_core::msgs::{
        codec::Codec,
        enums::{CipherSuite, Compression},
        handshake::{
            ClientHelloPayload, KeyShareEntry, Random, ServerExtension, ServerHelloPayload,
            SessionID,
        },
    };

    fn server_hello_message(extensions: Vec<ServerExtension>) -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::ServerHello,
            payload: HandshakePayload::ServerHello(ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random([0xab; 32]),
                session_id: SessionID::empty(),
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                compression_method: Compression::Null,
                extensions,
            }),
        }
    }

    fn client_hello_message(extensions: Vec<ClientExtension>) -> HandshakeMessagePayload {
        HandshakeMessagePayload {
            typ: HandshakeType::ClientHello,
            payload: HandshakePayload::ClientHello(ClientHelloPayload {
                client_version: ProtocolVersion::TLSv1_2,
                random: Random([0xcd; 32]),
                session_id: SessionID::empty(),
                cipher_suites: vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
                compression_methods: vec![Compression::Null],
                extensions,
            }),
        }
    }

    fn handshake_record(message: &HandshakeMessagePayload) -> Vec<u8> {
        wire_record(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &message.get_encoding(),
        )
    }

    fn key_share(group: NamedGroup, key: &[u8]) -> KeyShareEntry {
        KeyShareEntry::new(group, key)
    }

    #[test]
    fn parse_server_hello_extracts_random_and_key_share() {
        let key = vec![0x04; 65];
        let raw = handshake_record(&server_hello_message(vec![ServerExtension::KeyShare(
            key_share(NamedGroup::secp256r1, &key),
        )]));

        let parsed = parse_server_hello(&raw).unwrap();
        assert_eq!(parsed.random, [0xab; 32]);
        assert_eq!(parsed.key.group, NamedGroup::secp256r1);
        assert_eq!(parsed.key.key, key);
    }

    #[test]
    fn parse_server_hello_accepts_message_split_across_records() {
        let key = vec![0x04; 65];
        let encoded = server_hello_message(vec![ServerExtension::KeyShare(key_share(
            NamedGroup::secp256r1,
            &key,
        ))])
        .get_encoding();
        let mid = encoded.len() / 2;
        let mut raw = wire_record(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &encoded[..mid],
        );
        raw.extend_from_slice(&wire_record(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &encoded[mid..],
        ));

        let parsed = parse_server_hello(&raw).unwrap();
        assert_eq!(parsed.key.key, key);
    }

    #[test]
    fn parse_server_hello_rejects_trailing_data_and_duplicate_extensions() {
        let key = vec![0x04; 65];
        let msg = server_hello_message(vec![ServerExtension::KeyShare(key_share(
            NamedGroup::secp256r1,
            &key,
        ))]);

        // A second handshake message (or any trailing bytes) after ServerHello.
        let mut trailing = msg.get_encoding();
        trailing.extend_from_slice(&msg.get_encoding());
        let err = parse_server_hello(&wire_record(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &trailing,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("trailing bytes"));

        // Duplicate extensions, including duplicate key shares.
        let duplicate = server_hello_message(vec![
            ServerExtension::KeyShare(key_share(NamedGroup::secp256r1, &key)),
            ServerExtension::KeyShare(key_share(NamedGroup::secp256r1, &key)),
        ]);
        let err = parse_server_hello(&handshake_record(&duplicate)).unwrap_err();
        assert!(err.to_string().contains("duplicate extensions"));
    }

    #[test]
    fn parse_server_hello_rejects_missing_key_share_and_wrong_message() {
        let err = parse_server_hello(&handshake_record(&server_hello_message(vec![]))).unwrap_err();
        assert!(err.to_string().contains("missing key share"));

        let wrong = handshake_record(&client_hello_message(vec![ClientExtension::KeyShare(
            vec![],
        )]));
        let err = parse_server_hello(&wrong).unwrap_err();
        assert!(err.to_string().contains("not a ServerHello"));
    }

    #[test]
    fn parse_server_hello_rejects_malformed_records() {
        let key = vec![0x04; 65];
        let valid = handshake_record(&server_hello_message(vec![ServerExtension::KeyShare(
            key_share(NamedGroup::secp256r1, &key),
        )]));

        assert!(parse_server_hello(&[]).is_err());

        // First record is not handshake plaintext.
        let non_handshake = wire_record(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            b"not a handshake",
        );
        assert!(parse_server_hello(&non_handshake).is_err());

        // Record header claims more bytes than are present.
        assert!(parse_server_hello(&valid[..valid.len() - 1]).is_err());

        // Well-formed record with a truncated handshake message inside.
        let truncated_message = wire_record(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &[HandshakeType::ServerHello.get_u8(), 0x00, 0x00, 0x10],
        );
        assert!(parse_server_hello(&truncated_message).is_err());

        // Record payload with trailing garbage after the ServerHello message.
        let mut msg_bytes = server_hello_message(vec![ServerExtension::KeyShare(key_share(
            NamedGroup::secp256r1,
            &key,
        ))])
        .get_encoding();
        msg_bytes.push(0xff);
        assert!(
            parse_server_hello(&wire_record(
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &msg_bytes,
            ))
            .is_err()
        );
    }

    #[test]
    fn parse_client_hello_key_share_selects_requested_group() {
        let p256_key = vec![0x04; 65];
        let p384_key = vec![0x04; 97];
        let raw = handshake_record(&client_hello_message(vec![ClientExtension::KeyShare(
            vec![
                key_share(NamedGroup::secp256r1, &p256_key),
                key_share(NamedGroup::secp384r1, &p384_key),
            ],
        )]));

        let parsed = parse_client_hello_key_share(&raw, NamedGroup::secp384r1).unwrap();
        assert_eq!(parsed.group, NamedGroup::secp384r1);
        assert_eq!(parsed.key, p384_key);

        let err = parse_client_hello_key_share(&raw, NamedGroup::secp521r1).unwrap_err();
        assert!(err.to_string().contains("missing key share"));
    }

    #[test]
    fn parse_client_hello_key_share_rejects_duplicates_and_missing_extension() {
        let key = vec![0x04; 65];
        let entry = key_share(NamedGroup::secp256r1, &key);

        // No key share extension at all.
        let no_extension = handshake_record(&client_hello_message(vec![]));
        assert!(parse_client_hello_key_share(&no_extension, NamedGroup::secp256r1).is_err());

        // Duplicate entry for the selected group in one extension.
        let duplicate_entry =
            handshake_record(&client_hello_message(vec![ClientExtension::KeyShare(
                vec![entry.clone(), entry.clone()],
            )]));
        let err =
            parse_client_hello_key_share(&duplicate_entry, NamedGroup::secp256r1).unwrap_err();
        assert!(
            err.to_string()
                .contains("duplicate TLS 1.3 ClientHello key share")
        );

        // Duplicate KeyShare extensions.
        let duplicate_extension = handshake_record(&client_hello_message(vec![
            ClientExtension::KeyShare(vec![entry.clone()]),
            ClientExtension::KeyShare(vec![entry]),
        ]));
        let err =
            parse_client_hello_key_share(&duplicate_extension, NamedGroup::secp256r1).unwrap_err();
        assert!(err.to_string().contains("duplicate extensions"));
    }

    #[test]
    fn parse_client_hello_key_share_rejects_wrong_and_malformed_messages() {
        let key = vec![0x04; 65];
        let wrong = handshake_record(&server_hello_message(vec![ServerExtension::KeyShare(
            key_share(NamedGroup::secp256r1, &key),
        )]));
        let err = parse_client_hello_key_share(&wrong, NamedGroup::secp256r1).unwrap_err();
        assert!(err.to_string().contains("not a ClientHello"));

        assert!(parse_client_hello_key_share(&[], NamedGroup::secp256r1).is_err());

        let valid = handshake_record(&client_hello_message(vec![ClientExtension::KeyShare(
            vec![key_share(NamedGroup::secp256r1, &key)],
        )]));
        assert!(
            parse_client_hello_key_share(&valid[..valid.len() - 1], NamedGroup::secp256r1).is_err()
        );

        let mut trailing = client_hello_message(vec![ClientExtension::KeyShare(vec![key_share(
            NamedGroup::secp256r1,
            &key,
        )])])
        .get_encoding();
        trailing.extend_from_slice(b"junk");
        let raw = wire_record(ContentType::Handshake, ProtocolVersion::TLSv1_2, &trailing);
        let err = parse_client_hello_key_share(&raw, NamedGroup::secp256r1).unwrap_err();
        assert!(err.to_string().contains("trailing bytes"));
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        ring::digest::digest(&ring::digest::SHA256, data)
            .as_ref()
            .try_into()
            .unwrap()
    }

    struct PendingFixture {
        pending: PendingTls13Transcript,
        sent: Vec<u8>,
        server_hello: Vec<u8>,
        flight: Vec<Vec<u8>>,
    }

    fn pending_fixture() -> PendingFixture {
        let c_hs = [0x44; 32];
        let s_hs = [0x55; 32];
        let key = vec![0x04; 65];

        let sh_extensions = || {
            vec![
                ServerExtension::SupportedVersions(ProtocolVersion::TLSv1_3),
                ServerExtension::KeyShare(key_share(NamedGroup::secp256r1, &key)),
            ]
        };
        let sh_record = handshake_record(&server_hello_message(sh_extensions()));
        let ch_record = handshake_record(&client_hello_message(vec![ClientExtension::KeyShare(
            vec![key_share(NamedGroup::secp256r1, &key)],
        )]));

        let ch_bytes = client_hello_message(vec![ClientExtension::KeyShare(vec![key_share(
            NamedGroup::secp256r1,
            &key,
        )])])
        .get_encoding();
        let sh_bytes = server_hello_message(sh_extensions()).get_encoding();

        let ee = HandshakeMessagePayload {
            typ: HandshakeType::EncryptedExtensions,
            payload: HandshakePayload::EncryptedExtensions(
                tls_core::msgs::handshake::EncryptedExtensions::default(),
            ),
        };
        let cert = HandshakeMessagePayload {
            typ: HandshakeType::Certificate,
            payload: HandshakePayload::CertificateTLS13(
                tls_core::msgs::handshake::CertificatePayloadTLS13::new(vec![
                    tls_core::msgs::handshake::CertificateEntry::new(tls_core::key::Certificate(
                        vec![0x30, 0x82, 0x01, 0x00],
                    )),
                ]),
            ),
        };
        let cv = HandshakeMessagePayload {
            typ: HandshakeType::CertificateVerify,
            payload: HandshakePayload::CertificateVerify(
                tls_core::msgs::handshake::DigitallySignedStruct::new(
                    tls_core::msgs::enums::SignatureScheme::RSA_PSS_SHA256,
                    vec![0xaa; 4],
                ),
            ),
        };
        let ee_bytes = ee.get_encoding();
        let cert_bytes = cert.get_encoding();
        let cv_bytes = cv.get_encoding();

        let mut before_finished = Vec::new();
        before_finished.extend_from_slice(&ch_bytes);
        before_finished.extend_from_slice(&sh_bytes);
        before_finished.extend_from_slice(&ee_bytes);
        before_finished.extend_from_slice(&cert_bytes);
        before_finished.extend_from_slice(&cv_bytes);
        let server_vd = verify_data(&finished_key(&s_hs), &sha256(&before_finished));
        let finished = HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: HandshakePayload::Finished(Payload::new(server_vd.to_vec())),
        };
        let finished_bytes = finished.get_encoding();

        let mut server_stream = Vec::new();
        server_stream.extend_from_slice(&ee_bytes);
        server_stream.extend_from_slice(&cert_bytes);
        server_stream.extend_from_slice(&cv_bytes);
        server_stream.extend_from_slice(&finished_bytes);

        let mut sealer = RecordProtection13::from_secret(&s_hs);
        let body = sealer.seal(ContentType::Handshake.get_u8(), &server_stream);
        let flight = vec![wire_record(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &body,
        )];

        let mut canonical = Vec::new();
        canonical.extend_from_slice(&ch_bytes);
        canonical.extend_from_slice(&sh_bytes);
        canonical.extend_from_slice(&server_stream);
        let h3 = sha256(&canonical);

        let client_vd = verify_data(&finished_key(&c_hs), &h3);
        let client_finished = HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: HandshakePayload::Finished(Payload::new(client_vd.to_vec())),
        };
        let mut c_sealer = RecordProtection13::from_secret(&c_hs);
        let client_body = c_sealer.seal(
            ContentType::Handshake.get_u8(),
            &client_finished.get_encoding(),
        );
        let client_record = wire_record(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &client_body,
        );
        let mut sent = ch_record;
        sent.extend_from_slice(&client_record);

        let sh_hash = sha256(&[ch_bytes.as_slice(), sh_bytes.as_slice()].concat());
        let pending = PendingTls13Transcript {
            time: 1234,
            expected_server_hello: crate::msg::ServerHello {
                random: [0xab; 32],
                key: tls_core::key::PublicKey::new(NamedGroup::secp256r1, &key),
            },
            joint_client_key: KePublicKey::new(crate::Curve::P256, key),
            records_sent: vec![],
            records_recv: vec![],
            c_hs,
            s_hs,
            sh_hash,
            sf_hash: h3,
            flight_commitment: flight_commitment(&flight),
        };

        PendingFixture {
            pending,
            sent,
            server_hello: sh_record,
            flight,
        }
    }

    #[test]
    fn pending_transcript_accessors_and_open_succeeds() {
        let f = pending_fixture();
        assert_eq!(f.pending.version(), TlsVersion::V1_3);
        assert_eq!(f.pending.time(), 1234);
        assert_eq!(f.pending.flight_commitment(), flight_commitment(&f.flight));
        assert_eq!(f.pending.client_handshake_traffic_secret(), [0x44; 32]);
        assert_eq!(f.pending.server_handshake_traffic_secret(), [0x55; 32]);
        assert!(f.pending.sent().is_empty());
        assert!(f.pending.recv().is_empty());
        let sh_hash = f.pending.sh_hash;
        let sf_hash = f.pending.sf_hash;

        let transcript = f.pending.open(&f.sent, &f.server_hello, &f.flight).unwrap();
        assert_eq!(transcript.version(), TlsVersion::V1_3);
        assert_eq!(transcript.time(), 1234);
        assert_eq!(transcript.tls13_sh_hash(), Some(sh_hash));
        assert_eq!(transcript.tls13_sf_hash(), Some(sf_hash));
        assert_eq!(transcript.server_cert_chain().unwrap().len(), 1);
    }

    #[test]
    fn pending_open_rejects_tampered_flight_commitment() {
        let mut f = pending_fixture();
        f.pending.flight_commitment[0] ^= 1;
        let err = f
            .pending
            .open(&f.sent, &f.server_hello, &f.flight)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("flight does not match the commitment")
        );
    }

    #[test]
    fn pending_open_rejects_mismatched_server_hello_and_client_key() {
        let mut f = pending_fixture();
        f.pending.expected_server_hello.random[0] ^= 1;
        let err = f
            .pending
            .open(&f.sent, &f.server_hello, &f.flight)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("ServerHello in the transcript does not match the key exchange")
        );

        let mut f = pending_fixture();
        f.pending.joint_client_key = KePublicKey::new(crate::Curve::P256, vec![0x05; 65]);
        let err = f
            .pending
            .open(&f.sent, &f.server_hello, &f.flight)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("ClientHello key share does not match")
        );
    }

    #[test]
    fn pending_open_rejects_malformed_disclosed_handshake() {
        let mut f = pending_fixture();
        let bad_flight = vec![vec![0x17, 0x03, 0x03, 0x00, 0x01, 0x00]];
        f.pending.flight_commitment = flight_commitment(&bad_flight);
        assert!(
            f.pending
                .open(&f.sent, &f.server_hello, &bad_flight)
                .is_err()
        );

        // Hash mismatch after a valid flight.
        let mut f = pending_fixture();
        f.pending.sh_hash[0] ^= 1;
        let err = f
            .pending
            .open(&f.sent, &f.server_hello, &f.flight)
            .unwrap_err();
        assert!(err.to_string().contains("h2"));

        let f = pending_fixture();
        let mut pending = f.pending;
        pending.sf_hash[0] ^= 1;
        let err = pending
            .open(&f.sent, &f.server_hello, &f.flight)
            .unwrap_err();
        assert!(err.to_string().contains("h3") || err.to_string().contains("finished"));
    }

    #[test]
    fn handshake_traffic_secrets_finished_helpers() {
        let secrets = HandshakeTrafficSecrets {
            client: [1; 32],
            server: [2; 32],
        };
        let hash = [3; 32];
        assert_eq!(
            secrets.client_finished(&hash),
            verify_data(&finished_key(&[1; 32]), &hash)
        );
        assert_eq!(
            secrets.server_finished(&hash),
            verify_data(&finished_key(&[2; 32]), &hash)
        );
    }
}
