//! TLS transcript.

use super::record::{Record, RecordBody};
use crate::{
    connection::{CertBinding, HandshakeData, ServerName, ServerSignature, TlsVersion},
    transcript::{Direction, Transcript, tls::builder::SfHashInput},
    webpki::CertificateDer,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod builder;
mod tls13_crypto;
pub use builder::{TlsTranscriptBuilder, peek_tls_version_and_sh_hash};
pub use tls13_crypto::{
    decrypt_record, decrypt_record_inner, finished_key, seal_record_inner, tls13_flight_commitment,
    traffic_keys, verify_data,
};

/// Raw TLS 1.2 handshake transcript covered by the server Finished verify data
/// (`ClientHello..client Finished`).
///
/// Contains the canonical encoded handshake messages (including handshake
/// headers, excluding record headers/CCS/server Finished).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls12HandshakeTranscript(Vec<u8>);

impl Tls12HandshakeTranscript {
    /// Creates a new raw TLS 1.2 handshake transcript.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the raw transcript bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the transcript and returns its bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for Tls12HandshakeTranscript {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Tls12HandshakeTranscript {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Tls12HandshakeTranscript {
    /// Returns the SHA-256 hash of this transcript, as covered by the TLS 1.2
    /// server Finished verify data.
    pub fn server_finished_hash(&self) -> ServerFinishedTranscriptHash {
        ServerFinishedTranscriptHash::new(Sha256::digest(&self.0).into())
    }

    /// Verifies this transcript against the expected server Finished
    /// transcript hash and parses it into its authenticated facts.
    ///
    /// Enforces the canonical TLS 1.2 handshake message sequence and rejects
    /// trailing or malformed messages.
    pub fn verify(
        &self,
        expected_hash: &ServerFinishedTranscriptHash,
    ) -> Result<ParsedTls12Handshake, TlsTranscriptError> {
        if self.server_finished_hash() != *expected_hash {
            return Err(TlsTranscriptError::validation(
                "TLS 1.2 handshake transcript does not match the server Finished transcript hash",
            ));
        }

        builder::parse_tls12_handshake_transcript(&self.0)
    }
}

/// Facts extracted from a verified TLS 1.2 handshake transcript.
#[derive(Debug, Clone)]
pub struct ParsedTls12Handshake {
    pub(crate) sni: Option<ServerName>,
    pub(crate) handshake: HandshakeData,
    pub(crate) client_finished_vd: [u8; 12],
}

impl ParsedTls12Handshake {
    /// Returns the SNI from the authenticated ClientHello, if present.
    pub fn sni(&self) -> Option<&ServerName> {
        self.sni.as_ref()
    }

    /// Returns the handshake data extracted from the authenticated transcript.
    pub fn handshake(&self) -> &HandshakeData {
        &self.handshake
    }

    /// Returns the client Finished verify data from the authenticated transcript.
    pub fn client_finished_vd(&self) -> &[u8; 12] {
        &self.client_finished_vd
    }
}

/// Canonical TLS 1.3 handshake transcript (`ClientHello..server Finished`).
///
/// Contains the plaintext handshake messages (including handshake headers)
/// from `ClientHello` through the server `Finished`. Its SHA-256 hash is the
/// TLS 1.3 `h3` transcript hash used by the key schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls13HandshakeTranscript(Vec<u8>);

impl Tls13HandshakeTranscript {
    /// Creates a new raw TLS 1.3 handshake transcript.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the raw transcript bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the transcript and returns its bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Returns the SHA-256 hash of this transcript (`h3`, the server Finished
    /// transcript hash).
    pub fn server_finished_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

impl From<Vec<u8>> for Tls13HandshakeTranscript {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Tls13HandshakeTranscript {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Authenticated TLS 1.2 server Finished handshake transcript hash.
///
/// This is the hash of the handshake messages covered by the server's
/// `Finished` verify data (`ClientHello..client Finished`). It can be used to
/// bind a later-disclosed raw handshake transcript to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServerFinishedTranscriptHash([u8; 32]);

impl ServerFinishedTranscriptHash {
    /// Creates a new server Finished transcript hash.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the hash bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consumes the hash and returns its bytes.
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl From<[u8; 32]> for ServerFinishedTranscriptHash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for ServerFinishedTranscriptHash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A transcript of TLS records sent and received by the prover.
///
/// # Invariants
///
/// * For TLS 1.2, the first record of `TlsTranscript::sent` or
///   `TlsTranscript::recv` is the finished record. TLS 1.3 transcripts contain
///   only application-epoch records.
/// * Records are ordered but records which are not of type
///   [`ContentType::ApplicationData`] can be missing.
/// * Handshake related fields may be absent.
/// * Plaintext of records may be absent.
#[derive(Debug, Clone)]
pub struct TlsTranscript {
    pub(crate) time: u64,
    pub(crate) server_signature: Option<ServerSignature>,
    pub(crate) server_cert_chain: Option<Vec<CertificateDer>>,
    pub(crate) sent: Vec<Record>,
    pub(crate) recv: Vec<Record>,
    /// Server name from the relayed ClientHello SNI extension, if the client
    /// sent one. Derived from the wire bytes the verifier relayed, so it is
    /// trustworthy; used to pin the prover's claimed name to the host it
    /// actually requested. `None` when no SNI was sent (e.g. an IP literal).
    pub(crate) client_sni: Option<ServerName>,
    pub(crate) body: TlsTranscriptBody,
}

/// Version-specific transcript fields.
#[derive(Debug, Clone)]
pub(crate) enum TlsTranscriptBody {
    /// TLS 1.2 transcript fields.
    Tls12(Tls12Transcript),
    /// TLS 1.3 transcript fields.
    Tls13(Tls13Transcript),
}

/// Fields specific to a TLS 1.2 transcript.
#[derive(Debug, Clone)]
pub(crate) struct Tls12Transcript {
    pub(crate) certificate_binding: CertBinding,
    pub(crate) cf_hash: Option<[u8; 32]>,
    pub(crate) session_hash: Option<[u8; 32]>,
    pub(crate) sf_hash: Option<SfHashInput>,
    /// Hash of the handshake transcript covered by the server Finished verify
    /// data (`ClientHello..client Finished`).
    pub(crate) server_finished_transcript_hash: Option<ServerFinishedTranscriptHash>,
}

/// Fields specific to a TLS 1.3 transcript.
#[derive(Debug, Clone)]
pub(crate) struct Tls13Transcript {
    pub(crate) certificate_binding: CertBinding,
    /// `h2 = H(ClientHello..ServerHello)`, a ZK key-schedule input.
    pub(crate) sh_hash: Option<[u8; 32]>,
    /// `h3 = H(ClientHello..server Finished)`, a ZK key-schedule input.
    pub(crate) sf_hash: Option<[u8; 32]>,
}

impl TlsTranscript {
    /// Returns a builder for [`TlsTranscript`].
    pub fn builder<'a>() -> TlsTranscriptBuilder<'a> {
        TlsTranscriptBuilder::default()
    }

    /// Returns the start time of the connection.
    pub fn time(&self) -> u64 {
        self.time
    }

    /// Returns the TLS protocol version.
    pub fn version(&self) -> TlsVersion {
        match &self.body {
            TlsTranscriptBody::Tls12(_) => TlsVersion::V1_2,
            TlsTranscriptBody::Tls13(_) => TlsVersion::V1_3,
        }
    }

    /// Returns the signature of the server.
    pub fn server_signature(&self) -> Option<&ServerSignature> {
        self.server_signature.as_ref()
    }

    /// Returns the certificate chain.
    pub fn server_cert_chain(&self) -> Option<&[CertificateDer]> {
        self.server_cert_chain.as_deref()
    }

    /// Returns the certificate binding.
    pub fn certificate_binding(&self) -> &CertBinding {
        match &self.body {
            TlsTranscriptBody::Tls12(body) => &body.certificate_binding,
            TlsTranscriptBody::Tls13(body) => &body.certificate_binding,
        }
    }

    /// Returns the server name from the relayed ClientHello SNI extension, if
    /// the client sent one.
    pub fn client_sni(&self) -> Option<&ServerName> {
        self.client_sni.as_ref()
    }

    /// Returns the sent records.
    pub fn sent(&self) -> &[Record] {
        &self.sent
    }

    /// Returns the received records.
    pub fn recv(&self) -> &[Record] {
        &self.recv
    }

    /// Returns the client finished record.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3, where Finished records are
    /// verified in the clear and absent from `sent`/`recv`.
    pub fn client_finished(&self) -> Option<&Record> {
        if !matches!(self.body, TlsTranscriptBody::Tls12(_)) {
            return None;
        }

        Some(
            self.sent()
                .first()
                .expect("client finished record should be present"),
        )
    }

    /// Returns the client finished verify data.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3.
    pub fn cf_vd(&self) -> Option<&[u8]> {
        let cf = self.client_finished()?;

        // Strips off the handshake message header.
        cf.plaintext.as_ref().and_then(|plain| plain.get(4..))
    }

    /// Returns the server finished record.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3, where Finished records are
    /// verified in the clear and absent from `sent`/`recv`.
    pub fn server_finished(&self) -> Option<&Record> {
        if !matches!(self.body, TlsTranscriptBody::Tls12(_)) {
            return None;
        }

        Some(
            self.recv()
                .first()
                .expect("server finished record should be present"),
        )
    }

    /// Returns the server finished verify data.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3.
    pub fn sf_vd(&self) -> Option<&[u8]> {
        let sf = self.server_finished()?;

        // Strips off the handshake message header.
        sf.plaintext.as_ref().and_then(|plain| plain.get(4..))
    }

    /// Returns the client finished hash.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3.
    pub fn cf_hash(&self) -> Option<[u8; 32]> {
        match &self.body {
            TlsTranscriptBody::Tls12(body) => body.cf_hash,
            TlsTranscriptBody::Tls13(_) => None,
        }
    }

    /// Returns the session hash.
    ///
    /// The session hash is the SHA-256 digest over the handshake messages
    /// from ClientHello up to and including ClientKeyExchange (RFC 7627).
    /// It is used to derive the extended master secret.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3.
    pub fn session_hash(&self) -> Option<[u8; 32]> {
        match &self.body {
            TlsTranscriptBody::Tls12(body) => body.session_hash,
            TlsTranscriptBody::Tls13(_) => None,
        }
    }

    /// Returns the server Finished handshake transcript hash, if available.
    ///
    /// This is the hash over `ClientHello..client Finished` that was covered
    /// by the server's `Finished` verify data.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3.
    pub fn server_finished_transcript_hash(&self) -> Option<&ServerFinishedTranscriptHash> {
        match &self.body {
            TlsTranscriptBody::Tls12(body) => body.server_finished_transcript_hash.as_ref(),
            TlsTranscriptBody::Tls13(_) => None,
        }
    }

    /// Sets the server Finished handshake transcript hash.
    ///
    /// Ignored for TLS 1.3 transcripts.
    pub fn set_server_finished_transcript_hash(&mut self, hash: ServerFinishedTranscriptHash) {
        if let TlsTranscriptBody::Tls12(body) = &mut self.body {
            body.server_finished_transcript_hash = Some(hash);
        }
    }

    /// Returns the server finished hash given the client finished verify
    /// data.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3.
    pub fn sf_hash(&self, cf_vd: &[u8; 12]) -> Option<[u8; 32]> {
        let TlsTranscriptBody::Tls12(body) = &self.body else {
            return None;
        };
        let sf_hash = body.sf_hash.as_ref()?;
        let SfHashInput {
            sent_hs_bytes,
            recv_hs_bytes,
            sent_ch_end,
            recv_shd_end,
        } = sf_hash;

        let mut hasher = Sha256::new();
        hasher.update(&sent_hs_bytes[..*sent_ch_end]);
        hasher.update(&recv_hs_bytes[..*recv_shd_end]);
        hasher.update(&sent_hs_bytes[*sent_ch_end..]);

        // Append the reconstructed Client Finished handshake message.
        hasher.update([0x14, 0x00, 0x00, 0x0c]);
        hasher.update(cf_vd);
        hasher.update(&recv_hs_bytes[*recv_shd_end..]);

        let sf_hash = hasher.finalize().into();
        Some(sf_hash)
    }

    /// Returns the reconstructed TLS 1.2 handshake transcript
    /// (`ClientHello..client Finished`) given the client Finished verify data.
    ///
    /// **TLS 1.2 only**; `None` for TLS 1.3 or when the transcript was not
    /// reconstructed from wire handshake bytes.
    pub fn tls12_handshake_transcript(&self, cf_vd: &[u8; 12]) -> Option<Tls12HandshakeTranscript> {
        let TlsTranscriptBody::Tls12(body) = &self.body else {
            return None;
        };
        let SfHashInput {
            sent_hs_bytes,
            recv_hs_bytes,
            sent_ch_end,
            recv_shd_end,
        } = body.sf_hash.as_ref()?;

        let mut transcript =
            Vec::with_capacity(sent_hs_bytes.len() + recv_shd_end + 4 + cf_vd.len());
        transcript.extend_from_slice(&sent_hs_bytes[..*sent_ch_end]);
        transcript.extend_from_slice(&recv_hs_bytes[..*recv_shd_end]);
        transcript.extend_from_slice(&sent_hs_bytes[*sent_ch_end..]);
        // Client Finished handshake message header + verify data.
        transcript.extend_from_slice(&[0x14, 0x00, 0x00, 0x0c]);
        transcript.extend_from_slice(cf_vd);

        Some(Tls12HandshakeTranscript::new(transcript))
    }

    /// Returns the TLS 1.3 ServerHello transcript hash
    /// `h2 = H(ClientHello..ServerHello)`.
    ///
    /// **TLS 1.3 only** (a ZK key-schedule input); `None` for TLS 1.2.
    pub fn tls13_sh_hash(&self) -> Option<[u8; 32]> {
        match &self.body {
            TlsTranscriptBody::Tls12(_) => None,
            TlsTranscriptBody::Tls13(body) => body.sh_hash,
        }
    }

    /// Returns the TLS 1.3 server-Finished transcript hash
    /// `h3 = H(ClientHello..server Finished)`.
    ///
    /// **TLS 1.3 only** (a ZK key-schedule input); `None` for TLS 1.2.
    pub fn tls13_sf_hash(&self) -> Option<[u8; 32]> {
        match &self.body {
            TlsTranscriptBody::Tls12(_) => None,
            TlsTranscriptBody::Tls13(body) => body.sf_hash,
        }
    }

    /// Returns the prover→verifier per-record TLS 1.3 framing metadata for both
    /// directions.
    ///
    /// **TLS 1.3 only.** The prover builds this from its decrypted records; the
    /// verifier, which cannot decrypt, re-frames its records from it and
    /// validates it with the `type || padding` suffix proof.
    ///
    /// Returns an error if the transcript is not TLS 1.3 or if any record is
    /// missing the framing `content_len` required by the metadata channel.
    pub fn tls13_record_metadata(&self) -> Result<Tls13Metadata, TlsTranscriptError> {
        if !matches!(self.body, TlsTranscriptBody::Tls13(_)) {
            return Err(TlsTranscriptError::validation(
                "tls13_record_metadata is only valid for a TLS 1.3 transcript",
            ));
        }

        fn meta(record: &Record) -> Result<Tls13RecordMeta, TlsTranscriptError> {
            Ok(Tls13RecordMeta {
                typ: inner_type_byte(record.typ),
                content_len: record
                    .content_len()
                    .ok_or_else(|| TlsTranscriptError::missing("TLS 1.3 content_len"))?
                    .try_into()
                    .map_err(|_| {
                        TlsTranscriptError::validation("TLS 1.3 content_len exceeds u16")
                    })?,
            })
        }

        Ok(Tls13Metadata {
            sent: self.sent.iter().map(meta).collect::<Result<_, _>>()?,
            recv: self.recv.iter().map(meta).collect::<Result<_, _>>()?,
        })
    }

    /// Returns the application data transcript.
    pub fn to_transcript(&self) -> Result<Transcript, TlsTranscriptError> {
        let mut sent = Vec::new();
        let mut recv = Vec::new();

        for record in self
            .sent
            .iter()
            .filter(|record| record.typ == ContentType::ApplicationData)
        {
            let plaintext = record
                .plaintext
                .as_ref()
                .ok_or(ErrorRepr::Incomplete {
                    direction: Direction::Sent,
                    seq: record.seq,
                })?
                .clone();
            sent.extend_from_slice(&plaintext);
        }

        for record in self
            .recv
            .iter()
            .filter(|record| record.typ == ContentType::ApplicationData)
        {
            let plaintext = record
                .plaintext
                .as_ref()
                .ok_or(ErrorRepr::Incomplete {
                    direction: Direction::Received,
                    seq: record.seq,
                })?
                .clone();
            recv.extend_from_slice(&plaintext);
        }

        Ok(Transcript::new(sent, recv))
    }
}

/// Per-record TLS 1.3 framing metadata declared by the prover to the verifier.
///
/// Every TLS 1.3 application-epoch record is wire-typed `application_data`,
/// with the real inner type and content length hidden behind padding. The
/// verifier cannot decrypt, so the prover declares this per record.
///
/// For a given ciphertext and key the framing is unique: `typ` is the last
/// non-zero byte of `content || type || 0x00*`, and `content_len` is its
/// position. The verifier only receives this as a hint. The `type || padding`
/// suffix proof pins the declared boundary and type to the ciphertext, so an
/// alternate valid interpretation cannot exist; a declaration that disagrees
/// with the ciphertext is rejected by the consistency proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls13RecordMeta {
    /// Inner content type (RFC 8446 §5.1): `0x17` application_data, `0x16`
    /// handshake (NewSessionTicket/KeyUpdate), `0x15` alert.
    pub typ: u8,
    /// Inner content length (`inner_len - 1 - padding`); the padding length is
    /// derived by the verifier from the wire (`ciphertext.len()`), not sent.
    ///
    /// TLS records are length-prefixed with a `u16`, and TLS 1.3 content is
    /// capped at `2^14`, so `u16` is sufficient.
    pub content_len: u16,
}

impl Tls13RecordMeta {
    /// Validates this metadata against a record's inner ciphertext length.
    ///
    /// The declared inner type must be non-zero, and the content must leave
    /// room for the inner content-type byte (`content_len <= inner_len - 1`).
    /// Otherwise the `type || padding` suffix proof could be skipped or
    /// underflow. These are bounds/local-consistency checks; the suffix proof
    /// is what cryptographically binds the framing to the ciphertext.
    pub fn validate(&self, inner_len: usize) -> Result<(), TlsTranscriptError> {
        if self.typ == 0 {
            return Err(TlsTranscriptError::parse(
                "TLS 1.3 declared inner type is zero (would let content_len point into padding, hiding the record)",
            ));
        }
        if self.content_len as usize >= inner_len {
            return Err(TlsTranscriptError::parse(
                "TLS 1.3 declared content length exceeds the record's inner plaintext",
            ));
        }
        Ok(())
    }
}

/// The prover→verifier per-record TLS 1.3 framing metadata for both
/// directions, in record order (see [`Tls13RecordMeta`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls13Metadata {
    /// App-epoch records, sent direction, in order.
    pub sent: Vec<Tls13RecordMeta>,
    /// App-epoch records, recv direction, in order.
    pub recv: Vec<Tls13RecordMeta>,
}

impl Tls13Metadata {
    /// Validates and applies this metadata to TLS 1.3 records.
    ///
    /// Validation is done for both directions before any record is mutated.
    /// Returns an error if the metadata count does not match the records, if
    /// any record is not a TLS 1.3 record, or if any entry fails
    /// [`Tls13RecordMeta::validate`]. Passing these checks only establishes
    /// local consistency; the suffix proof later binds the declared framing to
    /// the committed ciphertext.
    pub fn apply(
        &self,
        sent: &mut [Record],
        recv: &mut [Record],
    ) -> Result<(), TlsTranscriptError> {
        fn validate(
            records: &[Record],
            metas: &[Tls13RecordMeta],
        ) -> Result<(), TlsTranscriptError> {
            if records.len() != metas.len() {
                return Err(TlsTranscriptError::parse(
                    "TLS 1.3 record metadata count does not match the app-epoch records",
                ));
            }

            for (record, meta) in records.iter().zip(metas) {
                if let RecordBody::Tls13 { .. } = &record.body {
                } else {
                    return Err(TlsTranscriptError::validation(
                        "TLS 1.3 record metadata can only be applied to TLS 1.3 records",
                    ));
                }
                meta.validate(record.ciphertext.len())?;
            }

            Ok(())
        }

        fn apply(records: &mut [Record], metas: &[Tls13RecordMeta]) {
            for (record, meta) in records.iter_mut().zip(metas) {
                let typ: tls_core::msgs::enums::ContentType = meta.typ.into();
                record.typ = typ.into();
                if let RecordBody::Tls13 { content_len } = &mut record.body {
                    *content_len = Some(meta.content_len as usize);
                }
            }
        }

        validate(sent, &self.sent)?;
        validate(recv, &self.recv)?;
        apply(sent, &self.sent);
        apply(recv, &self.recv);
        Ok(())
    }
}

/// TLS record content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ContentType {
    /// Change cipher spec protocol.
    ChangeCipherSpec,
    /// Alert protocol.
    Alert,
    /// Handshake protocol.
    Handshake,
    /// Application data protocol.
    ApplicationData,
    /// Heartbeat protocol.
    Heartbeat,
    /// Unknown protocol.
    Unknown(u8),
}

impl From<ContentType> for tls_core::msgs::enums::ContentType {
    fn from(content_type: ContentType) -> Self {
        match content_type {
            ContentType::ChangeCipherSpec => tls_core::msgs::enums::ContentType::ChangeCipherSpec,
            ContentType::Alert => tls_core::msgs::enums::ContentType::Alert,
            ContentType::Handshake => tls_core::msgs::enums::ContentType::Handshake,
            ContentType::ApplicationData => tls_core::msgs::enums::ContentType::ApplicationData,
            ContentType::Heartbeat => tls_core::msgs::enums::ContentType::Heartbeat,
            ContentType::Unknown(id) => tls_core::msgs::enums::ContentType::Unknown(id),
        }
    }
}

impl From<tls_core::msgs::enums::ContentType> for ContentType {
    fn from(content_type: tls_core::msgs::enums::ContentType) -> Self {
        match content_type {
            tls_core::msgs::enums::ContentType::ChangeCipherSpec => ContentType::ChangeCipherSpec,
            tls_core::msgs::enums::ContentType::Alert => ContentType::Alert,
            tls_core::msgs::enums::ContentType::Handshake => ContentType::Handshake,
            tls_core::msgs::enums::ContentType::ApplicationData => ContentType::ApplicationData,
            tls_core::msgs::enums::ContentType::Heartbeat => ContentType::Heartbeat,
            tls_core::msgs::enums::ContentType::Unknown(id) => ContentType::Unknown(id),
        }
    }
}

/// The TLS 1.3 inner content-type byte for a [`ContentType`] (RFC 8446 §5.1).
pub(crate) fn inner_type_byte(typ: ContentType) -> u8 {
    match typ {
        ContentType::ChangeCipherSpec => 0x14,
        ContentType::Alert => 0x15,
        ContentType::Handshake => 0x16,
        ContentType::ApplicationData => 0x17,
        ContentType::Heartbeat => 0x18,
        ContentType::Unknown(id) => id,
    }
}

/// Error type.
#[derive(Debug, thiserror::Error)]
#[error("TLS transcript error: {0}")]
pub struct TlsTranscriptError(#[from] ErrorRepr);

impl TlsTranscriptError {
    pub(crate) fn parse(msg: impl Into<String>) -> Self {
        Self(ErrorRepr::Parse(msg.into()))
    }

    fn missing(field: &'static str) -> Self {
        Self(ErrorRepr::Missing(field))
    }

    fn validation(msg: impl Into<String>) -> Self {
        Self(ErrorRepr::Validation(msg.into()))
    }

    fn crypto(msg: impl Into<String>) -> Self {
        Self(ErrorRepr::Crypto(msg.into()))
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ErrorRepr {
    #[error("parse error: {0}")]
    Parse(String),
    #[error("missing field: {0}")]
    Missing(&'static str),
    #[error("incomplete transcript ({direction}): seq {seq}")]
    Incomplete { direction: Direction, seq: u64 },
    #[error("validation error: {0}")]
    Validation(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{
        CertBindingV1_2, CertBindingV1_3, KeyType, ServerEphemKey, SignatureScheme13, TlsVersion,
    };
    use crate::transcript::{ContentType, RecordBody};

    fn tls13_transcript(content_len: Option<usize>, plaintext: Option<Vec<u8>>) -> TlsTranscript {
        let record = Record::tls13(
            0,
            ContentType::ApplicationData,
            plaintext,
            content_len,
            vec![1, 2, 3],
            Some(vec![0u8; 16]),
        );
        let binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [0x11; 32],
            sig_scheme: SignatureScheme13::EcdsaSecp256r1Sha256,
        });
        TlsTranscript {
            time: 42,
            server_signature: None,
            server_cert_chain: None,
            sent: vec![record.clone()],
            recv: vec![record],
            client_sni: None,
            body: TlsTranscriptBody::Tls13(Tls13Transcript {
                certificate_binding: binding,
                sh_hash: Some([0x22; 32]),
                sf_hash: Some([0x33; 32]),
            }),
        }
    }

    #[test]
    fn tls13_transcript_hides_tls12_only_fields() {
        let transcript = tls13_transcript(Some(3), Some(vec![1, 2, 3]));
        assert_eq!(transcript.version(), TlsVersion::V1_3);
        assert_eq!(transcript.tls13_sh_hash(), Some([0x22; 32]));
        assert_eq!(transcript.tls13_sf_hash(), Some([0x33; 32]));
        assert!(transcript.client_finished().is_none());
        assert!(transcript.server_finished().is_none());
        assert!(transcript.cf_vd().is_none());
        assert!(transcript.sf_vd().is_none());
        assert!(transcript.cf_hash().is_none());
        assert!(transcript.session_hash().is_none());
        assert!(transcript.sf_hash(&[0u8; 12]).is_none());
    }

    #[test]
    fn tls13_record_metadata_exports_both_directions() {
        let transcript = tls13_transcript(Some(3), Some(vec![1, 2, 3]));
        let meta = transcript.tls13_record_metadata().unwrap();
        assert_eq!(meta.sent.len(), 1);
        assert_eq!(meta.recv.len(), 1);
        assert_eq!(meta.sent[0].typ, 0x17);
        assert_eq!(meta.sent[0].content_len, 3);
        assert_eq!(meta.recv[0], meta.sent[0]);
    }

    fn meta_record(ciphertext_len: usize) -> Record {
        Record::tls13(
            0,
            ContentType::ApplicationData,
            None,
            None,
            vec![0u8; ciphertext_len],
            Some(vec![0u8; 16]),
        )
    }

    #[test]
    fn tls13_record_meta_validate_boundaries() {
        let valid = Tls13RecordMeta {
            typ: 0x17,
            content_len: 4,
        };
        // Exactly one byte is needed for the inner content type.
        assert!(valid.validate(5).is_ok());
        assert!(valid.validate(6).is_ok());
        assert!(valid.validate(4).is_err());
        assert!(valid.validate(0).is_err());

        // A zero inner type is rejected even at a valid content boundary.
        let zero_type = Tls13RecordMeta {
            typ: 0x00,
            content_len: 0,
        };
        assert!(zero_type.validate(1).is_err());
    }

    #[test]
    fn tls13_metadata_applies_to_records() {
        let mut sent = vec![meta_record(3)];
        let mut recv = vec![meta_record(3), meta_record(4)];
        let meta = Tls13Metadata {
            sent: vec![Tls13RecordMeta {
                typ: 0x17,
                content_len: 2,
            }],
            recv: vec![
                Tls13RecordMeta {
                    typ: 0x16,
                    content_len: 1,
                },
                Tls13RecordMeta {
                    typ: 0x17,
                    content_len: 3,
                },
            ],
        };

        meta.apply(&mut sent, &mut recv).unwrap();
        assert_eq!(sent[0].typ, ContentType::ApplicationData);
        assert_eq!(sent[0].content_len(), Some(2));
        assert_eq!(recv[0].typ, ContentType::Handshake);
        assert_eq!(recv[0].content_len(), Some(1));
        assert_eq!(recv[1].typ, ContentType::ApplicationData);
        assert_eq!(recv[1].content_len(), Some(3));
    }

    #[test]
    fn tls13_metadata_rejects_invalid_entries_without_partial_apply() {
        let mut sent = vec![meta_record(3)];
        let mut recv = vec![meta_record(3)];
        let valid = Tls13RecordMeta {
            typ: 0x17,
            content_len: 2,
        };

        // Count mismatch.
        let wrong_count = Tls13Metadata {
            sent: vec![valid],
            recv: vec![],
        };
        assert!(wrong_count.apply(&mut sent, &mut recv).is_err());

        // Zero inner type.
        let zero_type = Tls13Metadata {
            sent: vec![Tls13RecordMeta {
                typ: 0,
                content_len: 2,
            }],
            recv: vec![valid],
        };
        assert!(zero_type.apply(&mut sent, &mut recv).is_err());

        // content_len must leave at least one byte for the inner type.
        for content_len in [3u16, 4, u16::MAX] {
            let bad = Tls13Metadata {
                sent: vec![valid],
                recv: vec![Tls13RecordMeta {
                    typ: 0x17,
                    content_len,
                }],
            };
            assert!(
                bad.apply(&mut sent, &mut recv).is_err(),
                "content_len={content_len} should be rejected"
            );
        }

        // Validation runs for both directions before mutating anything.
        assert_eq!(sent[0].typ, ContentType::ApplicationData);
        assert_eq!(sent[0].content_len(), None);
        assert_eq!(recv[0].typ, ContentType::ApplicationData);
        assert_eq!(recv[0].content_len(), None);

        // TLS 1.2 records are rejected.
        let mut tls12 = vec![Record::tls12(
            0,
            ContentType::ApplicationData,
            None,
            vec![0u8; 8],
            vec![0u8; 3],
            Some(vec![0u8; 16]),
        )];
        let mut empty = vec![];
        let meta = Tls13Metadata {
            sent: vec![valid],
            recv: vec![],
        };
        assert!(meta.apply(&mut tls12, &mut empty).is_err());
    }

    #[test]
    fn tls13_record_metadata_rejects_missing_or_oversized_content_len() {
        let missing = tls13_transcript(None, Some(vec![1, 2, 3]));
        let err = missing.tls13_record_metadata().unwrap_err();
        assert!(
            err.to_string()
                .contains("missing field: TLS 1.3 content_len")
        );

        let mut transcript = tls13_transcript(Some(3), Some(vec![1, 2, 3]));
        let TlsTranscriptBody::Tls13(_) = &transcript.body else {
            unreachable!();
        };
        // Directly mutate the record's hidden content_len beyond u16::MAX.
        if let RecordBody::Tls13 { content_len } = &mut transcript.sent[0].body {
            *content_len = Some(u16::MAX as usize + 1);
        }
        let err = transcript.tls13_record_metadata().unwrap_err();
        assert!(err.to_string().contains("content_len exceeds u16"));
    }

    #[test]
    fn tls13_to_transcript_requires_plaintext_for_app_data() {
        let with_plaintext = tls13_transcript(Some(3), Some(vec![1, 2, 3]));
        let transcript = with_plaintext.to_transcript().unwrap();
        assert_eq!(transcript.sent(), &[1, 2, 3]);
        assert_eq!(transcript.received(), &[1, 2, 3]);

        let without_plaintext = tls13_transcript(Some(3), None);
        let err = without_plaintext.to_transcript().unwrap_err();
        assert!(err.to_string().contains("incomplete transcript"));
    }

    #[test]
    fn tls13_record_metadata_rejects_tls12_transcript() {
        let transcript = TlsTranscript {
            time: 0,
            server_signature: None,
            server_cert_chain: None,
            sent: vec![],
            recv: vec![],
            client_sni: None,
            body: TlsTranscriptBody::Tls12(Tls12Transcript {
                certificate_binding: CertBinding::V1_2(CertBindingV1_2 {
                    client_random: [0u8; 32],
                    server_random: [0u8; 32],
                    server_ephemeral_key: ServerEphemKey {
                        typ: KeyType::SECP256R1,
                        key: vec![0u8; 65],
                    },
                }),
                cf_hash: None,
                session_hash: None,
                sf_hash: None,
                server_finished_transcript_hash: None,
            }),
        };
        assert!(transcript.tls13_record_metadata().is_err());
        assert_eq!(transcript.version(), TlsVersion::V1_2);
    }

    #[test]
    fn tls12_transcript_exposes_server_finished_hash() {
        let hash = ServerFinishedTranscriptHash::new([0xab; 32]);
        let mut transcript = TlsTranscript {
            time: 0,
            server_signature: None,
            server_cert_chain: None,
            sent: vec![],
            recv: vec![],
            client_sni: None,
            body: TlsTranscriptBody::Tls12(Tls12Transcript {
                certificate_binding: CertBinding::V1_2(CertBindingV1_2 {
                    client_random: [0u8; 32],
                    server_random: [0u8; 32],
                    server_ephemeral_key: ServerEphemKey {
                        typ: KeyType::SECP256R1,
                        key: vec![0u8; 65],
                    },
                }),
                cf_hash: None,
                session_hash: None,
                sf_hash: None,
                server_finished_transcript_hash: None,
            }),
        };
        assert!(transcript.server_finished_transcript_hash().is_none());
        transcript.set_server_finished_transcript_hash(hash);
        assert_eq!(transcript.server_finished_transcript_hash(), Some(&hash));

        let tls13 = tls13_transcript(Some(1), Some(vec![1]));
        assert!(tls13.server_finished_transcript_hash().is_none());
    }
}
