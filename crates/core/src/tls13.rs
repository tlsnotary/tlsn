//! TLS 1.3 server identity verification.

use serde::{Deserialize, Serialize};
use tls_core::{
    key::PublicKey,
    msgs::{
        codec::Reader,
        enums::{ContentType as TlsContentType, NamedGroup, ProtocolVersion},
        handshake::{
            ClientExtension, HandshakeMessagePayload, HandshakePayload, HasServerExtensions,
        },
        message::OpaqueMessage,
    },
};

use crate::{
    connection::{HandshakeData, HandshakeVerificationError, ServerName},
    transcript::{Record, TlsTranscript, TlsTranscriptError, tls13_flight_commitment},
    webpki::{CertificateDer, ServerCertVerifier},
};

/// Expected TLS 1.3 key-exchange inputs binding disclosed plaintext hellos to
/// the verifier's actual key exchange.
///
/// The interactive verifier populates this from its local MPC key-exchange
/// state; the presentation verifier receives it from the Notary attestation.
/// Requiring it in [`Tls13HandshakeEvidence`] ensures every verified TLS 1.3
/// handshake is bound to the key exchange that produced its key schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls13KeyExchangeBinding {
    server_hello_random: [u8; 32],
    server_hello_key: PublicKey,
    joint_client_key: PublicKey,
}

impl Tls13KeyExchangeBinding {
    /// Creates a key-exchange binding from the expected `ServerHello` random
    /// and key share, plus the joint client key share.
    pub fn new(
        server_hello_random: [u8; 32],
        server_hello_key: PublicKey,
        joint_client_key: PublicKey,
    ) -> Self {
        Self {
            server_hello_random,
            server_hello_key,
            joint_client_key,
        }
    }

    /// Builds a key-exchange binding by parsing the disclosed raw handshake
    /// hello records.
    ///
    /// This is useful for provers constructing an attestation request from
    /// their handshake transcript; the Notary compares it against the
    /// verifier's session state.
    pub fn from_raw(
        sent: &[u8],
        server_hello: &[u8],
    ) -> Result<Self, Tls13HandshakeVerificationError> {
        let (server_hello_random, server_hello_key) = parse_server_hello_fields(server_hello)?;
        let joint_client_key = parse_client_hello_key_share(sent, server_hello_key.group)?;
        Ok(Self::new(
            server_hello_random,
            server_hello_key,
            joint_client_key,
        ))
    }

    /// Returns the expected `ServerHello` random.
    pub fn server_hello_random(&self) -> [u8; 32] {
        self.server_hello_random
    }

    /// Returns the expected `ServerHello` key share.
    pub fn server_hello_key(&self) -> &PublicKey {
        &self.server_hello_key
    }

    /// Returns the expected joint client key share.
    pub fn joint_client_key(&self) -> &PublicKey {
        &self.joint_client_key
    }

    /// Checks that the disclosed plaintext `ServerHello` and `ClientHello`
    /// match this key-exchange binding.
    pub fn validate(
        &self,
        sent: &[u8],
        server_hello: &[u8],
    ) -> Result<(), Tls13HandshakeVerificationError> {
        let (random, key) = parse_server_hello_fields(server_hello)?;
        if random != self.server_hello_random || key != self.server_hello_key {
            return Err(Tls13HandshakeVerificationError::ServerHelloKeyExchangeMismatch);
        }

        let client_hello_key = parse_client_hello_key_share(sent, self.joint_client_key.group)?;
        if client_hello_key != self.joint_client_key {
            return Err(Tls13HandshakeVerificationError::ClientHelloKeyExchangeMismatch);
        }

        Ok(())
    }
}

fn parse_leading_handshake(
    raw: &[u8],
    what: &str,
    allow_trailing_non_handshake: bool,
) -> Result<HandshakeMessagePayload, TlsTranscriptError> {
    let mut reader = Reader::init(raw);
    let mut handshake_bytes = Vec::new();
    while reader.any_left() {
        let record = OpaqueMessage::read(&mut reader).map_err(|e| {
            TlsTranscriptError::parse(format!("failed to read {what} record: {e:?}"))
        })?;
        if record.typ != TlsContentType::Handshake {
            if !allow_trailing_non_handshake {
                return Err(TlsTranscriptError::parse(format!(
                    "{what} contains a non-handshake record"
                )));
            }
            break;
        }
        handshake_bytes.extend_from_slice(&record.payload.0);
    }

    if handshake_bytes.is_empty() {
        return Err(TlsTranscriptError::parse(format!("missing {what}")));
    }

    let mut reader = Reader::init(&handshake_bytes);
    let message = HandshakeMessagePayload::read_version(&mut reader, ProtocolVersion::TLSv1_3)
        .ok_or_else(|| TlsTranscriptError::parse(format!("failed to parse {what}")))?;
    if reader.any_left() {
        return Err(TlsTranscriptError::parse(format!(
            "trailing bytes after plaintext {what} message"
        )));
    }

    Ok(message)
}

fn parse_server_hello_fields(raw: &[u8]) -> Result<([u8; 32], PublicKey), TlsTranscriptError> {
    let message = parse_leading_handshake(raw, "ServerHello", false)?;
    let HandshakePayload::ServerHello(hello) = message.payload else {
        return Err(TlsTranscriptError::parse(
            "first plaintext handshake message is not a ServerHello",
        ));
    };
    if hello.has_duplicate_extension() {
        return Err(TlsTranscriptError::parse(
            "TLS 1.3 ServerHello has duplicate extensions",
        ));
    }
    let key_share = hello
        .get_key_share()
        .ok_or_else(|| TlsTranscriptError::parse("TLS 1.3 ServerHello is missing key share"))?;

    Ok((hello.random.0, PublicKey::from(key_share.clone())))
}

fn parse_client_hello_key_share(
    raw: &[u8],
    group: NamedGroup,
) -> Result<PublicKey, TlsTranscriptError> {
    let message = parse_leading_handshake(raw, "ClientHello", true)?;
    let HandshakePayload::ClientHello(hello) = message.payload else {
        return Err(TlsTranscriptError::parse(
            "first plaintext handshake message is not a ClientHello",
        ));
    };
    if hello.has_duplicate_extension() {
        return Err(TlsTranscriptError::parse(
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
                return Err(TlsTranscriptError::parse(
                    "duplicate TLS 1.3 ClientHello key share for selected group",
                ));
            }
            key_share = Some(PublicKey::from(entry.clone()));
        }
    }

    key_share.ok_or_else(|| {
        TlsTranscriptError::parse("TLS 1.3 ClientHello is missing key share for selected group")
    })
}

/// Raw TLS 1.3 handshake evidence retained for deferred server identity
/// disclosure and verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls13HandshakeRaw {
    sent: Vec<u8>,
    server_hello: Vec<u8>,
    flight: Vec<Vec<u8>>,
}

impl Tls13HandshakeRaw {
    /// Creates a new raw handshake evidence bundle.
    pub fn new(sent: Vec<u8>, server_hello: Vec<u8>, flight: Vec<Vec<u8>>) -> Self {
        Self {
            sent,
            server_hello,
            flight,
        }
    }

    /// Raw client handshake-epoch records (`ClientHello..client Finished`).
    pub fn sent(&self) -> &[u8] {
        &self.sent
    }

    /// Raw plaintext ServerHello record.
    pub fn server_hello(&self) -> &[u8] {
        &self.server_hello
    }

    /// Raw encrypted server handshake-epoch records.
    pub fn flight(&self) -> &[Vec<u8>] {
        &self.flight
    }

    /// Commitment to the raw encrypted server handshake-epoch records.
    pub fn flight_commitment(&self) -> [u8; 32] {
        tls13_flight_commitment(&self.flight)
    }
}

/// Evidence used to open and verify a TLS 1.3 server handshake.
///
/// Both interactive verifiers (with session records/secrets) and presentation
/// verifiers (with Notary-attested secrets and prover disclosures) normalize
/// their material into this shape before calling
/// [`Tls13HandshakeEvidence::verify`].
pub struct Tls13HandshakeEvidence<'a> {
    /// Connection time.
    pub time: u64,
    /// Raw client handshake-epoch records (`ClientHello..client Finished`).
    pub sent: &'a [u8],
    /// Raw plaintext ServerHello record.
    pub server_hello: &'a [u8],
    /// Raw encrypted server handshake-epoch records.
    pub flight: &'a [Vec<u8>],
    /// Expected key-exchange inputs the disclosed hellos must match.
    pub key_exchange_binding: &'a Tls13KeyExchangeBinding,
    /// Client handshake traffic secret.
    pub c_hs: [u8; 32],
    /// Server handshake traffic secret.
    pub s_hs: [u8; 32],
    /// Expected `h2 = H(ClientHello..ServerHello)` key-schedule input.
    pub expected_sh_hash: [u8; 32],
    /// Expected `h3 = H(ClientHello..server Finished)` key-schedule input.
    pub expected_sf_hash: [u8; 32],
    /// Expected commitment to the raw encrypted server flight.
    pub expected_flight_commitment: [u8; 32],
    /// Authenticated application-epoch records sent by the client. Pass an
    /// empty slice when only the handshake needs to be verified.
    pub records_sent: &'a [Record],
    /// Authenticated application-epoch records received from the server. Pass
    /// an empty slice when only the handshake needs to be verified.
    pub records_recv: &'a [Record],
}

/// A verified TLS 1.3 handshake.
#[derive(Debug)]
pub struct VerifiedTls13Handshake {
    transcript: TlsTranscript,
}

impl VerifiedTls13Handshake {
    /// Returns the verified transcript.
    pub fn transcript(&self) -> &TlsTranscript {
        &self.transcript
    }

    /// Consumes the verified handshake and returns its transcript.
    pub fn into_transcript(self) -> TlsTranscript {
        self.transcript
    }
}

/// A verified TLS 1.3 server identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTls13ServerIdentity {
    name: ServerName,
}

impl VerifiedTls13ServerIdentity {
    /// Returns the verified server name.
    pub fn name(&self) -> &ServerName {
        &self.name
    }

    /// Consumes the verified identity and returns the server name.
    pub fn into_name(self) -> ServerName {
        self.name
    }
}

/// Error returned when TLS 1.3 handshake verification fails.
#[derive(Debug, thiserror::Error)]
pub enum Tls13HandshakeVerificationError {
    /// The raw server flight does not match the expected commitment.
    #[error("TLS 1.3 server flight does not match commitment")]
    FlightCommitmentMismatch,
    /// The disclosed ServerHello does not match the key-exchange input.
    #[error("TLS 1.3 ServerHello in the transcript does not match the key exchange")]
    ServerHelloKeyExchangeMismatch,
    /// The disclosed ClientHello key share does not match the joint client key.
    #[error("TLS 1.3 ClientHello key share does not match the joint client key")]
    ClientHelloKeyExchangeMismatch,
    /// The handshake records are malformed or failed authentication.
    #[error("invalid TLS 1.3 handshake: {0}")]
    InvalidHandshake(#[from] TlsTranscriptError),
    /// The transcript's `h2` does not match the key-schedule input.
    #[error("TLS 1.3 transcript hash h2 does not match the key schedule")]
    ShHashMismatch,
    /// The transcript's `h3` does not match the key-schedule input.
    #[error("TLS 1.3 transcript hash h3 does not match the key schedule")]
    SfHashMismatch,
}

/// Error returned when TLS 1.3 server identity verification fails.
#[derive(Debug, thiserror::Error)]
pub enum Tls13IdentityVerificationError {
    /// Expected a TLS 1.3 transcript.
    #[error("expected a TLS 1.3 transcript")]
    WrongVersion,
    /// The identity opening's certificate chain differs from the handshake
    /// transcript's chain.
    #[error("server certificate chain does not match the authenticated handshake")]
    CertChainMismatch,
    /// The identity opening's signature differs from the handshake transcript's
    /// CertificateVerify signature.
    #[error("server signature does not match the authenticated handshake")]
    SignatureMismatch,
    /// The claimed server name does not match the authenticated SNI.
    #[error("claimed server name does not match the relayed ClientHello SNI")]
    ServerNameMismatch,
    /// Certificate chain or signature verification failed.
    #[error("certificate verification failed: {0}")]
    CertificateVerification(#[from] HandshakeVerificationError),
    /// Inspecting the server certificate failed.
    #[error("failed to inspect server certificate: {0}")]
    CertificateInspection(HandshakeVerificationError),
    /// A multi-tenant certificate requires an SNI in the ClientHello.
    #[error("multi-tenant certificate requires an SNI in the ClientHello")]
    MultiTenantRequiresSni,
}

impl<'a> Tls13HandshakeEvidence<'a> {
    /// Opens and verifies the TLS 1.3 handshake from the raw wire records,
    /// traffic secrets, and expected transcript anchors.
    pub fn verify(self) -> Result<VerifiedTls13Handshake, Tls13HandshakeVerificationError> {
        let Tls13HandshakeEvidence {
            time,
            sent,
            server_hello,
            flight,
            key_exchange_binding,
            c_hs,
            s_hs,
            expected_sh_hash,
            expected_sf_hash,
            expected_flight_commitment,
            records_sent,
            records_recv,
        } = self;

        if tls13_flight_commitment(flight) != expected_flight_commitment {
            return Err(Tls13HandshakeVerificationError::FlightCommitmentMismatch);
        }

        key_exchange_binding.validate(sent, server_hello)?;

        let mut recv_raw = server_hello.to_vec();
        for record in flight {
            recv_raw.extend_from_slice(record);
        }

        let transcript = TlsTranscript::builder()
            .time(time)
            .version(crate::connection::TlsVersion::V1_3)
            .handshake_secrets(c_hs, s_hs)
            .tls_sent(sent)
            .tls_recv(&recv_raw)
            .records_sent(records_sent.to_vec())
            .records_recv(records_recv.to_vec())
            .build()
            .map_err(Tls13HandshakeVerificationError::from)?;

        if transcript.tls13_sh_hash() != Some(expected_sh_hash) {
            return Err(Tls13HandshakeVerificationError::ShHashMismatch);
        }
        if transcript.tls13_sf_hash() != Some(expected_sf_hash) {
            return Err(Tls13HandshakeVerificationError::SfHashMismatch);
        }

        Ok(VerifiedTls13Handshake { transcript })
    }
}

impl TlsTranscript {
    /// Verifies a TLS 1.3 server identity against this transcript.
    pub fn verify_tls13_server_identity(
        &self,
        identity: &HandshakeData,
        claimed_name: &ServerName,
        cert_verifier: &ServerCertVerifier,
    ) -> Result<VerifiedTls13ServerIdentity, Tls13IdentityVerificationError> {
        if self.version() != crate::connection::TlsVersion::V1_3 {
            return Err(Tls13IdentityVerificationError::WrongVersion);
        }

        if let Some(session_chain) = self.server_cert_chain()
            && !cert_chain_matches(&identity.certs, session_chain)
        {
            return Err(Tls13IdentityVerificationError::CertChainMismatch);
        }
        if let Some(session_sig) = self.server_signature()
            && (identity.sig.alg != session_sig.alg || identity.sig.sig != session_sig.sig)
        {
            return Err(Tls13IdentityVerificationError::SignatureMismatch);
        }

        ensure_server_name_matches_sni(claimed_name, self.client_sni())?;

        identity.verify(
            cert_verifier,
            self.time(),
            self.certificate_binding(),
            claimed_name,
        )?;

        ensure_multi_tenant_has_sni(identity, self.client_sni())?;

        Ok(VerifiedTls13ServerIdentity {
            name: claimed_name.clone(),
        })
    }
}

fn ensure_multi_tenant_has_sni(
    identity: &HandshakeData,
    sni: Option<&ServerName>,
) -> Result<(), Tls13IdentityVerificationError> {
    let is_multi_tenant = identity
        .is_multi_tenant_certificate()
        .map_err(Tls13IdentityVerificationError::CertificateInspection)?;
    if is_multi_tenant && sni.is_none() {
        return Err(Tls13IdentityVerificationError::MultiTenantRequiresSni);
    }
    Ok(())
}

fn cert_chain_matches(a: &[CertificateDer], b: &[CertificateDer]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.0 == b.0)
}

fn ensure_server_name_matches_sni(
    claimed: &ServerName,
    relayed_sni: Option<&ServerName>,
) -> Result<(), Tls13IdentityVerificationError> {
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
        return Err(Tls13IdentityVerificationError::ServerNameMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        connection::{
            CertBinding, CertBindingV1_3, ServerSignature, SignatureAlgorithm, SignatureScheme13,
            TlsVersion,
        },
        fixtures::transcript::transcript_fixture,
        transcript::{
            finished_key, seal_record_inner, tls13_flight_commitment, traffic_keys, verify_data,
        },
        webpki::{CertificateDer, RootCertStore, ServerCertVerifier},
    };
    use ring::{
        rand::SystemRandom,
        signature::{RSA_PSS_SHA256, RsaKeyPair},
    };
    use tls_core::{
        key::Certificate,
        msgs::{
            base::Payload,
            codec::Codec,
            enums::{
                CipherSuite, Compression, ContentType, HandshakeType, NamedGroup, ProtocolVersion,
                SignatureScheme,
            },
            handshake::{
                CertificateEntry, CertificatePayloadTLS13, ClientExtension, ClientHelloPayload,
                DigitallySignedStruct, EncryptedExtensions, HandshakeMessagePayload,
                HandshakePayload, KeyShareEntry, Random, ServerExtension, ServerHelloPayload,
                SessionID,
            },
        },
    };
    use tls_server_fixture::{CA_CERT_DER, SERVER_CERT_DER, SERVER_DOMAIN, SERVER_KEY_DER};

    const TIME: u64 = 1_750_000_000;
    const C_HS: [u8; 32] = [0x44; 32];
    const S_HS: [u8; 32] = [0x55; 32];

    struct Fixture {
        sent: Vec<u8>,
        server_hello: Vec<u8>,
        flight: Vec<Vec<u8>>,
        key_exchange_binding: Tls13KeyExchangeBinding,
        sh_hash: [u8; 32],
        sf_hash: [u8; 32],
        flight_commitment: [u8; 32],
        handshake_data: HandshakeData,
        server_name: ServerName,
    }

    fn wire_record(typ: ContentType, body: &[u8]) -> Vec<u8> {
        let mut out = vec![
            typ.get_u8(),
            0x03,
            0x03,
            (body.len() >> 8) as u8,
            (body.len() & 0xff) as u8,
        ];
        out.extend_from_slice(body);
        out
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        ring::digest::digest(&ring::digest::SHA256, data)
            .as_ref()
            .try_into()
            .unwrap()
    }

    fn fixture() -> Fixture {
        fixture_with_sni(true)
    }

    fn fixture_with_sni(with_sni: bool) -> Fixture {
        let mut extensions = vec![ClientExtension::SupportedVersions(vec![
            ProtocolVersion::TLSv1_3,
        ])];
        if with_sni {
            extensions.push(ClientExtension::make_sni(
                rustls_pki_types::DnsName::try_from(SERVER_DOMAIN)
                    .unwrap()
                    .to_owned(),
            ));
        }
        extensions.push(ClientExtension::KeyShare(vec![KeyShareEntry::new(
            NamedGroup::secp256r1,
            &[0x04; 65],
        )]));

        let client_hello = HandshakeMessagePayload {
            typ: HandshakeType::ClientHello,
            payload: HandshakePayload::ClientHello(ClientHelloPayload {
                client_version: ProtocolVersion::TLSv1_2,
                random: Random([0x11; 32]),
                session_id: SessionID::empty(),
                cipher_suites: vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
                compression_methods: vec![Compression::Null],
                extensions,
            }),
        };
        let server_hello = HandshakeMessagePayload {
            typ: HandshakeType::ServerHello,
            payload: HandshakePayload::ServerHello(ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random([0x22; 32]),
                session_id: SessionID::empty(),
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                compression_method: Compression::Null,
                extensions: vec![
                    ServerExtension::SupportedVersions(ProtocolVersion::TLSv1_3),
                    ServerExtension::KeyShare(KeyShareEntry::new(
                        NamedGroup::secp256r1,
                        &[0x04; 65],
                    )),
                ],
            }),
        };
        let encrypted_extensions = HandshakeMessagePayload {
            typ: HandshakeType::EncryptedExtensions,
            payload: HandshakePayload::EncryptedExtensions(EncryptedExtensions::default()),
        };
        let certificate = HandshakeMessagePayload {
            typ: HandshakeType::Certificate,
            payload: HandshakePayload::CertificateTLS13(CertificatePayloadTLS13::new(vec![
                CertificateEntry::new(Certificate(SERVER_CERT_DER.to_vec())),
            ])),
        };

        let ch_bytes = client_hello.get_encoding();
        let sh_bytes = server_hello.get_encoding();
        let ee_bytes = encrypted_extensions.get_encoding();
        let cert_bytes = certificate.get_encoding();

        let mut before_cv = Vec::new();
        before_cv.extend_from_slice(&ch_bytes);
        before_cv.extend_from_slice(&sh_bytes);
        before_cv.extend_from_slice(&ee_bytes);
        before_cv.extend_from_slice(&cert_bytes);
        let cv_transcript_hash = sha256(&before_cv);

        let key_pair = RsaKeyPair::from_pkcs8(SERVER_KEY_DER).unwrap();
        let rng = SystemRandom::new();
        let mut message = Vec::new();
        message.extend_from_slice(&[0x20; 64]);
        message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        message.push(0x00);
        message.extend_from_slice(&cv_transcript_hash);
        let mut sig = vec![0u8; key_pair.public().modulus_len()];
        key_pair
            .sign(&RSA_PSS_SHA256, &rng, &message, &mut sig)
            .unwrap();

        let certificate_verify = HandshakeMessagePayload {
            typ: HandshakeType::CertificateVerify,
            payload: HandshakePayload::CertificateVerify(DigitallySignedStruct::new(
                SignatureScheme::RSA_PSS_SHA256,
                sig.clone(),
            )),
        };
        let cv_bytes = certificate_verify.get_encoding();

        let mut server_before_finished = before_cv.clone();
        server_before_finished.extend_from_slice(&cv_bytes);
        let server_finished_vd =
            verify_data(&finished_key(&S_HS), &sha256(&server_before_finished));
        let server_finished = HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: HandshakePayload::Finished(Payload::new(server_finished_vd.to_vec())),
        };
        let server_finished_bytes = server_finished.get_encoding();

        let mut server_flight_plaintext = Vec::new();
        server_flight_plaintext.extend_from_slice(&ee_bytes);
        server_flight_plaintext.extend_from_slice(&cert_bytes);
        server_flight_plaintext.extend_from_slice(&cv_bytes);
        server_flight_plaintext.extend_from_slice(&server_finished_bytes);

        let (s_key, s_iv) = traffic_keys(&S_HS);
        let mut server_inner = server_flight_plaintext.clone();
        server_inner.push(0x16);
        let server_flight_body = seal_record_inner(&s_key, &s_iv, 0, &server_inner);
        let server_flight_record = wire_record(ContentType::ApplicationData, &server_flight_body);
        let flight = vec![server_flight_record];

        let mut canonical_bytes = Vec::new();
        canonical_bytes.extend_from_slice(&ch_bytes);
        canonical_bytes.extend_from_slice(&sh_bytes);
        canonical_bytes.extend_from_slice(&server_flight_plaintext);
        let sf_hash = sha256(&canonical_bytes);

        let client_finished_vd = verify_data(&finished_key(&C_HS), &sf_hash);
        let client_finished = HandshakeMessagePayload {
            typ: HandshakeType::Finished,
            payload: HandshakePayload::Finished(Payload::new(client_finished_vd.to_vec())),
        };
        let client_finished_bytes = client_finished.get_encoding();
        let (c_key, c_iv) = traffic_keys(&C_HS);
        let mut client_inner = client_finished_bytes;
        client_inner.push(0x16);
        let client_finished_body = seal_record_inner(&c_key, &c_iv, 0, &client_inner);
        let client_finished_record =
            wire_record(ContentType::ApplicationData, &client_finished_body);

        let ch_record = wire_record(ContentType::Handshake, &ch_bytes);
        let sh_record = wire_record(ContentType::Handshake, &sh_bytes);
        let mut sent = ch_record;
        sent.extend_from_slice(&client_finished_record);

        let sh_hash = sha256(&[ch_bytes.as_slice(), sh_bytes.as_slice()].concat());
        let flight_commitment = tls13_flight_commitment(&flight);
        let binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash,
            sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
        });
        let handshake_data = HandshakeData {
            certs: vec![CertificateDer(SERVER_CERT_DER.to_vec())],
            sig: ServerSignature {
                alg: SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                sig,
            },
            binding,
        };

        let key_exchange_binding = Tls13KeyExchangeBinding::from_raw(&sent, &sh_record).unwrap();

        Fixture {
            sent,
            server_hello: sh_record,
            flight,
            key_exchange_binding,
            sh_hash,
            sf_hash,
            flight_commitment,
            handshake_data,
            server_name: ServerName::Dns(SERVER_DOMAIN.try_into().unwrap()),
        }
    }

    fn verifier() -> ServerCertVerifier {
        ServerCertVerifier::new(&RootCertStore {
            roots: vec![CertificateDer(CA_CERT_DER.to_vec())],
        })
        .unwrap()
    }

    fn verify_handshake(f: &Fixture) -> VerifiedTls13Handshake {
        Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &f.key_exchange_binding,
            c_hs: C_HS,
            s_hs: S_HS,
            expected_sh_hash: f.sh_hash,
            expected_sf_hash: f.sf_hash,
            expected_flight_commitment: f.flight_commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap()
    }

    fn verify_identity(
        f: &Fixture,
    ) -> Result<VerifiedTls13ServerIdentity, Tls13IdentityVerificationError> {
        let handshake = verify_handshake(f);
        let transcript = handshake.into_transcript();
        transcript.verify_tls13_server_identity(&f.handshake_data, &f.server_name, &verifier())
    }

    #[test]
    fn server_hello_rejects_trailing_non_handshake_records() {
        let f = fixture();
        let mut server_hello = f.server_hello.clone();
        server_hello.extend_from_slice(&wire_record(ContentType::ApplicationData, &[0xaa; 16]));
        let err = Tls13KeyExchangeBinding::from_raw(&f.sent, &server_hello).unwrap_err();
        assert!(err.to_string().contains("non-handshake record"));
    }

    #[test]
    fn handshake_raw_accessors_and_commitment() {
        let f = fixture();
        let raw = Tls13HandshakeRaw::new(f.sent.clone(), f.server_hello.clone(), f.flight.clone());
        assert_eq!(raw.sent(), f.sent);
        assert_eq!(raw.server_hello(), f.server_hello);
        assert_eq!(raw.flight(), f.flight.as_slice());
        assert_eq!(raw.flight_commitment(), f.flight_commitment);
        assert_eq!(raw.flight_commitment(), tls13_flight_commitment(&f.flight));

        let encoded = serde_json::to_vec(&raw).unwrap();
        let decoded: Tls13HandshakeRaw = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn evidence_verify_returns_transcript_with_expected_hashes() {
        let f = fixture();
        let handshake = verify_handshake(&f);
        let transcript = handshake.transcript();
        assert_eq!(transcript.version(), TlsVersion::V1_3);
        assert_eq!(transcript.time(), TIME);
        assert_eq!(transcript.tls13_sh_hash(), Some(f.sh_hash));
        assert_eq!(transcript.tls13_sf_hash(), Some(f.sf_hash));
        assert_eq!(
            transcript.server_cert_chain().unwrap()[0].0,
            SERVER_CERT_DER
        );
        let signature = transcript.server_signature().unwrap();
        assert_eq!(signature.alg, f.handshake_data.sig.alg);
        assert_eq!(signature.sig, f.handshake_data.sig.sig);
        assert_eq!(transcript.certificate_binding(), &f.handshake_data.binding);
        assert_eq!(transcript.client_sni(), Some(&f.server_name));
        assert_eq!(handshake.into_transcript().time(), TIME);
    }

    #[test]
    fn evidence_verify_rejects_flight_commitment_mismatch() {
        let f = fixture();
        let mut commitment = f.flight_commitment;
        commitment[0] ^= 1;
        let err = Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &f.key_exchange_binding,
            c_hs: C_HS,
            s_hs: S_HS,
            expected_sh_hash: f.sh_hash,
            expected_sf_hash: f.sf_hash,
            expected_flight_commitment: commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap_err();
        assert!(matches!(
            err,
            Tls13HandshakeVerificationError::FlightCommitmentMismatch
        ));
    }

    #[test]
    fn evidence_verify_rejects_invalid_handshake() {
        let f = fixture();
        let err = Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &f.key_exchange_binding,
            c_hs: C_HS,
            s_hs: [0x99; 32],
            expected_sh_hash: f.sh_hash,
            expected_sf_hash: f.sf_hash,
            expected_flight_commitment: f.flight_commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap_err();
        assert!(matches!(
            err,
            Tls13HandshakeVerificationError::InvalidHandshake(_)
        ));
    }

    #[test]
    fn evidence_verify_rejects_key_exchange_binding_mismatches() {
        let f = fixture();

        let wrong_server_hello = Tls13KeyExchangeBinding::new(
            [0xcd; 32],
            f.key_exchange_binding.server_hello_key().clone(),
            f.key_exchange_binding.joint_client_key().clone(),
        );
        let err = Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &wrong_server_hello,
            c_hs: C_HS,
            s_hs: S_HS,
            expected_sh_hash: f.sh_hash,
            expected_sf_hash: f.sf_hash,
            expected_flight_commitment: f.flight_commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap_err();
        assert!(matches!(
            err,
            Tls13HandshakeVerificationError::ServerHelloKeyExchangeMismatch
        ));

        let wrong_joint_key = Tls13KeyExchangeBinding::new(
            f.key_exchange_binding.server_hello_random(),
            f.key_exchange_binding.server_hello_key().clone(),
            tls_core::key::PublicKey::new(NamedGroup::secp256r1, &[0x05; 65]),
        );
        let err = Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &wrong_joint_key,
            c_hs: C_HS,
            s_hs: S_HS,
            expected_sh_hash: f.sh_hash,
            expected_sf_hash: f.sf_hash,
            expected_flight_commitment: f.flight_commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap_err();
        assert!(matches!(
            err,
            Tls13HandshakeVerificationError::ClientHelloKeyExchangeMismatch
        ));
    }

    #[test]
    fn evidence_verify_rejects_transcript_hash_mismatches() {
        let f = fixture();
        let err = Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &f.key_exchange_binding,
            c_hs: C_HS,
            s_hs: S_HS,
            expected_sh_hash: [0; 32],
            expected_sf_hash: f.sf_hash,
            expected_flight_commitment: f.flight_commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap_err();
        assert!(matches!(
            err,
            Tls13HandshakeVerificationError::ShHashMismatch
        ));

        let err = Tls13HandshakeEvidence {
            time: TIME,
            sent: &f.sent,
            server_hello: &f.server_hello,
            flight: &f.flight,
            key_exchange_binding: &f.key_exchange_binding,
            c_hs: C_HS,
            s_hs: S_HS,
            expected_sh_hash: f.sh_hash,
            expected_sf_hash: [0; 32],
            expected_flight_commitment: f.flight_commitment,
            records_sent: &[],
            records_recv: &[],
        }
        .verify()
        .unwrap_err();
        assert!(matches!(
            err,
            Tls13HandshakeVerificationError::SfHashMismatch
        ));
    }

    #[test]
    fn server_identity_verification_accepts_matching_identity() {
        let f = fixture();
        let verified = verify_identity(&f).unwrap();
        assert_eq!(verified.name(), &f.server_name);
        assert_eq!(verified.into_name(), f.server_name);
    }

    #[test]
    fn server_identity_verification_accepts_missing_sni_for_single_host_certificate() {
        let f = fixture_with_sni(false);
        let verified = verify_identity(&f).unwrap();
        assert_eq!(verified.name(), &f.server_name);
    }

    #[test]
    fn multi_tenant_certificate_requires_sni() {
        let connection =
            crate::fixtures::ConnectionFixture::tlsnotary(crate::connection::TranscriptLength {
                sent: 0,
                received: 0,
            });
        let identity = &connection.server_cert_data;
        assert!(identity.is_multi_tenant_certificate().unwrap());

        let err = ensure_multi_tenant_has_sni(identity, None).unwrap_err();
        assert!(matches!(
            err,
            Tls13IdentityVerificationError::MultiTenantRequiresSni
        ));
        assert!(ensure_multi_tenant_has_sni(identity, Some(&connection.server_name)).is_ok());
    }

    #[test]
    fn server_identity_verification_rejects_wrong_version() {
        let f = fixture();
        let transcript = transcript_fixture(b"sent", b"recv");
        let err = transcript
            .verify_tls13_server_identity(&f.handshake_data, &f.server_name, &verifier())
            .unwrap_err();
        assert!(matches!(err, Tls13IdentityVerificationError::WrongVersion));
    }

    #[test]
    fn server_identity_verification_rejects_chain_and_signature_mismatch() {
        let f = fixture();
        let transcript = verify_handshake(&f).into_transcript();

        let mut identity = f.handshake_data.clone();
        identity.certs = vec![CertificateDer(vec![1, 2, 3])];
        let err = transcript
            .verify_tls13_server_identity(&identity, &f.server_name, &verifier())
            .unwrap_err();
        assert!(matches!(
            err,
            Tls13IdentityVerificationError::CertChainMismatch
        ));

        let mut identity = f.handshake_data.clone();
        identity.sig.sig[0] ^= 0xff;
        let err = transcript
            .verify_tls13_server_identity(&identity, &f.server_name, &verifier())
            .unwrap_err();
        assert!(matches!(
            err,
            Tls13IdentityVerificationError::SignatureMismatch
        ));
    }

    #[test]
    fn server_identity_verification_rejects_server_name_mismatch() {
        let f = fixture();
        let transcript = verify_handshake(&f).into_transcript();
        let other = ServerName::Dns("other.test-server.io".try_into().unwrap());
        let err = transcript
            .verify_tls13_server_identity(&f.handshake_data, &other, &verifier())
            .unwrap_err();
        assert!(matches!(
            err,
            Tls13IdentityVerificationError::ServerNameMismatch
        ));
    }

    #[test]
    fn server_identity_verification_rejects_certificate_verification_failure() {
        let f = fixture();
        let handshake = verify_handshake(&f);
        let transcript = handshake.into_transcript();
        let untrusted = ServerCertVerifier::new(&RootCertStore::empty()).unwrap();
        let err = transcript
            .verify_tls13_server_identity(&f.handshake_data, &f.server_name, &untrusted)
            .unwrap_err();
        assert!(matches!(
            err,
            Tls13IdentityVerificationError::CertificateVerification(_)
        ));
    }

    #[test]
    fn sni_comparison_normalizes_case_and_trailing_dot() {
        let name = |host: &str| ServerName::Dns(host.try_into().unwrap());
        assert!(
            ensure_server_name_matches_sni(
                &name("API.Example.com."),
                Some(&name("api.example.com"))
            )
            .is_ok()
        );
        assert!(ensure_server_name_matches_sni(&name("api.example.com"), None).is_ok());
        assert!(
            ensure_server_name_matches_sni(
                &name("evil.example.com"),
                Some(&name("api.example.com"))
            )
            .is_err()
        );
    }
}
