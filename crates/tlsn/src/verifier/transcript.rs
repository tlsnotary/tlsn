//! Verifier-owned TLS transcript capabilities.
//!
//! Verification is layered as capabilities rather than one monolithic
//! "complete" transcript type:
//!
//! * [`AuthenticatedRecords`] binds records to the session traffic keys.
//! * [`HandshakeBoundTranscript`] additionally binds those records to the
//!   handshake key schedule/Finished transcript.
//! * [`ServerAuthenticatedTranscript`] additionally binds the session to the
//!   server's certified identity.
//!
//! Each capability can only be constructed through the transition that
//! verifies the next claim. Untrusted wire disclosures can be passed into
//! transitions, but cannot construct a final artifact directly.

use mpc_tls::{HandshakeTrafficSecrets, MpcTlsTranscript, PendingTls13Transcript};
#[cfg(test)]
use tlsn_core::webpki::CertificateDer;
use tlsn_core::{
    connection::{CertBinding, HandshakeData, ServerName, TlsVersion, TranscriptLength},
    tls13::{Tls13HandshakeRaw, Tls13KeyExchangeBinding},
    transcript::{ContentType, Record, ServerFinishedTranscriptHash, TlsTranscript},
    webpki::ServerCertVerifier,
};

use crate::{
    Error, Result,
    msg::{HandshakeTranscriptDisclosure, ServerIdentityDisclosure},
};

/// Verifier-owned transcript state machine.
///
/// The transcript remains in [`Self::ExpectingServerIdentity`] until the
/// prover's identity message is handled. It then transitions to a verified
/// capability via `verify_server_identity`.
pub(crate) struct VerifierTranscript {
    state: VerifierTranscriptState,
    hidden_identity_supported: bool,
}

enum VerifierTranscriptState {
    ExpectingServerIdentity(PendingServerIdentity),
    Verified(VerifiedTranscript),
}

enum PendingServerIdentity {
    /// TLS 1.2 MPC and proxy mode already have a handshake-bound transcript.
    HandshakeBound(HandshakeBoundTranscript),
    /// MPC TLS 1.3 records whose deferred handshake evidence is opened during
    /// the identity transition.
    DeferredTls13(AuthenticatedRecords),
}

/// Transcript records authenticated under the session traffic keys.
///
/// This does not claim that the handshake/key schedule or server identity has
/// been bound yet. It is the record view used by the transcript-proof path.
pub(crate) struct AuthenticatedRecords {
    source: RecordsSource,
    /// TLS 1.3 handshake anchors used for attestation, when this is a TLS 1.3
    /// session (MPC deferred or proxy/MPC complete with evidence).
    tls13_evidence: Option<Tls13DeferredEvidence>,
}

enum RecordsSource {
    /// A transcript already built by the session layer (TLS 1.2 MPC or proxy
    /// mode).
    Transcript(Box<TlsTranscript>),
    /// MPC TLS 1.3 session whose disclosed handshake evidence has not been
    /// opened yet.
    DeferredTls13(Box<PendingTls13Transcript>),
}

impl AuthenticatedRecords {
    fn from_transcript_with_tls13_evidence(
        inner: TlsTranscript,
        tls13_evidence: Option<Tls13DeferredEvidence>,
    ) -> Self {
        Self {
            source: RecordsSource::Transcript(Box::new(inner)),
            tls13_evidence,
        }
    }

    fn from_deferred_tls13(pending: PendingTls13Transcript) -> Self {
        let tls13_evidence = Some(Tls13DeferredEvidence::from_pending(&pending));
        Self {
            source: RecordsSource::DeferredTls13(Box::new(pending)),
            tls13_evidence,
        }
    }

    /// Returns the negotiated TLS version.
    pub(crate) fn version(&self) -> TlsVersion {
        match &self.source {
            RecordsSource::Transcript(inner) => inner.version(),
            RecordsSource::DeferredTls13(pending) => pending.version(),
        }
    }

    /// Returns the connection start time.
    pub(crate) fn time(&self) -> u64 {
        match &self.source {
            RecordsSource::Transcript(inner) => inner.time(),
            RecordsSource::DeferredTls13(pending) => pending.time(),
        }
    }

    /// Returns the authenticated sent records.
    pub(crate) fn sent(&self) -> &[Record] {
        match &self.source {
            RecordsSource::Transcript(inner) => inner.sent(),
            RecordsSource::DeferredTls13(pending) => pending.sent(),
        }
    }

    /// Returns the authenticated received records.
    pub(crate) fn recv(&self) -> &[Record] {
        match &self.source {
            RecordsSource::Transcript(inner) => inner.recv(),
            RecordsSource::DeferredTls13(pending) => pending.recv(),
        }
    }

    /// Returns the transcript length used for connection info / logging.
    ///
    /// For TLS 1.3, application-data records carry a hidden inner content type
    /// and optional padding, so this sums the framed [`Record::content_len`]
    /// (the application-content length) rather than the wire ciphertext length.
    pub(crate) fn transcript_length(&self) -> TranscriptLength {
        let is_v1_3 = self.version() == TlsVersion::V1_3;
        TranscriptLength {
            sent: content_len(self.sent(), is_v1_3) as u32,
            received: content_len(self.recv(), is_v1_3) as u32,
        }
    }

    /// Returns the TLS 1.3 handshake anchors used for attestation, if available.
    pub(crate) fn tls13_evidence(&self) -> Option<&Tls13DeferredEvidence> {
        self.tls13_evidence.as_ref()
    }

    /// Returns the deferred TLS 1.3 handshake anchors, if this transcript is a
    /// hidden-identity MPC TLS 1.3 session.
    pub(crate) fn deferred_tls13_evidence(&self) -> Option<Tls13DeferredEvidence> {
        match &self.source {
            RecordsSource::Transcript(_) => None,
            RecordsSource::DeferredTls13(_) => self.tls13_evidence.clone(),
        }
    }

    /// Upgrades a session-verified transcript to the handshake-bound
    /// capability.
    fn into_handshake_bound(self) -> Result<HandshakeBoundTranscript> {
        let RecordsSource::Transcript(_) = &self.source else {
            return Err(Error::internal()
                .with_msg("verification failed: TLS 1.3 handshake evidence has not been opened"));
        };
        Ok(HandshakeBoundTranscript { records: self })
    }

    /// Opens and verifies the deferred TLS 1.3 handshake evidence.
    fn open_tls13_handshake(
        self,
        sent: &[u8],
        server_hello: &[u8],
        flight: &[Vec<u8>],
    ) -> Result<HandshakeBoundTranscript> {
        let AuthenticatedRecords {
            source,
            tls13_evidence,
        } = self;
        let RecordsSource::DeferredTls13(pending) = source else {
            return Err(Error::internal().with_msg(
                "verification failed: TLS 1.3 handshake evidence provided for a non-deferred transcript",
            ));
        };
        let transcript = pending.open(sent, server_hello, flight).map_err(|e| {
            Error::internal()
                .with_msg("verification failed: invalid TLS 1.3 handshake flight")
                .with_source(e)
        })?;
        Ok(HandshakeBoundTranscript {
            records: AuthenticatedRecords::from_transcript_with_tls13_evidence(
                transcript,
                tls13_evidence,
            ),
        })
    }
}

/// Sum of application-content lengths across application-data records.
///
/// The application transcript counts only inner **content** bytes of
/// application-data records, so the transcript-length check compares against
/// this value rather than the raw wire ciphertext length.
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
pub(super) fn content_len(records: &[Record], is_v1_3: bool) -> usize {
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

/// A transcript whose records are bound to the handshake key schedule and
/// Finished transcript, but not yet to a verified server identity.
pub(crate) struct HandshakeBoundTranscript {
    records: AuthenticatedRecords,
}

impl HandshakeBoundTranscript {
    fn as_transcript(&self) -> &TlsTranscript {
        match &self.records.source {
            RecordsSource::Transcript(inner) => inner,
            RecordsSource::DeferredTls13(_) => {
                unreachable!("handshake-bound transcript must carry a built transcript")
            }
        }
    }

    /// Returns the record-authenticated view.
    pub(crate) fn records(&self) -> &AuthenticatedRecords {
        &self.records
    }

    /// Verifies the server identity disclosure against this transcript.
    pub(crate) fn authenticate_server(
        self,
        disclosure: ServerIdentityDisclosure,
        cert_verifier: &ServerCertVerifier,
    ) -> Result<ServerAuthenticatedTranscript> {
        let name = verify_identity_on_transcript(self.as_transcript(), disclosure, cert_verifier)?;
        Ok(ServerAuthenticatedTranscript {
            handshake: self,
            server_name: name,
        })
    }
}

/// A handshake-bound transcript whose server identity has been verified.
pub(crate) struct ServerAuthenticatedTranscript {
    handshake: HandshakeBoundTranscript,
    server_name: ServerName,
}

impl ServerAuthenticatedTranscript {
    /// Returns the record-authenticated view.
    pub(crate) fn records(&self) -> &AuthenticatedRecords {
        self.handshake.records()
    }

    fn as_transcript(&self) -> &TlsTranscript {
        self.handshake.as_transcript()
    }

    /// Returns the verified server name.
    pub(crate) fn server_name(&self) -> &ServerName {
        &self.server_name
    }
}

/// TLS 1.3 handshake anchors attested by a verifier for an attestation.
///
/// For hidden-identity MPC sessions these are captured before the handshake
/// flight is opened; for proxy sessions they are derived from the complete
/// verified transcript and its raw handshake evidence.
#[derive(Clone, PartialEq, Eq)]
pub struct Tls13DeferredEvidence {
    server_hello_transcript_hash: [u8; 32],
    server_finished_transcript_hash: ServerFinishedTranscriptHash,
    client_handshake_traffic_secret: [u8; 32],
    server_handshake_traffic_secret: [u8; 32],
    flight_commitment: [u8; 32],
    key_exchange_binding: Tls13KeyExchangeBinding,
}

opaque_debug::implement!(Tls13DeferredEvidence);

impl Tls13DeferredEvidence {
    fn from_pending(pending: &PendingTls13Transcript) -> Self {
        Self {
            server_hello_transcript_hash: pending.server_hello_transcript_hash(),
            server_finished_transcript_hash: ServerFinishedTranscriptHash::new(
                pending.server_finished_transcript_hash(),
            ),
            client_handshake_traffic_secret: pending.client_handshake_traffic_secret(),
            server_handshake_traffic_secret: pending.server_handshake_traffic_secret(),
            flight_commitment: pending.flight_commitment(),
            key_exchange_binding: pending.key_exchange_binding(),
        }
    }

    /// Builds the TLS 1.3 attestation anchors for a complete proxy transcript
    /// from the transcript hashes, raw handshake evidence and handshake traffic
    /// secrets.
    pub(crate) fn from_proxy(
        transcript: &TlsTranscript,
        raw: &Tls13HandshakeRaw,
        secrets: HandshakeTrafficSecrets,
    ) -> Result<Self> {
        let server_hello_transcript_hash = transcript.tls13_sh_hash().ok_or_else(|| {
            Error::internal().with_msg("TLS 1.3 transcript is missing the server hello hash")
        })?;
        let server_finished_transcript_hash = transcript.tls13_sf_hash().ok_or_else(|| {
            Error::internal().with_msg("TLS 1.3 transcript is missing the server finished hash")
        })?;
        let key_exchange_binding =
            Tls13KeyExchangeBinding::from_raw(raw.sent(), raw.server_hello()).map_err(|err| {
                Error::internal()
                    .with_msg("verifier could not derive TLS 1.3 key-exchange binding")
                    .with_source(err)
            })?;
        Ok(Self {
            server_hello_transcript_hash,
            server_finished_transcript_hash: ServerFinishedTranscriptHash::new(
                server_finished_transcript_hash,
            ),
            client_handshake_traffic_secret: secrets.client,
            server_handshake_traffic_secret: secrets.server,
            flight_commitment: raw.flight_commitment(),
            key_exchange_binding,
        })
    }

    /// Returns `h2 = H(ClientHello..ServerHello)`.
    pub fn server_hello_transcript_hash(&self) -> [u8; 32] {
        self.server_hello_transcript_hash
    }

    /// Returns `h3 = H(ClientHello..server Finished)`.
    pub fn server_finished_transcript_hash(&self) -> ServerFinishedTranscriptHash {
        self.server_finished_transcript_hash
    }

    /// Returns the client handshake traffic secret.
    pub fn client_handshake_traffic_secret(&self) -> [u8; 32] {
        self.client_handshake_traffic_secret
    }

    /// Returns the server handshake traffic secret.
    pub fn server_handshake_traffic_secret(&self) -> [u8; 32] {
        self.server_handshake_traffic_secret
    }

    /// Returns the commitment to the raw encrypted server handshake flight.
    pub fn flight_commitment(&self) -> [u8; 32] {
        self.flight_commitment
    }

    /// Returns the expected key-exchange binding for the disclosed hellos.
    pub fn key_exchange_binding(&self) -> &Tls13KeyExchangeBinding {
        &self.key_exchange_binding
    }
}

/// A transcript whose server identity message has been handled.
pub(crate) struct VerifiedTranscript {
    kind: VerifiedTranscriptKind,
}

enum VerifiedTranscriptKind {
    /// The identity message was `None` (TLS 1.2 MPC hidden identity).
    HandshakeBound(HandshakeBoundTranscript),
    /// TLS 1.3 MPC with hidden server identity: only the record layer and key
    /// schedule anchors are authenticated; the handshake flight and identity
    /// remain deferred.
    DeferredTls13(AuthenticatedRecords),
    /// The server identity was verified.
    ServerAuthenticated(ServerAuthenticatedTranscript),
}

impl VerifiedTranscript {
    fn handshake_bound(handshake: HandshakeBoundTranscript) -> Self {
        Self {
            kind: VerifiedTranscriptKind::HandshakeBound(handshake),
        }
    }

    fn deferred_tls13(records: AuthenticatedRecords) -> Self {
        Self {
            kind: VerifiedTranscriptKind::DeferredTls13(records),
        }
    }

    fn server_authenticated(server: ServerAuthenticatedTranscript) -> Self {
        Self {
            kind: VerifiedTranscriptKind::ServerAuthenticated(server),
        }
    }

    /// Returns the record-authenticated view.
    pub(crate) fn records(&self) -> &AuthenticatedRecords {
        match &self.kind {
            VerifiedTranscriptKind::HandshakeBound(handshake) => handshake.records(),
            VerifiedTranscriptKind::DeferredTls13(records) => records,
            VerifiedTranscriptKind::ServerAuthenticated(server) => server.records(),
        }
    }

    fn deferred_tls13_evidence(&self) -> Option<Tls13DeferredEvidence> {
        match &self.kind {
            VerifiedTranscriptKind::DeferredTls13(records) => records.deferred_tls13_evidence(),
            _ => None,
        }
    }

    fn transcript(&self) -> Option<&TlsTranscript> {
        match &self.kind {
            VerifiedTranscriptKind::HandshakeBound(handshake) => Some(handshake.as_transcript()),
            VerifiedTranscriptKind::DeferredTls13(_) => None,
            VerifiedTranscriptKind::ServerAuthenticated(server) => Some(server.as_transcript()),
        }
    }
}

impl VerifierTranscript {
    /// Wraps a transcript that is already built and session-key-bound, but
    /// still awaiting the server identity message (TLS 1.2 MPC or proxy mode).
    fn new_awaiting_identity(
        inner: TlsTranscript,
        tls13_evidence: Option<Tls13DeferredEvidence>,
        hidden_identity_supported: bool,
    ) -> Self {
        let records =
            AuthenticatedRecords::from_transcript_with_tls13_evidence(inner, tls13_evidence);
        let handshake = records
            .into_handshake_bound()
            .expect("a session-built transcript is handshake-bound");
        Self {
            state: VerifierTranscriptState::ExpectingServerIdentity(
                PendingServerIdentity::HandshakeBound(handshake),
            ),
            hidden_identity_supported,
        }
    }

    /// Wraps a proxy-mode transcript (TLS 1.2 or TLS 1.3).
    #[cfg(test)]
    pub(crate) fn from_proxy(inner: TlsTranscript) -> Self {
        Self::new_awaiting_identity(inner, None, false)
    }

    /// Wraps a proxy-mode transcript with its TLS 1.3 attestation anchors.
    pub(crate) fn from_proxy_with_tls13_evidence(
        inner: TlsTranscript,
        tls13_evidence: Option<Tls13DeferredEvidence>,
    ) -> Self {
        Self::new_awaiting_identity(inner, tls13_evidence, false)
    }

    /// Wraps deferred MPC TLS 1.3 records that cannot be upgraded until the
    /// prover discloses the raw handshake evidence.
    pub(crate) fn new_with_deferred(pending: PendingTls13Transcript) -> Self {
        let records = AuthenticatedRecords::from_deferred_tls13(pending);
        Self {
            state: VerifierTranscriptState::ExpectingServerIdentity(
                PendingServerIdentity::DeferredTls13(records),
            ),
            hidden_identity_supported: true,
        }
    }

    /// Wraps an already verified transcript (used after the identity
    /// transition).
    pub(crate) fn from_verified(
        verified: VerifiedTranscript,
        hidden_identity_supported: bool,
    ) -> Self {
        Self {
            state: VerifierTranscriptState::Verified(verified),
            hidden_identity_supported,
        }
    }

    /// Converts the output of the MPC-TLS verifier into verifier transcript state.
    pub(crate) fn from_mpc(transcript: MpcTlsTranscript) -> Self {
        match transcript {
            MpcTlsTranscript::Complete(inner) => Self::new_awaiting_identity(inner, None, true),
            MpcTlsTranscript::PendingTls13(pending) => Self::new_with_deferred(pending),
        }
    }

    fn records(&self) -> &AuthenticatedRecords {
        match &self.state {
            VerifierTranscriptState::ExpectingServerIdentity(
                PendingServerIdentity::HandshakeBound(handshake),
            ) => handshake.records(),
            VerifierTranscriptState::ExpectingServerIdentity(
                PendingServerIdentity::DeferredTls13(records),
            ) => records,
            VerifierTranscriptState::Verified(verified) => verified.records(),
        }
    }

    /// Returns the negotiated TLS version.
    pub(crate) fn version(&self) -> TlsVersion {
        self.records().version()
    }

    /// Returns the connection start time.
    pub(crate) fn time(&self) -> u64 {
        self.records().time()
    }

    /// Returns the authenticated received records.
    pub(crate) fn recv(&self) -> &[Record] {
        self.records().recv()
    }

    /// Returns the transcript length used for connection info / logging.
    pub(crate) fn transcript_length(&self) -> TranscriptLength {
        self.records().transcript_length()
    }

    /// Returns the TLS 1.3 handshake anchors used for attestation, if available.
    pub(crate) fn tls13_evidence(&self) -> Option<Tls13DeferredEvidence> {
        self.records().tls13_evidence().cloned()
    }

    /// Returns the deferred TLS 1.3 handshake anchors, if this session hid the
    /// server identity in MPC TLS 1.3.
    pub(crate) fn deferred_tls13_evidence(&self) -> Option<Tls13DeferredEvidence> {
        match &self.state {
            VerifierTranscriptState::ExpectingServerIdentity(
                PendingServerIdentity::DeferredTls13(records),
            ) => records.deferred_tls13_evidence(),
            VerifierTranscriptState::Verified(verified) => verified.deferred_tls13_evidence(),
            _ => None,
        }
    }

    /// Returns whether this session can hide the server identity.
    ///
    /// Hidden server identity is only supported for MPC sessions.
    pub(crate) fn supports_hidden_server_identity(&self) -> bool {
        self.hidden_identity_supported
    }

    /// Returns the verified transcript, if the server identity message has
    /// been handled and the transcript has been fully built.
    pub(crate) fn transcript(&self) -> Option<&TlsTranscript> {
        match &self.state {
            VerifierTranscriptState::ExpectingServerIdentity(_) => None,
            VerifierTranscriptState::Verified(verified) => verified.transcript(),
        }
    }

    /// Handles the prover's server identity disclosure and transitions to a
    /// verified transcript capability.
    ///
    /// MPC sessions allow `identity` to be `None` (hidden server identity).
    /// Otherwise a disclosure carrying the server identity is required.
    pub(crate) fn verify_server_identity(
        self,
        identity: Option<ServerIdentityDisclosure>,
        cert_verifier: &ServerCertVerifier,
    ) -> Result<(VerifiedTranscript, Option<ServerName>)> {
        let VerifierTranscript {
            state,
            hidden_identity_supported,
        } = self;
        let VerifierTranscriptState::ExpectingServerIdentity(pending) = state else {
            return Err(Error::internal()
                .with_msg("verification failed: server identity disclosure was already handled"));
        };

        match pending {
            PendingServerIdentity::HandshakeBound(handshake) => match identity {
                Some(disclosure) => {
                    let server = handshake.authenticate_server(disclosure, cert_verifier)?;
                    let name = Some(server.server_name().clone());
                    Ok((VerifiedTranscript::server_authenticated(server), name))
                }
                None => {
                    if !hidden_identity_supported {
                        return Err(Error::internal().with_msg(
                            "verification failed: hidden server identity is only supported in MPC mode",
                        ));
                    }
                    if handshake.records().version() == TlsVersion::V1_3 {
                        return Err(Error::internal().with_msg(
                            "verification failed: TLS 1.3 hidden server identity is only supported in MPC mode",
                        ));
                    }
                    Ok((VerifiedTranscript::handshake_bound(handshake), None))
                }
            },
            PendingServerIdentity::DeferredTls13(records) => match identity {
                None => Ok((VerifiedTranscript::deferred_tls13(records), None)),
                Some(mut disclosure) => {
                    let raw = match disclosure.handshake_transcript.take() {
                        Some(HandshakeTranscriptDisclosure::Tls13(raw)) => raw,
                        Some(HandshakeTranscriptDisclosure::Tls12(_)) => {
                            return Err(Error::internal().with_msg(
                                    "verification failed: TLS 1.2 handshake transcript provided for a TLS 1.3 session",
                                ));
                        }
                        None => {
                            return Err(Error::internal().with_msg(
                                "verification failed: TLS 1.3 handshake flight is missing from identity disclosure",
                            ));
                        }
                    };
                    let handshake = records.open_tls13_handshake(
                        raw.sent(),
                        raw.server_hello(),
                        raw.flight(),
                    )?;
                    let server = handshake.authenticate_server(disclosure, cert_verifier)?;
                    let name = Some(server.server_name().clone());
                    Ok((VerifiedTranscript::server_authenticated(server), name))
                }
            },
        }
    }
}

fn verify_identity_on_transcript(
    tls_transcript: &TlsTranscript,
    ServerIdentityDisclosure {
        name,
        handshake: cert_data,
        handshake_transcript,
    }: ServerIdentityDisclosure,
    cert_verifier: &ServerCertVerifier,
) -> Result<ServerName> {
    match tls_transcript.version() {
        TlsVersion::V1_2 => verify_tls12_identity_on_transcript(
            tls_transcript,
            name,
            cert_data,
            handshake_transcript,
            cert_verifier,
        ),
        TlsVersion::V1_3 => verify_tls13_identity_on_transcript(
            tls_transcript,
            name,
            cert_data,
            handshake_transcript,
            cert_verifier,
        ),
    }
}

fn verify_tls13_identity_on_transcript(
    tls_transcript: &TlsTranscript,
    name: ServerName,
    cert_data: HandshakeData,
    handshake_transcript: Option<HandshakeTranscriptDisclosure>,
    cert_verifier: &ServerCertVerifier,
) -> Result<ServerName> {
    if matches!(
        handshake_transcript,
        Some(HandshakeTranscriptDisclosure::Tls12(_))
    ) {
        return Err(Error::internal().with_msg(
            "verification failed: TLS 1.2 handshake transcript provided for a non-TLS 1.2 session",
        ));
    }

    let verified = tls_transcript
        .verify_tls13_server_identity(&cert_data, &name, cert_verifier)
        .map_err(|err| {
            let msg = format!("verification failed: {err}");
            Error::internal().with_msg(msg).with_source(err)
        })?;

    Ok(verified.into_name())
}

fn verify_tls12_identity_on_transcript(
    tls_transcript: &TlsTranscript,
    name: ServerName,
    cert_data: HandshakeData,
    handshake_transcript: Option<HandshakeTranscriptDisclosure>,
    cert_verifier: &ServerCertVerifier,
) -> Result<ServerName> {
    let handshake_transcript = match handshake_transcript {
        Some(HandshakeTranscriptDisclosure::Tls12(transcript)) => Some(transcript),
        Some(HandshakeTranscriptDisclosure::Tls13(_)) => {
            return Err(Error::internal().with_msg(
                "verification failed: TLS 1.3 handshake transcript provided for a non-TLS 1.3 session",
            ));
        }
        None => None,
    };

    let cert_binding = match tls_transcript.certificate_binding() {
        CertBinding::V1_2(binding) => binding,
        _ => {
            return Err(Error::internal().with_msg(
                "verification failed: TLS 1.2 transcript does not have a TLS 1.2 certificate binding",
            ));
        }
    };

    let evidence = tlsn_core::tls12::Tls12ServerIdentityEvidence {
        time: tls_transcript.time(),
        cert_binding,
        identity: &cert_data,
        handshake_transcript: handshake_transcript.as_ref(),
        expected_server_finished_transcript_hash: tls_transcript.server_finished_transcript_hash(),
        expected_client_finished_vd: tls_transcript.cf_vd(),
        session_cert_chain: tls_transcript.server_cert_chain(),
        session_sni: tls_transcript.client_sni(),
    };

    let verified = evidence.verify(&name, cert_verifier).map_err(|err| {
        let msg = format!("verification failed: {err}");
        Error::internal().with_msg(msg).with_source(err)
    })?;

    Ok(verified.into_name())
}

/// Ensures the prover-supplied certificate chain matches the chain decrypted by
/// the verifier for this session, when the verifier's transcript carries it.
///
/// Without this check a prover could present a different trusted certificate
/// chain for the same server name as long as the end-entity certificate has the
/// same public key, since the server signature only verifies against that key.
#[cfg(test)]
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
#[cfg(test)]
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
        Tls13DeferredEvidence, VerifierTranscript, ensure_cert_chain_matches,
        ensure_server_name_matches_sni,
    };
    use crate::msg::{HandshakeTranscriptDisclosure, ServerIdentityDisclosure};
    use mpc_tls::MpcTlsTranscript;
    use tlsn_core::{
        connection::{
            CertBinding, CertBindingV1_3, ServerName, SignatureScheme13, TlsVersion,
            TranscriptLength,
        },
        fixtures::{ConnectionFixture, transcript::transcript_fixture},
        tls13::{Tls13HandshakeRaw, Tls13KeyExchangeBinding},
        transcript::{
            ContentType, Record, ServerFinishedTranscriptHash, Tls12HandshakeTranscript,
            TlsTranscript,
        },
        webpki::{CertificateDer, RootCertStore, ServerCertVerifier},
    };

    fn name(host: &str) -> ServerName {
        ServerName::Dns(host.try_into().unwrap())
    }

    fn cert(bytes: &[u8]) -> CertificateDer {
        CertificateDer(bytes.to_vec())
    }

    fn verifier() -> ServerCertVerifier {
        ServerCertVerifier::new(&RootCertStore::empty()).unwrap()
    }

    fn expect_err<T>(res: crate::Result<T>) -> crate::Error {
        match res {
            Err(err) => err,
            Ok(_) => panic!("expected error"),
        }
    }

    fn tls13_transcript_with(sent: Vec<Record>, recv: Vec<Record>) -> TlsTranscript {
        TlsTranscript::builder()
            .time(99)
            .version(TlsVersion::V1_3)
            .certificate_binding(CertBinding::V1_3(CertBindingV1_3 {
                cv_transcript_hash: [0; 32],
                sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
            }))
            .records_sent(sent)
            .records_recv(recv)
            .build()
            .unwrap()
    }

    fn tls13_transcript() -> TlsTranscript {
        tls13_transcript_with(vec![], vec![])
    }

    fn tls13_record(
        seq: u64,
        typ: ContentType,
        content_len: usize,
        ciphertext_len: usize,
    ) -> Record {
        Record::tls13(
            seq,
            typ,
            None,
            Some(content_len),
            vec![0; ciphertext_len],
            Some(vec![0; 16]),
        )
    }

    fn disclosure(transcript: Option<HandshakeTranscriptDisclosure>) -> ServerIdentityDisclosure {
        let connection = ConnectionFixture::tlsnotary(TranscriptLength {
            sent: 3,
            received: 4,
        });
        ServerIdentityDisclosure {
            name: connection.server_name,
            handshake: connection.server_cert_data,
            handshake_transcript: transcript,
        }
    }

    #[test]
    fn awaiting_transcript_exposes_records_and_lengths() {
        let transcript = transcript_fixture(b"abc", b"wxyz");
        let vt = VerifierTranscript::from_proxy(transcript);
        assert_eq!(vt.version(), TlsVersion::V1_2);
        assert_eq!(vt.time(), 1671637529);
        let len = vt.transcript_length();
        assert_eq!(len.sent, 3);
        assert_eq!(len.received, 4);
        assert_eq!(vt.recv().len(), 2);
        assert!(!vt.supports_hidden_server_identity());
        assert!(vt.transcript().is_none());
        assert!(vt.deferred_tls13_evidence().is_none());
    }

    #[test]
    fn tls13_transcript_length_uses_application_content_length() {
        // TLS 1.3 application-data ciphertext includes the inner content-type
        // byte and optional padding in addition to the application content.
        let sent_app = tls13_record(0, ContentType::ApplicationData, 5, 10);
        let sent_empty = tls13_record(1, ContentType::ApplicationData, 0, 1);
        let sent_handshake = tls13_record(2, ContentType::Handshake, 11, 15);
        let recv_app = tls13_record(0, ContentType::ApplicationData, 7, 20);
        let recv_alert = tls13_record(1, ContentType::Alert, 2, 3);

        let transcript = tls13_transcript_with(
            vec![sent_app, sent_empty, sent_handshake],
            vec![recv_app, recv_alert],
        );
        let vt = VerifierTranscript::from_proxy(transcript);

        let len = vt.transcript_length();
        assert_eq!(len.sent, 5);
        assert_eq!(len.received, 7);
    }

    #[test]
    fn proxy_transcripts_reject_hidden_identity() {
        let vt = VerifierTranscript::from_proxy(transcript_fixture(b"abc", b"wxyz"));
        let err = expect_err(vt.verify_server_identity(None, &verifier()));
        assert!(
            err.to_string()
                .contains("hidden server identity is only supported in MPC mode")
        );
    }

    #[test]
    fn mpc_tls12_transcript_allows_hidden_identity_and_is_single_use() {
        let transcript = transcript_fixture(b"abc", b"wxyz");
        let vt = VerifierTranscript::from_mpc(MpcTlsTranscript::Complete(transcript));
        assert!(vt.supports_hidden_server_identity());
        let (verified, server) = vt.verify_server_identity(None, &verifier()).unwrap();
        assert!(server.is_none());
        assert_eq!(verified.records().version(), TlsVersion::V1_2);
        assert!(verified.transcript().is_some());
        assert!(verified.deferred_tls13_evidence().is_none());

        let wrapped = VerifierTranscript::from_verified(verified, true);
        let err = expect_err(wrapped.verify_server_identity(None, &verifier()));
        assert!(err.to_string().contains("already handled"));
    }

    #[test]
    fn mpc_tls13_complete_transcript_rejects_hidden_identity() {
        let vt = VerifierTranscript::from_mpc(MpcTlsTranscript::Complete(tls13_transcript()));
        assert_eq!(vt.version(), TlsVersion::V1_3);
        let err = expect_err(vt.verify_server_identity(None, &verifier()));
        assert!(
            err.to_string()
                .contains("TLS 1.3 hidden server identity is only supported in MPC mode")
        );
    }

    #[test]
    fn tls12_identity_verification_rejects_tls13_handshake_disclosure() {
        let vt = VerifierTranscript::from_proxy(transcript_fixture(b"abc", b"wxyz"));
        let err = expect_err(vt.verify_server_identity(
            Some(disclosure(Some(HandshakeTranscriptDisclosure::Tls13(
                Tls13HandshakeRaw::new(vec![], vec![], vec![]),
            )))),
            &verifier(),
        ));
        assert!(
            err.to_string()
                .contains("TLS 1.3 handshake transcript provided")
        );
    }

    #[test]
    fn tls13_identity_verification_rejects_tls12_handshake_disclosure() {
        let vt = VerifierTranscript::from_proxy(tls13_transcript());
        let err = expect_err(vt.verify_server_identity(
            Some(disclosure(Some(HandshakeTranscriptDisclosure::Tls12(
                Tls12HandshakeTranscript::new(vec![1, 2, 3]),
            )))),
            &verifier(),
        ));
        assert!(
            err.to_string()
                .contains("TLS 1.2 handshake transcript provided")
        );
    }

    #[test]
    fn tls12_identity_helper_requires_tls12_binding() {
        let transcript = tls13_transcript();
        let err = super::verify_tls12_identity_on_transcript(
            &transcript,
            name("test-server.io"),
            ConnectionFixture::tlsnotary(TranscriptLength {
                sent: 3,
                received: 4,
            })
            .server_cert_data,
            None,
            &verifier(),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not have a TLS 1.2 certificate binding")
        );
    }

    #[test]
    fn deferred_tls13_evidence_accessors() {
        let binding = Tls13KeyExchangeBinding::new(
            [6; 32],
            tls_core::key::PublicKey::new(tls_core::msgs::enums::NamedGroup::secp256r1, &[7; 65]),
            tls_core::key::PublicKey::new(tls_core::msgs::enums::NamedGroup::secp256r1, &[8; 65]),
        );
        let evidence = Tls13DeferredEvidence {
            server_hello_transcript_hash: [1; 32],
            server_finished_transcript_hash: ServerFinishedTranscriptHash::new([2; 32]),
            client_handshake_traffic_secret: [3; 32],
            server_handshake_traffic_secret: [4; 32],
            flight_commitment: [5; 32],
            key_exchange_binding: binding,
        };
        assert_eq!(evidence.server_hello_transcript_hash(), [1; 32]);
        assert_eq!(
            evidence.server_finished_transcript_hash(),
            ServerFinishedTranscriptHash::new([2; 32])
        );
        assert_eq!(evidence.client_handshake_traffic_secret(), [3; 32]);
        assert_eq!(evidence.server_handshake_traffic_secret(), [4; 32]);
        assert_eq!(evidence.flight_commitment(), [5; 32]);
        assert_eq!(
            evidence.key_exchange_binding().server_hello_random(),
            [6; 32]
        );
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
    fn detects_multi_tenant_certificates() {
        let single = CertificateDer(tls_server_fixture::SERVER_CERT_DER.to_vec());
        assert!(!tlsn_core::webpki::is_multi_tenant_certificate(&single).unwrap());

        let multi = CertificateDer(
            include_bytes!("../../../core/src/fixtures/data/tlsnotary.org/ee.der").to_vec(),
        );
        assert!(tlsn_core::webpki::is_multi_tenant_certificate(&multi).unwrap());

        let wildcard = CertificateDer(
            include_bytes!("../../../core/src/fixtures/data/appliedzkp.org/ee.der").to_vec(),
        );
        assert!(tlsn_core::webpki::is_multi_tenant_certificate(&wildcard).unwrap());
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
        // DNS names are case-insensitive and a trailing dot is non-significant.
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
}
