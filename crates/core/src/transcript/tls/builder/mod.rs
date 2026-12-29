//! Builder type for [`TlsTranscript`].

use crate::{
    connection::{CertBinding, ServerSignature, TlsVersion},
    tls13::Tls13HandshakeRaw,
    webpki::CertificateDer,
};

use super::{
    Record, ServerFinishedTranscriptHash, Tls13HandshakeTranscript, Tls13Metadata, TlsTranscript,
    TlsTranscriptError,
};

mod common;
mod v1_2;
mod v1_3;

pub use common::peek_tls_version_and_sh_hash;
pub(crate) use v1_2::{SfHashInput, parse_tls12_handshake_transcript};

use common::{detect_tls_version, parse_raw_records};

/// Builder for [`TlsTranscript`].
#[derive(Debug, Default)]
pub struct TlsTranscriptBuilder<'a> {
    time: Option<u64>,
    version: Option<TlsVersion>,
    /// Raw sent TLS wire bytes, parsed into records and used to reconstruct
    /// the handshake and the application epoch.
    ///
    /// In the MPC TLS 1.3 path this is only the client handshake prefix
    /// (`ClientHello..client Finished`); the proxy paths provide the whole
    /// session. Supplying `records_sent` takes precedence over parsing the
    /// application epoch from these bytes.
    tls_sent: Option<&'a [u8]>,
    /// Raw received TLS wire bytes, parsed into records and used to reconstruct
    /// the handshake and the application epoch.
    ///
    /// In the MPC TLS 1.3 path this is the server handshake flight; the proxy
    /// paths provide the whole session. Supplying `records_recv` takes
    /// precedence over parsing the application epoch from these bytes.
    tls_recv: Option<&'a [u8]>,
    /// Plaintext application data sent by the client.
    ///
    /// TLS 1.2 only: attaches plaintext to application-data records parsed
    /// from `tls_sent`. Ignored for TLS 1.3, whose app-epoch framing comes from
    /// traffic secrets or record metadata.
    app_sent: Option<&'a [u8]>,
    /// Plaintext application data received by the client.
    ///
    /// TLS 1.2 only: attaches plaintext to application-data records parsed
    /// from `tls_recv`. Ignored for TLS 1.3, whose app-epoch framing comes from
    /// traffic secrets or record metadata.
    app_recv: Option<&'a [u8]>,
    records_sent: Option<Vec<Record>>,
    records_recv: Option<Vec<Record>>,
    server_signature: Option<ServerSignature>,
    server_cert_chain: Option<Vec<CertificateDer>>,
    certificate_binding: Option<CertBinding>,
    /// Disclosed TLS 1.3 handshake traffic secrets `(c_hs, s_hs)`, used to
    /// decrypt the handshake flight. Ignored for TLS 1.2.
    handshake_secrets: Option<([u8; 32], [u8; 32])>,
    /// TLS 1.3 application traffic secrets `(c_ap, s_ap)`. The **prover** path:
    /// when present, the builder derives the application write keys and
    /// decrypts the app-epoch records to recover their inner plaintexts
    /// (`content || type || padding`), framing `Record.typ`/`plaintext`/
    /// `content_len` exactly. Ignored for TLS 1.2.
    app_traffic_secrets: Option<([u8; 32], [u8; 32])>,
    /// TLS 1.3 per-record framing metadata. The **verifier** path: it cannot
    /// decrypt (its keys are blind in ZK), so the prover declares each
    /// app-epoch record's `(inner_type, content_len)` and the builder frames
    /// `Record.typ`/`content_len` from it (`plaintext` stays `None`). It is a
    /// hint validated by the suffix proof. Ignored for 1.2.
    tls13_record_meta: Option<Tls13Metadata>,
    /// TLS 1.2 server Finished handshake transcript hash.
    server_finished_transcript_hash: Option<ServerFinishedTranscriptHash>,
}

impl<'a> TlsTranscriptBuilder<'a> {
    /// Sets the time.
    pub fn time(mut self, time: u64) -> Self {
        self.time = Some(time);
        self
    }

    /// Sets the TLS version.
    pub fn version(mut self, version: TlsVersion) -> Self {
        self.version = Some(version);
        self
    }

    /// Supplies the disclosed TLS 1.3 handshake traffic secrets used to
    /// decrypt and verify the handshake flight. Ignored for TLS 1.2.
    ///
    /// In proxy mode the prover passes its captured values and the verifier
    /// passes the values publicly decoded from the ZK key schedule; equality
    /// is established by that decode, not by trusting the prover.
    pub fn handshake_secrets(mut self, c_hs: [u8; 32], s_hs: [u8; 32]) -> Self {
        self.handshake_secrets = Some((c_hs, s_hs));
        self
    }

    /// Supplies the TLS 1.3 application traffic secrets `(c_ap, s_ap)` so the
    /// builder can decrypt the application-epoch records and frame them from
    /// their recovered inner plaintexts (the **prover** path).
    /// Ignored for TLS 1.2. Mutually exclusive with
    /// [`tls13_record_meta`](Self::tls13_record_meta); if both are set the
    /// application secrets take precedence.
    pub fn tls13_app_secrets(mut self, c_ap: [u8; 32], s_ap: [u8; 32]) -> Self {
        self.app_traffic_secrets = Some((c_ap, s_ap));
        self
    }

    /// Supplies the prover-declared per-record TLS 1.3 framing metadata so the
    /// builder can frame the application-epoch records without the application
    /// keys (the **verifier** path). Ignored for TLS 1.2.
    pub fn tls13_record_meta(mut self, meta: Tls13Metadata) -> Self {
        self.tls13_record_meta = Some(meta);
        self
    }

    /// Sets the TLS 1.2 server Finished handshake transcript hash.
    ///
    /// Ignored for TLS 1.3.
    pub fn server_finished_transcript_hash(mut self, hash: ServerFinishedTranscriptHash) -> Self {
        self.server_finished_transcript_hash = Some(hash);
        self
    }

    /// Sets the tls data sent.
    pub fn tls_sent(mut self, data: &'a [u8]) -> Self {
        self.tls_sent = Some(data);
        self
    }

    /// Sets the tls data received.
    pub fn tls_recv(mut self, recv: &'a [u8]) -> Self {
        self.tls_recv = Some(recv);
        self
    }

    /// Sets the plaintext application data sent.
    ///
    /// TLS 1.2 only; TLS 1.3 framing comes from application traffic secrets
    /// or prover-declared record metadata.
    pub fn app_sent(mut self, sent: &'a [u8]) -> Self {
        self.app_sent = Some(sent);
        self
    }

    /// Sets the plaintext application data received.
    ///
    /// TLS 1.2 only; TLS 1.3 framing comes from application traffic secrets
    /// or prover-declared record metadata.
    pub fn app_recv(mut self, recv: &'a [u8]) -> Self {
        self.app_recv = Some(recv);
        self
    }

    /// Sets the sent records. First record must be client_finished record.
    pub fn records_sent(mut self, sent: Vec<Record>) -> Self {
        self.records_sent = Some(sent);
        self
    }

    /// Sets the received records. First record must be the server finished
    /// record.
    pub fn records_recv(mut self, recv: Vec<Record>) -> Self {
        self.records_recv = Some(recv);
        self
    }

    /// Sets the server signature.
    pub fn server_signature(mut self, sig: ServerSignature) -> Self {
        self.server_signature = Some(sig);
        self
    }

    /// Sets the server certificate chain.
    pub fn server_cert_chain(mut self, chain: Vec<CertificateDer>) -> Self {
        self.server_cert_chain = Some(chain);
        self
    }

    /// Sets the certificate binding.
    pub fn certificate_binding(mut self, binding: CertBinding) -> Self {
        self.certificate_binding = Some(binding);
        self
    }

    /// Builds a [`TlsTranscript`].
    ///
    /// Prefers available fields, but if missing tries to parse. The TLS
    /// version is detected from the ServerHello `supported_versions` extension
    /// (the `legacy_version` is `0x0303` even for TLS 1.3) and the
    /// version-specific path is selected accordingly.
    pub fn build(self) -> Result<TlsTranscript, TlsTranscriptError> {
        self.build_with_handshake_transcript()
            .map(|(transcript, _)| transcript)
    }

    /// Builds a [`TlsTranscript`] and, when reconstructing a TLS 1.3 handshake
    /// from wire bytes and handshake secrets, returns the canonical
    /// [`Tls13HandshakeTranscript`] (`ClientHello..server Finished`) as well.
    pub fn build_with_handshake_transcript(
        self,
    ) -> Result<(TlsTranscript, Option<Tls13HandshakeTranscript>), TlsTranscriptError> {
        self.build_with_tls13_evidence()
            .map(|(transcript, handshake_transcript, _)| (transcript, handshake_transcript))
    }

    /// Builds a [`TlsTranscript`] and, when reconstructing a TLS 1.3 handshake
    /// from wire bytes and handshake secrets, returns both the canonical
    /// [`Tls13HandshakeTranscript`] (`ClientHello..server Finished`) and the raw
    /// [`Tls13HandshakeRaw`] evidence (`ClientHello..client Finished`,
    /// ServerHello, encrypted server flight) for server identity disclosure.
    pub fn build_with_tls13_evidence(
        self,
    ) -> Result<
        (
            TlsTranscript,
            Option<Tls13HandshakeTranscript>,
            Option<Tls13HandshakeRaw>,
        ),
        TlsTranscriptError,
    > {
        let time = self
            .time
            .ok_or_else(|| TlsTranscriptError::missing("time"))?;

        let sent_raw = if let Some(tls_sent) = self.tls_sent {
            Some(parse_raw_records(tls_sent)?)
        } else {
            None
        };

        let recv_raw = if let Some(tls_recv) = self.tls_recv {
            Some(parse_raw_records(tls_recv)?)
        } else {
            None
        };

        // Version detection keys off the ServerHello `supported_versions`
        // extension, falling back to an explicitly configured version.
        let version = match &recv_raw {
            Some(recv_raw) => detect_tls_version(recv_raw)?.or(self.version),
            None => self.version,
        };

        if version == Some(TlsVersion::V1_3) {
            self.build_v1_3(time, sent_raw, recv_raw)
        } else {
            self.build_v1_2(time, sent_raw, recv_raw)
                .map(|transcript| (transcript, None, None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        connection::{
            CertBindingV1_2, CertBindingV1_3, KeyType, ServerEphemKey, SignatureScheme13,
        },
        transcript::ContentType,
    };

    fn finished_record() -> Record {
        Record::tls12(
            0,
            ContentType::Handshake,
            None,
            vec![0u8; 8],
            vec![1, 2, 3],
            Some(vec![0u8; 16]),
        )
    }

    fn tls12_binding() -> CertBinding {
        CertBinding::V1_2(CertBindingV1_2 {
            client_random: [1; 32],
            server_random: [2; 32],
            server_ephemeral_key: ServerEphemKey {
                typ: KeyType::SECP256R1,
                key: vec![4; 65],
            },
        })
    }

    fn tls13_binding() -> CertBinding {
        CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [3; 32],
            sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
        })
    }

    #[test]
    fn build_with_handshake_transcript_returns_none_for_tls12() {
        let hash = ServerFinishedTranscriptHash::new([9; 32]);
        let (transcript, handshake_transcript) = TlsTranscript::builder()
            .time(123)
            .version(TlsVersion::V1_2)
            .certificate_binding(tls12_binding())
            .server_finished_transcript_hash(hash)
            .records_sent(vec![finished_record()])
            .records_recv(vec![finished_record()])
            .build_with_handshake_transcript()
            .unwrap();
        assert!(handshake_transcript.is_none());
        assert_eq!(transcript.time(), 123);
        assert_eq!(transcript.version(), TlsVersion::V1_2);
        assert_eq!(transcript.server_finished_transcript_hash(), Some(&hash));
    }

    #[test]
    fn build_with_handshake_transcript_returns_none_for_reconstructed_tls13() {
        let (transcript, handshake_transcript) = TlsTranscript::builder()
            .time(7)
            .version(TlsVersion::V1_3)
            .certificate_binding(tls13_binding())
            .records_sent(vec![])
            .records_recv(vec![])
            .build_with_handshake_transcript()
            .unwrap();
        assert!(handshake_transcript.is_none());
        assert_eq!(transcript.version(), TlsVersion::V1_3);
    }

    #[test]
    fn build_requires_time_and_records() {
        let err = TlsTranscript::builder()
            .version(TlsVersion::V1_2)
            .certificate_binding(tls12_binding())
            .records_sent(vec![finished_record()])
            .records_recv(vec![finished_record()])
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("missing field: time"));

        let err = TlsTranscript::builder()
            .time(0)
            .version(TlsVersion::V1_2)
            .certificate_binding(tls12_binding())
            .records_sent(vec![finished_record()])
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("recv records"));

        let err = TlsTranscript::builder()
            .time(0)
            .version(TlsVersion::V1_2)
            .records_sent(vec![finished_record()])
            .records_recv(vec![finished_record()])
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("certificate binding"));

        let err = TlsTranscript::builder()
            .time(0)
            .version(TlsVersion::V1_2)
            .certificate_binding(tls12_binding())
            .records_recv(vec![finished_record()])
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("sent records"));
    }

    #[test]
    fn build_with_handshake_transcript_wraps_build() {
        let transcript = TlsTranscript::builder()
            .time(5)
            .version(TlsVersion::V1_2)
            .certificate_binding(tls12_binding())
            .records_sent(vec![finished_record()])
            .records_recv(vec![finished_record()])
            .build()
            .unwrap();
        assert_eq!(transcript.time(), 5);
    }
}
