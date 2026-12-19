use crate::client::{
    check::inappropriate_handshake_message,
    conn::{CommonState, ConnectionRandoms, State},
    error::Error,
    hash_hs::HandshakeHashBuffer,
};
use tls_core::{
    key::PublicKey,
    msgs::{
        enums::{
            AlertDescription, CipherSuite, Compression, ContentType, ECPointFormat, ExtensionType,
            HandshakeType, ProtocolVersion, SignatureScheme,
        },
        handshake::{
            CertificateStatusRequest, ClientExtension, ClientHelloPayload, ConvertProtocolNameList,
            DistinguishedNames, ECPointFormatList, HandshakeMessagePayload, HandshakePayload,
            HasServerExtensions, HelloRetryRequest, ProtocolNameList, Random, SCTList,
            ServerExtension, SessionID, SupportedPointFormats,
        },
        message::{Message, MessagePayload},
    },
    suites::SupportedCipherSuite,
};
use tracing::{debug, trace};

use super::tls12;
use crate::client::{ClientConfig, ResolvesClientCert, ServerName, sign, tls13};
use crate::config::named_group_from_curve;
use async_trait::async_trait;
use std::sync::Arc;

pub(super) type NextState = Box<dyn State>;
pub(super) type NextStateOrError = Result<NextState, Error>;

pub(super) async fn start_handshake(
    server_name: ServerName,
    config: Arc<ClientConfig>,
    cx: &mut CommonState,
) -> NextStateOrError {
    let mut transcript_buffer = HandshakeHashBuffer::new();
    if config.client_auth_cert_resolver.has_certs() {
        transcript_buffer.set_client_auth_enabled();
    }

    // Session resumption is not supported: the master secret is secret-shared
    // inside the MPC backend, so there is nothing the client could store.
    // A random session id is sent for middlebox compatibility.
    // https://tools.ietf.org/html/rfc8446#appendix-D.4
    let session_id = SessionID::random()?;

    let support_tls13 = config.supports_version(ProtocolVersion::TLSv1_3);
    let key_shares = if support_tls13 {
        cx.backend.client_key_shares()?
    } else {
        Vec::new()
    };

    let random = cx.backend.client_random()?;
    let hello_details = ClientHelloDetails::new();
    let sent_tls13_fake_ccs = false;
    let may_send_sct_list = config.verifier.request_scts();
    emit_client_hello_for_retry(
        config,
        cx,
        random,
        transcript_buffer,
        sent_tls13_fake_ccs,
        hello_details,
        session_id,
        None,
        server_name,
        key_shares,
        may_send_sct_list,
        None,
    )
    .await
}

struct ExpectServerHello {
    config: Arc<ClientConfig>,
    server_name: ServerName,
    random: Random,
    transcript_buffer: HandshakeHashBuffer,
    hello: ClientHelloDetails,
    offered_key_shares: Vec<PublicKey>,
    session_id: SessionID,
    sent_tls13_fake_ccs: bool,
    suite: Option<SupportedCipherSuite>,
}

struct ExpectServerHelloOrHelloRetryRequest {
    next: ExpectServerHello,
}

#[allow(clippy::too_many_arguments)]
async fn emit_client_hello_for_retry(
    config: Arc<ClientConfig>,
    cx: &mut CommonState,
    random: Random,
    mut transcript_buffer: HandshakeHashBuffer,
    mut sent_tls13_fake_ccs: bool,
    mut hello: ClientHelloDetails,
    session_id: SessionID,
    retryreq: Option<&HelloRetryRequest>,
    server_name: ServerName,
    key_shares: Vec<PublicKey>,
    may_send_sct_list: bool,
    suite: Option<SupportedCipherSuite>,
) -> Result<NextState, Error> {
    let support_tls12 = config.supports_version(ProtocolVersion::TLSv1_2);
    let support_tls13 = config.supports_version(ProtocolVersion::TLSv1_3);

    let mut supported_versions = Vec::new();
    if support_tls13 {
        supported_versions.push(ProtocolVersion::TLSv1_3);
    }

    if support_tls12 {
        supported_versions.push(ProtocolVersion::TLSv1_2);
    }

    // Unreachable: the versions are fixed in `ClientConfig::new`.
    assert!(!supported_versions.is_empty());

    // The TLS 1.3 certificate binding only models these CertificateVerify
    // signature schemes, so offer nothing else when TLS 1.3 is the only
    // version.
    let mut sig_algs = config.verifier.supported_verify_schemes();
    if support_tls13 && !support_tls12 {
        sig_algs.retain(|alg| {
            matches!(
                alg,
                SignatureScheme::ECDSA_NISTP256_SHA256
                    | SignatureScheme::ECDSA_NISTP384_SHA384
                    | SignatureScheme::RSA_PSS_SHA256
            )
        });
    }

    let mut exts = vec![
        ClientExtension::SupportedVersions(supported_versions),
        ClientExtension::NamedGroups(cx.backend.curves().map(named_group_from_curve).collect()),
        ClientExtension::SignatureAlgorithms(sig_algs),
        // The extended master secret extension is not supported by the MPC
        // backend.
        ClientExtension::CertificateStatusRequest(CertificateStatusRequest::build_ocsp()),
    ];

    // TLS 1.2 servers still require the uncompressed ECPointFormat extension.
    // TLS 1.3 does not use point-format negotiation.
    if support_tls12 {
        exts.push(ClientExtension::ECPointFormats(
            ECPointFormatList::supported(),
        ));
    }

    if let (Some(sni_name), true) = (server_name.for_sni(), config.enable_sni) {
        exts.push(ClientExtension::make_sni(sni_name));
    }

    if may_send_sct_list {
        exts.push(ClientExtension::SignedCertificateTimestampRequest);
    }

    if !key_shares.is_empty() {
        debug_assert!(support_tls13);
        exts.push(ClientExtension::KeyShare(
            key_shares.iter().cloned().map(Into::into).collect(),
        ));
    }

    if let Some(cookie) = retryreq.and_then(HelloRetryRequest::get_cookie) {
        exts.push(ClientExtension::Cookie(cookie.clone()));
    }

    // Session resumption is not supported, so do not advertise
    // PSK key exchange modes. This also prevents servers from sending
    // post-handshake NewSessionTicket records.

    if !config.alpn_protocols.is_empty() {
        exts.push(ClientExtension::Protocols(ProtocolNameList::from_slices(
            &config
                .alpn_protocols
                .iter()
                .map(|proto| &proto[..])
                .collect::<Vec<_>>(),
        )));
    }

    // Note what extensions we sent.
    hello.sent_extensions = exts.iter().map(ClientExtension::get_type).collect();

    let mut cipher_suites: Vec<_> = config.cipher_suites.iter().map(|cs| cs.suite()).collect();
    // We don't do renegotiation at all, in fact.
    cipher_suites.push(CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);

    let chp = HandshakeMessagePayload {
        typ: HandshakeType::ClientHello,
        payload: HandshakePayload::ClientHello(ClientHelloPayload {
            client_version: ProtocolVersion::TLSv1_2,
            random,
            session_id,
            cipher_suites,
            compression_methods: vec![Compression::Null],
            extensions: exts,
        }),
    };

    let ch = Message {
        // "This value MUST be set to 0x0303 for all records generated
        //  by a TLS 1.3 implementation other than an initial ClientHello
        //  (i.e., one not generated after a HelloRetryRequest)"
        version: if retryreq.is_some() {
            ProtocolVersion::TLSv1_2
        } else {
            ProtocolVersion::TLSv1_0
        },
        payload: MessagePayload::Handshake(chp),
    };

    if retryreq.is_some() {
        // TLS 1.3 compatibility CCS: a dummy ChangeCipherSpec before the
        // second ClientHello keeps middleboxes from rejecting the handshake.
        tls13::emit_fake_ccs(&mut sent_tls13_fake_ccs, cx).await?;
    }

    trace!("Sending ClientHello {:#?}", ch);

    transcript_buffer.add_message(&ch);
    cx.send_msg(ch, false).await?;

    let next = ExpectServerHello {
        config,
        server_name,
        random,
        transcript_buffer,
        hello,
        offered_key_shares: key_shares,
        session_id,
        sent_tls13_fake_ccs,
        suite,
    };

    if support_tls13 && retryreq.is_none() {
        Ok(Box::new(ExpectServerHelloOrHelloRetryRequest { next }))
    } else {
        Ok(Box::new(next))
    }
}

pub(super) async fn process_alpn_protocol(
    common: &mut CommonState,
    config: &ClientConfig,
    proto: Option<&[u8]>,
) -> Result<(), Error> {
    common.alpn_protocol = proto.map(ToOwned::to_owned);

    if let Some(alpn_protocol) = &common.alpn_protocol
        && !config.alpn_protocols.contains(alpn_protocol)
    {
        return Err(common
            .illegal_param("server sent non-offered ALPN protocol")
            .await?);
    }

    debug!(
        "ALPN protocol is {:?}",
        common
            .alpn_protocol
            .as_ref()
            .map(|v| String::from_utf8_lossy(v))
    );
    Ok(())
}

pub(super) fn sct_list_is_invalid(scts: &SCTList) -> bool {
    scts.is_empty() || scts.iter().any(|sct| sct.0.is_empty())
}

#[async_trait]
impl State for ExpectServerHello {
    async fn handle(mut self: Box<Self>, cx: &mut CommonState, m: Message) -> NextStateOrError {
        let server_hello =
            require_handshake_msg!(m, HandshakeType::ServerHello, HandshakePayload::ServerHello)?;
        trace!("We got ServerHello {:#?}", server_hello);

        use tls_core::msgs::enums::ProtocolVersion::{TLSv1_2, TLSv1_3};
        let tls13_supported = self.config.supports_version(TLSv1_3);

        let server_version = if server_hello.legacy_version == TLSv1_2 {
            server_hello
                .get_supported_versions()
                .unwrap_or(server_hello.legacy_version)
        } else {
            server_hello.legacy_version
        };

        let version = match server_version {
            TLSv1_3 if tls13_supported => TLSv1_3,
            TLSv1_2 if self.config.supports_version(TLSv1_2) => {
                if server_hello.get_supported_versions().is_some() {
                    return Err(cx
                        .illegal_param("server chose v1.2 using v1.3 extension")
                        .await?);
                }

                TLSv1_2
            }
            _ => {
                cx.send_fatal_alert(AlertDescription::ProtocolVersion)
                    .await?;
                let msg = match server_version {
                    TLSv1_2 | TLSv1_3 => "server's TLS version is disabled in client",
                    _ => "server does not support TLS v1.2/v1.3",
                };
                return Err(Error::PeerIncompatibleError(msg.to_string()));
            }
        };

        if server_hello.compression_method != Compression::Null {
            return Err(cx
                .illegal_param("server chose non-Null compression")
                .await?);
        }

        if server_hello.has_duplicate_extension() {
            cx.send_fatal_alert(AlertDescription::DecodeError).await?;
            return Err(Error::PeerMisbehavedError(
                "server sent duplicate extensions".to_string(),
            ));
        }

        let allowed_unsolicited = [ExtensionType::RenegotiationInfo];
        if self
            .hello
            .server_sent_unsolicited_extensions(&server_hello.extensions, &allowed_unsolicited)
        {
            cx.send_fatal_alert(AlertDescription::UnsupportedExtension)
                .await?;
            return Err(Error::PeerMisbehavedError(
                "server sent unsolicited extension".to_string(),
            ));
        }

        cx.set_negotiated_version(version)?;

        // Extract ALPN protocol
        if !cx.is_tls13() {
            process_alpn_protocol(cx, &self.config, server_hello.get_alpn_protocol()).await?;
        }

        // If ECPointFormats extension is supplied by the server, it must contain
        // Uncompressed.  But it's allowed to be omitted.
        if let Some(point_fmts) = server_hello.get_ecpoints_extension()
            && !point_fmts.contains(&ECPointFormat::Uncompressed)
        {
            cx.send_fatal_alert(AlertDescription::HandshakeFailure)
                .await?;
            return Err(Error::PeerMisbehavedError(
                "server does not support uncompressed points".to_string(),
            ));
        }

        let suite = match self.config.find_cipher_suite(server_hello.cipher_suite) {
            Some(suite) => suite,
            None => {
                cx.send_fatal_alert(AlertDescription::HandshakeFailure)
                    .await?;
                return Err(Error::PeerMisbehavedError(
                    "server chose non-offered ciphersuite".to_string(),
                ));
            }
        };

        if version != suite.version().version {
            return Err(cx
                .illegal_param("server chose unusable ciphersuite for version")
                .await?);
        }

        match self.suite {
            Some(prev_suite) if prev_suite != suite => {
                return Err(cx
                    .illegal_param("server varied selected ciphersuite")
                    .await?);
            }
            _ => {
                debug!("Using ciphersuite {:?}", suite);
                self.suite = Some(suite);
                cx.suite = Some(suite);
            }
        }

        // Start our handshake hash, and input the server-hello.
        let mut transcript = self.transcript_buffer.start_hash(suite.hash_algorithm());
        transcript.add_message(&m);

        let randoms = ConnectionRandoms::new(self.random, server_hello.random);
        // For TLS1.3, start message encryption using
        // handshake_traffic_secret.
        match suite {
            SupportedCipherSuite::Tls13(_) => {
                tls13::handle_server_hello(
                    self.config,
                    cx,
                    server_hello,
                    self.server_name,
                    transcript,
                    self.hello,
                    // We always send at least one key share when TLS 1.3 is enabled.
                    self.offered_key_shares,
                    self.sent_tls13_fake_ccs,
                )
                .await
            }
            SupportedCipherSuite::Tls12(suite) => {
                tls12::CompleteServerHelloHandling {
                    config: self.config,
                    server_name: self.server_name,
                    randoms,
                    transcript,
                }
                .handle_server_hello(cx, suite, server_hello, tls13_supported)
                .await
            }
        }
    }
}

impl ExpectServerHelloOrHelloRetryRequest {
    fn into_expect_server_hello(self) -> NextState {
        Box::new(self.next)
    }

    async fn handle_hello_retry_request(
        self,
        cx: &mut CommonState,
        m: Message,
    ) -> NextStateOrError {
        let hrr = require_handshake_msg!(
            m,
            HandshakeType::HelloRetryRequest,
            HandshakePayload::HelloRetryRequest
        )?;
        trace!("Got HRR {:?}", hrr);

        cx.check_aligned_handshake().await?;

        let cookie = hrr.get_cookie();
        let req_group = hrr.get_requested_key_share_group();

        // We always send at least one key share when TLS 1.3 is enabled.
        let offered_key_shares = self.next.offered_key_shares;

        // A retry request is illegal if it contains no cookie and asks for
        // retry of a group we already sent a key share for.
        if cookie.is_none()
            && req_group
                .is_some_and(|group| offered_key_shares.iter().any(|share| share.group == group))
        {
            return Err(cx
                .illegal_param("server requested hrr with our group")
                .await?);
        }

        // Or has an empty cookie.
        if let Some(cookie) = cookie
            && cookie.0.is_empty()
        {
            return Err(cx
                .illegal_param("server requested hrr with empty cookie")
                .await?);
        }

        // Or has something unrecognised
        if hrr.has_unknown_extension() {
            cx.send_fatal_alert(AlertDescription::UnsupportedExtension)
                .await?;
            return Err(Error::PeerIncompatibleError(
                "server sent hrr with unhandled extension".to_string(),
            ));
        }

        // Or has the same extensions more than once
        if hrr.has_duplicate_extension() {
            return Err(cx
                .illegal_param("server send duplicate hrr extensions")
                .await?);
        }

        // Or asks us to change nothing.
        if cookie.is_none() && req_group.is_none() {
            return Err(cx
                .illegal_param("server requested hrr with no changes")
                .await?);
        }

        // Or asks us to talk a protocol we didn't offer, or doesn't support HRR at all.
        match hrr.get_supported_versions() {
            Some(ProtocolVersion::TLSv1_3) => {
                cx.set_negotiated_version(ProtocolVersion::TLSv1_3)?;
            }
            _ => {
                return Err(cx
                    .illegal_param("server requested unsupported version in hrr")
                    .await?);
            }
        }

        // Or asks us to use a ciphersuite we didn't offer.
        let maybe_cs = self.next.config.find_cipher_suite(hrr.cipher_suite);
        let cs = match maybe_cs {
            Some(cs) => cs,
            None => {
                return Err(cx
                    .illegal_param("server requested unsupported cs in hrr")
                    .await?);
            }
        };

        // HRR selects the ciphersuite.
        cx.suite = Some(cs);

        // This is the draft19 change where the transcript became a tree
        let transcript = self.next.transcript_buffer.start_hash(cs.hash_algorithm());
        let mut transcript_buffer = transcript.into_hrr_buffer();
        transcript_buffer.add_message(&m);

        let may_send_sct_list = self.next.hello.server_may_send_sct_list();

        if let Some(group) = req_group
            && !offered_key_shares.iter().any(|share| share.group == group)
        {
            // For now we do not support changing group after starting hs.
            return Err(cx
                .illegal_param("server requested hrr with bad group")
                .await?);
        }

        emit_client_hello_for_retry(
            self.next.config,
            cx,
            self.next.random,
            transcript_buffer,
            self.next.sent_tls13_fake_ccs,
            self.next.hello,
            self.next.session_id,
            Some(hrr),
            self.next.server_name,
            offered_key_shares,
            may_send_sct_list,
            Some(cs),
        )
        .await
    }
}

#[async_trait]
impl State for ExpectServerHelloOrHelloRetryRequest {
    async fn handle(self: Box<Self>, cx: &mut CommonState, m: Message) -> NextStateOrError {
        match m.payload {
            MessagePayload::Handshake(HandshakeMessagePayload {
                payload: HandshakePayload::ServerHello(..),
                ..
            }) => self.into_expect_server_hello().handle(cx, m).await,
            MessagePayload::Handshake(HandshakeMessagePayload {
                payload: HandshakePayload::HelloRetryRequest(..),
                ..
            }) => self.handle_hello_retry_request(cx, m).await,
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[HandshakeType::ServerHello, HandshakeType::HelloRetryRequest],
            )),
        }
    }
}

pub(super) async fn send_cert_error_alert(
    common: &mut CommonState,
    err: Error,
) -> Result<Error, Error> {
    match err {
        Error::PeerMisbehavedError(_) => {
            common
                .send_fatal_alert(AlertDescription::IllegalParameter)
                .await?;
        }
        _ => {
            common
                .send_fatal_alert(AlertDescription::BadCertificate)
                .await?;
        }
    };

    Ok(err)
}

// --- Handshake details (formerly common.rs) ---

pub(crate) use tls_core::cert::ServerCertDetails;

pub(super) struct ClientHelloDetails {
    pub(super) sent_extensions: Vec<ExtensionType>,
}

impl ClientHelloDetails {
    pub(super) fn new() -> Self {
        Self {
            sent_extensions: Vec::new(),
        }
    }

    pub(super) fn server_may_send_sct_list(&self) -> bool {
        self.sent_extensions.contains(&ExtensionType::SCT)
    }

    pub(super) fn server_sent_unsolicited_extensions(
        &self,
        received_exts: &[ServerExtension],
        allowed_unsolicited: &[ExtensionType],
    ) -> bool {
        for ext in received_exts {
            let ext_type = ext.get_type();
            if !self.sent_extensions.contains(&ext_type) && !allowed_unsolicited.contains(&ext_type)
            {
                trace!("Unsolicited extension {:?}", ext_type);
                return true;
            }
        }

        false
    }
}

pub(super) enum ClientAuthDetails {
    /// Send an empty `Certificate` and no `CertificateVerify`.
    Empty { auth_context_tls13: Option<Vec<u8>> },
    /// Send a non-empty `Certificate` and a `CertificateVerify`.
    Verify {
        certkey: Arc<sign::CertifiedKey>,
        signer: Box<dyn sign::Signer>,
        auth_context_tls13: Option<Vec<u8>>,
    },
}

impl ClientAuthDetails {
    pub(super) fn resolve(
        resolver: &dyn ResolvesClientCert,
        canames: Option<&DistinguishedNames>,
        sigschemes: &[SignatureScheme],
        auth_context_tls13: Option<Vec<u8>>,
    ) -> Self {
        let acceptable_issuers = canames
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|p| p.0.as_slice())
            .collect::<Vec<&[u8]>>();

        if let Some(certkey) = resolver.resolve(&acceptable_issuers, sigschemes)
            && let Some(signer) = certkey.key.choose_scheme(sigschemes)
        {
            debug!("Attempting client auth");
            return Self::Verify {
                certkey,
                signer,
                auth_context_tls13,
            };
        }

        debug!("Client auth requested but no cert/sigscheme available");
        Self::Empty { auth_context_tls13 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls_core::msgs::{enums::ExtensionType, handshake::ServerExtension};

    #[test]
    fn client_hello_details_track_requested_sct_extension() {
        let mut details = ClientHelloDetails::new();
        assert!(!details.server_may_send_sct_list());
        details.sent_extensions.push(ExtensionType::SCT);
        assert!(details.server_may_send_sct_list());
    }

    #[test]
    fn client_hello_details_detect_unsolicited_extensions() {
        let mut details = ClientHelloDetails::new();
        let received = [ServerExtension::SessionTicketAck];

        // Not offered by the client and not explicitly allowed.
        assert!(details.server_sent_unsolicited_extensions(&received, &[]));
        // Explicitly allowed unsolicited extensions are ignored.
        assert!(
            !details.server_sent_unsolicited_extensions(&received, &[ExtensionType::SessionTicket])
        );
        // Extensions the client actually offered are accepted.
        details.sent_extensions.push(ExtensionType::SessionTicket);
        assert!(!details.server_sent_unsolicited_extensions(&received, &[]));
    }

    struct NoClientCert;

    impl ResolvesClientCert for NoClientCert {
        fn resolve(
            &self,
            _acceptable_issuers: &[&[u8]],
            _sigschemes: &[SignatureScheme],
        ) -> Option<Arc<sign::CertifiedKey>> {
            None
        }

        fn has_certs(&self) -> bool {
            false
        }
    }

    #[test]
    fn client_auth_resolve_without_certs_returns_empty_with_context() {
        let context = vec![1, 2, 3];
        match ClientAuthDetails::resolve(
            &NoClientCert,
            None,
            &[SignatureScheme::ECDSA_NISTP256_SHA256],
            Some(context.clone()),
        ) {
            ClientAuthDetails::Empty { auth_context_tls13 } => {
                assert_eq!(auth_context_tls13, Some(context));
            }
            ClientAuthDetails::Verify { .. } => panic!("expected empty client auth"),
        }

        match ClientAuthDetails::resolve(&NoClientCert, None, &[], None) {
            ClientAuthDetails::Empty { auth_context_tls13 } => {
                assert_eq!(auth_context_tls13, None);
            }
            ClientAuthDetails::Verify { .. } => panic!("expected empty client auth"),
        }
    }
}
