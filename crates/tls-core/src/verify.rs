use crate::{
    anchors::RootCertStore,
    dns::ServerName,
    error::Error,
    key::Certificate,
    msgs::{
        enums::SignatureScheme,
        handshake::{DigitallySignedStruct, DistinguishedNames},
    },
};
use ring::digest::Digest;
use rustls_pki_types as pki_types;
use web_time::{SystemTime, UNIX_EPOCH};

type SignatureAlgorithms = &'static [&'static dyn pki_types::SignatureVerificationAlgorithm];

// Marker types.  These are used to bind the fact some verification
// (certificate chain or handshake signature) has taken place into
// protocol states.  We use this to have the compiler check that there
// are no 'goto fail'-style elisions of important checks before we
// reach the traffic stage.
//
// These types are public, but cannot be directly constructed.  This
// means their origins can be precisely determined by looking
// for their `assertion` constructors.

/// Zero-sized marker type representing verification of a signature.
#[derive(Debug)]
pub struct HandshakeSignatureValid(());

impl HandshakeSignatureValid {
    /// Make a `HandshakeSignatureValid`
    pub fn assertion() -> Self {
        Self(())
    }
}

#[derive(Debug)]
pub struct FinishedMessageVerified(());

impl FinishedMessageVerified {
    pub fn assertion() -> Self {
        Self(())
    }
}

/// Zero-sized marker type representing verification of a server cert chain.
#[allow(unreachable_pub)]
#[derive(Debug)]
pub struct ServerCertVerified(());

#[allow(unreachable_pub)]
impl ServerCertVerified {
    /// Make a `ServerCertVerified`
    pub fn assertion() -> Self {
        Self(())
    }
}

/// Something that can verify a server certificate chain, and verify
/// signatures made by certificates.
#[allow(unreachable_pub)]
pub trait ServerCertVerifier: Send + Sync {
    /// Verify the end-entity certificate `end_entity` is valid for the
    /// hostname `dns_name` and chains to at least one trust anchor.
    ///
    /// `intermediates` contains the intermediate certificates the client sent
    /// along with the end-entity certificate; it is in the same order that the
    /// peer sent them and may be empty.
    ///
    /// `scts` contains the Signed Certificate Timestamps (SCTs) the server
    /// sent with the certificate, if any.
    fn verify_server_cert(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        server_name: &ServerName,
        scts: &mut (dyn Iterator<Item = &[u8]> + Send),
        ocsp_response: &[u8],
        now: SystemTime,
    ) -> Result<ServerCertVerified, Error>;

    /// Verify a signature allegedly by the given server certificate.
    ///
    /// `message` is not hashed, and needs hashing during the verification.
    /// The signature and algorithm are within `dss`.  `cert` contains the
    /// public key to use.
    ///
    /// `cert` is the same certificate that was previously validated by a
    /// call to `verify_server_cert`.
    ///
    /// If and only if the signature is valid, return HandshakeSignatureValid.
    /// Otherwise, return an error -- rustls will send an alert and abort the
    /// connection.
    ///
    /// This method is only called for TLS1.2 handshakes.  Note that, in TLS1.2,
    /// SignatureSchemes such as `SignatureScheme::ECDSA_NISTP256_SHA256` are
    /// not in fact bound to the specific curve implied in their name.
    ///
    /// This trait method has a default implementation that uses webpki to
    /// verify the signature.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signed_struct(message, cert, dss)
    }

    /// Verify a signature allegedly by the given server certificate.
    ///
    /// This method is only called for TLS1.3 handshakes.
    ///
    /// This method is very similar to `verify_tls12_signature`: but note the
    /// tighter ECDSA SignatureScheme semantics -- e.g.
    /// `SignatureScheme::ECDSA_NISTP256_SHA256` must only validate
    /// signatures using public keys on the right curve -- rustls does not
    /// enforce this requirement for you.
    ///
    /// This trait method has a default implementation that uses webpki to
    /// verify the signature.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13(message, cert, dss)
    }

    /// Return the list of SignatureSchemes that this verifier will handle,
    /// in `verify_tls12_signature` and `verify_tls13_signature` calls.
    ///
    /// This should be in priority order, with the most preferred first.
    ///
    /// This trait method has a default implementation that reflects the schemes
    /// supported by webpki.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        WebPkiVerifier::verification_schemes()
    }

    /// Returns `true` if Rustls should ask the server to send SCTs.
    ///
    /// Signed Certificate Timestamps (SCTs) are used for Certificate
    /// Transparency validation.
    ///
    /// The default implementation of this function returns true.
    fn request_scts(&self) -> bool {
        true
    }
}

/// A type which encapsuates a string that is a syntactically valid DNS name.
#[derive(Clone, Debug, PartialEq)]
pub struct DnsName(pub(crate) pki_types::DnsName<'static>);

impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str {
        AsRef::<str>::as_ref(&self.0)
    }
}

/// Something that can verify a client certificate chain
#[allow(unreachable_pub)]
pub trait ClientCertVerifier: Send + Sync {
    /// Returns `true` to enable the server to request a client certificate and
    /// `false` to skip requesting a client certificate. Defaults to `true`.
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// Return `Some(true)` to require a client certificate and `Some(false)` to
    /// make client authentication optional. Return `None` to abort the
    /// connection. Defaults to `Some(self.offer_client_auth())`.
    fn client_auth_mandatory(&self) -> Option<bool> {
        Some(self.offer_client_auth())
    }

    /// Returns the subject names of the client authentication trust anchors to
    /// share with the client when requesting client authentication.
    ///
    /// Return `None` to abort the connection. Return an empty `Vec` to continue
    /// the handshake without passing a list of CA DNs.
    fn client_auth_root_subjects(&self) -> Option<DistinguishedNames>;

    // /// Verify the end-entity certificate `end_entity` is valid for the
    // /// and chains to at least one of the trust anchors in `roots`.
    // ///
    // /// `intermediates` contains the intermediate certificates the
    // /// client sent along with the end-entity certificate; it is in the same
    // /// order that the peer sent them and may be empty.
    // fn verify_client_cert(
    //     &self,
    //     end_entity: &Certificate,
    //     intermediates: &[Certificate],
    //     now: SystemTime,
    // ) -> Result<ClientCertVerified, Error>;

    /// Verify a signature allegedly by the given server certificate.
    ///
    /// `message` is not hashed, and needs hashing during the verification.
    /// The signature and algorithm are within `dss`.  `cert` contains the
    /// public key to use.
    ///
    /// `cert` is the same certificate that was previously validated by a
    /// call to `verify_server_cert`.
    ///
    /// If and only if the signature is valid, return HandshakeSignatureValid.
    /// Otherwise, return an error -- rustls will send an alert and abort the
    /// connection.
    ///
    /// This method is only called for TLS1.2 handshakes.  Note that, in TLS1.2,
    /// SignatureSchemes such as `SignatureScheme::ECDSA_NISTP256_SHA256` are
    /// not in fact bound to the specific curve implied in their name.
    ///
    /// This trait method has a default implementation that uses webpki to
    /// verify the signature.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signed_struct(message, cert, dss)
    }

    /// Verify a signature allegedly by the given server certificate.
    ///
    /// This method is only called for TLS1.3 handshakes.
    ///
    /// This method is very similar to `verify_tls12_signature`: but note the
    /// tighter ECDSA SignatureScheme semantics -- e.g.
    /// `SignatureScheme::ECDSA_NISTP256_SHA256` must only validate
    /// signatures using public keys on the right curve -- rustls does not
    /// enforce this requirement for you.
    ///
    /// This trait method has a default implementation that uses webpki to
    /// verify the signature.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13(message, cert, dss)
    }

    /// Return the list of SignatureSchemes that this verifier will handle,
    /// in `verify_tls12_signature` and `verify_tls13_signature` calls.
    ///
    /// This should be in priority order, with the most preferred first.
    ///
    /// This trait method has a default implementation that reflects the schemes
    /// supported by webpki.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        WebPkiVerifier::verification_schemes()
    }
}

impl ServerCertVerifier for WebPkiVerifier {
    /// Will verify the certificate is valid in the following ways:
    /// - Signed by a  trusted `RootCertStore` CA
    /// - Not Expired
    /// - Valid for DNS entry
    fn verify_server_cert(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        server_name: &ServerName,
        scts: &mut (dyn Iterator<Item = &[u8]> + Send),
        _ocsp_response: &[u8],
        now: SystemTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = pki_types::CertificateDer::from(end_entity.0.as_slice());
        let cert = webpki::EndEntityCert::try_from(&cert).map_err(pki_error)?;
        let intermediates = intermediates
            .iter()
            .map(|c| pki_types::CertificateDer::from(c.0.as_slice()))
            .collect::<Vec<_>>();
        let time = pki_types::UnixTime::since_unix_epoch(now.duration_since(UNIX_EPOCH)?);

        cert.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &self.roots.roots,
            &intermediates,
            time,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map(|_| ())
        .map_err(pki_error)?;

        if let Some(policy) = &self.ct_policy {
            policy.verify(end_entity, now, scts)?;
        }

        cert.verify_is_valid_for_subject_name(&server_name.0)
            .map(|_| ServerCertVerified::assertion())
            .map_err(pki_error)
    }
}

/// Default `ServerCertVerifier`, see the trait impl for more information.
#[allow(unreachable_pub)]
#[derive(Debug, Clone)]
pub struct WebPkiVerifier {
    roots: RootCertStore,
    ct_policy: Option<CertificateTransparencyPolicy>,
}

#[allow(unreachable_pub)]
impl WebPkiVerifier {
    /// Constructs a new `WebPkiVerifier`.
    ///
    /// `roots` is the set of trust anchors to trust for issuing server certs.
    ///
    /// `ct_logs` is the list of logs that are trusted for Certificate
    /// Transparency. Currently CT log enforcement is opportunistic; see
    /// <https://github.com/rustls/rustls/issues/479>.
    pub fn new(roots: RootCertStore, ct_policy: Option<CertificateTransparencyPolicy>) -> Self {
        Self { roots, ct_policy }
    }

    /// Returns the root store.
    pub fn root_store(&self) -> &RootCertStore {
        &self.roots
    }

    /// Returns the signature verification methods supported by
    /// webpki.
    pub fn verification_schemes() -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// Policy for enforcing Certificate Transparency.
///
/// Because Certificate Transparency logs are sharded on a per-year basis and
/// can be trusted or distrusted relatively quickly, rustls stores a validation
/// deadline. Server certificates will be validated against the configured CT
/// logs until the deadline expires. After the deadline, certificates will no
/// longer be validated, and a warning message will be logged. The deadline
/// may vary depending on how often you deploy builds with updated dependencies.
#[allow(unreachable_pub)]
#[derive(Debug, Clone)]
pub struct CertificateTransparencyPolicy {
    logs: &'static [&'static sct::Log<'static>],
    validation_deadline: SystemTime,
}

impl CertificateTransparencyPolicy {
    /// Create a new policy.
    #[allow(unreachable_pub)]
    pub fn new(
        logs: &'static [&'static sct::Log<'static>],
        validation_deadline: SystemTime,
    ) -> Self {
        Self {
            logs,
            validation_deadline,
        }
    }

    fn verify(
        &self,
        cert: &Certificate,
        now: SystemTime,
        scts: &mut dyn Iterator<Item = &[u8]>,
    ) -> Result<(), Error> {
        if self.logs.is_empty() || self.validation_deadline.duration_since(now).is_err() {
            return Ok(());
        }

        let now = unix_time_millis(now)?;
        let mut last_sct_error = None;
        for sct in scts {
            #[cfg_attr(not(feature = "logging"), allow(unused_variables))]
            match sct::verify_sct(&cert.0, sct, now, self.logs) {
                Ok(_) => {
                    return Ok(());
                }
                Err(e) => {
                    if e.should_be_fatal() {
                        return Err(Error::InvalidSct(e));
                    }
                    last_sct_error = Some(e);
                }
            }
        }

        /* If we were supplied with some logs, and some SCTs,
         * but couldn't verify any of them, fail the handshake. */
        if let Some(last_sct_error) = last_sct_error {
            return Err(Error::InvalidSct(last_sct_error));
        }

        Ok(())
    }
}

pub(crate) fn pki_error(error: webpki::Error) -> Error {
    use webpki::Error::*;
    match error {
        BadDer | BadDerTime => Error::InvalidCertificateEncoding,
        InvalidSignatureForPublicKey => Error::InvalidCertificateSignature,
        UnsupportedSignatureAlgorithmContext(_)
        | UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            Error::InvalidCertificateSignatureType
        }
        e => Error::InvalidCertificateData(format!("invalid peer certificate: {e}")),
    }
}

static ECDSA_SHA256: SignatureAlgorithms = &[
    webpki::ring::ECDSA_P256_SHA256,
    webpki::ring::ECDSA_P384_SHA256,
];

static ECDSA_SHA384: SignatureAlgorithms = &[
    webpki::ring::ECDSA_P256_SHA384,
    webpki::ring::ECDSA_P384_SHA384,
];

static ED25519: SignatureAlgorithms = &[webpki::ring::ED25519];

static RSA_SHA256: SignatureAlgorithms = &[webpki::ring::RSA_PKCS1_2048_8192_SHA256];
static RSA_SHA384: SignatureAlgorithms = &[webpki::ring::RSA_PKCS1_2048_8192_SHA384];
static RSA_SHA512: SignatureAlgorithms = &[webpki::ring::RSA_PKCS1_2048_8192_SHA512];
static RSA_PSS_SHA256: SignatureAlgorithms = &[webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY];
static RSA_PSS_SHA384: SignatureAlgorithms = &[webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY];
static RSA_PSS_SHA512: SignatureAlgorithms = &[webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY];

fn convert_scheme(scheme: SignatureScheme) -> Result<SignatureAlgorithms, Error> {
    match scheme {
        // nb. for TLS1.2 the curve is not fixed by SignatureScheme.
        SignatureScheme::ECDSA_NISTP256_SHA256 => Ok(ECDSA_SHA256),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Ok(ECDSA_SHA384),

        SignatureScheme::ED25519 => Ok(ED25519),

        SignatureScheme::RSA_PKCS1_SHA256 => Ok(RSA_SHA256),
        SignatureScheme::RSA_PKCS1_SHA384 => Ok(RSA_SHA384),
        SignatureScheme::RSA_PKCS1_SHA512 => Ok(RSA_SHA512),

        SignatureScheme::RSA_PSS_SHA256 => Ok(RSA_PSS_SHA256),
        SignatureScheme::RSA_PSS_SHA384 => Ok(RSA_PSS_SHA384),
        SignatureScheme::RSA_PSS_SHA512 => Ok(RSA_PSS_SHA512),

        _ => {
            let error_msg = format!("received unadvertised sig scheme {scheme:?}");
            Err(Error::PeerMisbehavedError(error_msg))
        }
    }
}

/// Signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(non_camel_case_types)]
pub enum SignatureAlgorithm {
    ECDSA_NISTP256_SHA256,
    ECDSA_NISTP256_SHA384,
    ECDSA_NISTP384_SHA256,
    ECDSA_NISTP384_SHA384,
    ED25519,
    RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512,
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
}

impl SignatureAlgorithm {
    pub fn from_alg(alg: &dyn pki_types::SignatureVerificationAlgorithm) -> Self {
        let id = alg.signature_alg_id();
        // The ECDSA signature algorithm names the hash alone; the curve is in
        // the public key's.
        let is = |other: &dyn pki_types::SignatureVerificationAlgorithm| {
            id == other.signature_alg_id() && alg.public_key_alg_id() == other.public_key_alg_id()
        };
        if is(webpki::ring::ECDSA_P256_SHA256) {
            SignatureAlgorithm::ECDSA_NISTP256_SHA256
        } else if is(webpki::ring::ECDSA_P256_SHA384) {
            SignatureAlgorithm::ECDSA_NISTP256_SHA384
        } else if is(webpki::ring::ECDSA_P384_SHA256) {
            SignatureAlgorithm::ECDSA_NISTP384_SHA256
        } else if is(webpki::ring::ECDSA_P384_SHA384) {
            SignatureAlgorithm::ECDSA_NISTP384_SHA384
        } else if id == webpki::ring::ED25519.signature_alg_id() {
            SignatureAlgorithm::ED25519
        } else if id == webpki::ring::RSA_PKCS1_2048_8192_SHA256.signature_alg_id() {
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256
        } else if id == webpki::ring::RSA_PKCS1_2048_8192_SHA384.signature_alg_id() {
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384
        } else if id == webpki::ring::RSA_PKCS1_2048_8192_SHA512.signature_alg_id() {
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512
        } else if id == webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY.signature_alg_id() {
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY
        } else if id == webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY.signature_alg_id() {
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY
        } else if id == webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY.signature_alg_id() {
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY
        } else {
            unreachable!()
        }
    }
}

/// Verify the signature and return the algorithm which passed verification.
pub fn verify_sig_determine_alg(
    cert: &Certificate,
    message: &[u8],
    dss: &DigitallySignedStruct,
) -> Result<SignatureAlgorithm, Error> {
    let cert = pki_types::CertificateDer::from(cert.0.as_slice());
    let cert = webpki::EndEntityCert::try_from(&cert).map_err(pki_error)?;

    verify_sig_using_any_alg(&cert, convert_scheme(dss.scheme)?, message, &dss.sig.0)
        .map_err(pki_error)
}

fn verify_sig_using_any_alg(
    cert: &webpki::EndEntityCert,
    algs: SignatureAlgorithms,
    message: &[u8],
    sig: &[u8],
) -> Result<SignatureAlgorithm, webpki::Error> {
    // TLS doesn't itself give us enough info to map to a single
    // webpki::SignatureAlgorithm. Therefore, convert_algs maps to several and
    // we try them all.
    for alg in algs {
        match cert.verify_signature(*alg, message, sig) {
            Ok(_) => return Ok(SignatureAlgorithm::from_alg(*alg)),
            Err(webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)) => continue,
            Err(e) => return Err(e),
        }
    }

    Err(webpki::Error::UnsupportedSignatureAlgorithmContext(
        webpki::UnsupportedSignatureAlgorithmContext {
            signature_algorithm_id: vec![],
            supported_algorithms: algs.iter().map(|alg| alg.signature_alg_id()).collect(),
        },
    ))
}

fn verify_signed_struct(
    message: &[u8],
    cert: &Certificate,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let possible_algs = convert_scheme(dss.scheme)?;

    let cert = pki_types::CertificateDer::from(cert.0.as_slice());
    let cert = webpki::EndEntityCert::try_from(&cert).map_err(pki_error)?;

    verify_sig_using_any_alg(&cert, possible_algs, message, &dss.sig.0)
        .map_err(pki_error)
        .map(|_| HandshakeSignatureValid::assertion())
}

fn convert_alg_tls13(
    scheme: SignatureScheme,
) -> Result<&'static dyn pki_types::SignatureVerificationAlgorithm, Error> {
    use crate::msgs::enums::SignatureScheme::*;

    match scheme {
        ECDSA_NISTP256_SHA256 => Ok(webpki::ring::ECDSA_P256_SHA256),
        ECDSA_NISTP384_SHA384 => Ok(webpki::ring::ECDSA_P384_SHA384),
        ED25519 => Ok(webpki::ring::ED25519),
        RSA_PSS_SHA256 => Ok(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
        RSA_PSS_SHA384 => Ok(webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY),
        RSA_PSS_SHA512 => Ok(webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY),
        _ => {
            let error_msg = format!("received unsupported sig scheme {scheme:?}");
            Err(Error::PeerMisbehavedError(error_msg))
        }
    }
}

/// Constructs the signature message specified in section 4.4.3 of RFC8446.
pub fn construct_tls13_client_verify_message(handshake_hash: &Digest) -> Vec<u8> {
    construct_tls13_verify_message(handshake_hash, b"TLS 1.3, client CertificateVerify\x00")
}

/// Constructs the signature message specified in section 4.4.3 of RFC8446.
pub fn construct_tls13_server_verify_message(handshake_hash: &Digest) -> Vec<u8> {
    construct_tls13_verify_message(handshake_hash, b"TLS 1.3, server CertificateVerify\x00")
}

fn construct_tls13_verify_message(
    handshake_hash: &Digest,
    context_string_with_0: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.resize(64, 0x20u8);
    msg.extend_from_slice(context_string_with_0);
    msg.extend_from_slice(handshake_hash.as_ref());
    msg
}

fn verify_tls13(
    msg: &[u8],
    cert: &Certificate,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let alg = convert_alg_tls13(dss.scheme)?;

    let cert = pki_types::CertificateDer::from(cert.0.as_slice());
    let cert = webpki::EndEntityCert::try_from(&cert).map_err(pki_error)?;

    cert.verify_signature(alg, msg, &dss.sig.0)
        .map_err(pki_error)
        .map(|_| HandshakeSignatureValid::assertion())
}

fn unix_time_millis(now: SystemTime) -> Result<u64, Error> {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .map_err(|_| Error::FailedToGetCurrentTime)
        .and_then(|secs| secs.checked_mul(1000).ok_or(Error::FailedToGetCurrentTime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assertions_are_debug() {
        // assert_eq!(
        //     format!("{:?}", ClientCertVerified::assertion()),
        //     "ClientCertVerified(())"
        // );
        assert_eq!(
            format!("{:?}", HandshakeSignatureValid::assertion()),
            "HandshakeSignatureValid(())"
        );
        assert_eq!(
            format!("{:?}", FinishedMessageVerified::assertion()),
            "FinishedMessageVerified(())"
        );
        assert_eq!(
            format!("{:?}", ServerCertVerified::assertion()),
            "ServerCertVerified(())"
        );
    }

    #[test]
    fn signature_algorithm_from_alg() {
        use SignatureAlgorithm as Label;
        use webpki::ring as alg;

        let rows = [
            (alg::ECDSA_P256_SHA256, Label::ECDSA_NISTP256_SHA256),
            (alg::ECDSA_P256_SHA384, Label::ECDSA_NISTP256_SHA384),
            (alg::ECDSA_P384_SHA256, Label::ECDSA_NISTP384_SHA256),
            (alg::ECDSA_P384_SHA384, Label::ECDSA_NISTP384_SHA384),
            (alg::ED25519, Label::ED25519),
            (
                alg::RSA_PKCS1_2048_8192_SHA256,
                Label::RSA_PKCS1_2048_8192_SHA256,
            ),
            (
                alg::RSA_PKCS1_2048_8192_SHA384,
                Label::RSA_PKCS1_2048_8192_SHA384,
            ),
            (
                alg::RSA_PKCS1_2048_8192_SHA512,
                Label::RSA_PKCS1_2048_8192_SHA512,
            ),
            (
                alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                Label::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            ),
            (
                alg::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
                Label::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            ),
            (
                alg::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
                Label::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            ),
        ];
        let wrong: Vec<_> = rows
            .into_iter()
            .map(|(alg, label)| (SignatureAlgorithm::from_alg(alg), label))
            .filter(|(got, label)| got != label)
            .collect();
        assert!(wrong.is_empty(), "(got, expected): {wrong:?}");
    }

    #[test]
    fn verify_sig_determine_alg_ecdsa_curve_hash_combinations() {
        // Fixtures were generated from testdata/nistp{256,384}key.pkcs8.der:
        //
        //   openssl req -new -x509 -key <key> -keyform DER -sha256 \
        //       -days 36500 -subj /CN=test-ecdsa-<curve> ...
        //   openssl dgst -sha{256,384} -sign <key> -keyform DER ...
        //
        // for the message below. This exercises the full TLS 1.2 verification
        // path, where the scheme identifies the hash and the certificate key
        // identifies the curve.
        const MESSAGE: &[u8] = b"tlsn signature algorithm test";

        let p256_cert = Certificate(include_bytes!("../testdata/ecdsa-p256-cert.der").to_vec());
        let p384_cert = Certificate(include_bytes!("../testdata/ecdsa-p384-cert.der").to_vec());

        let rows = [
            (
                &p256_cert,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                &include_bytes!("../testdata/ecdsa-p256-sha256.sig")[..],
                SignatureAlgorithm::ECDSA_NISTP256_SHA256,
            ),
            (
                &p256_cert,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                &include_bytes!("../testdata/ecdsa-p256-sha384.sig")[..],
                SignatureAlgorithm::ECDSA_NISTP256_SHA384,
            ),
            (
                &p384_cert,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                &include_bytes!("../testdata/ecdsa-p384-sha256.sig")[..],
                SignatureAlgorithm::ECDSA_NISTP384_SHA256,
            ),
            (
                &p384_cert,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                &include_bytes!("../testdata/ecdsa-p384-sha384.sig")[..],
                SignatureAlgorithm::ECDSA_NISTP384_SHA384,
            ),
        ];

        for (cert, scheme, sig, expected) in rows {
            let dss = DigitallySignedStruct::new(scheme, sig.to_vec());
            let got = verify_sig_determine_alg(cert, MESSAGE, &dss).unwrap();
            assert_eq!(got, expected, "scheme {scheme:?}");
        }
    }
}
