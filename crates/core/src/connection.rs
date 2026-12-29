//! TLS connection types.

use std::{fmt, str::FromStr};

use rustls_pki_types as webpki_types;
use serde::{Deserialize, Serialize};
use tls_core::msgs::{codec::Codec, enums::NamedGroup, handshake::ServerECDHParams};

use crate::webpki::{CertificateDer, ServerCertVerifier, ServerCertVerifierError};

/// TLS version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersion {
    /// TLS 1.2.
    #[default]
    V1_2,
    /// TLS 1.3.
    V1_3,
}

impl TryFrom<tls_core::msgs::enums::ProtocolVersion> for TlsVersion {
    type Error = &'static str;

    fn try_from(value: tls_core::msgs::enums::ProtocolVersion) -> Result<Self, Self::Error> {
        Ok(match value {
            tls_core::msgs::enums::ProtocolVersion::TLSv1_2 => TlsVersion::V1_2,
            tls_core::msgs::enums::ProtocolVersion::TLSv1_3 => TlsVersion::V1_3,
            _ => return Err("unsupported TLS version"),
        })
    }
}

/// Server's name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServerName {
    /// DNS name.
    Dns(DnsName),
}

impl ServerName {
    pub(crate) fn to_webpki(&self) -> webpki_types::ServerName<'static> {
        match self {
            ServerName::Dns(name) => webpki_types::ServerName::DnsName(
                webpki_types::DnsName::try_from(name.0.as_str())
                    .expect("name was validated")
                    .to_owned(),
            ),
        }
    }
}

impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerName::Dns(name) => write!(f, "{name}"),
        }
    }
}

/// DNS name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct DnsName(String);

impl DnsName {
    /// Returns the DNS name as a string.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Error returned when a DNS name is invalid.
#[derive(Debug, thiserror::Error)]
#[error("invalid DNS name")]
pub struct InvalidDnsNameError {}

impl FromStr for DnsName {
    type Err = InvalidDnsNameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // Borrow validation from rustls
        match webpki_types::DnsName::try_from_str(value) {
            Ok(_) => Ok(DnsName(value.to_string())),
            Err(_) => Err(InvalidDnsNameError {}),
        }
    }
}

impl TryFrom<&str> for DnsName {
    type Error = InvalidDnsNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for DnsName {
    type Error = InvalidDnsNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

/// Type of a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
#[allow(non_camel_case_types)]
pub enum KeyType {
    /// secp256r1.
    SECP256R1 = 0x0017,
    /// secp384r1.
    SECP384R1 = 0x0018,
}

/// Signature algorithm used on the key exchange parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(non_camel_case_types, missing_docs)]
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

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureAlgorithm::ECDSA_NISTP256_SHA256 => write!(f, "ECDSA_NISTP256_SHA256"),
            SignatureAlgorithm::ECDSA_NISTP256_SHA384 => write!(f, "ECDSA_NISTP256_SHA384"),
            SignatureAlgorithm::ECDSA_NISTP384_SHA256 => write!(f, "ECDSA_NISTP384_SHA256"),
            SignatureAlgorithm::ECDSA_NISTP384_SHA384 => write!(f, "ECDSA_NISTP384_SHA384"),
            SignatureAlgorithm::ED25519 => write!(f, "ED25519"),
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256 => {
                write!(f, "RSA_PKCS1_2048_8192_SHA256")
            }
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384 => {
                write!(f, "RSA_PKCS1_2048_8192_SHA384")
            }
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512 => {
                write!(f, "RSA_PKCS1_2048_8192_SHA512")
            }
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY => {
                write!(f, "RSA_PSS_2048_8192_SHA256_LEGACY_KEY")
            }
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY => {
                write!(f, "RSA_PSS_2048_8192_SHA384_LEGACY_KEY")
            }
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY => {
                write!(f, "RSA_PSS_2048_8192_SHA512_LEGACY_KEY")
            }
        }
    }
}

impl From<tls_core::verify::SignatureAlgorithm> for SignatureAlgorithm {
    fn from(value: tls_core::verify::SignatureAlgorithm) -> Self {
        use tls_core::verify::SignatureAlgorithm as Core;
        match value {
            Core::ECDSA_NISTP256_SHA256 => SignatureAlgorithm::ECDSA_NISTP256_SHA256,
            Core::ECDSA_NISTP256_SHA384 => SignatureAlgorithm::ECDSA_NISTP256_SHA384,
            Core::ECDSA_NISTP384_SHA256 => SignatureAlgorithm::ECDSA_NISTP384_SHA256,
            Core::ECDSA_NISTP384_SHA384 => SignatureAlgorithm::ECDSA_NISTP384_SHA384,
            Core::ED25519 => SignatureAlgorithm::ED25519,
            Core::RSA_PKCS1_2048_8192_SHA256 => SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256,
            Core::RSA_PKCS1_2048_8192_SHA384 => SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384,
            Core::RSA_PKCS1_2048_8192_SHA512 => SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512,
            Core::RSA_PSS_2048_8192_SHA256_LEGACY_KEY => {
                SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY
            }
            Core::RSA_PSS_2048_8192_SHA384_LEGACY_KEY => {
                SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY
            }
            Core::RSA_PSS_2048_8192_SHA512_LEGACY_KEY => {
                SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY
            }
        }
    }
}

/// Server's signature of the key exchange parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSignature {
    /// Signature algorithm.
    pub alg: SignatureAlgorithm,
    /// Signature data.
    pub sig: Vec<u8>,
}

/// Server's ephemeral public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEphemKey {
    /// Type of the public key.
    #[serde(rename = "type")]
    pub typ: KeyType,
    /// Public key data.
    pub key: Vec<u8>,
}

impl ServerEphemKey {
    /// Encodes the key exchange parameters as in TLS.
    pub(crate) fn kx_params(&self) -> Vec<u8> {
        let group = match self.typ {
            KeyType::SECP256R1 => NamedGroup::secp256r1,
            KeyType::SECP384R1 => NamedGroup::secp384r1,
        };

        let mut kx_params = Vec::new();
        ServerECDHParams::new(group, &self.key).encode(&mut kx_params);

        kx_params
    }
}

impl TryFrom<tls_core::key::PublicKey> for ServerEphemKey {
    type Error = &'static str;

    fn try_from(value: tls_core::key::PublicKey) -> Result<Self, Self::Error> {
        let typ = match value.group {
            NamedGroup::secp256r1 => KeyType::SECP256R1,
            NamedGroup::secp384r1 => KeyType::SECP384R1,
            _ => return Err("unsupported key type"),
        };

        Ok(ServerEphemKey {
            typ,
            key: value.key,
        })
    }
}

/// TLS session information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    /// UNIX time when the TLS connection started.
    pub time: u64,
    /// TLS version used in the connection.
    pub version: TlsVersion,
    /// Transcript length.
    pub transcript_length: TranscriptLength,
}

/// Transcript length information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptLength {
    /// Number of bytes sent by the Prover to the Server.
    pub sent: u32,
    /// Number of bytes received by the Prover from the Server.
    pub received: u32,
}

/// TLS 1.2 certificate binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertBindingV1_2 {
    /// Client random.
    pub client_random: [u8; 32],
    /// Server random.
    pub server_random: [u8; 32],
    /// Server's ephemeral public key.
    pub server_ephemeral_key: ServerEphemKey,
}

/// TLS 1.3 CertificateVerify signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme13 {
    /// `ecdsa_secp256r1_sha256` (0x0403).
    EcdsaSecp256r1Sha256,
    /// `ecdsa_secp384r1_sha384` (0x0503).
    EcdsaSecp384r1Sha384,
    /// `rsa_pss_rsae_sha256` (0x0804).
    RsaPssRsaeSha256,
}

/// TLS 1.3 certificate binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertBindingV1_3 {
    /// Transcript hash H(ClientHello .. Certificate) — the input the server
    /// signs in CertificateVerify (RFC 8446 §4.4.3).
    pub cv_transcript_hash: [u8; 32],
    /// Signature scheme used in CertificateVerify.
    pub sig_scheme: SignatureScheme13,
}

/// TLS certificate binding.
///
/// This is the data that the server signs using its public key in the
/// certificate it presents during the TLS handshake. This provides a binding
/// between the server's identity and the ephemeral keys used to authenticate
/// the TLS session.
///
/// In TLS 1.2 the server signs the randoms and the ephemeral key exchange
/// parameters ([`CertBinding::V1_2`]). In TLS 1.3 the server signs the running
/// handshake transcript hash in CertificateVerify ([`CertBinding::V1_3`]); the
/// ephemeral key is included in that hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CertBinding {
    /// TLS 1.2 certificate binding.
    V1_2(CertBindingV1_2),
    /// TLS 1.3 certificate binding.
    V1_3(CertBindingV1_3),
}

/// TLS handshake data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeData {
    /// Server certificate chain.
    pub certs: Vec<CertificateDer>,
    /// Server certificate signature over the binding message.
    pub sig: ServerSignature,
    /// Certificate binding.
    pub binding: CertBinding,
}

impl HandshakeData {
    /// Verifies the handshake data against the session binding observed by the
    /// verifier.
    ///
    /// Checks that [`binding`](Self::binding) equals `expected_binding`,
    /// verifies the certificate chain for `server_name` at `time`, and verifies
    /// the server signature over the expected binding's data: TLS 1.2 signs the
    /// randoms and ephemeral key, TLS 1.3 signs the handshake transcript hash.
    ///
    /// # Arguments
    ///
    /// * `verifier` - Certificate verifier.
    /// * `time` - The time of the connection.
    /// * `expected_binding` - The session binding observed by the verifier.
    /// * `server_name` - The server name.
    pub fn verify(
        &self,
        verifier: &ServerCertVerifier,
        time: u64,
        expected_binding: &CertBinding,
        server_name: &ServerName,
    ) -> Result<(), HandshakeVerificationError> {
        if &self.binding != expected_binding {
            return Err(HandshakeVerificationError::BindingMismatch);
        }

        match expected_binding {
            CertBinding::V1_2(binding) => self.verify_v1_2(verifier, time, server_name, binding),
            CertBinding::V1_3(binding) => self.verify_v1_3(verifier, time, server_name, binding),
        }
    }

    /// Returns whether the server certificate covers multiple hostnames
    /// through multiple DNS subject alternative names or a wildcard SAN.
    pub fn is_multi_tenant_certificate(&self) -> Result<bool, HandshakeVerificationError> {
        let end_entity = self
            .certs
            .first()
            .ok_or(HandshakeVerificationError::MissingCerts)?;
        crate::webpki::is_multi_tenant_certificate(end_entity)
            .map_err(HandshakeVerificationError::ServerCert)
    }

    /// Verifies the cert chain to a trusted root at `time` for `server_name`.
    fn verify_cert_chain(
        &self,
        verifier: &ServerCertVerifier,
        time: u64,
        server_name: &ServerName,
    ) -> Result<(), HandshakeVerificationError> {
        let (end_entity, intermediates) = self
            .certs
            .split_first()
            .ok_or(HandshakeVerificationError::MissingCerts)?;

        // Verify the end entity cert is valid for the provided server name
        // and that it chains to at least one of the roots we trust.
        verifier
            .verify_server_cert(end_entity, intermediates, server_name, time)
            .map_err(HandshakeVerificationError::ServerCert)?;

        Ok(())
    }

    /// Borrows the end-entity certificate (`certs[0]`) DER. Callers keep the
    /// returned value alive while parsing it into a [`webpki::EndEntityCert`].
    fn end_entity_der(
        &self,
    ) -> Result<webpki_types::CertificateDer<'_>, HandshakeVerificationError> {
        let end_entity = self
            .certs
            .first()
            .ok_or(HandshakeVerificationError::MissingCerts)?;
        Ok(webpki_types::CertificateDer::from(end_entity.0.as_slice()))
    }

    /// TLS 1.2: verify the ServerKeyExchange signature over
    /// `client_random || server_random || kx_params`.
    fn verify_v1_2(
        &self,
        verifier: &ServerCertVerifier,
        time: u64,
        server_name: &ServerName,
        binding: &CertBindingV1_2,
    ) -> Result<(), HandshakeVerificationError> {
        let CertBindingV1_2 {
            client_random,
            server_random,
            server_ephemeral_key,
        } = binding;

        self.verify_cert_chain(verifier, time, server_name)?;
        let end_entity_der = self.end_entity_der()?;
        let end_entity = webpki::EndEntityCert::try_from(&end_entity_der)
            .map_err(|_| HandshakeVerificationError::InvalidEndEntityCertificate)?;

        // Verify the signature matches the certificate and key exchange parameters.
        let mut message = Vec::new();
        message.extend_from_slice(client_random);
        message.extend_from_slice(server_random);
        message.extend_from_slice(&server_ephemeral_key.kx_params());

        use webpki::ring as alg;
        let sig_alg = match self.sig.alg {
            SignatureAlgorithm::ECDSA_NISTP256_SHA256 => alg::ECDSA_P256_SHA256,
            SignatureAlgorithm::ECDSA_NISTP256_SHA384 => alg::ECDSA_P256_SHA384,
            SignatureAlgorithm::ECDSA_NISTP384_SHA256 => alg::ECDSA_P384_SHA256,
            SignatureAlgorithm::ECDSA_NISTP384_SHA384 => alg::ECDSA_P384_SHA384,
            SignatureAlgorithm::ED25519 => alg::ED25519,
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA256 => alg::RSA_PKCS1_2048_8192_SHA256,
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA384 => alg::RSA_PKCS1_2048_8192_SHA384,
            SignatureAlgorithm::RSA_PKCS1_2048_8192_SHA512 => alg::RSA_PKCS1_2048_8192_SHA512,
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA256_LEGACY_KEY => {
                alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY
            }
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA384_LEGACY_KEY => {
                alg::RSA_PSS_2048_8192_SHA384_LEGACY_KEY
            }
            SignatureAlgorithm::RSA_PSS_2048_8192_SHA512_LEGACY_KEY => {
                alg::RSA_PSS_2048_8192_SHA512_LEGACY_KEY
            }
        };

        end_entity
            .verify_signature(sig_alg, &message, &self.sig.sig)
            .map_err(|_| HandshakeVerificationError::InvalidServerSignature)?;

        Ok(())
    }

    /// TLS 1.3: verify the CertificateVerify signature over the reconstructed
    /// signed message (RFC 8446 §4.4.3).
    fn verify_v1_3(
        &self,
        verifier: &ServerCertVerifier,
        time: u64,
        server_name: &ServerName,
        binding: &CertBindingV1_3,
    ) -> Result<(), HandshakeVerificationError> {
        self.verify_cert_chain(verifier, time, server_name)?;
        let end_entity_der = self.end_entity_der()?;
        let end_entity = webpki::EndEntityCert::try_from(&end_entity_der)
            .map_err(|_| HandshakeVerificationError::InvalidEndEntityCertificate)?;

        // Reconstruct the CertificateVerify signed message (RFC 8446 §4.4.3):
        //   64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || hash.
        let mut message = Vec::with_capacity(64 + 33 + 1 + 32);
        message.extend_from_slice(&[0x20; 64]);
        message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        message.push(0x00);
        message.extend_from_slice(&binding.cv_transcript_hash);

        // The scheme is taken from the binding (authoritative for 1.3;
        // `ServerSignature.alg` is only informational). `rsa_pss_rsae_sha256`
        // signs PSS over an `rsaEncryption`-keyed cert, which in rustls-webpki
        // is the `RSA_PSS_*_LEGACY_KEY` algorithm; the crate provides no
        // non-legacy PSS constant, so `rsa_pss_pss_*` keys are unsupported.
        use webpki::ring as alg;
        let sig_alg = match binding.sig_scheme {
            SignatureScheme13::EcdsaSecp256r1Sha256 => alg::ECDSA_P256_SHA256,
            SignatureScheme13::EcdsaSecp384r1Sha384 => alg::ECDSA_P384_SHA384,
            SignatureScheme13::RsaPssRsaeSha256 => alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        };

        end_entity
            .verify_signature(sig_alg, &message, &self.sig.sig)
            .map_err(|_| HandshakeVerificationError::InvalidServerSignature)?;

        Ok(())
    }
}

/// Errors that can occur when verifying a certificate chain or signature.
#[derive(Debug, thiserror::Error)]
#[allow(missing_docs)]
pub enum HandshakeVerificationError {
    #[error("invalid end entity certificate")]
    InvalidEndEntityCertificate,
    #[error("missing server certificates")]
    MissingCerts,
    #[error("invalid server signature")]
    InvalidServerSignature,
    #[error("server certificate binding does not match the expected session binding")]
    BindingMismatch,
    #[error("server certificate verification failed: {0}")]
    ServerCert(ServerCertVerifierError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fixtures::ConnectionFixture, transcript::Transcript, webpki::RootCertStore};

    use hex::FromHex;
    use rstest::*;
    use tlsn_data_fixtures::http::{request::GET_WITH_HEADER, response::OK_JSON};

    #[test]
    fn test_signature_scheme13_serde_names() {
        assert_eq!(
            serde_json::to_string(&SignatureScheme13::EcdsaSecp256r1Sha256).unwrap(),
            "\"ecdsa_secp256r1_sha256\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureScheme13::EcdsaSecp384r1Sha384).unwrap(),
            "\"ecdsa_secp384r1_sha384\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureScheme13::RsaPssRsaeSha256).unwrap(),
            "\"rsa_pss_rsae_sha256\""
        );
    }

    #[test]
    fn test_server_ephem_key_p384() {
        let key = tls_core::key::PublicKey::new(NamedGroup::secp384r1, &[0x04u8; 97]);

        let ephem = ServerEphemKey::try_from(key).unwrap();
        assert_eq!(ephem.typ, KeyType::SECP384R1);

        let params = ephem.kx_params();
        let decoded = ServerECDHParams::read_bytes(&params).unwrap();
        assert_eq!(decoded.curve_params.named_group, NamedGroup::secp384r1);
        assert_eq!(decoded.public.0, vec![0x04u8; 97]);
    }

    #[fixture]
    #[once]
    fn verifier() -> ServerCertVerifier {
        let mut root_store = RootCertStore {
            roots: webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(|c| CertificateDer(c.to_vec()))
                .collect(),
        };

        // Add a cert which is no longer included in the Mozilla root store.
        root_store.roots.push(
            appliedzkp()
                .server_cert_data
                .certs
                .last()
                .expect("chain is valid")
                .clone(),
        );

        ServerCertVerifier::new(&root_store).unwrap()
    }

    fn tlsnotary() -> ConnectionFixture {
        ConnectionFixture::tlsnotary(Transcript::new(GET_WITH_HEADER, OK_JSON).length())
    }

    fn appliedzkp() -> ConnectionFixture {
        ConnectionFixture::appliedzkp(Transcript::new(GET_WITH_HEADER, OK_JSON).length())
    }

    /// Expect chain verification to succeed.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_sucess_ca_implicit(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        // Remove the CA cert
        data.server_cert_data.certs.pop();

        assert!(
            data.server_cert_data
                .verify(
                    verifier,
                    data.connection_info.time,
                    &data.server_cert_data.binding,
                    &data.server_name,
                )
                .is_ok()
        );
    }

    /// Expect chain verification to succeed even when a trusted CA is provided
    /// among the intermediate certs. webpki handles such cases properly.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_success_ca_explicit(
        verifier: &ServerCertVerifier,
        #[case] data: ConnectionFixture,
    ) {
        assert!(
            data.server_cert_data
                .verify(
                    verifier,
                    data.connection_info.time,
                    &data.server_cert_data.binding,
                    &data.server_name,
                )
                .is_ok()
        );
    }

    /// Expect to fail since the end entity cert was not valid at the time.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_fail_bad_time(
        verifier: &ServerCertVerifier,
        #[case] data: ConnectionFixture,
    ) {
        // unix time when the cert chain was NOT valid
        let bad_time: u64 = 1571465711;

        let err = data.server_cert_data.verify(
            verifier,
            bad_time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::ServerCert(_)
        ));
    }

    /// Expect to fail when no intermediate cert provided.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_fail_no_interm_cert(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        // Remove the CA cert
        data.server_cert_data.certs.pop();
        // Remove the intermediate cert
        data.server_cert_data.certs.pop();

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::ServerCert(_)
        ));
    }

    /// Expect to fail when no intermediate cert provided even if a trusted CA
    /// cert is provided.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_fail_no_interm_cert_with_ca_cert(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        // Remove the intermediate cert
        data.server_cert_data.certs.remove(1);

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::ServerCert(_)
        ));
    }

    /// Expect to fail because end-entity cert is wrong.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_fail_bad_ee_cert(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        let ee: &[u8] = include_bytes!("./fixtures/data/unknown/ee.der");

        // Change the end entity cert
        data.server_cert_data.certs[0] = CertificateDer(ee.to_vec());

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::ServerCert(_)
        ));
    }

    /// Expect sig verification to fail because client_random is wrong.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_sig_ke_params_fail_bad_client_random(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        let CertBinding::V1_2(CertBindingV1_2 { client_random, .. }) =
            &mut data.server_cert_data.binding
        else {
            panic!("connection fixtures are TLS 1.2");
        };
        client_random[31] = client_random[31].wrapping_add(1);

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::InvalidServerSignature
        ));
    }

    /// Expect sig verification to fail because the sig is wrong.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_sig_ke_params_fail_bad_sig(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        data.server_cert_data.sig.sig[31] = data.server_cert_data.sig.sig[31].wrapping_add(1);

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::InvalidServerSignature
        ));
    }

    /// Expect to fail because the dns name is not in the cert.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_check_dns_name_present_in_cert_fail_bad_host(
        verifier: &ServerCertVerifier,
        #[case] data: ConnectionFixture,
    ) {
        let bad_name = ServerName::Dns(DnsName::try_from("badhost.com").unwrap());

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &bad_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::ServerCert(_)
        ));
    }

    /// Expect to fail because the observed binding does not match.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_binding_mismatch(verifier: &ServerCertVerifier, #[case] data: ConnectionFixture) {
        let wrong_ephemeral_key = ServerEphemKey {
            typ: KeyType::SECP256R1,
            key: Vec::<u8>::from_hex(include_bytes!("./fixtures/data/unknown/pubkey")).unwrap(),
        };

        let mut expected_binding = data.server_cert_data.binding.clone();
        let CertBinding::V1_2(binding) = &mut expected_binding else {
            panic!("connection fixtures are TLS 1.2");
        };
        binding.server_ephemeral_key = wrong_ephemeral_key;

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &expected_binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::BindingMismatch
        ));
    }

    /// A TLS 1.3 binding with a different handshake transcript hash must be
    /// rejected before any signature or chain verification.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_binding_mismatch_v1_3(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        data.server_cert_data.binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [0xAA; 32],
            sig_scheme: SignatureScheme13::EcdsaSecp256r1Sha256,
        });
        let expected_binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [0xBB; 32],
            sig_scheme: SignatureScheme13::EcdsaSecp256r1Sha256,
        });

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &expected_binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::BindingMismatch
        ));
    }

    /// Expect to fail when no cert provided.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_cert_chain_fail_no_cert(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        // Empty certs
        data.server_cert_data.certs = Vec::new();

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::MissingCerts
        ));
    }

    /// A TLS 1.3 handshake dispatches to the 1.3 path and fails here at the
    /// empty certificate chain.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_v1_3_dispatch(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        data.server_cert_data.binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [0u8; 32],
            sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
        });
        data.server_cert_data.certs = Vec::new();

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::MissingCerts
        ));
    }

    /// A TLS 1.3 handshake with a valid chain but a signature that does not
    /// cover the binding's transcript hash fails signature verification (not
    /// the chain), exercising the full 1.3 verify path.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_v1_3_bad_signature(
        verifier: &ServerCertVerifier,
        #[case] mut data: ConnectionFixture,
    ) {
        // Keep the real (valid) certificate chain but swap in a 1.3 binding;
        // the fixtures' signature is a 1.2 signature over different data, so
        // the reconstructed CertificateVerify message will not verify.
        data.server_cert_data.binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [0x42u8; 32],
            sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
        });

        let err = data.server_cert_data.verify(
            verifier,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::InvalidServerSignature
        ));
    }

    /// A TLS 1.3 handshake whose chain does not reach a trusted root is
    /// rejected at chain verification, which runs before the signature check.
    #[rstest]
    #[case::tlsnotary(tlsnotary())]
    #[case::appliedzkp(appliedzkp())]
    fn test_verify_v1_3_wrong_root(#[case] mut data: ConnectionFixture) {
        // A verifier that trusts no roots — the real fixture chain cannot be
        // anchored.
        let untrusted = ServerCertVerifier::new(&RootCertStore::empty()).unwrap();

        data.server_cert_data.binding = CertBinding::V1_3(CertBindingV1_3 {
            cv_transcript_hash: [0x42u8; 32],
            sig_scheme: SignatureScheme13::RsaPssRsaeSha256,
        });

        let err = data.server_cert_data.verify(
            &untrusted,
            data.connection_info.time,
            &data.server_cert_data.binding,
            &data.server_name,
        );

        assert!(matches!(
            err.unwrap_err(),
            HandshakeVerificationError::ServerCert(_)
        ));
    }

    #[test]
    fn multi_tenant_certificate_inspection() {
        // tlsnotary.org's fixture certificate has multiple DNS SANs.
        let tlsnotary = tlsnotary();
        assert!(
            tlsnotary
                .server_cert_data
                .is_multi_tenant_certificate()
                .unwrap()
        );

        // appliedzkp.org's fixture certificate uses a wildcard SAN.
        let appliedzkp = appliedzkp();
        assert!(
            appliedzkp
                .server_cert_data
                .is_multi_tenant_certificate()
                .unwrap()
        );

        // The single-host test server certificate is not multi-tenant.
        let mut single = tlsnotary;
        single.server_cert_data.certs =
            vec![CertificateDer(tls_server_fixture::SERVER_CERT_DER.to_vec())];
        assert!(
            !single
                .server_cert_data
                .is_multi_tenant_certificate()
                .unwrap()
        );
    }

    #[test]
    fn multi_tenant_certificate_inspection_requires_end_entity_cert() {
        let mut data = tlsnotary();
        data.server_cert_data.certs.clear();
        let err = data
            .server_cert_data
            .is_multi_tenant_certificate()
            .unwrap_err();
        assert!(matches!(err, HandshakeVerificationError::MissingCerts));

        data.server_cert_data.certs = vec![CertificateDer(vec![1, 2, 3])];
        let err = data
            .server_cert_data
            .is_multi_tenant_certificate()
            .unwrap_err();
        assert!(matches!(err, HandshakeVerificationError::ServerCert(_)));
    }
}
