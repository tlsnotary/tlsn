//! Configuration types for the SDK.

use serde::{Deserialize, Serialize};
use tlsn::webpki::{CertificateDer, RootCertStore};

use crate::{
    error::{Result, SdkError},
    types::TlsVersion,
};

/// Protocol mode for the prover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProverMode {
    /// MPC (Multi-Party Computation) mode.
    #[default]
    Mpc,
    /// Proxy mode.
    Proxy,
}

/// Options for the mux session shared by the prover and verifier.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionOptions {
    /// Maximum number of concurrent mux streams per session.
    ///
    /// Defaults to 512 when unset. This limits active stream slots and is
    /// independent of the receive windows. Both peers must configure the same
    /// limit, as it is not negotiated.
    #[serde(default)]
    pub max_num_streams: Option<usize>,
    /// Maximum memory budget for the mux receive buffers per session, in
    /// bytes.
    ///
    /// Defaults to 20 MiB when unset. This bounds both the connection-wide and
    /// per-stream mux receive windows. Both peers must configure the same
    /// limit, as it is not negotiated.
    #[serde(default)]
    pub max_mux_memory: Option<usize>,
}

/// Configuration for the Prover.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProverConfig {
    /// The server name (domain) to connect to.
    pub server_name: String,
    /// Protocol mode.
    pub mode: ProverMode,
    /// Maximum bytes that can be sent.
    pub max_sent_data: usize,
    /// Maximum number of sent records.
    pub max_sent_records: Option<usize>,
    /// Maximum bytes that can be received during online phase.
    pub max_recv_data_online: Option<usize>,
    /// Maximum bytes that can be received in total.
    pub max_recv_data: usize,
    /// Maximum number of received records during online phase.
    pub max_recv_records_online: Option<usize>,
    /// Whether to defer decryption from the start.
    pub defer_decryption_from_start: Option<bool>,
    /// Network setting for protocol optimization.
    pub network: NetworkSetting,
    /// TLS version the session is expected to negotiate.
    ///
    /// Defaults to TLS 1.2. The prover offers only this version; if the server
    /// selects a different one, the handshake fails.
    #[serde(default)]
    pub tls_version: TlsVersion,
    /// Optional client authentication credentials (certificates, private key).
    pub client_auth: Option<ClientAuth>,
    /// Root certificate store for TLS server verification.
    pub root_store: RootCertStore,
    /// Options for the mux session with the verifier.
    #[serde(default)]
    pub session: SessionOptions,
}

impl ProverConfig {
    /// Creates a new ProverConfig builder.
    pub fn builder(server_name: impl Into<String>) -> ProverConfigBuilder {
        ProverConfigBuilder::new(server_name)
    }
}

/// Builder for ProverConfig.
#[derive(Debug, Clone)]
pub struct ProverConfigBuilder {
    server_name: String,
    mode: ProverMode,
    max_sent_data: usize,
    max_sent_records: Option<usize>,
    max_recv_data_online: Option<usize>,
    max_recv_data: usize,
    max_recv_records_online: Option<usize>,
    defer_decryption_from_start: Option<bool>,
    network: NetworkSetting,
    tls_version: TlsVersion,
    client_auth: Option<ClientAuth>,
    root_certs: Option<Vec<Vec<u8>>>,
    session: SessionOptions,
}

impl ProverConfigBuilder {
    /// Creates a new builder with the given server name.
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            mode: ProverMode::default(),
            max_sent_data: 4096,
            max_sent_records: None,
            max_recv_data_online: None,
            max_recv_data: 16384,
            max_recv_records_online: None,
            defer_decryption_from_start: None,
            network: NetworkSetting::Latency,
            tls_version: TlsVersion::default(),
            client_auth: None,
            root_certs: None,
            session: SessionOptions::default(),
        }
    }

    /// Sets the protocol mode.
    pub fn mode(mut self, mode: ProverMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the maximum bytes that can be sent.
    pub fn max_sent_data(mut self, value: usize) -> Self {
        self.max_sent_data = value;
        self
    }

    /// Sets the maximum number of sent records.
    pub fn max_sent_records(mut self, value: usize) -> Self {
        self.max_sent_records = Some(value);
        self
    }

    /// Sets the maximum bytes that can be received during online phase.
    pub fn max_recv_data_online(mut self, value: usize) -> Self {
        self.max_recv_data_online = Some(value);
        self
    }

    /// Sets the maximum bytes that can be received in total.
    pub fn max_recv_data(mut self, value: usize) -> Self {
        self.max_recv_data = value;
        self
    }

    /// Sets the maximum number of received records during online phase.
    pub fn max_recv_records_online(mut self, value: usize) -> Self {
        self.max_recv_records_online = Some(value);
        self
    }

    /// Sets whether to defer decryption from the start.
    pub fn defer_decryption_from_start(mut self, value: bool) -> Self {
        self.defer_decryption_from_start = Some(value);
        self
    }

    /// Sets the network setting.
    pub fn network(mut self, value: NetworkSetting) -> Self {
        self.network = value;
        self
    }

    /// Sets the TLS version the session is expected to negotiate.
    ///
    /// Defaults to TLS 1.2. The prover offers only this version; if the server
    /// selects a different one, the handshake fails.
    pub fn tls_version(mut self, value: TlsVersion) -> Self {
        self.tls_version = value;
        self
    }

    /// Sets the client authentication credentials.
    pub fn client_auth(mut self, certs: Vec<Vec<u8>>, key: Vec<u8>) -> Self {
        self.client_auth = Some(ClientAuth { certs, key });
        self
    }

    /// Sets custom root certificates (DER-encoded) for TLS server verification.
    ///
    /// If not set, the Mozilla root certificates are used.
    pub fn root_certs(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.root_certs = Some(certs);
        self
    }

    /// Sets the mux session options.
    pub fn session(mut self, session: SessionOptions) -> Self {
        self.session = session;
        self
    }

    /// Sets the maximum number of concurrent mux streams per session.
    ///
    /// Shorthand for setting [`SessionOptions::max_num_streams`].
    pub fn max_num_streams(mut self, value: usize) -> Self {
        self.session.max_num_streams = Some(value);
        self
    }

    /// Sets the maximum memory budget for the mux receive buffers per session,
    /// in bytes.
    ///
    /// Defaults to 20 MiB. Shorthand for setting
    /// [`SessionOptions::max_mux_memory`].
    pub fn max_mux_memory(mut self, value: usize) -> Self {
        self.session.max_mux_memory = Some(value);
        self
    }

    /// Builds the ProverConfig.
    ///
    /// Returns an error if custom root certificates are invalid or if no root
    /// certificates are provided and the `mozilla-certs` feature is not
    /// enabled.
    pub fn build(self) -> Result<ProverConfig> {
        let root_store = build_root_store(self.root_certs)?;
        Ok(ProverConfig {
            server_name: self.server_name,
            mode: self.mode,
            max_sent_data: self.max_sent_data,
            max_sent_records: self.max_sent_records,
            max_recv_data_online: self.max_recv_data_online,
            max_recv_data: self.max_recv_data,
            max_recv_records_online: self.max_recv_records_online,
            defer_decryption_from_start: self.defer_decryption_from_start,
            network: self.network,
            tls_version: self.tls_version,
            client_auth: self.client_auth,
            root_store,
            session: self.session,
        })
    }
}

/// Configuration for the Verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifierConfig {
    /// Maximum bytes that can be sent.
    pub max_sent_data: usize,
    /// Maximum bytes that can be received.
    pub max_recv_data: usize,
    /// Maximum number of sent records.
    pub max_sent_records: Option<usize>,
    /// Maximum number of received records during online phase.
    pub max_recv_records_online: Option<usize>,
    /// Root certificate store for TLS server verification.
    pub root_store: RootCertStore,
    /// Options for the mux session with the prover.
    #[serde(default)]
    pub session: SessionOptions,
}

impl VerifierConfig {
    /// Creates a new VerifierConfig builder.
    pub fn builder() -> VerifierConfigBuilder {
        VerifierConfigBuilder::default()
    }
}

/// Builder for VerifierConfig.
#[derive(Debug, Clone)]
pub struct VerifierConfigBuilder {
    max_sent_data: usize,
    max_recv_data: usize,
    max_sent_records: Option<usize>,
    max_recv_records_online: Option<usize>,
    root_certs: Option<Vec<Vec<u8>>>,
    session: SessionOptions,
}

impl Default for VerifierConfigBuilder {
    fn default() -> Self {
        Self {
            max_sent_data: 4096,
            max_recv_data: 16384,
            max_sent_records: None,
            max_recv_records_online: None,
            root_certs: None,
            session: SessionOptions::default(),
        }
    }
}

impl VerifierConfigBuilder {
    /// Sets the maximum bytes that can be sent.
    pub fn max_sent_data(mut self, value: usize) -> Self {
        self.max_sent_data = value;
        self
    }

    /// Sets the maximum bytes that can be received.
    pub fn max_recv_data(mut self, value: usize) -> Self {
        self.max_recv_data = value;
        self
    }

    /// Sets the maximum number of sent records.
    pub fn max_sent_records(mut self, value: usize) -> Self {
        self.max_sent_records = Some(value);
        self
    }

    /// Sets the maximum number of received records during online phase.
    pub fn max_recv_records_online(mut self, value: usize) -> Self {
        self.max_recv_records_online = Some(value);
        self
    }

    /// Sets custom root certificates (DER-encoded) for TLS server verification.
    ///
    /// If not set, the Mozilla root certificates are used.
    pub fn root_certs(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.root_certs = Some(certs);
        self
    }

    /// Sets the mux session options.
    pub fn session(mut self, session: SessionOptions) -> Self {
        self.session = session;
        self
    }

    /// Sets the maximum number of concurrent mux streams per session.
    ///
    /// Shorthand for setting [`SessionOptions::max_num_streams`].
    pub fn max_num_streams(mut self, value: usize) -> Self {
        self.session.max_num_streams = Some(value);
        self
    }

    /// Sets the maximum memory budget for the mux receive buffers per session,
    /// in bytes.
    ///
    /// Defaults to 20 MiB. Shorthand for setting
    /// [`SessionOptions::max_mux_memory`].
    pub fn max_mux_memory(mut self, value: usize) -> Self {
        self.session.max_mux_memory = Some(value);
        self
    }

    /// Builds the VerifierConfig.
    ///
    /// Returns an error if custom root certificates are invalid or if no root
    /// certificates are provided and the `mozilla-certs` feature is not
    /// enabled.
    pub fn build(self) -> Result<VerifierConfig> {
        let root_store = build_root_store(self.root_certs)?;
        Ok(VerifierConfig {
            max_sent_data: self.max_sent_data,
            max_recv_data: self.max_recv_data,
            max_sent_records: self.max_sent_records,
            max_recv_records_online: self.max_recv_records_online,
            root_store,
            session: self.session,
        })
    }
}

/// Builds a [`tlsn::SessionConfig`] from the given session options.
pub(crate) fn session_config(session: &SessionOptions) -> Result<tlsn::SessionConfig> {
    let mut builder = tlsn::SessionConfig::builder();
    if let Some(max_num_streams) = session.max_num_streams {
        builder = builder.max_num_streams(max_num_streams);
    }
    if let Some(max_mux_memory) = session.max_mux_memory {
        builder = builder.max_mux_memory(max_mux_memory);
    }
    builder.build().map_err(|e| SdkError::config(e.to_string()))
}

/// Network optimization setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NetworkSetting {
    /// Optimized for high bandwidth connections.
    Bandwidth,
    /// Optimized for low latency connections.
    #[default]
    Latency,
}

impl From<NetworkSetting> for tlsn::config::tls_commit::mpc::NetworkSetting {
    fn from(value: NetworkSetting) -> Self {
        match value {
            NetworkSetting::Bandwidth => Self::Bandwidth,
            NetworkSetting::Latency => Self::Latency,
        }
    }
}

/// Client authentication credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientAuth {
    /// Client certificates (DER or PEM encoded).
    pub certs: Vec<Vec<u8>>,
    /// Client private key (DER encoded).
    pub key: Vec<u8>,
}

/// Builds a [`RootCertStore`] from optional DER-encoded root certificates.
///
/// If `root_certs` is `Some`, validates each certificate and builds a store.
/// If `None`, falls back to Mozilla root certificates (requires `mozilla-certs`
/// feature).
fn build_root_store(root_certs: Option<Vec<Vec<u8>>>) -> Result<RootCertStore> {
    match root_certs {
        Some(certs) => {
            let roots = certs
                .into_iter()
                .enumerate()
                .map(|(i, cert)| {
                    // Validate early so callers get a clear error at build
                    // time. The bytes will be re-parsed
                    // downstream by ServerCertVerifier.
                    let der = rustls_pki_types::CertificateDer::from(cert.as_slice());
                    webpki::anchor_from_trusted_cert(&der).map_err(|e| {
                        SdkError::config(format!("invalid root certificate at index {i}: {e}"))
                    })?;
                    Ok(CertificateDer(cert))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(RootCertStore { roots })
        }
        None => {
            #[cfg(feature = "mozilla-certs")]
            {
                Ok(RootCertStore::mozilla())
            }
            #[cfg(not(feature = "mozilla-certs"))]
            {
                Err(SdkError::config(
                    "no root certificates provided and mozilla-certs feature is not enabled",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_version_defaults_to_v1_2() {
        let config = ProverConfig::builder("example.com")
            .root_certs(vec![tlsn_server_fixture_certs::CA_CERT_DER.to_vec()])
            .build()
            .unwrap();
        assert_eq!(config.tls_version, TlsVersion::V1_2);
    }

    #[test]
    fn tls_version_can_be_set() {
        let config = ProverConfig::builder("example.com")
            .root_certs(vec![tlsn_server_fixture_certs::CA_CERT_DER.to_vec()])
            .tls_version(TlsVersion::V1_3)
            .build()
            .unwrap();
        assert_eq!(config.tls_version, TlsVersion::V1_3);
    }

    #[test]
    fn rejects_invalid_der_bytes() {
        let result = ProverConfig::builder("example.com")
            .root_certs(vec![vec![0xDE, 0xAD]])
            .build();
        let err = result.unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Config);
        assert!(
            err.to_string()
                .contains("invalid root certificate at index 0")
        );
    }

    #[cfg(feature = "mozilla-certs")]
    #[test]
    fn mozilla_fallback_when_no_root_certs() {
        let config = ProverConfig::builder("example.com").build().unwrap();
        assert!(!config.root_store.roots.is_empty());

        let config = VerifierConfig::builder().build().unwrap();
        assert!(!config.root_store.roots.is_empty());
    }

    #[cfg(not(feature = "mozilla-certs"))]
    #[test]
    fn error_when_no_root_certs_and_no_mozilla_feature() {
        let result = ProverConfig::builder("example.com").build();
        let err = result.unwrap_err();
        assert!(err.to_string().contains("no root certificates provided"));

        let result = VerifierConfig::builder().build();
        let err = result.unwrap_err();
        assert!(err.to_string().contains("no root certificates provided"));
    }
}
