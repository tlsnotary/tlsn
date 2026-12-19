//! Proxy-TLS commitment protocol configuration.

use crate::connection::{DnsName, TlsVersion};
use serde::{Deserialize, Serialize};

/// Proxy-TLS commitment protocol configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProxyTlsConfig {
    /// The server name.
    server_name: DnsName,
    /// TLS version the session is expected to negotiate.
    ///
    /// The prover offers only this version. If the server selects a different
    /// version, the handshake fails with a protocol error. Defaults to TLS
    /// 1.2.
    #[serde(default)]
    tls_version: TlsVersion,
}

impl ProxyTlsConfig {
    /// Creates a new builder.
    pub fn builder() -> ProxyTlsConfigBuilder {
        ProxyTlsConfigBuilder::default()
    }

    /// Returns the server name.
    pub fn server_name(&self) -> &DnsName {
        &self.server_name
    }

    /// Returns the TLS version the session is expected to negotiate.
    pub fn tls_version(&self) -> TlsVersion {
        self.tls_version
    }
}

/// Builder for [`ProxyTlsConfig`].
#[derive(Debug, Default)]
pub struct ProxyTlsConfigBuilder {
    server_name: Option<DnsName>,
    tls_version: Option<TlsVersion>,
}

impl ProxyTlsConfigBuilder {
    /// Sets the server name.
    pub fn server_name(mut self, server_name: DnsName) -> Self {
        self.server_name = Some(server_name);
        self
    }

    /// Sets the TLS version the session is expected to negotiate.
    ///
    /// The prover offers only that version. If the server selects a different
    /// version, the handshake fails with a protocol error.
    pub fn tls_version(mut self, tls_version: TlsVersion) -> Self {
        self.tls_version = Some(tls_version);
        self
    }

    /// Builds the configuration.
    pub fn build(self) -> Result<ProxyTlsConfig, ProxyTlsConfigError> {
        let server_name = self
            .server_name
            .ok_or(ProxyTlsConfigError(ErrorRepr::MissingField {
                name: "server_name",
            }))?;

        let config = ProxyTlsConfig {
            server_name,
            tls_version: self.tls_version.unwrap_or_default(),
        };
        Ok(config)
    }
}

/// Error for [`ProxyTlsConfig`].
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct ProxyTlsConfigError(#[from] ErrorRepr);

#[derive(Debug, thiserror::Error)]
enum ErrorRepr {
    #[error("missing field: {name}")]
    MissingField { name: &'static str },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_requires_server_name() {
        let err = ProxyTlsConfig::builder().build().unwrap_err();
        assert!(err.to_string().contains("missing field: server_name"));
    }

    #[test]
    fn defaults_to_tls12_and_accepts_tls13() {
        let name = DnsName::try_from("example.com").unwrap();

        let default = ProxyTlsConfig::builder()
            .server_name(name.clone())
            .build()
            .unwrap();
        assert_eq!(default.server_name(), &name);
        assert_eq!(default.tls_version(), TlsVersion::V1_2);

        let v13 = ProxyTlsConfig::builder()
            .server_name(name)
            .tls_version(TlsVersion::V1_3)
            .build()
            .unwrap();
        assert_eq!(v13.tls_version(), TlsVersion::V1_3);
    }
}
