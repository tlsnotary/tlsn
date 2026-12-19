//! MPC-TLS commitment protocol configuration.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{config::curve::Curves, connection::TlsVersion};

// Default is 32 bytes to decrypt the TLS protocol messages.
const DEFAULT_MAX_RECV_ONLINE: usize = 32;

/// Default time to wait for the TLS 1.3 server handshake flight after the first
/// encrypted record arrives.
///
/// The prover must commit to the server flight before revealing secrets, but no
/// record-boundary heuristic is reliable: the whole flight can arrive in one
/// record. This timeout is the heuristic we use instead.
const DEFAULT_HANDSHAKE_FLIGHT_TIMEOUT: Duration = Duration::from_millis(50);

fn default_handshake_flight_timeout() -> Duration {
    DEFAULT_HANDSHAKE_FLIGHT_TIMEOUT
}

/// MPC-TLS commitment protocol configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "unchecked::MpcTlsConfigUnchecked")]
pub struct MpcTlsConfig {
    /// Maximum number of bytes that can be sent.
    max_sent_data: usize,
    /// Maximum number of application data records that can be sent.
    max_sent_records: Option<usize>,
    /// Maximum number of bytes that can be decrypted online, i.e. while the
    /// MPC-TLS connection is active.
    max_recv_data_online: usize,
    /// Maximum number of bytes that can be received.
    max_recv_data: usize,
    /// Maximum number of received application data records that can be
    /// decrypted online, i.e. while the MPC-TLS connection is active.
    max_recv_records_online: Option<usize>,
    /// Whether the `deferred decryption` feature is toggled on from the start
    /// of the MPC-TLS connection.
    defer_decryption_from_start: bool,
    /// Network settings.
    network: NetworkSetting,
    /// TLS version the session is expected to negotiate.
    ///
    /// The MPC record layer is configured for this version up front and the
    /// client offers only this version. If the server selects a different
    /// version, the handshake fails with a protocol error. Defaults to TLS
    /// 1.2.
    #[serde(default)]
    tls_version: TlsVersion,
    /// How long to wait for the TLS 1.3 server handshake flight after the
    /// first encrypted record arrives, before forcing the buffered flight to
    /// be committed.
    ///
    /// Defaults to 50 ms.
    #[serde(default = "default_handshake_flight_timeout")]
    handshake_flight_timeout: Duration,
    /// Curves enabled for the key exchange.
    curves: Curves,
}

impl MpcTlsConfig {
    /// Creates a new builder.
    pub fn builder() -> MpcTlsConfigBuilder {
        MpcTlsConfigBuilder::default()
    }

    /// Returns the maximum number of bytes that can be sent.
    pub fn max_sent_data(&self) -> usize {
        self.max_sent_data
    }

    /// Returns the maximum number of application data records that can
    /// be sent.
    pub fn max_sent_records(&self) -> Option<usize> {
        self.max_sent_records
    }

    /// Returns the maximum number of bytes that can be decrypted online.
    pub fn max_recv_data_online(&self) -> usize {
        self.max_recv_data_online
    }

    /// Returns the maximum number of bytes that can be received.
    pub fn max_recv_data(&self) -> usize {
        self.max_recv_data
    }

    /// Returns the maximum number of received application data records that
    /// can be decrypted online.
    pub fn max_recv_records_online(&self) -> Option<usize> {
        self.max_recv_records_online
    }

    /// Returns whether the `deferred decryption` feature is toggled on from the
    /// start of the MPC-TLS connection.
    pub fn defer_decryption_from_start(&self) -> bool {
        self.defer_decryption_from_start
    }

    /// Returns the network settings.
    pub fn network(&self) -> NetworkSetting {
        self.network
    }

    /// Returns the TLS version the session is expected to negotiate.
    pub fn tls_version(&self) -> TlsVersion {
        self.tls_version
    }

    /// Returns how long to wait for the TLS 1.3 server handshake flight after
    /// the first encrypted record arrives.
    pub fn handshake_flight_timeout(&self) -> Duration {
        self.handshake_flight_timeout
    }

    /// Returns the curves enabled for the key exchange.
    pub fn curves(&self) -> Curves {
        self.curves
    }
}

fn validate(config: MpcTlsConfig) -> Result<MpcTlsConfig, MpcTlsConfigError> {
    if config.max_recv_data_online > config.max_recv_data {
        return Err(ErrorRepr::InvalidValue {
            name: "max_recv_data_online",
            reason: format!(
                "must be <= max_recv_data ({} > {})",
                config.max_recv_data_online, config.max_recv_data
            ),
        }
        .into());
    }

    if config.curves.is_empty() {
        return Err(ErrorRepr::InvalidValue {
            name: "curves",
            reason: "at least one curve must be enabled".to_string(),
        }
        .into());
    }

    Ok(config)
}

/// Builder for [`MpcTlsConfig`].
#[derive(Debug, Default)]
pub struct MpcTlsConfigBuilder {
    max_sent_data: Option<usize>,
    max_sent_records: Option<usize>,
    max_recv_data_online: Option<usize>,
    max_recv_data: Option<usize>,
    max_recv_records_online: Option<usize>,
    defer_decryption_from_start: Option<bool>,
    network: Option<NetworkSetting>,
    tls_version: Option<TlsVersion>,
    handshake_flight_timeout: Option<Duration>,
    curves: Option<Curves>,
}

impl MpcTlsConfigBuilder {
    /// Sets the maximum number of bytes that can be sent.
    pub fn max_sent_data(mut self, max_sent_data: usize) -> Self {
        self.max_sent_data = Some(max_sent_data);
        self
    }

    /// Sets the maximum number of application data records that can be sent.
    pub fn max_sent_records(mut self, max_sent_records: usize) -> Self {
        self.max_sent_records = Some(max_sent_records);
        self
    }

    /// Sets the maximum number of bytes that can be decrypted online.
    pub fn max_recv_data_online(mut self, max_recv_data_online: usize) -> Self {
        self.max_recv_data_online = Some(max_recv_data_online);
        self
    }

    /// Sets the maximum number of bytes that can be received.
    pub fn max_recv_data(mut self, max_recv_data: usize) -> Self {
        self.max_recv_data = Some(max_recv_data);
        self
    }

    /// Sets the maximum number of received application data records that can
    /// be decrypted online.
    pub fn max_recv_records_online(mut self, max_recv_records_online: usize) -> Self {
        self.max_recv_records_online = Some(max_recv_records_online);
        self
    }

    /// Sets whether the `deferred decryption` feature is toggled on from the
    /// start of the MPC-TLS connection.
    pub fn defer_decryption_from_start(mut self, defer_decryption_from_start: bool) -> Self {
        self.defer_decryption_from_start = Some(defer_decryption_from_start);
        self
    }

    /// Sets the network settings.
    pub fn network(mut self, network: NetworkSetting) -> Self {
        self.network = Some(network);
        self
    }

    /// Sets the TLS version the session is expected to negotiate.
    ///
    /// The record layer is configured for the selected version up front and
    /// the client offers only that version. If the server selects a different
    /// version, the handshake fails with a protocol error.
    pub fn tls_version(mut self, tls_version: TlsVersion) -> Self {
        self.tls_version = Some(tls_version);
        self
    }

    /// Sets how long to wait for the TLS 1.3 server handshake flight after the
    /// first encrypted record arrives, before forcing the buffered flight to
    /// be committed.
    ///
    /// Defaults to 50 ms.
    pub fn handshake_flight_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_flight_timeout = Some(timeout);
        self
    }

    /// Sets the curves enabled for the key exchange.
    ///
    /// Defaults to all supported curves. At least one curve must be enabled.
    pub fn curves(mut self, curves: impl Into<Curves>) -> Self {
        self.curves = Some(curves.into());
        self
    }

    /// Builds the configuration.
    pub fn build(self) -> Result<MpcTlsConfig, MpcTlsConfigError> {
        let Self {
            max_sent_data,
            max_sent_records,
            max_recv_data_online,
            max_recv_data,
            max_recv_records_online,
            defer_decryption_from_start,
            network,
            tls_version,
            handshake_flight_timeout,
            curves,
        } = self;

        let max_sent_data = max_sent_data.ok_or(ErrorRepr::MissingField {
            name: "max_sent_data",
        })?;

        let max_recv_data_online = max_recv_data_online.unwrap_or(DEFAULT_MAX_RECV_ONLINE);
        let max_recv_data = max_recv_data.ok_or(ErrorRepr::MissingField {
            name: "max_recv_data",
        })?;

        let defer_decryption_from_start = defer_decryption_from_start.unwrap_or(true);
        let network = network.unwrap_or_default();
        let tls_version = tls_version.unwrap_or_default();
        let handshake_flight_timeout =
            handshake_flight_timeout.unwrap_or(DEFAULT_HANDSHAKE_FLIGHT_TIMEOUT);
        let curves = curves.unwrap_or_default();

        validate(MpcTlsConfig {
            max_sent_data,
            max_sent_records,
            max_recv_data_online,
            max_recv_data,
            max_recv_records_online,
            defer_decryption_from_start,
            network,
            tls_version,
            handshake_flight_timeout,
            curves,
        })
    }
}

/// Settings for the network environment.
///
/// Provides optimization options to adapt the protocol to different network
/// situations.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
pub enum NetworkSetting {
    /// Reduces network round-trips at the expense of consuming more network
    /// bandwidth.
    Bandwidth,
    /// Reduces network bandwidth utilization at the expense of more network
    /// round-trips.
    #[default]
    Latency,
}

/// Error for [`MpcTlsConfig`].
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct MpcTlsConfigError(#[from] ErrorRepr);

#[derive(Debug, thiserror::Error)]
enum ErrorRepr {
    #[error("missing field: {name}")]
    MissingField { name: &'static str },
    #[error("invalid value for field({name}): {reason}")]
    InvalidValue { name: &'static str, reason: String },
}

mod unchecked {
    use super::*;

    #[derive(Deserialize)]
    pub(super) struct MpcTlsConfigUnchecked {
        max_sent_data: usize,
        max_sent_records: Option<usize>,
        max_recv_data_online: usize,
        max_recv_data: usize,
        max_recv_records_online: Option<usize>,
        defer_decryption_from_start: bool,
        network: NetworkSetting,
        #[serde(default)]
        tls_version: TlsVersion,
        #[serde(default = "default_handshake_flight_timeout")]
        handshake_flight_timeout: Duration,
        #[serde(default)]
        curves: Curves,
    }

    impl TryFrom<MpcTlsConfigUnchecked> for MpcTlsConfig {
        type Error = MpcTlsConfigError;

        fn try_from(value: MpcTlsConfigUnchecked) -> Result<Self, Self::Error> {
            validate(MpcTlsConfig {
                max_sent_data: value.max_sent_data,
                max_sent_records: value.max_sent_records,
                max_recv_data_online: value.max_recv_data_online,
                max_recv_data: value.max_recv_data,
                max_recv_records_online: value.max_recv_records_online,
                defer_decryption_from_start: value.defer_decryption_from_start,
                network: value.network,
                tls_version: value.tls_version,
                handshake_flight_timeout: value.handshake_flight_timeout,
                curves: value.curves,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Curve;

    #[test]
    fn test_curves_config() {
        let default = MpcTlsConfig::builder()
            .max_sent_data(0)
            .max_recv_data(64)
            .build()
            .unwrap();
        assert_eq!(default.curves(), Curves::from(Curve::P256));

        let configured = MpcTlsConfig::builder()
            .max_sent_data(0)
            .max_recv_data(64)
            .curves([Curve::P256, Curve::P384])
            .build()
            .unwrap();
        assert_eq!(
            configured.curves(),
            Curves::from([Curve::P256, Curve::P384])
        );

        let err = MpcTlsConfig::builder()
            .max_sent_data(0)
            .max_recv_data(64)
            .curves(Curves::new())
            .build()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("at least one curve must be enabled")
        );
    }

    #[test]
    fn test_curves_serde_roundtrip() {
        let config = MpcTlsConfig::builder()
            .max_sent_data(0)
            .max_recv_data(64)
            .curves(Curve::P384)
            .build()
            .unwrap();
        let bytes = bincode::serialize(&config).unwrap();
        let decoded: MpcTlsConfig = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded.curves(), Curves::from(Curve::P384));
    }

    #[test]
    fn test_curves_serde_default() {
        let legacy = r#"{
            "max_sent_data": 0,
            "max_sent_records": null,
            "max_recv_data_online": 32,
            "max_recv_data": 64,
            "max_recv_records_online": null,
            "defer_decryption_from_start": true,
            "network": "Latency"
        }"#;
        let decoded: MpcTlsConfig = serde_json::from_str(legacy).unwrap();
        assert_eq!(decoded.curves(), Curves::from(Curve::P256));
    }
}
