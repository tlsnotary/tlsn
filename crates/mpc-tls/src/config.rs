use std::time::Duration;

use derive_builder::Builder;
use hmac_sha256::NetworkMode;
use key_exchange::Curve;
use tls_core::msgs::enums::NamedGroup;
use tlsn_core::connection::TlsVersion;

/// Default time to wait for the TLS 1.3 server handshake flight after the first
/// encrypted record arrives.
///
/// The prover must commit to the server flight before revealing secrets, but no
/// record-boundary heuristic is reliable: the whole flight can arrive in one
/// record. This timeout is the heuristic we use instead.
const DEFAULT_HANDSHAKE_FLIGHT_TIMEOUT: Duration = Duration::from_millis(50);

/// Number of TLS protocol bytes that will be sent.
const PROTOCOL_DATA_SENT: usize = 32;
/// Number of TLS protocol bytes that will be received.
const PROTOCOL_DATA_RECV: usize = 32;

/// Number of TLS protocol records that we need to allocate in addition
/// to the application data records.
const PROTOCOL_RECORD_COUNT_SENT: usize = 2;
/// Number of TLS protocol records that we need to allocate in addition
/// to the application data records.
const PROTOCOL_RECORD_COUNT_RECV: usize = 2;

/// Returns the TLS named group for `curve`.
pub(crate) fn named_group_from_curve(curve: Curve) -> NamedGroup {
    match curve {
        Curve::P256 => NamedGroup::secp256r1,
        Curve::P384 => NamedGroup::secp384r1,
    }
}

/// Returns the key-exchange curve for a TLS named group.
pub(crate) fn curve_from_named_group(group: NamedGroup) -> Option<Curve> {
    match group {
        NamedGroup::secp256r1 => Some(Curve::P256),
        NamedGroup::secp384r1 => Some(Curve::P384),
        _ => None,
    }
}

/// Computes the record count configuration given the data volume.
///
/// Accurately estimating a good default is challenging as we do not
/// know exactly how much data will be packed into each record in advance.
pub(crate) fn default_record_count(max_data: usize) -> usize {
    // We assume a minimum of 8 records for the first 4KB.
    const MIN: usize = 8;

    // Then we estimate that after 4KB of data is transmitted that they will
    // average 4KB in size.
    let remainder = max_data.saturating_sub(4096);
    let count = remainder.div_ceil(4096);

    // For example, if max_data=32KB then this will return 15. That will result
    // in about 3MB upload from prover to verifier.
    MIN + count
}

/// MPC-TLS configuration.
#[derive(Debug, Clone, Builder)]
#[builder(build_fn(skip))]
pub struct Config {
    /// Defers decryption of received data until after the MPC-TLS connection is
    /// closed.
    ///
    /// The received data will be decrypted locally without MPC, thus improving
    /// bandwidth usage and performance.
    pub(crate) defer_decryption: bool,
    /// Maximum number of sent TLS records. Data is transmitted in records up to
    /// 16KB long.
    pub(crate) max_sent_records: usize,
    /// Maximum number of sent bytes.
    pub(crate) max_sent: usize,
    /// Maximum number of received TLS records to be decrypted online, i.e
    /// while the TLS connection is active.
    ///
    /// Data is transmitted in records up to 16KB long.
    pub(crate) max_recv_records_online: usize,
    /// Maximum number of received bytes which will be decrypted while
    /// the TLS connection is active.
    ///
    /// Data which can be decrypted after the TLS connection will be
    /// decrypted for free.
    pub(crate) max_recv_online: usize,
    /// Maximum number of received bytes.
    pub(crate) max_recv: usize,
    /// Network mode for the PRF.
    #[builder(setter(custom))]
    pub(crate) prf: NetworkMode,
    /// Curves enabled for the key exchange.
    #[builder(setter(custom))]
    pub(crate) curves: Vec<Curve>,
    /// TLS version the session is expected to negotiate.
    ///
    /// The record layer is configured for this version at allocation time,
    /// before the handshake reveals the negotiated version, so the prover must
    /// know in advance which version the server will select. Defaults to
    /// TLS 1.2.
    pub(crate) tls_version: TlsVersion,
    /// How long to wait for the TLS 1.3 server handshake flight after the first
    /// encrypted record arrives, before forcing the buffered flight to be
    /// committed.
    pub(crate) handshake_flight_timeout: Duration,
}

impl Config {
    /// Creates a new builder.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// Returns the exact number of COTs allocated by the DEAP MPC VM.
    ///
    /// Only inputs which are blind on the garbler or private on the evaluator
    /// allocate COTs. For the record layer, each 16-byte GHASH key and J0
    /// value is wrapped in a `OneTimePadShared`, which marks 16 bytes blind or
    /// private on the relevant role. For the key exchange, two
    /// `F::BYTE_SIZE`-byte shares are blind or private on each side.
    ///
    /// The plaintext/ciphertext buffers and the AES key/IV masks are private
    /// on the leader and blind on the follower, so they do not allocate MPC
    /// COTs.
    pub fn deap_mpc_cot_budget(&self) -> usize {
        // Two GHASH keys, plus one J0 value per sent and received record.
        let record_bytes = 2 + self.max_sent_records + self.max_recv_records_online;
        let record_cots = record_bytes * 16 * 8;

        // Two key-exchange shares per party. Use the widest enabled curve,
        // which is the worst case for the deferred key exchange.
        let curve_bytes = self
            .curves
            .iter()
            .map(|curve| curve.byte_size())
            .max()
            .unwrap_or(0);
        let key_exchange_cots = 2 * curve_bytes * 8;

        record_cots + key_exchange_cots
    }

    /// Returns the exact number of RCOTs required by one key-exchange COT
    /// direction, summed over all enabled curves.
    ///
    /// The key exchange uses two share-conversion converters, one per RCOT
    /// direction. Each converter performs two additive-to-multiplicative and
    /// one multiplicative-to-additive conversion, i.e. three field elements.
    /// Each field element consumes `F::BIT_SIZE` RCOTs.
    ///
    /// The curve is only selected online, so a one-shot COT clone is prepared
    /// for every enabled curve.
    pub fn key_exchange_cot_budget(&self) -> usize {
        self.curves
            .iter()
            .map(|curve| 3 * curve.byte_size() * 8)
            .sum()
    }
}

impl ConfigBuilder {
    /// Optimizes the protocol for low bandwidth networks.
    pub fn low_bandwidth(&mut self) -> &mut Self {
        self.prf = Some(NetworkMode::Reduced);
        self
    }

    /// Sets the curves enabled for the key exchange.
    ///
    /// Defaults to all supported curves.
    pub fn curves(&mut self, curves: impl IntoIterator<Item = Curve>) -> &mut Self {
        self.curves = Some(curves.into_iter().collect());
        self
    }

    /// Builds the configuration.
    pub fn build(&self) -> Result<Config, ConfigBuilderError> {
        let defer_decryption = self.defer_decryption.unwrap_or(true);
        let max_sent = PROTOCOL_DATA_SENT
            + self
                .max_sent
                .ok_or(ConfigBuilderError::UninitializedField("max_sent"))?;
        let mut max_recv_online = self
            .max_recv_online
            .ok_or(ConfigBuilderError::UninitializedField("max_recv_online"))?;
        let mut max_recv = self
            .max_recv
            .ok_or(ConfigBuilderError::UninitializedField("max_recv"))?;

        if max_recv_online > max_recv {
            return Err(ConfigBuilderError::ValidationError(
                "max_recv_online must be less than or equal to max_recv".to_string(),
            ));
        }

        max_recv_online += PROTOCOL_DATA_RECV;
        max_recv += PROTOCOL_DATA_RECV;

        let max_sent_records = self
            .max_sent_records
            .unwrap_or_else(|| PROTOCOL_RECORD_COUNT_SENT + default_record_count(max_sent));
        let max_recv_records_online = self
            .max_recv_records_online
            .unwrap_or_else(|| PROTOCOL_RECORD_COUNT_RECV + default_record_count(max_recv_online));

        let prf = self.prf.unwrap_or(NetworkMode::Normal);
        let tls_version = self.tls_version.unwrap_or(TlsVersion::V1_2);
        let handshake_flight_timeout = self
            .handshake_flight_timeout
            .unwrap_or(DEFAULT_HANDSHAKE_FLIGHT_TIMEOUT);
        let curves = self.curves.clone().unwrap_or_else(|| vec![Curve::P256]);

        if curves.is_empty() {
            return Err(ConfigBuilderError::ValidationError(
                "at least one curve must be enabled".to_string(),
            ));
        }

        Ok(Config {
            defer_decryption,
            max_sent_records,
            max_sent,
            max_recv_records_online,
            max_recv_online,
            max_recv,
            prf,
            curves,
            tls_version,
            handshake_flight_timeout,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_record_count() {
        assert_eq!(default_record_count(0), 8);
        assert_eq!(default_record_count(4096), 8);
        assert_eq!(default_record_count(4097), 9);
        assert_eq!(default_record_count(1 << 15), 15);
    }

    #[test]
    fn test_build_rejects_max_recv_online_above_max_recv() {
        let err = Config::builder()
            .max_sent(0)
            .max_recv_online(16)
            .max_recv(8)
            .build()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("max_recv_online must be less than or equal to max_recv")
        );
    }

    #[test]
    fn low_bandwidth_uses_reduced_prf() {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .low_bandwidth()
            .build()
            .unwrap();
        assert!(matches!(config.prf, NetworkMode::Reduced));
    }

    #[test]
    fn handshake_flight_timeout_default_and_override() {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .build()
            .unwrap();
        assert_eq!(config.handshake_flight_timeout, Duration::from_millis(50));

        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .handshake_flight_timeout(Duration::from_millis(250))
            .build()
            .unwrap();
        assert_eq!(config.handshake_flight_timeout, Duration::from_millis(250));
    }

    #[test]
    fn tls_version_toggle() {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .build()
            .unwrap();
        assert_eq!(config.tls_version, TlsVersion::V1_2);

        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .tls_version(TlsVersion::V1_3)
            .build()
            .unwrap();
        assert_eq!(config.tls_version, TlsVersion::V1_3);
    }
    #[test]
    fn test_deap_mpc_cot_budget() {
        let config = |curve| {
            Config::builder()
                .max_sent(0)
                .max_recv_online(0)
                .max_recv(0)
                .max_sent_records(3)
                .max_recv_records_online(5)
                .curves([curve])
                .build()
                .unwrap()
        };

        assert_eq!(config(Curve::P256).deap_mpc_cot_budget(), 1792);
        assert_eq!(config(Curve::P384).deap_mpc_cot_budget(), 2048);
        assert_eq!(config(Curve::P256).key_exchange_cot_budget(), 768);
        assert_eq!(config(Curve::P384).key_exchange_cot_budget(), 1152);

        let both = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .max_sent_records(3)
            .max_recv_records_online(5)
            .curves([Curve::P256, Curve::P384])
            .build()
            .unwrap();
        assert_eq!(both.key_exchange_cot_budget(), 768 + 1152);
        assert_eq!(both.deap_mpc_cot_budget(), 2048);
    }

    #[test]
    fn test_named_group_roundtrip() {
        for curve in [Curve::P256, Curve::P384] {
            assert_eq!(
                curve_from_named_group(named_group_from_curve(curve)),
                Some(curve)
            );
        }
    }

    #[test]
    fn test_unsupported_named_group() {
        assert_eq!(curve_from_named_group(NamedGroup::secp521r1), None);
    }

    #[test]
    fn test_curves_config() {
        let default = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .build()
            .unwrap();
        assert_eq!(default.curves, vec![Curve::P256]);

        let configured = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .curves([Curve::P256, Curve::P384])
            .build()
            .unwrap();
        assert_eq!(configured.curves, vec![Curve::P256, Curve::P384]);

        let tls13_p384 = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .tls_version(TlsVersion::V1_3)
            .curves([Curve::P384])
            .build()
            .unwrap();
        assert_eq!(tls13_p384.curves, vec![Curve::P384]);
        assert_eq!(tls13_p384.tls_version, TlsVersion::V1_3);

        let err = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .curves(std::iter::empty::<Curve>())
            .build()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("at least one curve must be enabled")
        );
    }
}
