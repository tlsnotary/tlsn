use std::{collections::HashMap, fmt, str::FromStr};

use serde::{Deserialize, Serialize};

pub const DEFAULT_PROTOCOL_LATENCY: usize = 50;
pub const DEFAULT_APP_LATENCY: usize = 50;
pub const DEFAULT_BANDWIDTH: usize = 1000;
pub const DEFAULT_UPLOAD_SIZE: usize = 1024;
pub const DEFAULT_DOWNLOAD_SIZE: usize = 4096;
pub const DEFAULT_DEFER_DECRYPTION: bool = true;
pub const DEFAULT_REVEAL_ALL: bool = false;
pub const DEFAULT_PROXY: bool = false;
pub const DEFAULT_TLS_VERSION: TlsVersion = TlsVersion::V1_2;
pub const DEFAULT_NETWORK_SETTING: NetworkSetting = NetworkSetting::Latency;

/// MPC-TLS network optimization setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NetworkSetting {
    /// Reduces network round-trips at the expense of consuming more bandwidth.
    #[serde(rename = "bandwidth", alias = "Bandwidth")]
    Bandwidth,
    /// Reduces network bandwidth utilization at the expense of more round-trips.
    #[default]
    #[serde(rename = "latency", alias = "Latency")]
    Latency,
}

impl fmt::Display for NetworkSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bandwidth => write!(f, "bandwidth"),
            Self::Latency => write!(f, "latency"),
        }
    }
}

impl FromStr for NetworkSetting {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bandwidth" | "Bandwidth" | "BANDWIDTH" => Ok(Self::Bandwidth),
            "latency" | "Latency" | "LATENCY" => Ok(Self::Latency),
            _ => Err(format!(
                "invalid MPC network setting: {s:?} (expected bandwidth or latency)"
            )),
        }
    }
}

/// Benchmark connection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BenchMode {
    /// MPC-TLS mode.
    #[default]
    #[serde(rename = "mpc")]
    Mpc,
    /// Proxy-TLS mode.
    #[serde(rename = "proxy")]
    Proxy,
}

/// Alias for [`BenchMode`].
pub type Mode = BenchMode;

impl BenchMode {
    /// Returns whether this is proxy mode.
    pub const fn is_proxy(self) -> bool {
        matches!(self, Self::Proxy)
    }
}

impl fmt::Display for BenchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mpc => write!(f, "mpc"),
            Self::Proxy => write!(f, "proxy"),
        }
    }
}

impl FromStr for BenchMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mpc" | "MPC" => Ok(Self::Mpc),
            "proxy" | "Proxy" => Ok(Self::Proxy),
            _ => Err(format!(
                "invalid benchmark mode: {s:?} (expected mpc or proxy)"
            )),
        }
    }
}

pub const DEFAULT_MODE: BenchMode = BenchMode::Mpc;

/// TLS version to negotiate in the benchmark connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.2.
    #[default]
    #[serde(rename = "1.2", alias = "v1_2", alias = "tls12")]
    V1_2,
    /// TLS 1.3.
    #[serde(rename = "1.3", alias = "v1_3", alias = "tls13")]
    V1_3,
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsVersion::V1_2 => write!(f, "1.2"),
            TlsVersion::V1_3 => write!(f, "1.3"),
        }
    }
}

impl FromStr for TlsVersion {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "1.2" | "v1_2" | "tls12" => Ok(TlsVersion::V1_2),
            "1.3" | "v1_3" | "tls13" => Ok(TlsVersion::V1_3),
            _ => Err(format!("invalid TLS version: {s:?} (expected 1.2 or 1.3)")),
        }
    }
}

pub const WARM_UP_BENCH: Bench = Bench {
    group: None,
    name: None,
    protocol_latency: 1,
    app_latency: 1,
    bandwidth: 1000,
    upload_size: 1024,
    download_size: 4096,
    defer_decryption: DEFAULT_DEFER_DECRYPTION,
    reveal_all: true,
    mode: Mode::Mpc,
    tls_version: DEFAULT_TLS_VERSION,
    mpc_network: DEFAULT_NETWORK_SETTING,
};

pub const WARM_UP_BENCH_PROXY: Bench = Bench {
    group: None,
    name: None,
    protocol_latency: 1,
    app_latency: 1,
    bandwidth: 1000,
    upload_size: 1024,
    download_size: 4096,
    defer_decryption: DEFAULT_DEFER_DECRYPTION,
    reveal_all: true,
    mode: Mode::Proxy,
    tls_version: DEFAULT_TLS_VERSION,
    mpc_network: DEFAULT_NETWORK_SETTING,
};

#[derive(Deserialize)]
pub struct BenchItems {
    pub group: Vec<BenchGroupItem>,
    pub bench: Vec<BenchItem>,
}

impl BenchItems {
    pub fn to_benches(&self, samples: usize, samples_override: bool) -> Vec<Bench> {
        let group: HashMap<String, BenchGroupItem> = HashMap::from_iter(
            self.group
                .iter()
                .cloned()
                .map(|group| (group.name.clone(), group)),
        );

        let mut benches = Vec::new();
        for mut bench in self.bench.clone() {
            if let Some(group_name) = &bench.group {
                let group = group
                    .get(group_name)
                    .expect("bench group should be defined: {group_name}");
                bench.apply_group(group);
            }

            let count = if samples_override {
                samples
            } else if let Some(samples) = bench.samples {
                samples
            } else {
                samples
            };

            for _ in 0..count {
                benches.push(bench.into_bench());
            }
        }

        benches.sort_by_key(|bench| (bench.group.clone(), bench.name.clone()));
        benches
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchGroupItem {
    pub name: String,
    pub samples: Option<usize>,
    pub protocol_latency: Option<usize>,
    pub app_latency: Option<usize>,
    pub bandwidth: Option<usize>,
    #[serde(rename = "upload-size")]
    pub upload_size: Option<usize>,
    #[serde(rename = "download-size")]
    pub download_size: Option<usize>,
    #[serde(rename = "defer-decryption")]
    pub defer_decryption: Option<bool>,
    #[serde(rename = "reveal-all")]
    pub reveal_all: Option<bool>,
    /// Benchmark connection mode (`"mpc"` or `"proxy"`).
    pub mode: Option<BenchMode>,
    /// Legacy boolean form of [`Self::mode`]. `mode` takes precedence.
    pub proxy: Option<bool>,
    #[serde(rename = "tls-version")]
    pub tls_version: Option<TlsVersion>,
    #[serde(rename = "mpc-network")]
    pub mpc_network: Option<NetworkSetting>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchItem {
    pub group: Option<String>,
    pub name: Option<String>,
    pub samples: Option<usize>,
    pub protocol_latency: Option<usize>,
    pub app_latency: Option<usize>,
    pub bandwidth: Option<usize>,
    #[serde(rename = "upload-size")]
    pub upload_size: Option<usize>,
    #[serde(rename = "download-size")]
    pub download_size: Option<usize>,
    #[serde(rename = "defer-decryption")]
    pub defer_decryption: Option<bool>,
    #[serde(rename = "reveal-all")]
    pub reveal_all: Option<bool>,
    /// Benchmark connection mode (`"mpc"` or `"proxy"`).
    pub mode: Option<BenchMode>,
    /// Legacy boolean form of [`Self::mode`]. `mode` takes precedence.
    pub proxy: Option<bool>,
    #[serde(rename = "tls-version")]
    pub tls_version: Option<TlsVersion>,
    #[serde(rename = "mpc-network")]
    pub mpc_network: Option<NetworkSetting>,
}

fn resolve_mode(mode: Option<BenchMode>, proxy: Option<bool>) -> Option<BenchMode> {
    mode.or_else(|| proxy.map(|proxy| if proxy { Mode::Proxy } else { Mode::Mpc }))
}

impl BenchGroupItem {
    fn resolved_mode(&self) -> Option<BenchMode> {
        resolve_mode(self.mode, self.proxy)
    }
}

impl BenchItem {
    pub fn apply_group(&mut self, group: &BenchGroupItem) {
        if self.samples.is_none() {
            self.samples = group.samples;
        }

        if self.protocol_latency.is_none() {
            self.protocol_latency = group.protocol_latency;
        }

        if self.app_latency.is_none() {
            self.app_latency = group.app_latency;
        }

        if self.bandwidth.is_none() {
            self.bandwidth = group.bandwidth;
        }

        if self.upload_size.is_none() {
            self.upload_size = group.upload_size;
        }

        if self.download_size.is_none() {
            self.download_size = group.download_size;
        }

        if self.defer_decryption.is_none() {
            self.defer_decryption = group.defer_decryption;
        }

        if self.reveal_all.is_none() {
            self.reveal_all = group.reveal_all;
        }

        if resolve_mode(self.mode, self.proxy).is_none() {
            self.mode = group.resolved_mode();
            self.proxy = None;
        }

        if self.tls_version.is_none() {
            self.tls_version = group.tls_version;
        }

        if self.mpc_network.is_none() {
            self.mpc_network = group.mpc_network;
        }
    }

    pub fn into_bench(&self) -> Bench {
        Bench {
            group: self.group.clone(),
            name: self.name.clone(),
            protocol_latency: self.protocol_latency.unwrap_or(DEFAULT_PROTOCOL_LATENCY),
            app_latency: self.app_latency.unwrap_or(DEFAULT_APP_LATENCY),
            bandwidth: self.bandwidth.unwrap_or(DEFAULT_BANDWIDTH),
            upload_size: self.upload_size.unwrap_or(DEFAULT_UPLOAD_SIZE),
            download_size: self.download_size.unwrap_or(DEFAULT_DOWNLOAD_SIZE),
            defer_decryption: self.defer_decryption.unwrap_or(DEFAULT_DEFER_DECRYPTION),
            reveal_all: self.reveal_all.unwrap_or(DEFAULT_REVEAL_ALL),
            mode: resolve_mode(self.mode, self.proxy).unwrap_or(DEFAULT_MODE),
            tls_version: self.tls_version.unwrap_or(DEFAULT_TLS_VERSION),
            mpc_network: self.mpc_network.unwrap_or(DEFAULT_NETWORK_SETTING),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bench {
    pub group: Option<String>,
    pub name: Option<String>,
    pub protocol_latency: usize,
    pub app_latency: usize,
    pub bandwidth: usize,
    #[serde(rename = "upload-size")]
    pub upload_size: usize,
    #[serde(rename = "download-size")]
    pub download_size: usize,
    #[serde(rename = "defer-decryption")]
    pub defer_decryption: bool,
    #[serde(rename = "reveal-all")]
    pub reveal_all: bool,
    #[serde(default)]
    pub mode: BenchMode,
    #[serde(rename = "tls-version", default)]
    pub tls_version: TlsVersion,
    #[serde(rename = "mpc-network", default)]
    pub mpc_network: NetworkSetting,
}

impl Bench {
    /// Returns whether this benchmark uses proxy mode.
    pub const fn is_proxy(&self) -> bool {
        self.mode.is_proxy()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BenchOutput {
    Prover { metrics: ProverMetrics },
    Verifier { metrics: VerifierMetrics },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProverMetrics {
    /// Time taken to preprocess the connection in milliseconds.
    pub time_preprocess: u64,
    /// TLS connection online time in milliseconds.
    pub time_online: u64,
    /// Total runtime of the benchmark in milliseconds.
    pub time_total: u64,
    /// Total amount of data uploaded to the verifier in bytes during
    /// preprocessing.
    pub uploaded_preprocess: u64,
    /// Total amount of data downloaded from the verifier in bytes during
    /// preprocessing.
    pub downloaded_preprocess: u64,
    /// Total amount of data uploaded to the verifier in bytes during online
    /// phase.
    pub uploaded_online: u64,
    /// Total amount of data downloaded from the verifier in bytes during online
    /// phase.
    pub downloaded_online: u64,
    /// Total amount of data uploaded to the verifier in bytes.
    pub uploaded_total: u64,
    /// Total amount of data downloaded from the verifier in bytes.
    pub downloaded_total: u64,
    /// Peak heap memory usage in bytes.
    pub heap_max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifierMetrics {
    /// Peak heap memory usage in bytes.
    pub heap_max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Measurement {
    pub group: Option<String>,
    pub name: Option<String>,
    pub latency: usize,
    pub bandwidth: usize,
    pub upload_size: usize,
    pub download_size: usize,
    pub defer_decryption: bool,
    pub proxy: bool,
    #[serde(default)]
    pub tls_version: TlsVersion,
    #[serde(default)]
    pub mpc_network: NetworkSetting,
    /// Time taken to preprocess the connection in milliseconds.
    pub time_preprocess: u64,
    /// TLS connection online time in milliseconds.
    pub time_online: u64,
    /// Total runtime of the benchmark in milliseconds.
    pub time_total: u64,
    /// Total amount of data uploaded to the verifier in bytes during
    /// preprocessing.
    pub uploaded_preprocess: u64,
    /// Total amount of data downloaded from the verifier in bytes during
    /// preprocessing.
    pub downloaded_preprocess: u64,
    /// Total amount of data uploaded to the verifier in bytes during online
    /// phase.
    pub uploaded_online: u64,
    /// Total amount of data downloaded from the verifier in bytes during online
    /// phase.
    pub downloaded_online: u64,
    /// Total amount of data uploaded to the verifier in bytes.
    pub uploaded_total: u64,
    /// Total amount of data downloaded from the verifier in bytes.
    pub downloaded_total: u64,
    /// Peak prover heap memory usage in bytes.
    #[serde(default, alias = "heap_max_bytes")]
    pub prover_heap_max_bytes: Option<usize>,
    /// Peak verifier heap memory usage in bytes.
    #[serde(default)]
    pub verifier_heap_max_bytes: Option<usize>,
}

impl Measurement {
    pub fn new(config: Bench, prover: ProverMetrics, verifier: VerifierMetrics) -> Self {
        let proxy = config.is_proxy();
        Self {
            group: config.group,
            name: config.name,
            latency: config.protocol_latency,
            bandwidth: config.bandwidth,
            upload_size: config.upload_size,
            download_size: config.download_size,
            defer_decryption: config.defer_decryption,
            proxy,
            tls_version: config.tls_version,
            mpc_network: config.mpc_network,
            time_preprocess: prover.time_preprocess,
            time_online: prover.time_online,
            time_total: prover.time_total,
            uploaded_preprocess: prover.uploaded_preprocess,
            downloaded_preprocess: prover.downloaded_preprocess,
            uploaded_online: prover.uploaded_online,
            downloaded_online: prover.downloaded_online,
            uploaded_total: prover.uploaded_total,
            downloaded_total: prover.downloaded_total,
            prover_heap_max_bytes: prover.heap_max_bytes,
            verifier_heap_max_bytes: verifier.heap_max_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defer_decryption_defaults_to_true_and_inherits() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "default"

            [[bench]]
            group = "default"
            name = "default"

            [[group]]
            name = "enabled"
            defer-decryption = true

            [[bench]]
            group = "enabled"
            name = "inherit"

            [[bench]]
            group = "enabled"
            name = "override"
            defer-decryption = false
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        let by_name = |name: &str| {
            benches
                .iter()
                .find(|b| b.name.as_deref() == Some(name))
                .unwrap()
        };
        assert!(by_name("default").defer_decryption);
        assert!(by_name("inherit").defer_decryption);
        assert!(!by_name("override").defer_decryption);
    }

    #[test]
    fn mode_defaults_to_mpc() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"

            [[bench]]
            group = "g"
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        assert_eq!(benches.len(), 1);
        assert_eq!(benches[0].mode, BenchMode::Mpc);
        assert!(!benches[0].is_proxy());
    }

    #[test]
    fn mode_inherits_from_group_and_allows_override() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"
            mode = "proxy"

            [[bench]]
            group = "g"
            name = "inherit"

            [[bench]]
            group = "g"
            name = "override"
            mode = "mpc"
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        assert_eq!(benches.len(), 2);
        let inherit = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("inherit"))
            .unwrap();
        let overridden = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("override"))
            .unwrap();
        assert_eq!(inherit.mode, BenchMode::Proxy);
        assert!(inherit.is_proxy());
        assert_eq!(overridden.mode, BenchMode::Mpc);
        assert!(!overridden.is_proxy());
    }

    #[test]
    fn legacy_proxy_flag_still_sets_mode() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"
            proxy = true

            [[bench]]
            group = "g"
            name = "legacy"

            [[bench]]
            group = "g"
            name = "override"
            proxy = false
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        let legacy = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("legacy"))
            .unwrap();
        let overridden = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("override"))
            .unwrap();
        assert_eq!(legacy.mode, BenchMode::Proxy);
        assert_eq!(overridden.mode, BenchMode::Mpc);
    }

    #[test]
    fn mode_parses_and_formats() {
        assert_eq!("mpc".parse::<BenchMode>().unwrap(), BenchMode::Mpc);
        assert_eq!("proxy".parse::<BenchMode>().unwrap(), BenchMode::Proxy);
        assert_eq!("MPC".parse::<BenchMode>().unwrap(), BenchMode::Mpc);
        assert_eq!("Proxy".parse::<BenchMode>().unwrap(), BenchMode::Proxy);
        assert_eq!(BenchMode::Mpc.to_string(), "mpc");
        assert_eq!(BenchMode::Proxy.to_string(), "proxy");
        assert!("direct".parse::<BenchMode>().is_err());
    }

    #[test]
    fn mode_serde_roundtrip() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Wrapper {
            mode: BenchMode,
        }

        for (input, expected) in [("mpc", BenchMode::Mpc), ("proxy", BenchMode::Proxy)] {
            let wrapper: Wrapper = toml::from_str(&format!("mode = \"{input}\"")).unwrap();
            assert_eq!(wrapper.mode, expected);
            assert_eq!(
                toml::to_string(&wrapper).unwrap().trim(),
                format!("mode = \"{input}\"")
            );
        }
        assert!(toml::from_str::<Wrapper>("mode = \"direct\"").is_err());
    }

    #[test]
    fn mpc_network_defaults_to_latency() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"

            [[bench]]
            group = "g"
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        assert_eq!(benches.len(), 1);
        assert_eq!(benches[0].mpc_network, NetworkSetting::Latency);
    }

    #[test]
    fn mpc_network_inherits_from_group_and_allows_override() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"
            mpc-network = "bandwidth"

            [[bench]]
            group = "g"
            name = "inherit"

            [[bench]]
            group = "g"
            name = "override"
            mpc-network = "latency"
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        let inherit = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("inherit"))
            .unwrap();
        let overridden = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("override"))
            .unwrap();
        assert_eq!(inherit.mpc_network, NetworkSetting::Bandwidth);
        assert_eq!(overridden.mpc_network, NetworkSetting::Latency);
    }

    #[test]
    fn mpc_network_parses_and_formats() {
        for (input, expected) in [
            ("bandwidth", NetworkSetting::Bandwidth),
            ("Bandwidth", NetworkSetting::Bandwidth),
            ("latency", NetworkSetting::Latency),
            ("Latency", NetworkSetting::Latency),
        ] {
            assert_eq!(input.parse::<NetworkSetting>().unwrap(), expected);
        }
        assert_eq!(NetworkSetting::Bandwidth.to_string(), "bandwidth");
        assert_eq!(NetworkSetting::Latency.to_string(), "latency");
        assert!("low".parse::<NetworkSetting>().is_err());
    }

    #[test]
    fn mpc_network_serde_roundtrip_accepts_aliases() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Wrapper {
            #[serde(rename = "mpc-network")]
            mpc_network: NetworkSetting,
        }

        for (input, expected) in [
            ("bandwidth", NetworkSetting::Bandwidth),
            ("Bandwidth", NetworkSetting::Bandwidth),
            ("latency", NetworkSetting::Latency),
            ("Latency", NetworkSetting::Latency),
        ] {
            let wrapper: Wrapper = toml::from_str(&format!("mpc-network = \"{input}\"")).unwrap();
            assert_eq!(wrapper.mpc_network, expected);
        }
        let serialized = toml::to_string(&Wrapper {
            mpc_network: NetworkSetting::Bandwidth,
        })
        .unwrap();
        assert_eq!(serialized.trim(), "mpc-network = \"bandwidth\"");
    }

    #[test]
    fn tls_version_defaults_to_v1_2() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"

            [[bench]]
            group = "g"
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        assert_eq!(benches.len(), 1);
        assert_eq!(benches[0].tls_version, TlsVersion::V1_2);
    }

    #[test]
    fn tls_version_inherits_from_group_and_allows_override() {
        let items: BenchItems = toml::from_str(
            r#"
            [[group]]
            name = "g"
            tls-version = "1.3"

            [[bench]]
            group = "g"
            name = "inherit"

            [[bench]]
            group = "g"
            name = "override"
            tls-version = "1.2"
            "#,
        )
        .unwrap();

        let benches = items.to_benches(1, false);
        assert_eq!(benches.len(), 2);
        let inherit = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("inherit"));
        let overridden = benches
            .iter()
            .find(|b| b.name.as_deref() == Some("override"));
        assert_eq!(inherit.unwrap().tls_version, TlsVersion::V1_3);
        assert_eq!(overridden.unwrap().tls_version, TlsVersion::V1_2);
    }

    #[test]
    fn tls_version_parses_and_formats() {
        assert_eq!("1.2".parse::<TlsVersion>().unwrap(), TlsVersion::V1_2);
        assert_eq!("1.3".parse::<TlsVersion>().unwrap(), TlsVersion::V1_3);
        assert_eq!("v1_2".parse::<TlsVersion>().unwrap(), TlsVersion::V1_2);
        assert_eq!("v1_3".parse::<TlsVersion>().unwrap(), TlsVersion::V1_3);
        assert_eq!(TlsVersion::V1_2.to_string(), "1.2");
        assert_eq!(TlsVersion::V1_3.to_string(), "1.3");
        assert!("1.1".parse::<TlsVersion>().is_err());
    }

    #[test]
    fn tls_version_parses_aliases_and_rejects_invalid_values() {
        for (input, expected) in [
            ("1.2", TlsVersion::V1_2),
            ("v1_2", TlsVersion::V1_2),
            ("tls12", TlsVersion::V1_2),
            ("1.3", TlsVersion::V1_3),
            ("v1_3", TlsVersion::V1_3),
            ("tls13", TlsVersion::V1_3),
        ] {
            assert_eq!(input.parse::<TlsVersion>().unwrap(), expected);
        }

        for input in ["1.1", "1.4", "", "TLS1.3", "tls11"] {
            assert!(input.parse::<TlsVersion>().is_err());
        }
    }

    #[test]
    fn tls_version_serde_accepts_aliases_and_uses_display_name() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Wrapper {
            #[serde(rename = "tls-version")]
            tls_version: TlsVersion,
        }

        for (input, expected) in [
            ("1.2", TlsVersion::V1_2),
            ("v1_2", TlsVersion::V1_2),
            ("tls12", TlsVersion::V1_2),
            ("1.3", TlsVersion::V1_3),
            ("v1_3", TlsVersion::V1_3),
            ("tls13", TlsVersion::V1_3),
        ] {
            let wrapper: Wrapper = toml::from_str(&format!("tls-version = \"{input}\"")).unwrap();
            assert_eq!(wrapper.tls_version, expected);
        }

        let serialized = toml::to_string(&Wrapper {
            tls_version: TlsVersion::V1_3,
        })
        .unwrap();
        assert_eq!(serialized.trim(), "tls-version = \"1.3\"");
        assert!(toml::from_str::<Wrapper>("tls-version = \"1.1\"").is_err());
    }

    #[test]
    fn measurement_preserves_tls_version() {
        let mut config = WARM_UP_BENCH.clone();
        config.tls_version = TlsVersion::V1_3;
        let metrics = ProverMetrics {
            time_preprocess: 1,
            time_online: 2,
            time_total: 3,
            uploaded_preprocess: 4,
            downloaded_preprocess: 5,
            uploaded_online: 6,
            downloaded_online: 7,
            uploaded_total: 8,
            downloaded_total: 9,
            heap_max_bytes: Some(10),
        };

        let verifier_metrics = VerifierMetrics {
            heap_max_bytes: Some(20),
        };
        let measurement = Measurement::new(config, metrics, verifier_metrics);
        assert_eq!(measurement.tls_version, TlsVersion::V1_3);
        assert_eq!(measurement.prover_heap_max_bytes, Some(10));
        assert_eq!(measurement.verifier_heap_max_bytes, Some(20));
        assert!(!measurement.proxy);

        let mut proxy_config = WARM_UP_BENCH.clone();
        proxy_config.mode = BenchMode::Proxy;
        proxy_config.mpc_network = NetworkSetting::Bandwidth;
        let metrics = ProverMetrics {
            time_preprocess: 1,
            time_online: 2,
            time_total: 3,
            uploaded_preprocess: 4,
            downloaded_preprocess: 5,
            uploaded_online: 6,
            downloaded_online: 7,
            uploaded_total: 8,
            downloaded_total: 9,
            heap_max_bytes: Some(10),
        };
        let verifier_metrics = VerifierMetrics {
            heap_max_bytes: None,
        };
        let measurement = Measurement::new(proxy_config, metrics, verifier_metrics);
        assert!(measurement.proxy);
        assert_eq!(measurement.mpc_network, NetworkSetting::Bandwidth);
    }
}
