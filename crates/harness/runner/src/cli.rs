use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use ipnet::Ipv4Net;

use harness_core::bench::{BenchMode, NetworkSetting, TlsVersion};

use crate::{
    Target,
    topology::{ProxyBackend, TopologyKind},
};

#[derive(Parser)]
#[command(version, about, name = "tlsn-harness-runner", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    /// Target platform.
    #[arg(long, default_value = "native")]
    pub target: Target,
    /// Subnet to assign harness network interfaces.
    #[arg(long, default_value = "10.250.0.0/24", env = "SUBNET")]
    pub subnet: Ipv4Net,
    /// Network topology to use. `auto` selects netns on Linux and loopback on
    /// other platforms.
    #[arg(long, default_value = "auto", env = "HARNESS_TOPOLOGY")]
    pub topology: TopologyKind,
    /// Proxy backend used for shaped links in local topologies.
    #[arg(long, default_value = "forwarder", env = "HARNESS_PROXY_BACKEND")]
    pub proxy_backend: ProxyBackend,
    /// Path or name of the toxiproxy-server binary used by the toxiproxy backend.
    #[arg(long, default_value = "toxiproxy-server", env = "TOXIPROXY_SERVER")]
    pub toxiproxy_server: PathBuf,
    /// Run browser in headed mode (visible window) for debugging.
    /// Works with both X11 and Wayland.
    #[arg(long)]
    pub headed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MemoryProfileRole {
    Prover,
    Verifier,
    Both,
}

impl MemoryProfileRole {
    pub fn profiles_prover(self) -> bool {
        matches!(self, Self::Prover | Self::Both)
    }

    pub fn profiles_verifier(self) -> bool {
        matches!(self, Self::Verifier | Self::Both)
    }
}

impl std::fmt::Display for MemoryProfileRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prover => write!(f, "prover"),
            Self::Verifier => write!(f, "verifier"),
            Self::Both => write!(f, "both"),
        }
    }
}

#[derive(Subcommand)]
pub enum Command {
    /// runs tests.
    Test {
        /// Name prefix filter.
        #[arg(long)]
        name: Option<String>,
        /// List tests.
        #[arg(long, exclusive = true)]
        list: bool,
    },
    /// runs benchmarks.
    Bench {
        /// Configuration path. Defaults to bench.toml which contains
        /// representative scenarios (cable, 5G, fiber) for quick performance
        /// checks. Use bench_*_sweep.toml files for parametric
        /// analysis.
        #[arg(short, long, default_value = "bench.toml")]
        config: PathBuf,
        /// Output CSV file path for detailed metrics and post-processing.
        #[arg(short, long, default_value = "metrics.csv")]
        output: PathBuf,
        /// Number of samples to measure per benchmark. This is overridden by
        /// the number of samples specified in the configuration
        /// file unless `samples_override` is set.
        #[arg(short, long, default_value = "10")]
        samples: usize,
        /// Override the number of samples specified in the configuration file.
        #[arg(long)]
        samples_override: bool,
        /// Skip warmup.
        #[arg(long)]
        skip_warmup: bool,
        /// Override the TLS version (1.2 or 1.3) for all benchmarks,
        /// including the version configured in the bench file.
        #[arg(long)]
        tls_version: Option<TlsVersion>,
        /// Override the benchmark mode (mpc or proxy) for all benchmarks,
        /// including the mode configured in the bench file. Defaults to mpc
        /// when neither the configuration nor this option sets a mode.
        #[arg(long)]
        mode: Option<BenchMode>,
        /// Override the MPC-TLS network setting (bandwidth or latency) for all
        /// MPC benchmarks, including the setting configured in the bench file.
        #[arg(long)]
        mpc_network: Option<NetworkSetting>,
        /// Override deferred decryption for all benchmarks, including the
        /// value configured in the bench file. Defaults to true when neither
        /// the configuration nor this option sets it. Use `--defer-decryption`
        /// for true or `--defer-decryption false` for false.
        #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
        defer_decryption: Option<bool>,
        /// Measure peak heap memory usage per benchmark using a separate
        /// memory-profiled native executor, or the wasm executor for browser
        /// targets. Each benchmark configuration runs once and warmup is
        /// skipped. Bare `--memory-profile` profiles both sides.
        #[arg(
            long,
            value_enum,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "both",
            value_name = "ROLE"
        )]
        memory_profile: Option<MemoryProfileRole>,
    },
    /// serves runner utilities such as the application server fixture, WASM
    /// server and WS proxy.
    Serve {},
    /// sets up the harness network.
    Setup {},
    /// cleans up the harness network.
    Clean {},
    /// prints the harness network configuration.
    Info {},
    /// sets the connection configuration.
    SetNetwork {
        /// The route to set.
        route: Route,
        /// The bandwidth to set.
        bandwidth: usize,
        /// The latency to set.
        latency: usize,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Route {
    Protocol,
    App,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_bench(args: &[&str]) -> Command {
        let mut argv = vec!["tlsn-harness-runner", "bench"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(argv).unwrap().command
    }

    #[test]
    fn topology_defaults_to_auto_and_accepts_explicit_values() {
        let cli = Cli::try_parse_from(["tlsn-harness-runner", "info"]).unwrap();
        assert_eq!(cli.topology, TopologyKind::Auto);

        for (arg, expected) in [
            ("auto", TopologyKind::Auto),
            ("netns", TopologyKind::Netns),
            ("loopback", TopologyKind::Loopback),
        ] {
            let cli =
                Cli::try_parse_from(["tlsn-harness-runner", "--topology", arg, "info"]).unwrap();
            assert_eq!(cli.topology, expected);
        }
    }

    #[test]
    fn proxy_backend_defaults_to_forwarder_and_accepts_explicit_value() {
        let cli = Cli::try_parse_from(["tlsn-harness-runner", "info"]).unwrap();
        assert_eq!(cli.proxy_backend, ProxyBackend::Forwarder);

        let cli = Cli::try_parse_from([
            "tlsn-harness-runner",
            "--proxy-backend",
            "forwarder",
            "info",
        ])
        .unwrap();
        assert_eq!(cli.proxy_backend, ProxyBackend::Forwarder);
        assert_eq!(cli.toxiproxy_server, PathBuf::from("toxiproxy-server"));

        let cli = Cli::try_parse_from([
            "tlsn-harness-runner",
            "--proxy-backend",
            "toxiproxy",
            "--toxiproxy-server",
            "/opt/toxiproxy/toxiproxy-server",
            "info",
        ])
        .unwrap();
        assert_eq!(cli.proxy_backend, ProxyBackend::Toxiproxy);
        assert_eq!(
            cli.toxiproxy_server,
            PathBuf::from("/opt/toxiproxy/toxiproxy-server")
        );
    }

    #[test]
    fn bench_memory_profile_parses_role_and_defaults_to_both() {
        match parse_bench(&[]) {
            Command::Bench { memory_profile, .. } => assert_eq!(memory_profile, None),
            _ => panic!("expected bench command"),
        }
        for (arg, expected) in [
            ("--memory-profile", MemoryProfileRole::Both),
            ("--memory-profile=both", MemoryProfileRole::Both),
            ("--memory-profile=prover", MemoryProfileRole::Prover),
            ("--memory-profile=verifier", MemoryProfileRole::Verifier),
        ] {
            match parse_bench(&[arg]) {
                Command::Bench { memory_profile, .. } => {
                    assert_eq!(memory_profile, Some(expected))
                }
                _ => panic!("expected bench command"),
            }
        }
        assert!(
            Cli::try_parse_from([
                "tlsn-harness-runner",
                "bench",
                "--memory-profile=both-sides"
            ])
            .is_err()
        );
    }

    #[test]
    fn bench_tls_version_defaults_to_none() {
        match parse_bench(&[]) {
            Command::Bench { tls_version, .. } => assert_eq!(tls_version, None),
            _ => panic!("expected bench command"),
        }
    }

    #[test]
    fn bench_mode_defaults_to_none() {
        match parse_bench(&[]) {
            Command::Bench { mode, .. } => assert_eq!(mode, None),
            _ => panic!("expected bench command"),
        }
    }

    #[test]
    fn bench_parses_mode_override() {
        for (arg, expected) in [
            ("mpc", BenchMode::Mpc),
            ("MPC", BenchMode::Mpc),
            ("proxy", BenchMode::Proxy),
            ("Proxy", BenchMode::Proxy),
        ] {
            match parse_bench(&["--mode", arg]) {
                Command::Bench { mode, .. } => assert_eq!(mode, Some(expected)),
                _ => panic!("expected bench command"),
            }
        }
    }

    #[test]
    fn bench_rejects_invalid_mode() {
        assert!(Cli::try_parse_from(["tlsn-harness-runner", "bench", "--mode", "direct"]).is_err());
    }

    #[test]
    fn bench_mpc_network_defaults_to_none() {
        match parse_bench(&[]) {
            Command::Bench { mpc_network, .. } => assert_eq!(mpc_network, None),
            _ => panic!("expected bench command"),
        }
    }

    #[test]
    fn bench_parses_mpc_network_override() {
        for (arg, expected) in [
            ("bandwidth", NetworkSetting::Bandwidth),
            ("Bandwidth", NetworkSetting::Bandwidth),
            ("latency", NetworkSetting::Latency),
            ("Latency", NetworkSetting::Latency),
        ] {
            match parse_bench(&["--mpc-network", arg]) {
                Command::Bench { mpc_network, .. } => assert_eq!(mpc_network, Some(expected)),
                _ => panic!("expected bench command"),
            }
        }
    }

    #[test]
    fn bench_rejects_invalid_mpc_network() {
        assert!(
            Cli::try_parse_from(["tlsn-harness-runner", "bench", "--mpc-network", "low"]).is_err()
        );
    }

    #[test]
    fn bench_defer_decryption_defaults_to_none() {
        match parse_bench(&[]) {
            Command::Bench {
                defer_decryption, ..
            } => assert_eq!(defer_decryption, None),
            _ => panic!("expected bench command"),
        }
    }

    #[test]
    fn bench_parses_defer_decryption_override() {
        match parse_bench(&["--defer-decryption"]) {
            Command::Bench {
                defer_decryption, ..
            } => assert_eq!(defer_decryption, Some(true)),
            _ => panic!("expected bench command"),
        }
        match parse_bench(&["--defer-decryption", "false"]) {
            Command::Bench {
                defer_decryption, ..
            } => assert_eq!(defer_decryption, Some(false)),
            _ => panic!("expected bench command"),
        }
        match parse_bench(&["--defer-decryption=true"]) {
            Command::Bench {
                defer_decryption, ..
            } => assert_eq!(defer_decryption, Some(true)),
            _ => panic!("expected bench command"),
        }
    }

    #[test]
    fn bench_parses_tls_version_override() {
        for (arg, expected) in [
            ("1.2", TlsVersion::V1_2),
            ("v1_2", TlsVersion::V1_2),
            ("tls12", TlsVersion::V1_2),
            ("1.3", TlsVersion::V1_3),
            ("v1_3", TlsVersion::V1_3),
            ("tls13", TlsVersion::V1_3),
        ] {
            match parse_bench(&["--tls-version", arg]) {
                Command::Bench { tls_version, .. } => assert_eq!(tls_version, Some(expected)),
                _ => panic!("expected bench command"),
            }
        }
    }

    #[test]
    fn bench_rejects_invalid_tls_version() {
        assert!(
            Cli::try_parse_from(["tlsn-harness-runner", "bench", "--tls-version", "1.1"]).is_err()
        );
    }
}
