pub mod cli;
mod executor;
mod log;
pub(crate) mod rpc;
mod server_fixture;
mod topology;
pub mod wasm_server;
mod ws_proxy;

use std::{collections::HashMap, time::Duration};

use anyhow::Result;
use clap::Parser;
use csv::WriterBuilder;
use harness_core::{
    ExecutorConfig, Id, IoMode, Role, TEST_APP_BANDWIDTH, TEST_APP_DELAY, TEST_PROTO_BANDWIDTH,
    TEST_PROTO_DELAY,
    bench::{
        BenchItems, BenchOutput, Measurement, NetworkSetting, TlsVersion, WARM_UP_BENCH,
        WARM_UP_BENCH_PROXY,
    },
    rpc::{BenchCmd, TestCmd},
    test::TestStatus,
};
use indicatif::{ProgressBar, ProgressStyle};
use tracing::debug;

use cli::{Cli, Command, MemoryProfileRole};
use executor::Executor;
use server_fixture::ServerFixture;
use topology::{Topology, TopologyNode};

use crate::{cli::Route, wasm_server::WasmServer, ws_proxy::WsProxy};

type MeasurementEntry = (Vec<u64>, Option<usize>, Option<usize>);

/// Statistics for a benchmark configuration
#[derive(Debug, Clone)]
struct BenchStats {
    group: Option<String>,
    bandwidth: usize,
    latency: usize,
    upload_size: usize,
    download_size: usize,
    proxy: bool,
    tls_version: TlsVersion,
    mpc_network: NetworkSetting,
    times: Vec<u64>,
    prover_heap_max_bytes: Option<usize>,
    verifier_heap_max_bytes: Option<usize>,
}

impl BenchStats {
    fn median(&self) -> f64 {
        let mut sorted = self.times.clone();
        sorted.sort();
        let len = sorted.len();
        if len == 0 {
            return 0.0;
        }
        if len.is_multiple_of(2) {
            (sorted[len / 2 - 1] + sorted[len / 2]) as f64 / 2.0
        } else {
            sorted[len / 2] as f64
        }
    }
}

/// Print summary table of benchmark results
fn print_bench_summary(stats: &[BenchStats]) {
    if stats.is_empty() {
        println!("\nNo benchmark results to display (only warmup was run).");
        return;
    }

    println!("\n{}", "=".repeat(80));
    println!("TLSNotary Benchmark Results");
    println!("{}", "=".repeat(80));
    println!();

    for stat in stats {
        let group_name = stat.group.as_deref().unwrap_or("unnamed");
        let mode = if stat.proxy { "proxy" } else { "mpc" };
        let network = if stat.proxy {
            String::new()
        } else {
            format!(", network {}", stat.mpc_network)
        };
        println!(
            "{} [{}, TLS {}{}] ({} Mbps, {}ms latency, {}KB↑ {}KB↓):",
            group_name,
            mode,
            stat.tls_version,
            network,
            stat.bandwidth,
            stat.latency,
            stat.upload_size / 1024,
            stat.download_size / 1024
        );
        println!("  Median:  {:.2}s", stat.median() / 1000.0);
        let mut heaps = Vec::new();
        if let Some(heap) = stat.prover_heap_max_bytes {
            heaps.push(format!("prover {:.2} MiB", heap as f64 / 1024.0 / 1024.0));
        }
        if let Some(heap) = stat.verifier_heap_max_bytes {
            heaps.push(format!("verifier {:.2} MiB", heap as f64 / 1024.0 / 1024.0));
        }
        if !heaps.is_empty() {
            println!("  Peak heap: {}", heaps.join(", "));
        }
        println!();
    }
}

fn bench_config_key(config: &harness_core::bench::Bench) -> String {
    format!(
        "{:?}|{}|{}|{}|{}|{}|{}|{}",
        config.group,
        config.bandwidth,
        config.protocol_latency,
        config.upload_size,
        config.download_size,
        config.is_proxy(),
        config.tls_version,
        config.mpc_network
    )
}

fn parse_bench_stats(
    key: &str,
    times: Vec<u64>,
    prover_heap_max_bytes: Option<usize>,
    verifier_heap_max_bytes: Option<usize>,
) -> Option<BenchStats> {
    let parts: Vec<&str> = key.split('|').collect();
    if parts.len() < 8 {
        return None;
    }

    let group = if parts[0] == "None" {
        None
    } else {
        Some(
            parts[0]
                .trim_start_matches("Some(\"")
                .trim_end_matches("\")")
                .to_string(),
        )
    };
    let bandwidth: usize = parts[1].parse().unwrap_or(0);
    let latency: usize = parts[2].parse().unwrap_or(0);
    let upload_size: usize = parts[3].parse().unwrap_or(0);
    let download_size: usize = parts[4].parse().unwrap_or(0);
    let proxy: bool = parts[5].parse().unwrap_or(false);
    let tls_version: TlsVersion = parts[6].parse().unwrap_or_default();
    let mpc_network: NetworkSetting = parts[7].parse().unwrap_or_default();

    Some(BenchStats {
        group,
        bandwidth,
        latency,
        upload_size,
        download_size,
        proxy,
        tls_version,
        mpc_network,
        times,
        prover_heap_max_bytes,
        verifier_heap_max_bytes,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Default)]
pub enum Target {
    #[default]
    Native,
    Browser,
}

struct Runner {
    topology: Topology,
    server_fixture: ServerFixture,
    wasm_server: WasmServer,
    proto_proxy: WsProxy,
    app_proxy: WsProxy,
    exec_p: Executor,
    exec_v: Executor,
    started: bool,
}

/// Collects display-related environment variables for headed browser mode.
/// Works with both X11 and Wayland by collecting whichever vars are present.
fn collect_display_env_vars() -> Vec<String> {
    const DISPLAY_VARS: &[&str] = &[
        "DISPLAY",         // X11
        "XAUTHORITY",      // X11 auth
        "WAYLAND_DISPLAY", // Wayland
        "XDG_RUNTIME_DIR", // Wayland runtime dir
    ];

    DISPLAY_VARS
        .iter()
        .filter_map(|&var| {
            std::env::var(var)
                .ok()
                .map(|val| format!("{}={}", var, val))
        })
        .collect()
}

impl Runner {
    fn new(cli: &Cli, memory_profile: Option<MemoryProfileRole>) -> Result<Self> {
        let Cli {
            target,
            subnet,
            topology: topology_kind,
            proxy_backend,
            toxiproxy_server,
            headed,
            ..
        } = cli;
        let current_path = std::env::current_exe().unwrap();
        let fixture_path = current_path.parent().unwrap().join("server-fixture");
        let topology = Topology::new(
            *topology_kind,
            *subnet,
            *proxy_backend,
            toxiproxy_server.as_path(),
        )?;
        let network_config = topology.config().clone();

        // Collect display env vars once if headed mode is enabled
        let display_env = if *headed {
            collect_display_env_vars()
        } else {
            Vec::new()
        };

        let server_fixture = ServerFixture::new(
            fixture_path,
            topology.launch_context(TopologyNode::App),
            network_config.app.bind,
        );
        let wasm_server = WasmServer::new(
            topology.launch_context(TopologyNode::Prover),
            current_path.parent().unwrap().join("wasm-server"),
            network_config.wasm.bind,
        );
        let proto_proxy = WsProxy::new(network_config.proto_proxy.bind)
            .local_address(network_config.proto_proxy.connect.0.into());
        let app_proxy = WsProxy::new(network_config.app_proxy.bind);
        let exec_p = Executor::new(
            topology.launch_context(TopologyNode::Prover),
            ExecutorConfig::builder()
                .id(Id::Zero)
                .io_mode(IoMode::Client)
                .network_config(network_config.clone())
                .build(),
            *target,
            display_env.clone(),
            memory_profile.is_some_and(|role| role.profiles_prover()),
        );
        let exec_v = Executor::new(
            topology.launch_context(TopologyNode::Verifier),
            ExecutorConfig::builder()
                .id(Id::One)
                .io_mode(IoMode::Server)
                .network_config(network_config.clone())
                .build(),
            Target::Native,
            Vec::new(), // Verifier doesn't need display env
            memory_profile.is_some_and(|role| role.profiles_verifier()),
        );

        Ok(Self {
            topology,
            server_fixture,
            wasm_server,
            proto_proxy,
            app_proxy,
            exec_p,
            exec_v,
            started: false,
        })
    }

    async fn start_services(&mut self) -> Result<()> {
        if self.started {
            return Ok(());
        }

        self.topology.preflight().await?;
        self.topology.start().await?;
        self.server_fixture.start()?;
        self.wasm_server.start()?;
        self.proto_proxy.start().await?;
        self.app_proxy.start().await?;
        self.started = true;

        Ok(())
    }
}

pub async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    // Validate --headed requires --target browser
    if cli.headed && cli.target != Target::Browser {
        anyhow::bail!("--headed can only be used with --target browser");
    }

    let memory_profile = match &cli.command {
        Command::Bench { memory_profile, .. } => *memory_profile,
        _ => None,
    };

    let mut runner = Runner::new(&cli, memory_profile)?;

    let mut exit_code = 0;
    match cli.command {
        Command::Test { list, .. } if list => {
            runner.start_services().await?;
            runner.exec_p.start().await?;
            let tests = runner.exec_p.get_tests().await?;
            for test in tests {
                println!("{test}");
            }
        }
        Command::Test { name, .. } => {
            runner.start_services().await?;
            runner.exec_p.start().await?;
            runner.exec_v.start().await?;

            let tests = runner.exec_p.get_tests().await?;
            // Filter tests by name if provided
            let tests = if let Some(name) = name {
                tests
                    .into_iter()
                    .filter(|t| t == &name || t.starts_with(&name))
                    .collect()
            } else {
                tests
            };
            // Workaround for a wedge observed in CI: run `mpc` first, if
            // present.
            let tests: Vec<String> = {
                let mut tests = tests;
                if let Some(pos) = tests.iter().position(|t| t == "mpc") {
                    let mpc = tests.remove(pos);
                    tests.insert(0, mpc);
                }
                tests
            };

            runner
                .topology
                .set_proto_config(TEST_PROTO_BANDWIDTH, TEST_PROTO_DELAY)
                .await?;
            runner
                .topology
                .set_app_config(TEST_APP_BANDWIDTH, TEST_APP_DELAY)
                .await?;

            let mut success = 0;
            let mut failed = 0;
            let mut failed_tests = Vec::new();
            for name in tests {
                let (output_p, output_v) = tokio::try_join!(
                    runner.exec_p.test(TestCmd {
                        name: name.clone(),
                        role: Role::Prover,
                    }),
                    runner.exec_v.test(TestCmd {
                        name: name.clone(),
                        role: Role::Verifier,
                    })
                )?;

                if output_p.status.is_passed() && output_v.status.is_passed() {
                    success += 1;
                    println!("{name}: passed");
                } else {
                    failed += 1;
                    failed_tests.push(name.clone());
                    eprintln!("{name}: failed");

                    if let TestStatus::Failed { reason } = output_p.status {
                        eprintln!("{name} prover failed.");
                        if let Some(reason) = reason {
                            eprintln!("reason: {reason}");
                        }
                    }

                    if let TestStatus::Failed { reason } = output_v.status {
                        eprintln!("{name} verifier failed.");
                        if let Some(reason) = reason {
                            eprintln!("reason: {reason}");
                        }
                    }
                }
            }

            println!("summary: {success} passed, {failed} failed");

            if failed > 0 {
                exit_code = 1;
                println!("failed: {}", failed_tests.join(", "));
            }
        }
        Command::Bench {
            config,
            output,
            samples,
            samples_override,
            skip_warmup,
            tls_version,
            mode,
            mpc_network,
            defer_decryption,
            memory_profile,
        } => {
            // Print configuration info
            println!("TLSNotary Benchmark Harness");
            println!("Running benchmarks from: {}", config.display());
            println!("Output will be written to: {}", output.display());
            if let Some(role) = memory_profile {
                println!("Memory profiling: {role}");
            }
            let using_toxiproxy = runner.topology.uses_toxiproxy();
            if using_toxiproxy {
                println!();
                println!(
                    "Notice: The `toxiproxy` backend approximates network shaping in userspace. \
                     It limits proxied TCP payload rather than full wire bytes, so it does not \
                     reproduce `tc`/`netem` behavior exactly. On representative harness \
                     benchmarks, Toxiproxy results averaged within about 5% of the `netns`/`tc` \
                     backend, but the difference depends on workload and is not a guarantee. \
                     Treat these results as approximate and comparable between runs, not as \
                     absolute network-accurate measurements. Use `--topology netns` when exact \
                     `tc` behavior is required."
                );
            }
            println!();

            let items: BenchItems = toml::from_str(&std::fs::read_to_string(config)?)?;
            let output_file = std::fs::File::create(output)?;
            let mut writer = WriterBuilder::new().from_writer(output_file);

            let mut actual_benches = if memory_profile.is_some() {
                items.to_benches(1, true)
            } else {
                items.to_benches(samples, samples_override)
            };
            if let Some(mode) = mode {
                for bench in &mut actual_benches {
                    bench.mode = mode;
                }
            }

            let has_proxy = actual_benches.iter().any(|b| b.is_proxy());
            let has_mpc = actual_benches.iter().any(|b| !b.is_proxy());

            let include_warmup = !skip_warmup && memory_profile.is_none();
            let mut benches = Vec::new();
            if include_warmup {
                if has_mpc {
                    benches.extend(vec![WARM_UP_BENCH; 3]);
                }
                if has_proxy {
                    benches.extend(vec![WARM_UP_BENCH_PROXY; 3]);
                }
            }
            benches.extend(actual_benches);

            if let Some(tls_version) = tls_version {
                for bench in &mut benches {
                    bench.tls_version = tls_version;
                }
            }
            if let Some(mpc_network) = mpc_network {
                for bench in &mut benches {
                    bench.mpc_network = mpc_network;
                }
            }
            if let Some(defer_decryption) = defer_decryption {
                for bench in &mut benches {
                    bench.defer_decryption = defer_decryption;
                }
            }

            if !runner.topology.supports_traffic_shaping()
                && benches.iter().any(|bench| {
                    bench.bandwidth > 0 || bench.protocol_latency > 0 || bench.app_latency > 0
                })
            {
                anyhow::bail!(
                    "traffic shaping is not supported by the {} topology; run benchmarks with \
                     --topology netns on Linux",
                    runner.topology.name()
                );
            }

            runner.start_services().await?;
            runner.exec_p.start().await?;
            runner.exec_v.start().await?;

            // Create progress bar
            let pb = ProgressBar::new(benches.len() as u64);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("[{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} {msg}")
                    .expect("valid template")
                    .progress_chars("█▓▒░ "),
            );
            pb.enable_steady_tick(Duration::from_millis(250));

            // Collect measurements for stats
            let mut measurements_by_config: HashMap<String, MeasurementEntry> = HashMap::new();

            let warmup_count = if include_warmup {
                (if has_mpc { 3 } else { 0 }) + (if has_proxy { 3 } else { 0 })
            } else {
                0
            };

            for (idx, config) in benches.iter().enumerate() {
                let is_warmup = idx < warmup_count;

                let group_name = if is_warmup {
                    format!("Warmup {}/{}", idx + 1, warmup_count)
                } else {
                    config.group.as_deref().unwrap_or("unnamed").to_string()
                };

                pb.set_message(format!(
                    "{} ({} Mbps, {}ms)",
                    group_name, config.bandwidth, config.protocol_latency
                ));

                runner
                    .topology
                    .set_proto_config(config.bandwidth, config.protocol_latency.div_ceil(2))
                    .await?;
                runner
                    .topology
                    .set_app_config(config.bandwidth, config.app_latency.div_ceil(2))
                    .await?;

                // Wait for the network to stabilize
                tokio::time::sleep(Duration::from_millis(100)).await;

                debug!("Starting bench in group {:?}", config.group);

                let (prover_output, verifier_output) = tokio::try_join!(
                    runner.exec_p.bench(BenchCmd {
                        config: config.clone(),
                        role: Role::Prover,
                    }),
                    runner.exec_v.bench(BenchCmd {
                        config: config.clone(),
                        role: Role::Verifier,
                    })
                )?;

                let BenchOutput::Prover {
                    metrics: prover_metrics,
                } = prover_output
                else {
                    panic!("expected prover output");
                };
                let BenchOutput::Verifier {
                    metrics: verifier_metrics,
                } = verifier_output
                else {
                    panic!("expected verifier output");
                };

                // Collect metrics for stats (skip warmup benches)
                if !is_warmup {
                    let config_key = bench_config_key(config);
                    let entry = measurements_by_config.entry(config_key).or_default();
                    entry.0.push(prover_metrics.time_total);
                    if let Some(heap) = prover_metrics.heap_max_bytes {
                        entry.1 = Some(entry.1.map_or(heap, |prev| prev.max(heap)));
                    }
                    if let Some(heap) = verifier_metrics.heap_max_bytes {
                        entry.2 = Some(entry.2.map_or(heap, |prev| prev.max(heap)));
                    }
                }

                let measurement =
                    Measurement::new(config.clone(), prover_metrics, verifier_metrics);

                writer.serialize(measurement)?;
                writer.flush()?;

                pb.inc(1);
            }

            pb.finish_with_message("Benchmarks complete");

            // Compute and print statistics
            let mut all_stats: Vec<BenchStats> = Vec::new();
            for (key, (times, prover_heap, verifier_heap)) in measurements_by_config {
                // Parse back the config from the key
                if let Some(stats) = parse_bench_stats(&key, times, prover_heap, verifier_heap) {
                    all_stats.push(stats);
                }
            }

            // Sort stats by group name for consistent output
            all_stats.sort_by(|a, b| {
                a.group
                    .cmp(&b.group)
                    .then(a.tls_version.to_string().cmp(&b.tls_version.to_string()))
                    .then(a.mpc_network.to_string().cmp(&b.mpc_network.to_string()))
                    .then(a.latency.cmp(&b.latency))
                    .then(a.bandwidth.cmp(&b.bandwidth))
            });

            print_bench_summary(&all_stats);
            if using_toxiproxy {
                println!(
                    "Source: toxiproxy backend (approximate; typically within ~5% of tc, not \
                     absolute)"
                );
            }
        }
        Command::Serve {} => {
            runner.start_services().await?;
            tokio::signal::ctrl_c().await?;
        }
        Command::Setup {} => {
            runner.topology.create()?;

            println!("network created");
            runner.topology.print_network();
        }
        Command::Clean {} => {
            runner.topology.delete()?;

            println!("network deleted");
        }
        Command::Info {} => {
            runner.topology.print_network();
        }
        Command::SetNetwork {
            route,
            bandwidth,
            latency: delay,
        } => {
            if !runner.topology.supports_persistent_shaping() {
                anyhow::bail!(
                    "set-network is only supported by persistent topologies; the {} topology \
                     configures traffic shaping per run",
                    runner.topology.name()
                );
            }

            match route {
                Route::Protocol => {
                    runner
                        .topology
                        .set_proto_config(bandwidth, delay.div_ceil(2))
                        .await?
                }
                Route::App => {
                    runner
                        .topology
                        .set_app_config(bandwidth, delay.div_ceil(2))
                        .await?
                }
            }
        }
    }

    // Shut down the executors before exiting.
    if tokio::time::timeout(Duration::from_secs(5), async move {
        _ = tokio::join!(runner.exec_p.shutdown(), runner.exec_v.shutdown());
    })
    .await
    .is_err()
    {
        eprintln!("executor shutdown timed out");
    }
    runner.topology.shutdown();

    if exit_code != 0 {
        std::process::exit(exit_code);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core::bench::BenchMode;

    #[test]
    fn bench_stats_median_handles_empty_odd_and_even_samples() {
        let mut stats = BenchStats {
            group: None,
            bandwidth: 0,
            latency: 0,
            upload_size: 0,
            download_size: 0,
            proxy: false,
            tls_version: TlsVersion::V1_2,
            mpc_network: NetworkSetting::Latency,
            times: vec![],
            prover_heap_max_bytes: None,
            verifier_heap_max_bytes: None,
        };
        assert_eq!(stats.median(), 0.0);

        stats.times = vec![300, 100, 200];
        assert_eq!(stats.median(), 200.0);

        stats.times = vec![400, 100, 300, 200];
        assert_eq!(stats.median(), 250.0);
    }

    #[test]
    fn bench_config_key_roundtrips_tls_version_and_fields() {
        let mut config = WARM_UP_BENCH.clone();
        config.group = Some("g".to_string());
        config.bandwidth = 123;
        config.protocol_latency = 45;
        config.upload_size = 678;
        config.download_size = 910;
        config.mode = BenchMode::Proxy;
        config.tls_version = TlsVersion::V1_3;
        config.mpc_network = NetworkSetting::Bandwidth;

        let key = bench_config_key(&config);
        let stats = parse_bench_stats(&key, vec![10, 20], Some(100), Some(200)).unwrap();
        assert_eq!(stats.group.as_deref(), Some("g"));
        assert_eq!(stats.bandwidth, 123);
        assert_eq!(stats.latency, 45);
        assert_eq!(stats.upload_size, 678);
        assert_eq!(stats.download_size, 910);
        assert!(stats.proxy);
        assert_eq!(stats.tls_version, TlsVersion::V1_3);
        assert_eq!(stats.mpc_network, NetworkSetting::Bandwidth);
        assert_eq!(stats.times, vec![10, 20]);
        assert_eq!(stats.prover_heap_max_bytes, Some(100));
        assert_eq!(stats.verifier_heap_max_bytes, Some(200));
    }

    #[test]
    fn parse_bench_stats_handles_unnamed_group_and_rejects_malformed_key() {
        let config = WARM_UP_BENCH.clone();
        let key = bench_config_key(&config);
        let stats = parse_bench_stats(&key, vec![1], None, None).unwrap();
        assert_eq!(stats.group, None);
        assert_eq!(stats.tls_version, TlsVersion::V1_2);
        assert_eq!(stats.mpc_network, NetworkSetting::Latency);

        assert!(parse_bench_stats("too|short", vec![], None, None).is_none());
    }
}
