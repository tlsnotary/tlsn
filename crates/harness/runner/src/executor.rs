use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use chromiumoxide::{
    Browser, Page,
    cdp::{
        browser_protocol::{
            log::{EventEntryAdded, LogEntryLevel},
            network::{EnableParams, SetCacheDisabledParams},
            page::ReloadParams,
        },
        js_protocol::runtime::EventExceptionThrown,
    },
    handler::HandlerConfig,
};
use futures::{FutureExt, StreamExt};
use harness_core::{
    ExecutorConfig, Id,
    bench::BenchOutput,
    network::PORT_BROWSER,
    rpc::{BenchCmd, TestCmd},
    test::{TestOutput, TestStatus},
};
use tracing::{debug, error};

use crate::{Target, log::parse_rust_log, rpc::Rpc, topology::LaunchContext};

pub struct Executor {
    launch: LaunchContext,
    config: ExecutorConfig,
    target: Target,
    /// Display environment variables for headed mode (X11/Wayland).
    /// Empty means headless mode.
    display_env: Vec<String>,
    memory_profile: bool,
    state: State,
}

#[allow(clippy::large_enum_variant)]
enum State {
    Init,
    Started {
        process: duct::Handle,
        rpc: Rpc,
        browser: Option<Browser>,
    },
    Stopped,
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Stopped)
    }
}

impl Executor {
    pub fn new(
        launch: LaunchContext,
        config: ExecutorConfig,
        target: Target,
        display_env: Vec<String>,
        memory_profile: bool,
    ) -> Self {
        Self {
            launch,
            config,
            target,
            display_env,
            memory_profile,
            state: State::Init,
        }
    }

    pub async fn start(&mut self) -> Result<()> {
        match self.target {
            Target::Native => {
                let current_path = std::env::current_exe().unwrap();
                let executor_bin = if self.memory_profile {
                    "executor-native-memory"
                } else {
                    "executor-native"
                };
                let executor_path = current_path.parent().unwrap().join(executor_bin);
                if !executor_path.exists() {
                    return Err(anyhow!(
                        "executor binary not found at {}; run crates/harness/build.sh or build \
                         the harness executables",
                        executor_path.display()
                    ));
                }

                let rpc_addr = match self.config.id() {
                    Id::Zero => self.config.network().rpc_0.connect,
                    Id::One => self.config.network().rpc_1.connect,
                };

                let envs = [
                    ("CONFIG".into(), serde_json::to_string(&self.config)?.into()),
                    (
                        "RUST_LOG".into(),
                        std::env::var("RUST_LOG")
                            .unwrap_or_else(|_| "info".to_string())
                            .into(),
                    ),
                ];

                let process = self
                    .launch
                    .command(&executor_path, &[], &envs, None)
                    .unchecked()
                    .start()?;

                let rpc = Rpc::new_native(rpc_addr).await?;

                self.state = State::Started {
                    process,
                    rpc,
                    browser: None,
                };
            }
            Target::Browser => {
                let chrome_path = chromiumoxide::detection::default_executable(Default::default())
                    .map_err(|_| anyhow!("failed to detect chrome path"))?;

                let rpc_addr = match self.config.id() {
                    Id::Zero => self.config.network().rpc_0.connect,
                    Id::One => self.config.network().rpc_1.connect,
                };
                let (wasm_addr, wasm_port) = self.config.network().wasm.connect;

                // Create a temporary directory for the browser profile.
                let tmp = duct::cmd!("mktemp", "-d").read()?;
                let tmp = tmp.trim();

                let headed = !self.display_env.is_empty();

                // Build command args based on headed/headless mode
                let mut args: Vec<std::ffi::OsString> = Vec::new();

                args.push(format!("--remote-debugging-port={PORT_BROWSER}").into());

                if headed {
                    // Headed mode: no headless, add flags to suppress first-run
                    // dialogs
                    args.extend(["--no-first-run".into(), "--no-default-browser-check".into()]);
                } else {
                    // Headless mode: original flags
                    args.extend([
                        "--headless".into(),
                        "--disable-dev-shm-usage".into(),
                        "--disable-gpu".into(),
                        "--disable-cache".into(),
                        "--disable-application-cache".into(),
                    ]);
                }

                let allowed_ip = self.config.network().host;
                args.extend([
                    "--no-sandbox".into(),
                    format!("--user-data-dir={tmp}").into(),
                    format!("--allowed-ips={allowed_ip}").into(),
                ]);

                let envs: Vec<_> = if headed {
                    self.display_env
                        .iter()
                        .filter_map(|var| var.split_once('='))
                        .map(|(key, value)| (key.to_string().into(), value.to_string().into()))
                        .collect()
                } else {
                    Vec::new()
                };

                // Inside a netns, headed mode must drop back to the current
                // user and pass display env vars so the browser can connect to
                // X11/Wayland. Local mode already runs as the current user.
                let run_as_user = if headed && !self.launch.is_local() {
                    Some(std::env::var("USER").context("USER environment variable not set")?)
                } else {
                    None
                };

                let process =
                    self.launch
                        .command(&chrome_path, &args, &envs, run_as_user.as_deref());

                let process = process.start()?;

                const TIMEOUT: usize = 10000;
                const DELAY: usize = 100;
                let mut retries = 0;
                let config = HandlerConfig {
                    // Bump the timeout for long-running benches.
                    request_timeout: Duration::from_secs(120),
                    ..Default::default()
                };

                let (browser, mut handler) = loop {
                    match Browser::connect_with_config(
                        format!("http://{}:{}", rpc_addr.0, PORT_BROWSER),
                        config.clone(),
                    )
                    .await
                    {
                        Ok(browser) => break browser,
                        Err(e) => {
                            retries += 1;
                            if retries * DELAY > TIMEOUT {
                                return Err(e.into());
                            }
                            tokio::time::sleep(Duration::from_millis(DELAY as u64)).await;
                        }
                    }
                };

                tokio::spawn(async move {
                    while let Some(res) = handler.next().await {
                        if let Err(e) = res {
                            if e.to_string()
                                == "data did not match any variant of untagged enum Message"
                            {
                                // Do not log this error. It appears to be
                                // caused by a bug upstream.
                                // https://github.com/mattsse/chromiumoxide/issues/167
                                continue;
                            }
                            eprintln!("chromium error: {e:?}");
                        }
                    }
                });

                let page = browser
                    .new_page(&format!("http://{wasm_addr}:{wasm_port}/index.html"))
                    .await?;

                tokio::spawn(register_listeners(page.clone()).await?);

                async fn register_listeners(page: Page) -> Result<impl Future<Output = ()>> {
                    let mut logs = page.event_listener::<EventEntryAdded>().await?.fuse();
                    let mut exceptions =
                        page.event_listener::<EventExceptionThrown>().await?.fuse();

                    Ok(futures::future::join(
                        async move {
                            while let Some(event) = logs.next().await {
                                let entry = &event.entry;
                                match entry.level {
                                    LogEntryLevel::Error => {
                                        error!("{:?}", entry);
                                    }
                                    _ => {
                                        debug!("{:?}: {}", entry.timestamp, entry.text);
                                    }
                                }
                            }
                        },
                        async move {
                            while let Some(event) = exceptions.next().await {
                                error!("{:?}", event);
                            }
                        },
                    )
                    .map(|_| ()))
                }

                page.execute(EnableParams::builder().build()).await?;
                page.execute(SetCacheDisabledParams {
                    cache_disabled: true,
                })
                .await?;
                page.execute(ReloadParams::builder().ignore_cache(true).build())
                    .await?;
                page.wait_for_navigation().await?;
                page.bring_to_front().await?;

                // Build logging config from RUST_LOG environment variable
                let rust_log = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
                let logging_config = parse_rust_log(&rust_log);
                let logging_config_js = serde_json::to_string(&logging_config)?;

                page.evaluate(format!(
                    r#"
                        (async () => {{
                            const config = JSON.parse('{config}');
                            const loggingConfig = JSON.parse('{logging_config}');
                            const memoryProfiling = {memory_profiling};
                            console.log("initializing executor", config, "logging:", loggingConfig);
                            await window.executor.init(config, loggingConfig, memoryProfiling);
                            console.log("executor initialized");
                            return;
                        }})();
                    "#,
                    config = serde_json::to_string(&self.config)?,
                    logging_config = logging_config_js,
                    memory_profiling = self.memory_profile
                ))
                .await?;

                let rpc = Rpc::new_browser(page);

                self.state = State::Started {
                    process,
                    rpc,
                    browser: Some(browser),
                };
            }
        }

        Ok(())
    }

    pub async fn get_tests(&mut self) -> Result<Vec<String>> {
        let State::Started { rpc, .. } = &mut self.state else {
            return Err(anyhow!("executor not started"));
        };

        rpc.get_tests().await?.map_err(From::from)
    }

    pub async fn test(&mut self, test: TestCmd) -> Result<TestOutput> {
        let State::Started { process, rpc, .. } = &mut self.state else {
            return Err(anyhow!("executor not started"));
        };

        let output: Result<TestOutput> = match rpc.test(test).await {
            Ok(res) => res.map_err(From::from),
            // Test could cause the native executor process to panic.
            Err(e) if self.target == Target::Native => {
                // Wait a moment to give the process time to exit.
                tokio::time::sleep(Duration::from_millis(100)).await;

                if let Some(output) = process.try_wait()? {
                    let res = if output.status.success() {
                        Err(e).context("executor process closed with success exit code even though RPC call returned an error")
                    } else {
                        Ok(TestOutput {
                            status: TestStatus::Failed {
                                reason: Some(String::from_utf8_lossy(&output.stderr).to_string()),
                            },
                        })
                    };

                    // Restart the executor.
                    self.start().await?;

                    return res;
                }

                return Err(e.into());
            }
            Err(e) => {
                return Err(e.into());
            }
        };

        output
    }

    pub async fn bench(&mut self, bench: BenchCmd) -> Result<BenchOutput> {
        let State::Started { rpc, .. } = &mut self.state else {
            return Err(anyhow!("executor not started"));
        };

        rpc.bench(bench).await?.map_err(From::from)
    }

    pub fn shutdown(&mut self) -> impl Future<Output = Result<()>> {
        let state = self.state.take();

        async move {
            let State::Started {
                process, browser, ..
            } = state
            else {
                return Ok(());
            };

            if let Some(mut browser) = browser {
                browser.close().await?;
            };

            tokio::task::spawn_blocking(move || {
                _ = process.kill();
                _ = process.wait();
            })
            .await?;

            Ok(())
        }
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        let State::Started { process, .. } = &mut self.state else {
            return;
        };

        _ = process.kill();
    }
}
