use std::{
    env,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::forwarder::{BoxFuture, Link, LinkConfig, LinkProxy};

const READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const READINESS_POLL: Duration = Duration::from_millis(50);
const ADMIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const TOXIC_NAMES: [&str; 4] = [
    "latency_upstream",
    "latency_downstream",
    "bandwidth_upstream",
    "bandwidth_downstream",
];

/// Manages a runner-owned `toxiproxy-server` process and its admin API.
pub(super) struct ToxiproxyServer {
    binary: PathBuf,
    admin_addr: SocketAddr,
    process: Mutex<Option<duct::Handle>>,
    start_lock: tokio::sync::Mutex<()>,
    ready: AtomicBool,
}

impl ToxiproxyServer {
    /// Creates a server handle with a freshly allocated localhost admin port.
    pub(super) fn new(binary: PathBuf) -> Result<Self> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("failed to allocate toxiproxy-server admin port")?;
        let port = listener
            .local_addr()
            .context("failed to read allocated toxiproxy-server admin port")?
            .port();
        drop(listener);

        Ok(Self {
            binary,
            admin_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            process: Mutex::new(None),
            start_lock: tokio::sync::Mutex::new(()),
            ready: AtomicBool::new(false),
        })
    }

    /// Checks that the configured server binary is available.
    pub(super) fn preflight(&self) -> Result<()> {
        resolve_binary(&self.binary).map(|_| ())
    }

    /// Starts the server and waits for its admin API to become ready.
    pub(super) async fn ensure_started(&self) -> Result<()> {
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }

        let _guard = self.start_lock.lock().await;
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }

        {
            let mut process = self.process.lock().unwrap();
            if process.is_none() {
                let binary = resolve_binary(&self.binary)?;
                let port = self.admin_addr.port().to_string();
                let handle = duct::cmd!(&binary, "-host", "127.0.0.1", "-port", port)
                    .stderr_capture()
                    .stdout_capture()
                    .start()
                    .with_context(|| {
                        format!("failed to start toxiproxy-server with {}", binary.display())
                    })?;
                *process = Some(handle);
            }
        }

        let deadline = tokio::time::Instant::now() + READINESS_TIMEOUT;
        loop {
            match self.admin_request("GET", "/proxies", None).await {
                Ok((status, _)) if (200..300).contains(&status) => {
                    self.ready.store(true, Ordering::Release);
                    return Ok(());
                }
                Ok((status, body)) => {
                    tracing::debug!(
                        "toxiproxy-server admin API returned {status} before ready: {body}"
                    );
                }
                Err(err) => {
                    tracing::debug!("waiting for toxiproxy-server admin API: {err:#}");
                }
            }

            let exited = {
                let mut process = self.process.lock().unwrap();
                let Some(handle) = process.as_mut() else {
                    bail!("toxiproxy-server is not running");
                };
                handle
                    .try_wait()
                    .context("failed to check toxiproxy-server status")?
                    .map(|output| (output.stdout.clone(), output.stderr.clone()))
            };
            if let Some((stdout, stderr)) = exited {
                self.process.lock().unwrap().take();
                bail!(
                    "toxiproxy-server exited before becoming ready\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
            }

            if tokio::time::Instant::now() >= deadline {
                self.shutdown();
                bail!(
                    "timed out waiting for toxiproxy-server admin API on {}",
                    self.admin_addr
                );
            }

            tokio::time::sleep(READINESS_POLL).await;
        }
    }

    /// Stops the server process. This is safe to call more than once.
    pub(super) fn shutdown(&self) {
        self.ready.store(false, Ordering::Release);
        let mut process = self.process.lock().unwrap();
        if let Some(handle) = process.take() {
            let _ = handle.kill();
        }
    }

    /// Creates a forwarder proxy in the running server.
    pub(super) async fn create_proxy(
        &self,
        name: &str,
        listen: (Ipv4Addr, u16),
        upstream: (Ipv4Addr, u16),
    ) -> Result<()> {
        let body = json!({
            "name": name,
            "listen": format!("{}:{}", listen.0, listen.1),
            "upstream": format!("{}:{}", upstream.0, upstream.1),
            "enabled": true,
        });
        self.admin_expect_success("POST", "/proxies", Some(&body))
            .await?;
        Ok(())
    }

    /// Replaces the toxics on a link proxy with the configured link behavior.
    pub(super) async fn set_link_config(&self, link: Link, config: LinkConfig) -> Result<()> {
        let proxy = link.name();
        for name in TOXIC_NAMES {
            self.delete_toxic(proxy, name).await?;
        }

        let toxics_path = format!("/proxies/{proxy}/toxics");
        for body in toxic_bodies(config) {
            self.admin_expect_success("POST", &toxics_path, Some(&body))
                .await?;
        }

        Ok(())
    }

    async fn delete_toxic(&self, proxy: &str, toxic: &str) -> Result<()> {
        let path = format!("/proxies/{proxy}/toxics/{toxic}");
        let (status, body) = self.admin_request("DELETE", &path, None).await?;
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        bail!("toxiproxy admin DELETE {path} failed with status {status}: {body}");
    }

    async fn admin_expect_success(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<String> {
        let (status, body) = self.admin_request(method, path, body).await?;
        if !(200..300).contains(&status) {
            bail!("toxiproxy admin {method} {path} failed with status {status}: {body}");
        }
        Ok(body)
    }

    async fn admin_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String)> {
        tokio::time::timeout(
            ADMIN_REQUEST_TIMEOUT,
            self.admin_request_inner(method, path, body),
        )
        .await
        .with_context(|| format!("toxiproxy admin {method} {path} timed out"))?
    }

    async fn admin_request_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, String)> {
        let mut stream = TcpStream::connect(self.admin_addr).await.with_context(|| {
            format!(
                "failed to connect to toxiproxy admin API at {}",
                self.admin_addr
            )
        })?;
        let _ = stream.set_nodelay(true);

        let body_bytes = match body {
            Some(value) => Some(serde_json::to_vec(value)?),
            None => None,
        };

        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
            self.admin_addr
        );
        if let Some(bytes) = &body_bytes {
            request.push_str("Content-Type: application/json\r\n");
            request.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        request.push_str("\r\n");

        stream.write_all(request.as_bytes()).await?;
        if let Some(bytes) = &body_bytes {
            stream.write_all(bytes).await?;
        }
        stream.flush().await?;

        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        parse_http_response(&response)
    }
}

impl Drop for ToxiproxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// A `LinkProxy` backed by a proxy managed inside the shared Toxiproxy server.
pub(super) struct ToxiproxyLinkProxy {
    link: Link,
    listen: (Ipv4Addr, u16),
    upstream: (Ipv4Addr, u16),
    server: Arc<ToxiproxyServer>,
    started: bool,
}

impl ToxiproxyLinkProxy {
    /// Creates a new link proxy backed by `server`.
    pub(super) fn new(
        link: Link,
        listen: (Ipv4Addr, u16),
        upstream: (Ipv4Addr, u16),
        server: Arc<ToxiproxyServer>,
    ) -> Self {
        Self {
            link,
            listen,
            upstream,
            server,
            started: false,
        }
    }
}

impl LinkProxy for ToxiproxyLinkProxy {
    fn start(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if self.started {
                return Ok(());
            }
            self.server.ensure_started().await?;
            self.server
                .create_proxy(self.link.name(), self.listen, self.upstream)
                .await?;
            self.started = true;
            Ok(())
        })
    }

    fn shutdown(&mut self) {
        if self.started {
            self.started = false;
            self.server.shutdown();
        }
    }

    fn set_config(&mut self, config: LinkConfig) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if !self.started {
                bail!(
                    "{} toxiproxy link proxy is not started; start the topology before configuring it",
                    self.link.name()
                );
            }
            self.server.set_link_config(self.link, config).await
        })
    }

    fn preflight(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.server.preflight() })
    }

    fn supports_traffic_shaping(&self) -> bool {
        true
    }
}

fn toxic_bodies(config: LinkConfig) -> Vec<Value> {
    let mut toxics = Vec::new();

    if config.delay > 0 {
        for stream in ["upstream", "downstream"] {
            toxics.push(json!({
                "name": format!("latency_{stream}"),
                "type": "latency",
                "stream": stream,
                "toxicity": 1.0,
                "attributes": { "latency": config.delay },
            }));
        }
    }

    if config.bandwidth > 0 {
        // LinkConfig bandwidth is in Mbps; Toxiproxy expects KB/s.
        let rate = config.bandwidth.saturating_mul(125);
        for stream in ["upstream", "downstream"] {
            toxics.push(json!({
                "name": format!("bandwidth_{stream}"),
                "type": "bandwidth",
                "stream": stream,
                "toxicity": 1.0,
                "attributes": { "rate": rate },
            }));
        }
    }

    toxics
}

fn resolve_binary(binary: &Path) -> Result<PathBuf> {
    if is_explicit_path(binary) {
        if is_executable(binary) {
            return Ok(binary.to_path_buf());
        }
        bail!(
            "toxiproxy-server binary not found or not executable: {}",
            binary.display()
        );
    }

    let path = env::var_os("PATH")
        .ok_or_else(|| anyhow!("PATH is not set; cannot locate '{}'", binary.display()))?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(binary);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }

    bail!(
        "toxiproxy-server binary '{}' not found in PATH",
        binary.display()
    )
}

fn is_explicit_path(path: &Path) -> bool {
    path.is_absolute()
        || path
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty())
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn parse_http_response(response: &[u8]) -> Result<(u16, String)> {
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from toxiproxy admin API"))?;
    let header = std::str::from_utf8(&response[..header_end])
        .context("invalid HTTP response headers from toxiproxy admin API")?;
    let mut lines = header.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status line from toxiproxy admin API"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing HTTP status code from toxiproxy admin API"))?
        .parse::<u16>()
        .context("invalid HTTP status code from toxiproxy admin API")?;

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = Some(
                value
                    .parse::<usize>()
                    .context("invalid Content-Length from toxiproxy admin API")?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }

    let raw_body = &response[header_end + 4..];
    let body = if chunked {
        decode_chunked(raw_body)?
    } else if let Some(length) = content_length {
        raw_body
            .get(..length)
            .ok_or_else(|| anyhow!("truncated HTTP response body from toxiproxy admin API"))?
            .to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| anyhow!("malformed chunked HTTP response from toxiproxy admin API"))?;
        let size_str = std::str::from_utf8(&data[..line_end])
            .context("invalid chunk size from toxiproxy admin API")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .context("invalid chunk size from toxiproxy admin API")?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(body);
        }
        if data.len() < size + 2 {
            bail!("truncated chunked HTTP response from toxiproxy admin API");
        }
        body.extend_from_slice(&data[..size]);
        if &data[size..size + 2] != b"\r\n" {
            bail!("malformed chunk terminator in HTTP response from toxiproxy admin API");
        }
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toxic_bodies_map_delay_and_bandwidth_to_both_streams() {
        let toxics = toxic_bodies(LinkConfig {
            bandwidth: 20,
            delay: 25,
        });
        assert_eq!(toxics.len(), 4);

        assert_eq!(toxics[0]["name"], "latency_upstream");
        assert_eq!(toxics[0]["type"], "latency");
        assert_eq!(toxics[0]["stream"], "upstream");
        assert_eq!(toxics[0]["attributes"]["latency"], 25);

        assert_eq!(toxics[1]["name"], "latency_downstream");
        assert_eq!(toxics[1]["stream"], "downstream");

        assert_eq!(toxics[2]["name"], "bandwidth_upstream");
        assert_eq!(toxics[2]["type"], "bandwidth");
        assert_eq!(toxics[2]["stream"], "upstream");
        assert_eq!(toxics[2]["attributes"]["rate"], 2500);

        assert_eq!(toxics[3]["name"], "bandwidth_downstream");
        assert_eq!(toxics[3]["stream"], "downstream");
    }

    #[test]
    fn toxic_bodies_skip_zero_values() {
        assert!(toxic_bodies(LinkConfig::default()).is_empty());
        let toxics = toxic_bodies(LinkConfig {
            bandwidth: 0,
            delay: 10,
        });
        assert_eq!(toxics.len(), 2);
        assert!(toxics.iter().all(|toxic| toxic["type"] == "latency"));
    }

    #[test]
    fn parse_http_response_reads_content_length_body() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "{\"a\":1}");
    }

    #[test]
    fn parse_http_response_decodes_chunked_body() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "hello world");
    }

    #[test]
    fn preflight_rejects_missing_binary_path() {
        let server = ToxiproxyServer::new(PathBuf::from("/nonexistent/toxiproxy-server")).unwrap();
        let err = server.preflight().unwrap_err();
        assert!(format!("{err:#}").contains("not found or not executable"));
    }
}
