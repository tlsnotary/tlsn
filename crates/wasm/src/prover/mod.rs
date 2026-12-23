//! WASM Prover bindings.

mod config;

pub use config::ProverConfig;

use tlsn_sdk_core::{
    NetworkSetting as CoreNetworkSetting, ProverConfig as CoreProverConfig, ProverMode, SdkProver,
    SessionOptions as CoreSessionOptions,
};
use tsify::{Ts, Tsify};
use wasm_bindgen::{JsCast, JsError, prelude::*};

use crate::{
    io::{AdapterStateHandle, JsIo, JsIoAdapter},
    types::*,
};

type Result<T> = std::result::Result<T, JsError>;

/// Prover for the TLSNotary protocol.
///
/// The prover connects to both a verifier and a target server, executing the
/// MPC-TLS protocol to generate verifiable proofs of the TLS session.
#[wasm_bindgen(js_name = Prover)]
pub struct JsProver {
    inner: SdkProver,
    progress_callback: Option<js_sys::Function>,
    /// The injected verifier channel, retained to return over-read bytes.
    channel: Option<JsValue>,
    /// Handle to the adapter's buffered (over-read) bytes.
    remainder: Option<AdapterStateHandle>,
}

#[wasm_bindgen(js_class = Prover)]
impl JsProver {
    /// Creates a new Prover with the given configuration.
    #[wasm_bindgen(constructor)]
    pub fn new(config: Ts<ProverConfig>) -> Result<JsProver> {
        let config = crate::strict::from_wasm_strict(config.js_value())
            .map_err(|e| JsError::new(&e.to_string()))?;
        let core_config = convert_prover_config(config)?;
        let inner = SdkProver::new(core_config).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(JsProver {
            inner,
            progress_callback: None,
            channel: None,
            remainder: None,
        })
    }

    /// Sets a progress callback that receives structured progress updates.
    ///
    /// The callback receives a single argument: `{ step: string, progress:
    /// number, message: string }`.
    ///
    /// Steps emitted: `MPC_SETUP`, `CONNECTING_TO_SERVER`, `SENDING_REQUEST`,
    /// `REQUEST_COMPLETE`, `REVEAL`, `FINALIZED`.
    pub fn set_progress_callback(&mut self, callback: js_sys::Function) {
        self.progress_callback = Some(callback);
    }

    /// Sets up the prover with the verifier.
    ///
    /// This performs all MPC setup prior to establishing the connection to the
    /// application server.
    ///
    /// # Arguments
    ///
    /// * `verifier_io` - A JavaScript object implementing the IoChannel
    ///   interface, connected to the verifier.
    pub async fn setup(&mut self, verifier_io: JsIo) -> Result<()> {
        self.emit_progress("MPC_SETUP", 0.1, "Connecting to verifier...");

        let channel = JsValue::from(verifier_io);
        let adapter = JsIoAdapter::new(channel.clone().unchecked_into());
        self.remainder = Some(adapter.state_handle());
        self.channel = Some(channel);
        self.inner
            .setup(adapter)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;

        self.emit_progress("MPC_SETUP", 0.2, "MPC setup complete");

        Ok(())
    }

    /// Sends an HTTP request to the server.
    ///
    /// # Arguments
    ///
    /// * `server_io` - An IoChannel connected to the server. Must be provided
    ///   in MPC mode. Must be `None` in proxy mode, where the connection is
    ///   routed through the verifier.
    /// * `request` - The HTTP request to send.
    pub async fn send_request(
        &mut self,
        server_io: Option<JsIo>,
        request: Ts<HttpRequest>,
    ) -> Result<Ts<HttpResponse>> {
        self.emit_progress(
            "CONNECTING_TO_SERVER",
            0.3,
            "Connecting to application server...",
        );

        let request = request
            .to_rust()
            .map_err(|e| JsError::new(&e.to_string()))?;
        let core_request = convert_http_request(request);

        self.emit_progress("SENDING_REQUEST", 0.4, "Sending request...");

        let core_response = match (self.inner.mode(), server_io) {
            (ProverMode::Mpc, Some(server_io)) => {
                self.inner
                    .send_request_mpc(JsIoAdapter::new(server_io), core_request)
                    .await
            }
            (ProverMode::Mpc, None) => {
                return Err(JsError::new("server_io is required in MPC mode"));
            }
            (ProverMode::Proxy, None) => self.inner.send_request_proxy(core_request).await,
            (ProverMode::Proxy, Some(_)) => {
                return Err(JsError::new("server_io must not be provided in proxy mode"));
            }
        }
        .map_err(|e| JsError::new(&e.to_string()))?;

        self.emit_progress("REQUEST_COMPLETE", 0.5, "Response received");

        convert_http_response(core_response)
            .into_ts()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Returns the transcript of the TLS session.
    pub fn transcript(&self) -> Result<Ts<Transcript>> {
        let core_transcript = self
            .inner
            .transcript()
            .map_err(|e| JsError::new(&e.to_string()))?;
        convert_transcript(core_transcript)
            .into_ts()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Prepares the hash commitments of a `Commit` and returns their openings,
    /// so that they can be used while `reveal()` runs.
    ///
    /// Pass the same `Commit` to `reveal()`, which returns exactly these
    /// openings or fails. Nothing is proven until it resolves: do not release
    /// anything derived from the openings before that. Preparing twice is an
    /// error.
    pub fn prepare_commitments(&mut self, commit: Ts<Commit>) -> Result<Ts<RevealOutput>> {
        let commit = commit.to_rust().map_err(|e| JsError::new(&e.to_string()))?;

        let output = self
            .inner
            .prepare_commitments(&convert_commit(commit))
            .map_err(|e| JsError::new(&e.to_string()))?;

        convert_reveal_output(output)
            .into_ts()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Reveals data to the verifier and finalizes the protocol.
    ///
    /// Optionally accepts a `Commit` object with ranges to hash-commit.
    /// Pass `undefined` or omit the second argument for reveal-only proofs.
    ///
    /// Returns a `RevealOutput` with one `CommitmentOpening` per
    /// hash-committed range (`{ direction, ranges, algorithm, hash, blinder
    /// }`), in the same order as the input `Commit`. The `commitments`
    /// array is empty when no commit was supplied.
    pub async fn reveal(
        &mut self,
        reveal: Ts<Reveal>,
        commit: Option<Ts<Commit>>,
    ) -> Result<Ts<RevealOutput>> {
        self.emit_progress("REVEAL", 0.7, "Proving and revealing data...");

        let reveal = reveal.to_rust().map_err(|e| JsError::new(&e.to_string()))?;
        let commit = commit
            .map(|commit| commit.to_rust().map_err(|e| JsError::new(&e.to_string())))
            .transpose()?;

        let core_reveal = convert_reveal(reveal);
        let core_commit = commit.map(convert_commit);

        let output = self
            .inner
            .reveal(core_reveal, core_commit)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;

        self.emit_progress("FINALIZED", 0.95, "Protocol finalized");

        convert_reveal_output(output)
            .into_ts()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Waits until TLSNotary has released the injected verifier IO.
    ///
    /// After this resolves, JavaScript may safely reuse the original
    /// `IoChannel` for an application-level protocol.
    pub async fn finish(&mut self) -> Result<()> {
        self.inner
            .finish()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;

        // Any bytes the protocol over-read are pushed back via
        // `IoChannel.unread`, so they remain available to the next `read()`.
        crate::io::return_over_read_bytes(&mut self.channel, &mut self.remainder)
    }
}

impl JsProver {
    /// Emits a structured progress event to the JS callback (if set).
    fn emit_progress(&self, step: &str, progress: f64, message: &str) {
        if let Some(ref cb) = self.progress_callback {
            let obj = js_sys::Object::new();
            let _ = js_sys::Reflect::set(&obj, &"step".into(), &step.into());
            let _ = js_sys::Reflect::set(&obj, &"progress".into(), &progress.into());
            let _ = js_sys::Reflect::set(&obj, &"message".into(), &message.into());
            let _ = js_sys::Reflect::set(&obj, &"source".into(), &"wasm".into());
            let _ = cb.call1(&JsValue::NULL, &obj);
        }
    }
}

// Conversion functions between WASM types and sdk-core types.

fn convert_prover_config(config: ProverConfig) -> Result<CoreProverConfig> {
    let mut builder = CoreProverConfig::builder(&config.server_name)
        .max_sent_data(config.max_sent_data)
        .max_recv_data(config.max_recv_data)
        .network(match config.network {
            NetworkSetting::Bandwidth => CoreNetworkSetting::Bandwidth,
            NetworkSetting::Latency => CoreNetworkSetting::Latency,
        });

    builder = builder.mode(match config.mode {
        crate::prover::config::ProverMode::Mpc => tlsn_sdk_core::ProverMode::Mpc,
        crate::prover::config::ProverMode::Proxy => tlsn_sdk_core::ProverMode::Proxy,
    });

    if let Some(tls_version) = config.tls_version {
        builder = builder.tls_version(match tls_version {
            TlsVersion::V1_2 => tlsn_sdk_core::TlsVersion::V1_2,
            TlsVersion::V1_3 => tlsn_sdk_core::TlsVersion::V1_3,
        });
    }

    if let Some(value) = config.max_sent_records {
        builder = builder.max_sent_records(value);
    }

    if let Some(value) = config.max_recv_data_online {
        builder = builder.max_recv_data_online(value);
    }

    if let Some(value) = config.max_recv_records_online {
        builder = builder.max_recv_records_online(value);
    }

    if let Some(value) = config.defer_decryption_from_start {
        builder = builder.defer_decryption_from_start(value);
    }

    if let Some((certs, key)) = config.client_auth {
        builder = builder.client_auth(certs, key);
    }

    if let Some(root_certs) = config.root_certs {
        builder = builder.root_certs(root_certs);
    }

    builder = builder.session(CoreSessionOptions {
        max_num_streams: config.session.max_num_streams,
        max_mux_memory: config.session.max_mux_memory,
    });

    builder.build().map_err(|e| JsError::new(&e.to_string()))
}

fn convert_http_request(request: HttpRequest) -> tlsn_sdk_core::HttpRequest {
    let method = match request.method {
        Method::GET => tlsn_sdk_core::Method::GET,
        Method::POST => tlsn_sdk_core::Method::POST,
        Method::PUT => tlsn_sdk_core::Method::PUT,
        Method::DELETE => tlsn_sdk_core::Method::DELETE,
    };

    let mut core_request = tlsn_sdk_core::HttpRequest::new(method, &request.uri);

    for (name, value) in request.headers {
        core_request = core_request.header(name, value);
    }

    if let Some(body) = request.body {
        let core_body = match body {
            Body::Json(value) => tlsn_sdk_core::Body::Json(value),
        };
        core_request = core_request.body(core_body);
    }

    core_request
}

fn convert_http_response(response: tlsn_sdk_core::HttpResponse) -> HttpResponse {
    HttpResponse {
        status: response.status,
        headers: response.headers,
    }
}

fn convert_transcript(transcript: tlsn_sdk_core::Transcript) -> Transcript {
    Transcript {
        sent: transcript.sent,
        recv: transcript.recv,
    }
}

fn convert_hash_algorithm(alg: HashAlgorithm) -> tlsn_sdk_core::HashAlgorithm {
    match alg {
        HashAlgorithm::BLAKE3 => tlsn_sdk_core::HashAlgorithm::Blake3,
        HashAlgorithm::SHA256 => tlsn_sdk_core::HashAlgorithm::Sha256,
        HashAlgorithm::KECCAK256 => tlsn_sdk_core::HashAlgorithm::Keccak256,
    }
}

fn convert_commit_range(cr: CommitRange) -> tlsn_sdk_core::CommitRange {
    tlsn_sdk_core::CommitRange {
        start: cr.start,
        end: cr.end,
        algorithm: convert_hash_algorithm(cr.algorithm),
    }
}

fn convert_commit(commit: Commit) -> tlsn_sdk_core::Commit {
    tlsn_sdk_core::Commit {
        sent: commit.sent.into_iter().map(convert_commit_range).collect(),
        recv: commit.recv.into_iter().map(convert_commit_range).collect(),
    }
}

fn convert_reveal_output(output: tlsn_sdk_core::RevealOutput) -> RevealOutput {
    RevealOutput {
        sent: output.sent.into_iter().map(convert_hash_opening).collect(),
        recv: output.recv.into_iter().map(convert_hash_opening).collect(),
    }
}

fn convert_hash_opening(opening: tlsn_sdk_core::HashOpening) -> HashOpening {
    HashOpening {
        hash: opening.hash,
        blinder: opening.blinder,
    }
}

fn convert_reveal(reveal: Reveal) -> tlsn_sdk_core::Reveal {
    let mut core_reveal = tlsn_sdk_core::Reveal::new();

    for range in reveal.sent {
        core_reveal = core_reveal.sent(range);
    }

    for range in reveal.recv {
        core_reveal = core_reveal.recv(range);
    }

    core_reveal = core_reveal.server_identity(reveal.server_identity);

    core_reveal
}

#[cfg(test)]
mod tests {
    use super::{ProverConfig, convert_prover_config};
    use crate::prover::config::ProverMode;
    use crate::session::SessionOptions;
    use crate::types::{NetworkSetting, TlsVersion};
    use wasm_bindgen_test::wasm_bindgen_test;

    fn config(tls_version: Option<TlsVersion>) -> ProverConfig {
        ProverConfig {
            server_name: "example.com".to_string(),
            mode: ProverMode::Mpc,
            max_sent_data: 1024,
            max_sent_records: None,
            max_recv_data_online: None,
            max_recv_data: 2048,
            max_recv_records_online: None,
            defer_decryption_from_start: None,
            network: NetworkSetting::Latency,
            tls_version,
            client_auth: None,
            root_certs: None,
            session: SessionOptions::default(),
        }
    }

    #[wasm_bindgen_test]
    fn converts_tls_version_and_defaults_to_tls_1_2() {
        let default = convert_prover_config(config(None)).unwrap();
        assert_eq!(default.tls_version, tlsn_sdk_core::TlsVersion::V1_2);

        let v12 = convert_prover_config(config(Some(TlsVersion::V1_2))).unwrap();
        assert_eq!(v12.tls_version, tlsn_sdk_core::TlsVersion::V1_2);

        let v13 = convert_prover_config(config(Some(TlsVersion::V1_3))).unwrap();
        assert_eq!(v13.tls_version, tlsn_sdk_core::TlsVersion::V1_3);
    }

    #[wasm_bindgen_test]
    fn converts_prover_options() {
        let mut cfg = config(Some(TlsVersion::V1_3));
        cfg.mode = ProverMode::Proxy;
        cfg.max_sent_records = Some(3);
        cfg.max_recv_data_online = Some(4);
        cfg.max_recv_records_online = Some(5);
        cfg.defer_decryption_from_start = Some(true);
        cfg.network = NetworkSetting::Bandwidth;
        cfg.client_auth = Some((vec![vec![1, 2]], vec![3, 4]));
        cfg.session = SessionOptions {
            max_num_streams: Some(2048),
            ..Default::default()
        };

        let core = convert_prover_config(cfg).unwrap();
        assert_eq!(core.server_name, "example.com");
        assert_eq!(core.mode, tlsn_sdk_core::ProverMode::Proxy);
        assert_eq!(core.max_sent_data, 1024);
        assert_eq!(core.max_sent_records, Some(3));
        assert_eq!(core.max_recv_data_online, Some(4));
        assert_eq!(core.max_recv_data, 2048);
        assert_eq!(core.max_recv_records_online, Some(5));
        assert_eq!(core.defer_decryption_from_start, Some(true));
        assert_eq!(core.network, tlsn_sdk_core::NetworkSetting::Bandwidth);
        assert_eq!(core.tls_version, tlsn_sdk_core::TlsVersion::V1_3);
        assert_eq!(core.session.max_num_streams, Some(2048));

        let auth = core.client_auth.expect("client auth should be set");
        assert_eq!(auth.certs, vec![vec![1, 2]]);
        assert_eq!(auth.key, vec![3, 4]);
    }

    #[wasm_bindgen_test]
    fn rejects_invalid_root_certificate() {
        let mut cfg = config(None);
        cfg.root_certs = Some(vec![vec![0, 1, 2]]);

        assert!(convert_prover_config(cfg).is_err());
    }
}
