//! WASM Verifier bindings.

mod config;

pub use config::VerifierConfig;

use tlsn_sdk_core::{
    SdkVerifier, SessionOptions as CoreSessionOptions, VerifierConfig as CoreVerifierConfig,
};
use tsify::{Ts, Tsify};
use wasm_bindgen::{JsCast, prelude::*};

use crate::{
    io::{AdapterStateHandle, JsIo, JsIoAdapter},
    types::VerifierOutput,
};

type Result<T> = std::result::Result<T, JsError>;

/// Verifier for the TLSNotary protocol.
///
/// The verifier participates in the MPC-TLS protocol with the prover,
/// verifying the authenticity of the TLS session without seeing the
/// full plaintext.
#[wasm_bindgen(js_name = Verifier)]
pub struct JsVerifier {
    inner: SdkVerifier,
    /// The injected prover channel, retained to return over-read bytes.
    channel: Option<JsValue>,
    /// Handle to the adapter's buffered (over-read) bytes.
    remainder: Option<AdapterStateHandle>,
}

#[wasm_bindgen(js_class = Verifier)]
impl JsVerifier {
    /// Creates a new Verifier with the given configuration.
    #[wasm_bindgen(constructor)]
    pub fn new(config: Ts<VerifierConfig>) -> Result<JsVerifier> {
        let config = crate::strict::from_wasm_strict(config.js_value())
            .map_err(|e| JsError::new(&e.to_string()))?;
        let core_config = convert_verifier_config(config)?;
        let inner = SdkVerifier::new(core_config);
        Ok(JsVerifier {
            inner,
            channel: None,
            remainder: None,
        })
    }

    /// Connects to the prover.
    ///
    /// # Arguments
    ///
    /// * `prover_io` - A JavaScript object implementing the IoChannel
    ///   interface, connected to the prover.
    pub async fn connect(&mut self, prover_io: JsIo) -> Result<()> {
        let channel = JsValue::from(prover_io);
        let adapter = JsIoAdapter::new(channel.clone().unchecked_into());
        self.remainder = Some(adapter.state_handle());
        self.channel = Some(channel);
        self.inner
            .connect(adapter)
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Performs the commitment handshake with the prover.
    ///
    /// Returns the server name in proxy mode, or null/undefined for MPC
    /// mode. When a server name is returned, call `set_server_socket()`
    /// with a connection to that server before calling `run()`.
    pub async fn setup(&mut self) -> Result<Option<String>> {
        self.inner
            .setup()
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Provides the server socket for proxy mode.
    ///
    /// Must be called between `setup()` and `run()` when `setup` returned a
    /// server name.
    ///
    /// # Arguments
    ///
    /// * `server_io` - A JavaScript object implementing the IoChannel
    ///   interface, connected to the server.
    pub fn set_server_socket(&mut self, server_io: JsIo) -> Result<()> {
        self.inner
            .set_server_socket(JsIoAdapter::new(server_io))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Runs the verifier until the TLS connection is closed.
    ///
    /// In proxy mode, `set_server_socket()` must be called first.
    pub async fn run(&mut self) -> Result<()> {
        self.inner
            .run()
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Verifies the connection and finalizes the protocol.
    pub async fn verify(&mut self) -> Result<Ts<VerifierOutput>> {
        let core_output = self
            .inner
            .verify()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        convert_verifier_output(core_output)
            .into_ts()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Waits until TLSNotary has released the injected prover IO.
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

// Conversion functions between WASM types and sdk-core types.

fn convert_verifier_config(config: VerifierConfig) -> Result<CoreVerifierConfig> {
    let mut builder = CoreVerifierConfig::builder()
        .max_sent_data(config.max_sent_data)
        .max_recv_data(config.max_recv_data);

    if let Some(value) = config.max_sent_records {
        builder = builder.max_sent_records(value);
    }

    if let Some(value) = config.max_recv_records_online {
        builder = builder.max_recv_records_online(value);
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

fn convert_verifier_output(output: tlsn_sdk_core::VerifierOutput) -> VerifierOutput {
    VerifierOutput {
        server_name: output.server_name,
        connection_info: crate::types::ConnectionInfo {
            time: output.connection_info.time,
            version: match output.connection_info.version {
                tlsn_sdk_core::TlsVersion::V1_2 => crate::types::TlsVersion::V1_2,
                tlsn_sdk_core::TlsVersion::V1_3 => crate::types::TlsVersion::V1_3,
            },
            transcript_length: crate::types::TranscriptLength {
                sent: output.connection_info.transcript_length.sent,
                recv: output.connection_info.transcript_length.recv,
            },
        },
        transcript: output.transcript.map(|t| crate::types::PartialTranscript {
            sent: t.sent,
            sent_authed: t.sent_authed,
            recv: t.recv,
            recv_authed: t.recv_authed,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{VerifierConfig, convert_verifier_config, convert_verifier_output};
    use crate::session::SessionOptions;
    use crate::types::TlsVersion;
    use tlsn_sdk_core::{
        ConnectionInfo, PartialTranscript as CorePartialTranscript, TlsVersion as CoreTlsVersion,
        TranscriptLength, VerifierOutput as CoreVerifierOutput,
    };
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn converts_verifier_config() {
        let config = VerifierConfig {
            max_sent_data: 1024,
            max_recv_data: 2048,
            max_sent_records: Some(3),
            max_recv_records_online: Some(4),
            root_certs: None,
            session: SessionOptions {
                max_num_streams: Some(2048),
                ..Default::default()
            },
        };

        let core = convert_verifier_config(config).unwrap();
        assert_eq!(core.max_sent_data, 1024);
        assert_eq!(core.max_recv_data, 2048);
        assert_eq!(core.max_sent_records, Some(3));
        assert_eq!(core.max_recv_records_online, Some(4));
        assert_eq!(core.session.max_num_streams, Some(2048));
    }

    #[wasm_bindgen_test]
    fn converts_verifier_output_for_both_tls_versions() {
        for (core_version, expected) in [
            (CoreTlsVersion::V1_2, TlsVersion::V1_2),
            (CoreTlsVersion::V1_3, TlsVersion::V1_3),
        ] {
            let output = convert_verifier_output(CoreVerifierOutput {
                server_name: Some("example.com".to_string()),
                connection_info: ConnectionInfo {
                    time: 42,
                    version: core_version,
                    transcript_length: TranscriptLength { sent: 5, recv: 6 },
                },
                transcript: Some(CorePartialTranscript {
                    sent: vec![1, 2],
                    sent_authed: vec![0..1],
                    recv: vec![3, 4],
                    recv_authed: vec![1..2],
                }),
            });

            assert_eq!(output.server_name.as_deref(), Some("example.com"));
            assert_eq!(output.connection_info.time, 42);
            assert_eq!(output.connection_info.version, expected);
            assert_eq!(output.connection_info.transcript_length.sent, 5);
            assert_eq!(output.connection_info.transcript_length.recv, 6);

            let transcript = output.transcript.expect("transcript should be set");
            assert_eq!(transcript.sent, vec![1, 2]);
            assert_eq!(transcript.sent_authed, vec![0..1]);
            assert_eq!(transcript.recv, vec![3, 4]);
            assert_eq!(transcript.recv_authed, vec![1..2]);
        }
    }
}
