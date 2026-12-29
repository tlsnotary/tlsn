//! SDK Verifier implementation.

use tlsn::{
    Mpc, Proxy, Session, SessionHandle,
    connection::{ConnectionInfo, ServerName},
    verifier::{Verifier, VerifierCommitStart, state},
};
use tracing::info;

use crate::{
    config::VerifierConfig,
    error::{Result, SdkError},
    io::Io,
    types::VerifierOutput,
};

/// SDK Verifier for TLSNotary protocol.
///
/// The verifier participates in the MPC-TLS protocol with the prover,
/// verifying the authenticity of the TLS session without seeing the
/// full plaintext.
pub struct SdkVerifier {
    config: VerifierConfig,
    state: State,
    driver_task: Option<crate::spawn::DriverTask>,
}

#[allow(clippy::large_enum_variant)]
enum State {
    Initialized,
    Connected {
        verifier: Verifier<state::Initialized>,
        handle: SessionHandle,
    },
    AcceptedMpc {
        verifier: Verifier<state::CommitAccepted<Mpc>>,
        handle: SessionHandle,
    },
    AcceptedProxy {
        verifier: Verifier<state::CommitAccepted<Proxy>>,
        handle: SessionHandle,
        server_socket: Option<Box<dyn Io>>,
    },
    Committed {
        verifier: Verifier<state::Committed>,
        handle: SessionHandle,
    },
    Complete,
    Error,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            State::Initialized => write!(f, "Initialized"),
            State::Connected { .. } => write!(f, "Connected"),
            State::AcceptedMpc { .. } => write!(f, "AcceptedMpc"),
            State::AcceptedProxy { .. } => write!(f, "AcceptedProxy"),
            State::Committed { .. } => write!(f, "Committed"),
            State::Complete => write!(f, "Complete"),
            State::Error => write!(f, "Error"),
        }
    }
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Error)
    }
}

impl SdkVerifier {
    /// Creates a new SDK Verifier with the given configuration.
    pub fn new(config: VerifierConfig) -> Self {
        SdkVerifier {
            state: State::Initialized,
            config,
            driver_task: None,
        }
    }

    /// Connects to the prover.
    ///
    /// # Arguments
    ///
    /// * `prover_io` - A duplex IO stream connected to the prover.
    pub async fn connect(&mut self, prover_io: impl Io) -> Result<()> {
        let State::Initialized = self.state.take() else {
            return Err(SdkError::invalid_state(
                "verifier is not in initialized state",
            ));
        };

        info!("connecting to prover");

        let session = Session::new_with_config(
            Box::new(prover_io) as crate::spawn::BoxIo,
            crate::config::session_config(&self.config.session)?,
        );
        let (driver, mut handle) = session.split();
        self.driver_task = Some(crate::spawn::DriverTask::spawn(driver));

        let verifier_config = tlsn::config::verifier::VerifierConfig::builder()
            .root_store(self.config.root_store.clone())
            .build()
            .map_err(|e| SdkError::config(e.to_string()))?;
        let verifier = handle
            .new_verifier(verifier_config)
            .map_err(|e| SdkError::protocol(e.to_string()))?;

        self.state = State::Connected { verifier, handle };

        info!("connected to prover");

        Ok(())
    }

    /// Performs the commitment handshake with the prover.
    ///
    /// Returns `Some(server_name)` if proxy sockets are needed
    /// (call `set_proxy_sockets()` before `verify()`), or `None` for MPC mode.
    pub async fn setup(&mut self) -> Result<Option<String>> {
        let State::Connected { verifier, handle } = self.state.take() else {
            return Err(SdkError::invalid_state(
                "verifier is not in connected state",
            ));
        };

        let commit_start = verifier
            .commit()
            .await
            .map_err(|e| SdkError::protocol(e.to_string()))?;

        match commit_start {
            VerifierCommitStart::Mpc(verifier) => {
                let mpc_tls_config = verifier.config();
                let reject = if mpc_tls_config.max_sent_data() > self.config.max_sent_data {
                    Some("max_sent_data is too large")
                } else if mpc_tls_config.max_recv_data() > self.config.max_recv_data {
                    Some("max_recv_data is too large")
                } else if mpc_tls_config.max_sent_records() > self.config.max_sent_records {
                    Some("max_sent_records is too large")
                } else if mpc_tls_config.max_recv_records_online()
                    > self.config.max_recv_records_online
                {
                    Some("max_recv_records_online is too large")
                } else {
                    None
                };

                if let Some(msg) = reject {
                    verifier
                        .reject(Some(msg))
                        .await
                        .map_err(|e| SdkError::protocol(e.to_string()))?;
                    return Err(SdkError::protocol("protocol configuration rejected"));
                }

                let verifier = verifier
                    .accept()
                    .await
                    .map_err(|e| SdkError::protocol(e.to_string()))?;
                self.state = State::AcceptedMpc { verifier, handle };
                Ok(None)
            }
            VerifierCommitStart::Proxy(verifier) => {
                let server_name = verifier.config().server_name().to_string();
                let verifier = verifier
                    .accept()
                    .await
                    .map_err(|e| SdkError::protocol(e.to_string()))?;
                self.state = State::AcceptedProxy {
                    verifier,
                    handle,
                    server_socket: None,
                };
                Ok(Some(server_name))
            }
        }
    }

    /// Provides the server socket for proxy mode.
    ///
    /// Must be called between [`setup`](Self::setup) and [`run`](Self::run)
    /// when `setup` returned a server name. Has no effect in MPC mode and
    /// will return an error if the verifier is not in the accepted proxy
    /// state.
    pub fn set_server_socket(&mut self, server_socket: impl Io) -> Result<()> {
        let State::AcceptedProxy {
            server_socket: slot,
            ..
        } = &mut self.state
        else {
            return Err(SdkError::invalid_state(
                "verifier is not in accepted proxy state",
            ));
        };

        *slot = Some(Box::new(server_socket));
        Ok(())
    }

    /// Runs the verifier until the TLS connection is closed.
    ///
    /// In proxy mode, [`set_server_socket`](Self::set_server_socket) must be
    /// called first.
    pub async fn run(&mut self) -> Result<()> {
        match self.state.take() {
            State::AcceptedMpc { verifier, handle } => {
                let verifier = verifier
                    .run()
                    .await
                    .map_err(|e| SdkError::protocol(e.to_string()))?;

                self.state = State::Committed { verifier, handle };
                Ok(())
            }
            State::AcceptedProxy {
                verifier,
                handle,
                server_socket: Some(server_socket),
            } => {
                let verifier = verifier
                    .run(server_socket)
                    .await
                    .map_err(|e| SdkError::protocol(e.to_string()))?;

                self.state = State::Committed { verifier, handle };
                Ok(())
            }
            State::AcceptedProxy {
                server_socket: None,
                ..
            } => Err(SdkError::invalid_state(
                "server socket not set; call set_server_socket() first",
            )),
            _ => Err(SdkError::invalid_state("verifier is not in accepted state")),
        }
    }

    /// Verifies the connection and finalizes the protocol.
    pub async fn verify(&mut self) -> Result<VerifierOutput> {
        let State::Committed { verifier, handle } = self.state.take() else {
            return Err(SdkError::invalid_state("verifier is not in accepted state"));
        };

        let transcript_length = verifier.transcript_length();
        let sent = transcript_length.sent as usize;
        let received = transcript_length.received as usize;

        crate::logging::log_transcript_size(
            sent,
            self.config.max_sent_data,
            received,
            self.config.max_recv_data,
        );

        let connection_info = ConnectionInfo {
            time: verifier.connection_time(),
            version: verifier.tls_version(),
            transcript_length,
        };

        let (output, verifier) = verifier
            .verify()
            .await
            .map_err(|e| SdkError::protocol(e.to_string()))?
            .accept()
            .await
            .map_err(|e| SdkError::protocol(e.to_string()))?;
        verifier
            .close()
            .await
            .map_err(|e| SdkError::protocol(e.to_string()))?;

        handle.close();

        self.state = State::Complete;

        info!("verification complete");

        Ok(VerifierOutput {
            server_name: output.server_name.map(|name| {
                let ServerName::Dns(name) = name;
                name.to_string()
            }),
            connection_info: crate::types::ConnectionInfo::from(connection_info),
            transcript: output.transcript.map(crate::types::PartialTranscript::from),
        })
    }

    /// Returns true if the verifier has completed the protocol.
    pub fn is_complete(&self) -> bool {
        matches!(self.state, State::Complete)
    }

    /// Waits for the session driver to stop and returns the underlying IO.
    ///
    /// This must be called after [`verify`](Self::verify). The returned stream
    /// is no longer read from or written to by TLSNotary and can be reused by
    /// the application.
    pub async fn finish(&mut self) -> Result<Box<dyn Io>> {
        if !self.is_complete() {
            return Err(SdkError::invalid_state("verifier is not complete"));
        }

        self.driver_task
            .take()
            .ok_or_else(|| SdkError::invalid_state("verifier session already finished"))?
            .finish()
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::VerifierConfig;
    use tlsn_server_fixture_certs::CA_CERT_DER;

    fn config() -> VerifierConfig {
        VerifierConfig::builder()
            .root_certs(vec![CA_CERT_DER.to_vec()])
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn fresh_verifier_rejects_out_of_order_operations() {
        let mut verifier = SdkVerifier::new(config());
        assert!(!verifier.is_complete());

        let err = verifier.setup().await.unwrap_err();
        assert!(err.to_string().contains("connected state"));
        let err = verifier.run().await.unwrap_err();
        assert!(err.to_string().contains("accepted state"));
        let err = verifier.verify().await.unwrap_err();
        assert!(err.to_string().contains("accepted state"));
        let err = match verifier.finish().await {
            Err(err) => err,
            Ok(_) => panic!("finish should fail before verify"),
        };
        assert!(err.to_string().contains("not complete"));

        let err = verifier
            .set_server_socket(futures::io::Cursor::new(Vec::new()))
            .unwrap_err();
        assert!(err.to_string().contains("accepted proxy state"));
    }

    #[tokio::test]
    async fn verifier_setup_requires_connect() {
        let mut verifier = SdkVerifier::new(config());
        // setup consumes state and transitions to Error on failure.
        assert!(verifier.setup().await.is_err());
        let err = verifier
            .connect(futures::io::Cursor::new(Vec::new()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("initialized state"));
    }
}
