//! `KeyLog` capturing the per-connection secrets the proxy prover needs at
//! finalization.
//!
//! TLS 1.2: the 48-byte master secret (label `CLIENT_RANDOM`). TLS 1.3: the
//! handshake and application traffic secrets; `handshake_secret` comes from the
//! HKDF-capturing provider ([`super::capture`]) instead. Version is decided
//! from the labels rustls emits.

use std::sync::Mutex;

use super::capture::lock_recover;

use rustls::KeyLog;

use crate::{Error as TlsnError, prover::client::proxy::capture::SharedLog};

/// Secrets captured from one proxy-mode TLS connection, tagged by negotiated
/// version. Consumed by [`crate::proxy::ProxyProver::finalize`].
pub(crate) enum CapturedSecrets {
    /// TLS 1.2: the 48-byte master secret (`CLIENT_RANDOM`).
    V1_2 { ms: [u8; 48] },
    /// TLS 1.3: `handshake_secret` (from the capturing HKDF provider) plus the
    /// handshake and application traffic secrets (from the `KeyLog`).
    ///
    /// `handshake_secret` is the private input to the ZK key schedule, against
    /// which the handshake traffic secrets are asserted. The application
    /// traffic secrets only let the prover decrypt app-epoch records for
    /// framing; they never enter the ZK proof.
    V1_3 {
        handshake_secret: [u8; 32],
        client_hs_traffic_secret: [u8; 32],
        server_hs_traffic_secret: [u8; 32],
        client_ap_traffic_secret: [u8; 32],
        server_ap_traffic_secret: [u8; 32],
    },
}

#[derive(Debug, Default)]
struct KeyLogSecrets {
    /// `CLIENT_RANDOM` (TLS 1.2 master secret).
    ms: Option<Vec<u8>>,
    client_hs: Option<Vec<u8>>,
    server_hs: Option<Vec<u8>>,
    client_ap: Option<Vec<u8>>,
    server_ap: Option<Vec<u8>>,
}

/// Captures the secrets of one proxy-mode connection.
///
/// Serves as the connection's [`rustls::KeyLog`] and holds the HKDF capture log
/// ([`SharedLog`]) to recover `handshake_secret` for TLS 1.3.
#[derive(Debug)]
pub(crate) struct SecretLog {
    /// Source of `handshake_secret` for TLS 1.3.
    capture: SharedLog,
    secrets: Mutex<KeyLogSecrets>,
}

impl SecretLog {
    pub(crate) fn new(capture: SharedLog) -> Self {
        Self {
            capture,
            secrets: Mutex::new(KeyLogSecrets::default()),
        }
    }

    /// Produces the captured secrets for this completed connection. TLS 1.3 is
    /// detected by the presence of handshake-traffic-secret labels.
    pub(crate) fn take(&self) -> Result<CapturedSecrets, TlsnError> {
        let secrets = lock_recover(&self.secrets);

        // TLS 1.3: handshake traffic secrets were logged.
        if secrets.client_hs.is_some() || secrets.server_hs.is_some() {
            let client_hs_traffic_secret = to_array(secrets.client_hs.as_deref(), "client_hs")?;
            let server_hs_traffic_secret = to_array(secrets.server_hs.as_deref(), "server_hs")?;
            let client_ap_traffic_secret = to_array(secrets.client_ap.as_deref(), "client_ap")?;
            let server_ap_traffic_secret = to_array(secrets.server_ap.as_deref(), "server_ap")?;
            let handshake_secret =
                lock_recover(&self.capture)
                    .handshake_secret()
                    .ok_or_else(|| {
                        TlsnError::internal().with_msg("handshake_secret was not captured")
                    })?;

            return Ok(CapturedSecrets::V1_3 {
                handshake_secret,
                client_hs_traffic_secret,
                server_hs_traffic_secret,
                client_ap_traffic_secret,
                server_ap_traffic_secret,
            });
        }

        // TLS 1.2: 48-byte master secret.
        let ms = to_array(secrets.ms.as_deref(), "master secret")?;
        Ok(CapturedSecrets::V1_2 { ms })
    }
}

fn to_array<const N: usize>(secret: Option<&[u8]>, what: &str) -> Result<[u8; N], TlsnError> {
    secret
        .ok_or_else(|| TlsnError::internal().with_msg(format!("{what} is not available")))?
        .try_into()
        .map_err(|_| TlsnError::internal().with_msg(format!("{what} has wrong length")))
}

impl KeyLog for SecretLog {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        let mut secrets = lock_recover(&self.secrets);
        match label {
            "CLIENT_RANDOM" => secrets.ms = Some(secret.to_vec()),
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => secrets.client_hs = Some(secret.to_vec()),
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => secrets.server_hs = Some(secret.to_vec()),
            "CLIENT_TRAFFIC_SECRET_0" => secrets.client_ap = Some(secret.to_vec()),
            "SERVER_TRAFFIC_SECRET_0" => secrets.server_ap = Some(secret.to_vec()),
            _ => {}
        }
    }

    fn will_log(&self, label: &str) -> bool {
        matches!(
            label,
            "CLIENT_RANDOM"
                | "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                | "SERVER_HANDSHAKE_TRAFFIC_SECRET"
                | "CLIENT_TRAFFIC_SECRET_0"
                | "SERVER_TRAFFIC_SECRET_0"
        )
    }
}
