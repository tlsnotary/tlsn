use crate::{Error, keys::TlsKeys};
use mpc_tls::SessionKeysVersion;
use mpz_common::Context;
use tlsn_core::config::{
    Curve as CoreCurve,
    tls_commit::{
        TlsCommitConfig,
        mpc::{MpcTlsConfig, NetworkSetting},
    },
};
use tlsn_deap::Deap;

mod prover;
pub(crate) use prover::{ProverMpc, ProverMpcDeps, ProverProxyDeps, ProverZk};

mod verifier;
pub(crate) use verifier::{VerifierMpcDeps, VerifierProxyDeps, VerifierZk};

#[derive(Debug)]
pub(crate) enum ProverDeps {
    Mpc(Box<ProverMpcDeps>),
    Proxy(ProverProxyDeps),
}

impl ProverDeps {
    pub(crate) fn new(config: TlsCommitConfig, ctx: Context) -> Self {
        match config {
            TlsCommitConfig::Mpc(config) => Self::Mpc(Box::new(ProverMpcDeps::new(&config, ctx))),
            TlsCommitConfig::Proxy(config) => Self::Proxy(ProverProxyDeps::new(&config, ctx)),
            _ => unreachable!("unknown TLS commit config variant"),
        }
    }

    pub(crate) async fn setup(&mut self) -> Result<(), Error> {
        match self {
            Self::Mpc(deps) => deps.setup().await,
            Self::Proxy(deps) => deps.setup().await,
        }
    }
}

#[derive(Debug)]
pub(crate) enum VerifierDeps {
    Mpc(VerifierMpcDeps),
    Proxy(VerifierProxyDeps),
}

impl VerifierDeps {
    pub(crate) fn new(config: &TlsCommitConfig, ctx: Context) -> Self {
        match config {
            TlsCommitConfig::Mpc(config) => Self::Mpc(VerifierMpcDeps::new(config, ctx)),
            TlsCommitConfig::Proxy(config) => Self::Proxy(VerifierProxyDeps::new(config, ctx)),
            _ => unreachable!("unknown TLS commit config variant"),
        }
    }

    pub(crate) async fn setup(&mut self) -> Result<(), Error> {
        match self {
            Self::Mpc(deps) => deps.setup().await,
            Self::Proxy(deps) => deps.setup().await,
        }
    }
}

fn build_mpc_tls_config(config: &MpcTlsConfig) -> mpc_tls::Config {
    let mut builder = mpc_tls::Config::builder();

    builder
        .defer_decryption(config.defer_decryption_from_start())
        .max_sent(config.max_sent_data())
        .max_recv_online(config.max_recv_data_online())
        .max_recv(config.max_recv_data())
        .tls_version(config.tls_version())
        .handshake_flight_timeout(config.handshake_flight_timeout());

    if let Some(max_sent_records) = config.max_sent_records() {
        builder.max_sent_records(max_sent_records);
    }

    if let Some(max_recv_records_online) = config.max_recv_records_online() {
        builder.max_recv_records_online(max_recv_records_online);
    }

    if let NetworkSetting::Latency = config.network() {
        builder.low_bandwidth();
    }

    builder.curves(config.curves().iter().map(|curve| match curve {
        CoreCurve::P256 => mpc_tls::Curve::P256,
        CoreCurve::P384 => mpc_tls::Curve::P384,
    }));

    builder.build().unwrap()
}

fn translate_keys<Mpc, Zk>(keys: &mut SessionKeysVersion, vm: &Deap<Mpc, Zk>) {
    match keys {
        SessionKeysVersion::V1_2(keys) => {
            keys.client_write_key = vm
                .translate(keys.client_write_key)
                .expect("VM memory should be consistent");
            keys.client_write_iv = vm
                .translate(keys.client_write_iv)
                .expect("VM memory should be consistent");
            keys.server_write_key = vm
                .translate(keys.server_write_key)
                .expect("VM memory should be consistent");
            keys.server_write_iv = vm
                .translate(keys.server_write_iv)
                .expect("VM memory should be consistent");
            keys.server_write_mac_key = vm
                .translate(keys.server_write_mac_key)
                .expect("VM memory should be consistent");
        }
        SessionKeysVersion::V1_3(keys) => {
            keys.client_write_key = vm
                .translate(keys.client_write_key)
                .expect("VM memory should be consistent");
            keys.client_write_iv = vm
                .translate(keys.client_write_iv)
                .expect("VM memory should be consistent");
            keys.server_write_key = vm
                .translate(keys.server_write_key)
                .expect("VM memory should be consistent");
            keys.server_write_iv = vm
                .translate(keys.server_write_iv)
                .expect("VM memory should be consistent");
            keys.server_write_mac_key = vm
                .translate(keys.server_write_mac_key)
                .expect("VM memory should be consistent");
        }
    }
}

/// Wraps the versioned session keys in the handle consumed by the record
/// proofs.
pub(crate) fn into_tls_keys(keys: SessionKeysVersion) -> TlsKeys {
    match keys {
        SessionKeysVersion::V1_2(keys) => TlsKeys::V1_2(keys),
        SessionKeysVersion::V1_3(keys) => TlsKeys::V1_3 {
            client_write_key: keys.client_write_key,
            client_write_iv: keys.client_write_iv,
            server_write_key: keys.server_write_key,
            server_write_iv: keys.server_write_iv,
            server_write_mac_key: keys.server_write_mac_key,
        },
    }
}
