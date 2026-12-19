use mpc_tls::{MpcTlsLeader, SessionKeysVersion};
use mpz_common::{Context, ContextId};
use mpz_core::Block;
use mpz_garble_core::Delta;
use mpz_ot::{
    chou_orlandi as co, ferret, kos,
    rcot::shared::{SharedRCOTReceiver, SharedRCOTSender, SingleFlushRCOTSender},
};
use std::sync::Arc;
use tlsn_core::{
    config::tls_commit::{mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
    connection::TlsVersion,
};
use tlsn_deap::Deap;
use tokio::sync::Mutex;
use tracing::debug;

use crate::{
    Error,
    deps::{build_mpc_tls_config, translate_keys},
    proxy::ProxyProver,
};

cfg_select! {
    tlsn_insecure => {
        pub(crate) type ProverMpc = mpz_ideal_vm::IdealVm;
        pub(crate) type ProverZk = mpz_ideal_vm::IdealVm;
    }
    _ => {
        use mpz_garble::protocol::semihonest::Garbler;
        use mpz_ot::cot::DerandCOTSender;
        use mpz_zk::Prover;
        use rand::RngExt;

        pub(crate) type ProverMpc =
            Garbler<DerandCOTSender<SingleFlushRCOTSender<kos::Sender<co::Receiver>, Block>>>;
        pub(crate) type ProverZk =
            Prover<SharedRCOTReceiver<ferret::Receiver<kos::Receiver<co::Sender>>, bool, Block>>;
    }
}

/// Protocol dependencies for MPC.
pub(crate) struct ProverMpcDeps {
    pub(crate) vm: Arc<Mutex<Deap<ProverMpc, ProverZk>>>,
    pub(crate) mpc_tls: MpcTlsLeader,
    pub(crate) keys: Option<SessionKeysVersion>,
    pub(crate) tls_version: TlsVersion,
}

impl std::fmt::Debug for ProverMpcDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProverMpcDeps").finish_non_exhaustive()
    }
}

impl ProverMpcDeps {
    pub(crate) fn new(config: &MpcTlsConfig, ctx: Context) -> Self {
        let mut rng = rand::rng();
        let delta = Delta::new(Block::random(&mut rng));
        let mpc_tls_config = build_mpc_tls_config(config);

        let base_ot_send = co::Sender::default();
        let base_ot_recv = co::Receiver::default();
        let rcot_send = kos::Sender::new(
            kos::SenderConfig::default(),
            delta.into_inner(),
            base_ot_recv,
        );
        let rcot_recv = kos::Receiver::new(kos::ReceiverConfig::default(), base_ot_send);
        let rcot_recv = ferret::Receiver::new(
            ferret::FerretConfig::default(),
            Block::random(&mut rng),
            rcot_recv,
        );

        let rcot_send = SharedRCOTSender::new(rcot_send);
        let rcot_recv = SharedRCOTReceiver::new(rcot_recv);

        let mpc = cfg_select! {
            tlsn_insecure => mpz_ideal_vm::IdealVm::new(),
            _ => ProverMpc::new(
                DerandCOTSender::new(
                    rcot_send.clone_single_flush(mpc_tls_config.deap_mpc_cot_budget()),
                ),
                rng.random(),
                delta,
            ),
        };

        let zk = cfg_select! {
            tlsn_insecure => mpz_ideal_vm::IdealVm::new(),
            _ => ProverZk::new(Default::default(), rcot_recv.clone()),
        };

        let vm = Arc::new(Mutex::new(Deap::new(tlsn_deap::Role::Leader, mpc, zk)));
        let mpc_tls = MpcTlsLeader::new(mpc_tls_config, ctx, vm.clone(), rcot_send, rcot_recv);

        Self {
            vm,
            mpc_tls,
            keys: None,
            tls_version: config.tls_version(),
        }
    }

    pub(crate) async fn setup(&mut self) -> Result<(), Error> {
        let mut keys = self.mpc_tls.alloc().map_err(|e| {
            Error::internal()
                .with_msg("commitment protocol failed to allocate mpc-tls resources")
                .with_source(e)
        })?;
        let vm_lock = self.vm.try_lock().expect("VM is not locked");
        translate_keys(&mut keys, &vm_lock);
        self.keys = Some(keys);

        drop(vm_lock);

        debug!("setting up mpc-tls");
        self.mpc_tls.preprocess().await.map_err(|e| {
            Error::internal()
                .with_msg("commitment protocol failed during mpc-tls preprocessing")
                .with_source(e)
        })?;

        Ok(())
    }
}

/// Protocol dependencies for Proxy.
pub(crate) struct ProverProxyDeps {
    pub(crate) prover: Box<ProxyProver>,
    pub(crate) id: ContextId,
    pub(crate) tls_version: TlsVersion,
}

impl std::fmt::Debug for ProverProxyDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProverProxyDeps").finish_non_exhaustive()
    }
}

impl ProverProxyDeps {
    #[rustfmt::skip]
    pub(crate) fn new(config: &ProxyTlsConfig, ctx: Context) -> Self {
        let vm = cfg_select! {
            tlsn_insecure => { mpz_ideal_vm::IdealVm::new() }
            _ => {{
                let mut rng = rand::rng();

                let base_ot_send = co::Sender::default();
                let rcot_recv = kos::Receiver::new(kos::ReceiverConfig::default(), base_ot_send);
                let rcot_recv = ferret::Receiver::new(
                    ferret::FerretConfig::default(),
                    Block::random(&mut rng),
                    rcot_recv,
                );
                let rcot_recv = SharedRCOTReceiver::new(rcot_recv);
                ProverZk::new(Default::default(), rcot_recv)
            }}
        };

        let id = ctx.id().to_owned();
        let prover = ProxyProver::new(vm, ctx, config.tls_version());

        Self {
            prover: Box::new(prover),
            id,
            tls_version: config.tls_version(),
        }
    }

    pub(crate) async fn setup(&mut self) -> Result<(), Error> {
        self.prover.alloc()?;

        debug!("setting up proxy-tls");
        self.prover.preprocess().await?;

        Ok(())
    }
}
