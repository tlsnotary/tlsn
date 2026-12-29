use crate::MpcTlsTranscript;
use crate::{
    Config, MpcTlsError, Role, SessionKeysVersion, Vm,
    record_layer::{
        RecordLayer,
        aead::{MpcAesGcm, rcot_count_for_len},
    },
    tls12::alloc_session12,
    tls13::alloc_session13,
};
use hmac_sha256::{KeySchedule13, MSMode, Prf, PrfConfig, ScheduleOutput13};
use key_exchange::{Curve as KeCurve, KeyExchange, PendingKeyExchange, PublicKey as KePublicKey};
use mpz_common::{Context, Flush};
use mpz_core::{Block, bitvec::BitVec};
use mpz_memory_core::DecodeFutureTyped;
use mpz_ole::Receiver as OLEReceiver;
use mpz_ot::{
    rcot::{
        RCOTReceiver, RCOTSender,
        shared::{SharedRCOTReceiver, SharedRCOTSender},
    },
    rot::{any::AnyReceiver, randomize::RandomizeRCOTReceiver},
};
use mpz_share_conversion::ShareConversionReceiver;
use std::mem;
use tlsn_core::connection::TlsVersion;

use tracing::instrument;

mod mpc_core;
mod tls12;
mod tls13;

use mpc_core::MpcCore;

/// MPC-TLS follower.
#[derive(Debug)]
pub struct MpcTlsFollower {
    config: Config,
    ctx: Context,
    state: State,
}

/// Version-specific machinery created before allocation.
enum InitPending {
    Tls12(Prf),
    Tls13(KeySchedule13),
}

/// Version-specific resources allocated before the handshake starts.
enum Pending {
    Tls12 {
        prf: Prf,
        cf_vd: DecodeFutureTyped<BitVec, [u8; 12]>,
        sf_vd: DecodeFutureTyped<BitVec, [u8; 12]>,
    },
    Tls13 {
        ks13: KeySchedule13,
        output: ScheduleOutput13,
    },
}

enum State {
    Init { core: MpcCore, pending: InitPending },
    Setup { core: MpcCore, pending: Pending },
    Ready { core: MpcCore, pending: Pending },
    Error,
}

impl State {
    fn take(&mut self) -> Self {
        mem::replace(self, State::Error)
    }
}

impl MpcTlsFollower {
    /// Creates a new follower.
    pub fn new<TS, TR>(
        config: Config,
        ctx: Context,
        vm: Vm,
        cot_send: SharedRCOTSender<TS, Block>,
        cot_recv: SharedRCOTReceiver<TR, bool, Block>,
    ) -> Self
    where
        TS: RCOTSender<Block> + Flush + Send + Sync + 'static,
        TR: RCOTReceiver<bool, Block> + Flush + Send + Sync + 'static,
    {
        let curves: Vec<KeCurve> = config.curves.clone();
        let ke: Box<dyn KeyExchange<Key = KePublicKey> + Send + Sync> = Box::new(
            PendingKeyExchange::new(key_exchange::Role::Follower, curves, &cot_send, &cot_recv),
        );

        let enc_cot_recv = cot_recv.clone_single_flush(rcot_count_for_len(
            config.max_sent + config.max_sent_records,
        ));
        let dec_cot_recv = cot_recv.clone_single_flush(rcot_count_for_len(config.max_recv_online));

        let pending = match config.tls_version {
            TlsVersion::V1_2 => {
                InitPending::Tls12(Prf::new(PrfConfig::new(config.prf, MSMode::Standard)))
            }
            TlsVersion::V1_3 => InitPending::Tls13(KeySchedule13::with_mode(config.prf)),
        };

        let encrypter = MpcAesGcm::new(
            ShareConversionReceiver::new(OLEReceiver::new(AnyReceiver::new(
                RandomizeRCOTReceiver::new(enc_cot_recv),
            ))),
            Role::Follower,
        );
        let decrypter = MpcAesGcm::new(
            ShareConversionReceiver::new(OLEReceiver::new(AnyReceiver::new(
                RandomizeRCOTReceiver::new(dec_cot_recv),
            ))),
            Role::Follower,
        );

        let record_layer = RecordLayer::new(Role::Follower, encrypter, decrypter);

        Self {
            config,
            ctx,
            state: State::Init {
                core: MpcCore {
                    vm,
                    ke: Some(ke),
                    pms_out: None,
                    record_layer,
                },
                pending,
            },
        }
    }

    /// Allocates resources for the connection.
    pub fn alloc(&mut self) -> Result<SessionKeysVersion, MpcTlsError> {
        let State::Init { mut core, pending } = self.state.take() else {
            return Err(MpcTlsError::state("must be in init state to allocate"));
        };

        let (keys, pending, pms_out) = {
            let mut vm = core
                .vm
                .try_lock()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;

            let ke = core
                .ke
                .as_mut()
                .ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;

            match pending {
                InitPending::Tls12(mut prf) => {
                    let (keys, cf_vd, sf_vd, pms_out) = alloc_session12(
                        &mut *vm,
                        &self.config,
                        &mut **ke,
                        &mut prf,
                        &mut core.record_layer,
                    )?;

                    (keys, Pending::Tls12 { prf, cf_vd, sf_vd }, pms_out)
                }
                InitPending::Tls13(mut ks13) => {
                    let (keys, tls13, pms_out) = alloc_session13(
                        &mut *vm,
                        &self.config,
                        &mut **ke,
                        &mut ks13,
                        &mut core.record_layer,
                    )?;

                    (
                        keys,
                        Pending::Tls13 {
                            ks13,
                            output: tls13,
                        },
                        pms_out,
                    )
                }
            }
        };

        core.pms_out = Some(pms_out);
        self.state = State::Setup { core, pending };

        Ok(keys)
    }

    /// Preprocesses the connection.
    #[instrument(skip_all, err)]
    pub async fn preprocess(&mut self) -> Result<(), MpcTlsError> {
        let State::Setup { core, pending } = self.state.take() else {
            return Err(MpcTlsError::state("must be in setup state to preprocess"));
        };

        let MpcCore {
            vm,
            ke,
            pms_out,
            mut record_layer,
        } = core;

        let (ke, record_layer, _) = {
            let mut vm = vm
                .clone()
                .try_lock_owned()
                .map_err(|_| MpcTlsError::other("VM lock is held"))?;
            self.ctx
                .try_join3(
                    move |ctx| {
                        Box::pin(async move {
                            let mut ke = ke.ok_or_else(|| {
                                MpcTlsError::state("key exchange is not available")
                            })?;
                            ke.setup(ctx)
                                .await
                                .map(|_| ke)
                                .map_err(MpcTlsError::preprocess)
                        })
                    },
                    move |ctx| {
                        Box::pin(async move {
                            record_layer
                                .preprocess(ctx)
                                .await
                                .map(|_| record_layer)
                                .map_err(MpcTlsError::preprocess)
                        })
                    },
                    move |ctx| {
                        Box::pin(async move {
                            vm.preprocess(ctx).await.map_err(MpcTlsError::preprocess)?;
                            vm.flush(ctx).await.map_err(MpcTlsError::preprocess)?;

                            Ok::<_, MpcTlsError>(())
                        })
                    },
                )
                .await
                .map_err(MpcTlsError::preprocess)??
        };

        self.state = State::Ready {
            core: MpcCore {
                vm,
                ke: Some(ke),
                pms_out,
                record_layer,
            },
            pending,
        };

        Ok(())
    }

    /// Runs the follower.
    ///
    /// Dispatches to the TLS 1.2 or TLS 1.3 verifier once the expected
    /// version is known from the configuration.
    #[instrument(skip_all, err)]
    pub async fn run(mut self) -> Result<(Context, MpcTlsTranscript), MpcTlsError> {
        let State::Ready { core, pending } = self.state.take() else {
            return Err(MpcTlsError::state("must be in ready state to run"));
        };

        let ctx = self.ctx;

        match (self.config.tls_version, pending) {
            (TlsVersion::V1_2, Pending::Tls12 { prf, cf_vd, sf_vd }) => {
                tls12::run(ctx, core, prf, cf_vd, sf_vd)
                    .await
                    .map(|(ctx, transcript)| (ctx, MpcTlsTranscript::Complete(transcript)))
            }
            (TlsVersion::V1_3, Pending::Tls13 { ks13, output }) => {
                tls13::run(ctx, core, ks13, output.c_hs, output.s_hs)
                    .await
                    .map(|(ctx, pending)| (ctx, MpcTlsTranscript::PendingTls13(pending)))
            }
            _ => Err(MpcTlsError::state(
                "configured TLS version does not match the allocated session",
            )),
        }
    }
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Init { .. } => "Init",
            Self::Setup { .. } => "Setup",
            Self::Ready { .. } => "Ready",
            Self::Error => "Error",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_common::context::test_st_context;
    use mpz_core::Block;
    use mpz_ideal_vm::IdealVm;
    use mpz_ot::ideal::rcot::ideal_rcot;
    use mpz_ot::rcot::shared::{SharedRCOTReceiver, SharedRCOTSender};
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    fn make_follower(tls_version: TlsVersion) -> MpcTlsFollower {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .tls_version(tls_version)
            .build()
            .unwrap();
        let (ctx, _peer_ctx) = test_st_context(1024);
        let mut rng = StdRng::seed_from_u64(8);
        let (send, recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));
        let cot_send = SharedRCOTSender::new(send);
        let cot_recv = SharedRCOTReceiver::new(recv);
        let vm: Vm = Arc::new(Mutex::new(IdealVm::new()));
        MpcTlsFollower::new(config, ctx, vm, cot_send, cot_recv)
    }

    #[tokio::test]
    async fn fresh_follower_rejects_lifecycle_transitions() {
        let mut follower = make_follower(TlsVersion::V1_2);
        let err = follower.preprocess().await.unwrap_err();
        assert!(
            err.to_string()
                .contains("must be in setup state to preprocess")
        );
        let err = follower.run().await.unwrap_err();
        assert!(err.to_string().contains("must be in ready state to run"));

        // Both versions construct cleanly in the initial state.
        let follower13 = make_follower(TlsVersion::V1_3);
        assert!(format!("{:?}", follower13).contains("MpcTlsFollower"));
    }
}
