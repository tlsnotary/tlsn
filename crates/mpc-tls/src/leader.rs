use crate::tls13::{HandshakeTrafficSecrets, Tls13HandshakeRaw};
use crate::{
    Config, FinishedConnection, Role, SessionKeysVersion,
    config::named_group_from_curve,
    error::MpcTlsError,
    msg::Message,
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
use mpz_ole::Sender as OLESender;
use mpz_ot::{
    rcot::{
        RCOTReceiver, RCOTSender,
        shared::{SharedRCOTReceiver, SharedRCOTSender},
    },
    rot::{any::AnySender, randomize::RandomizeRCOTSender},
};
use mpz_share_conversion::ShareConversionSender;
use serio::SinkExt;
use std::time::Duration;
use tls_core::{
    cert::ServerCertDetails,
    ke::ServerKxDetails,
    key::PublicKey,
    msgs::{
        handshake::Random,
        message::{OpaqueMessage, PlainMessage},
    },
};
use tlsn_core::{
    connection::TlsVersion,
    transcript::{Tls12HandshakeTranscript, Tls13HandshakeTranscript, TlsTranscript},
};

use tracing::instrument;

mod mpc_core;
mod tls12;
mod tls13;

use mpc_core::MpcCore;

/// MPC-TLS leader.
#[derive(Debug)]
pub struct MpcTlsLeader {
    config: Config,
    state: State,

    /// Whether the record layer is decrypting application data.
    is_decrypting: bool,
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
        cf_vd_fut: DecodeFutureTyped<BitVec, [u8; 12]>,
        sf_vd_fut: DecodeFutureTyped<BitVec, [u8; 12]>,
    },
    Tls13 {
        ks13: KeySchedule13,
        output: ScheduleOutput13,
    },
}

enum State {
    Init {
        core: MpcCore,
        pending: InitPending,
    },
    Setup {
        core: MpcCore,
        client_random: Random,
        pending: Pending,
    },
    Ready {
        core: MpcCore,
        client_random: Random,
        pending: Pending,
        /// Cached client key share for the server-selected curve (TLS 1.2).
        client_key: Option<PublicKey>,
    },
    Active12(tls12::Tls12Session),
    Active13(tls13::Tls13Session),
    Closed {
        ctx: Context,
        record_layer: RecordLayer,
        transcript: TlsTranscript,
        tls12_handshake_transcript: Option<Tls12HandshakeTranscript>,
        tls13_handshake_transcript: Option<Tls13HandshakeTranscript>,
        tls13_raw: Option<Tls13HandshakeRaw>,
        tls13_handshake_secrets: Option<HandshakeTrafficSecrets>,
    },
    Error,
}

impl State {
    fn take(&mut self) -> Self {
        std::mem::replace(self, State::Error)
    }
}

impl MpcTlsLeader {
    /// Creates a new leader instance.
    pub fn new<TS, TR>(
        config: Config,
        ctx: Context,
        vm: crate::Vm,
        cot_send: SharedRCOTSender<TS, Block>,
        cot_recv: SharedRCOTReceiver<TR, bool, Block>,
    ) -> Self
    where
        TS: RCOTSender<Block> + Flush + Send + Sync + 'static,
        TR: RCOTReceiver<bool, Block> + Flush + Send + Sync + 'static,
    {
        let mut rng = rand::rng();

        let curves: Vec<KeCurve> = config.curves.clone();
        let pending_ke =
            PendingKeyExchange::new(key_exchange::Role::Leader, curves, &cot_send, &cot_recv);
        let ke: Box<dyn KeyExchange<Key = KePublicKey> + Send + Sync> = Box::new(pending_ke);

        let enc_cot_send = cot_send.clone_single_flush(rcot_count_for_len(
            config.max_sent + config.max_sent_records,
        ));
        let dec_cot_send = cot_send.clone_single_flush(rcot_count_for_len(config.max_recv_online));

        let pending = match config.tls_version {
            TlsVersion::V1_2 => {
                InitPending::Tls12(Prf::new(PrfConfig::new(config.prf, MSMode::Standard)))
            }
            TlsVersion::V1_3 => InitPending::Tls13(KeySchedule13::with_mode(config.prf)),
        };

        let encrypter = MpcAesGcm::new(
            ShareConversionSender::new(OLESender::new(
                Block::random(&mut rng),
                AnySender::new(RandomizeRCOTSender::new(enc_cot_send)),
            )),
            Role::Leader,
        );
        let decrypter = MpcAesGcm::new(
            ShareConversionSender::new(OLESender::new(
                Block::random(&mut rng),
                AnySender::new(RandomizeRCOTSender::new(dec_cot_send)),
            )),
            Role::Leader,
        );

        let record_layer = RecordLayer::new(Role::Leader, encrypter, decrypter);

        let is_decrypting = !config.defer_decryption;
        Self {
            config,
            state: State::Init {
                core: MpcCore {
                    ctx,
                    vm,
                    ke: Some(ke),
                    pms_out: None,
                    record_layer,
                },
                pending,
            },
            is_decrypting,
        }
    }

    /// Allocates resources for the connection.
    pub fn alloc(&mut self) -> Result<SessionKeysVersion, MpcTlsError> {
        let State::Init { mut core, pending } = self.state.take() else {
            return Err(MpcTlsError::state("must be in init state to allocate"));
        };

        let client_random = Random::new().expect("rng is available");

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
                    let (keys, cf_vd_fut, sf_vd_fut, pms_out) = alloc_session12(
                        &mut *vm,
                        &self.config,
                        &mut **ke,
                        &mut prf,
                        &mut core.record_layer,
                    )?;

                    (
                        keys,
                        Pending::Tls12 {
                            prf,
                            cf_vd_fut,
                            sf_vd_fut,
                        },
                        pms_out,
                    )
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

        self.state = State::Setup {
            core,
            client_random,
            pending,
        };

        Ok(keys)
    }

    /// Preprocesses the connection.
    #[instrument(level = "debug", skip_all, err)]
    pub async fn preprocess(&mut self) -> Result<(), MpcTlsError> {
        let State::Setup {
            core:
                MpcCore {
                    mut ctx,
                    vm,
                    ke,
                    pms_out,
                    record_layer,
                },
            client_random,
            mut pending,
        } = self.state.take()
        else {
            return Err(MpcTlsError::state("must be in setup state to preprocess"));
        };

        let mut vm_lock = vm
            .clone()
            .try_lock_owned()
            .map_err(|_| MpcTlsError::other("VM lock is held"))?;

        let (ke, record_layer, _) = ctx
            .try_join3(
                move |ctx| {
                    Box::pin(async move {
                        let mut ke =
                            ke.ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;
                        ke.setup(ctx)
                            .await
                            .map(|_| ke)
                            .map_err(MpcTlsError::preprocess)
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        let mut record_layer = record_layer;
                        record_layer
                            .preprocess(ctx)
                            .await
                            .map(|_| record_layer)
                            .map_err(MpcTlsError::preprocess)
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        vm_lock
                            .preprocess(ctx)
                            .await
                            .map_err(MpcTlsError::preprocess)?;
                        vm_lock.flush(ctx).await.map_err(MpcTlsError::preprocess)?;

                        Ok::<_, MpcTlsError>(())
                    })
                },
            )
            .await
            .map_err(MpcTlsError::preprocess)??;

        match &mut pending {
            Pending::Tls12 { prf, .. } => {
                ctx.io_mut()
                    .send(Message::SetClientRandom(client_random.0))
                    .await?;

                prf.set_client_random(client_random.0);
            }
            Pending::Tls13 { .. } => {}
        }

        self.state = State::Ready {
            core: MpcCore {
                ctx,
                vm,
                ke: Some(ke),
                pms_out,
                record_layer,
            },
            client_random,
            pending,
            client_key: None,
        };

        Ok(())
    }

    /// Returns the TLS version the connection was configured for.
    pub(crate) fn tls_version(&self) -> TlsVersion {
        self.config.tls_version
    }

    /// Returns how long to wait for the TLS 1.3 server handshake flight after
    /// the first encrypted record arrives.
    pub(crate) fn handshake_flight_timeout(&self) -> Duration {
        self.config.handshake_flight_timeout
    }

    /// Returns whether the TLS 1.3 server flight has started arriving and has
    /// not yet been committed.
    pub(crate) fn handshake_flight_started(&self) -> bool {
        match &self.state {
            State::Active13(session) => !session.flight.is_empty() && !session.flight_decrypted,
            _ => false,
        }
    }

    /// Forces the buffered TLS 1.3 server flight to be committed and decrypted.
    ///
    /// This is used by the timeout policy when the flight has started but has
    /// not reached the normal completion boundary.
    pub(crate) async fn force_finish_handshake_flight(&mut self) -> Result<(), MpcTlsError> {
        if let State::Active13(session) = &mut self.state
            && !session.flight_decrypted
        {
            session.finish_handshake_flight().await?;
        }

        Ok(())
    }

    /// Returns if incoming messages are decrypted.
    pub fn is_decrypting(&self) -> bool {
        self.is_decrypting
    }

    /// Returns the client random.
    pub(crate) fn client_random(&self) -> Result<Random, MpcTlsError> {
        let State::Ready { client_random, .. } = &self.state else {
            return Err(MpcTlsError::state(
                "must be in ready state to get client random",
            ));
        };

        Ok(*client_random)
    }

    /// Returns the curves enabled for the key exchange.
    pub(crate) fn curves(&self) -> impl Iterator<Item = KeCurve> + '_ {
        self.config.curves.iter().copied()
    }

    /// Returns the client key share for the key exchange.
    pub(crate) fn client_key_share(&self) -> Result<PublicKey, MpcTlsError> {
        let State::Ready {
            core, client_key, ..
        } = &self.state
        else {
            return Err(MpcTlsError::state(
                "must be in ready state to get client key share",
            ));
        };

        if let Some(client_key) = client_key {
            return Ok(client_key.clone());
        }

        let ke = core
            .ke
            .as_ref()
            .ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;
        let pk = ke.client_key()?;
        Ok(PublicKey::new(
            named_group_from_curve(pk.curve()),
            pk.sec1(),
        ))
    }

    /// Returns the client key shares for every configured curve.
    ///
    /// TLS 1.3 advertises all configured key shares in the ClientHello, before
    /// the server has selected a group.
    pub(crate) fn client_key_shares(&self) -> Result<Vec<PublicKey>, MpcTlsError> {
        let State::Ready {
            core, client_key, ..
        } = &self.state
        else {
            return Err(MpcTlsError::state(
                "must be in ready state to get client key shares",
            ));
        };

        if let Some(client_key) = client_key {
            return Ok(vec![client_key.clone()]);
        }

        let ke = core
            .ke
            .as_ref()
            .ok_or_else(|| MpcTlsError::state("key exchange is not available"))?;

        ke.client_keys()?
            .into_iter()
            .map(|pk| {
                Ok(PublicKey::new(
                    named_group_from_curve(pk.curve()),
                    pk.sec1(),
                ))
            })
            .collect::<Result<Vec<_>, key_exchange::KeyExchangeError>>()
            .map_err(MpcTlsError::from)
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn get_client_finished_vd(
        &mut self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        match &mut self.state {
            State::Active12(session) => session.get_client_finished_vd(hash).await,
            State::Active13(session) => session.get_client_finished_vd(hash).await,
            state => Err(MpcTlsError::state(format!(
                "can not get client finished vd in state: {state:?}"
            ))),
        }
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn get_server_finished_vd(
        &mut self,
        hash: Vec<u8>,
    ) -> Result<Vec<u8>, MpcTlsError> {
        match &mut self.state {
            State::Active12(session) => session.get_server_finished_vd(hash).await,
            State::Active13(session) => session.get_server_finished_vd(hash).await,
            state => Err(MpcTlsError::state(format!(
                "can not get server finished vd in state: {state:?}"
            ))),
        }
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn finish_server_handshake(&mut self, h3: Vec<u8>) -> Result<(), MpcTlsError> {
        match &mut self.state {
            State::Active13(session) => session.finish_server_handshake(h3).await,
            state => Err(MpcTlsError::state(format!(
                "can not finish server handshake in state: {state:?}"
            ))),
        }
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn push_incoming(&mut self, msg: OpaqueMessage) -> Result<(), MpcTlsError> {
        match &mut self.state {
            State::Active12(session) => session.push_incoming(msg).await,
            State::Active13(session) => session.push_incoming(msg).await,
            state => Err(MpcTlsError::state(format!(
                "can not push incoming message in state: {state:?}"
            ))),
        }
    }

    pub(crate) fn next_incoming(&mut self) -> Result<Option<PlainMessage>, MpcTlsError> {
        match &mut self.state {
            State::Ready { core, .. } => Ok(core.next_decrypted()),
            State::Active12(session) => Ok(session.core.next_decrypted()),
            State::Active13(session) => session.next_incoming(),
            State::Closed { record_layer, .. } => Ok(mpc_core::decrypted(record_layer)),
            state => Err(MpcTlsError::state(format!(
                "can not pull next incoming message in state: {state:?}"
            ))),
        }
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn push_outgoing(&mut self, msg: PlainMessage) -> Result<(), MpcTlsError> {
        match &mut self.state {
            State::Active12(session) => session.push_outgoing(msg).await,
            State::Active13(session) => session.push_outgoing(msg).await,
            state => Err(MpcTlsError::state(format!(
                "can not push outgoing message in state: {state:?}"
            ))),
        }
    }

    pub(crate) fn next_outgoing(&mut self) -> Result<Option<OpaqueMessage>, MpcTlsError> {
        match &mut self.state {
            State::Ready { core, .. } => Ok(core.next_encrypted()),
            State::Active12(session) => Ok(session.core.next_encrypted()),
            State::Active13(session) => session.next_outgoing(),
            State::Closed { record_layer, .. } => Ok(mpc_core::encrypted(record_layer)),
            state => Err(MpcTlsError::state(format!(
                "can not pull next outgoing message in state: {state:?}"
            ))),
        }
    }

    pub(crate) async fn start_traffic(&mut self) -> Result<(), MpcTlsError> {
        match &mut self.state {
            State::Active12(session) => session.start_traffic().await,
            State::Active13(session) => session.start_traffic().await,
            state => Err(MpcTlsError::state(format!(
                "can not start traffic in state: {state:?}"
            ))),
        }
    }

    #[instrument(level = "debug", skip_all, err)]
    pub(crate) async fn flush(&mut self) -> Result<(), MpcTlsError> {
        match &mut self.state {
            State::Ready { .. } => {
                tracing::debug!("handshake is not complete, skipping flush");
                Ok(())
            }
            State::Active12(session) => session.core.flush_record_layer(self.is_decrypting).await,
            State::Active13(session) => session.flush(self.is_decrypting).await,
            State::Closed { .. } => Ok(()),
            state => Err(MpcTlsError::state(format!(
                "can not flush record layer in state: {state:?}"
            ))),
        }
    }

    /// Returns whether the session has no buffered TLS data.
    pub(crate) fn is_empty(&self) -> bool {
        match &self.state {
            State::Ready { .. } => true,
            State::Active12(session) => session.core.is_empty(),
            State::Active13(session) => session.is_empty(),
            State::Closed { record_layer, .. } => record_layer.is_empty(),
            _ => true,
        }
    }

    /// Returns whether an alert record is waiting to be decrypted.
    pub(crate) fn has_pending_alert(&self) -> bool {
        match &self.state {
            State::Active { core, .. } => core.record_layer.has_pending_alert(),
            _ => false,
        }
    }

    /// Closes the connection.
    #[instrument(name = "close_connection", level = "debug", skip_all, err)]
    pub(crate) async fn close_connection(&mut self) -> Result<(), MpcTlsError> {
        let (
            ctx,
            record_layer,
            transcript,
            tls12_handshake_transcript,
            tls13_handshake_transcript,
            tls13_raw,
            tls13_handshake_secrets,
        ) = match self.state.take() {
            State::Active12(session) => {
                let (ctx, record_layer, transcript, raw) = session.close().await?;
                (ctx, record_layer, transcript, raw, None, None, None)
            }
            State::Active13(session) => {
                let (ctx, record_layer, transcript, raw, handshake_raw, handshake_secrets) =
                    session.close().await?;
                (
                    ctx,
                    record_layer,
                    transcript,
                    None,
                    raw,
                    Some(handshake_raw),
                    Some(handshake_secrets),
                )
            }
            state => {
                let message = format!("can not close connection in state: {state:?}");
                self.state = state;
                return Err(MpcTlsError::state(message));
            }
        };

        self.state = State::Closed {
            ctx,
            record_layer,
            transcript,
            tls12_handshake_transcript,
            tls13_handshake_transcript,
            tls13_raw,
            tls13_handshake_secrets,
        };

        Ok(())
    }

    pub(crate) fn enable_decryption(&mut self, enable: bool) {
        self.is_decrypting = enable;
    }

    pub(crate) fn finish(&mut self) -> Option<FinishedConnection> {
        match self.state.take() {
            State::Closed {
                ctx,
                transcript,
                tls12_handshake_transcript,
                tls13_handshake_transcript,
                tls13_raw,
                tls13_handshake_secrets,
                ..
            } => Some((
                ctx,
                transcript,
                tls12_handshake_transcript,
                tls13_handshake_transcript,
                tls13_raw,
                tls13_handshake_secrets,
            )),
            state => {
                self.state = state;
                None
            }
        }
    }
}

/// Server parameters of the TLS handshake, collected by the client and
/// handed over before the session keys are computed.
#[derive(Debug)]
pub(crate) struct HandshakeData {
    /// The server random.
    pub(crate) server_random: Random,
    /// The server ephemeral public key.
    pub(crate) server_key: PublicKey,
    /// The server certificate chain and certificate metadata.
    pub(crate) server_cert_details: ServerCertDetails,
    /// The server key exchange parameters and signature.
    pub(crate) server_kx_details: ServerKxDetails,
}

/// Server parameters of the TLS 1.3 handshake.
#[derive(Debug)]
pub(crate) struct HandshakeData13 {
    /// The server random.
    pub(crate) server_random: Random,
    /// The server ephemeral public key share.
    pub(crate) server_key: PublicKey,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Init { .. } => "Init",
            Self::Setup { .. } => "Setup",
            Self::Ready { .. } => "Ready",
            Self::Active12(_) => "Active12",
            Self::Active13(_) => "Active13",
            Self::Closed { .. } => "Closed",
            Self::Error => "Error",
        })
    }
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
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

    fn make_leader(tls_version: TlsVersion) -> MpcTlsLeader {
        let config = Config::builder()
            .max_sent(0)
            .max_recv_online(0)
            .max_recv(0)
            .tls_version(tls_version)
            .build()
            .unwrap();
        let (ctx, _peer_ctx) = test_st_context(1024);
        let mut rng = StdRng::seed_from_u64(7);
        let (send, recv) = ideal_rcot(Block::random(&mut rng), Block::random(&mut rng));
        let cot_send = SharedRCOTSender::new(send);
        let cot_recv = SharedRCOTReceiver::new(recv);
        let vm: crate::Vm = Arc::new(Mutex::new(IdealVm::new()));
        MpcTlsLeader::new(config, ctx, vm, cot_send, cot_recv)
    }

    #[test]
    fn state_display_and_debug_match() {
        assert_eq!(format!("{:?}", State::Error), "Error");
        assert_eq!(format!("{}", State::Error), "Error");
    }

    #[test]
    fn fresh_leader_reports_state_errors_and_finish_none() {
        let mut leader = make_leader(TlsVersion::V1_2);
        assert!(leader.finish().is_none());
        assert!(leader.is_empty());
        assert!(leader.next_incoming().is_err());
        assert!(leader.next_outgoing().is_err());
        assert!(leader.client_key_shares().is_err());
        leader.enable_decryption(true);
        leader.set_tls13_handshake_raw(vec![1], vec![2]);
        leader.set_tls12_sf_transcript(vec![3]);
        // The state is still Init: finish remains unavailable.
        assert!(leader.finish().is_none());
    }

    #[tokio::test]
    async fn fresh_leader_rejects_async_transitions() {
        let mut leader = make_leader(TlsVersion::V1_2);
        let err = leader.close_connection().await.unwrap_err();
        assert!(
            err.to_string()
                .contains("can not close connection in state: Init")
        );
        // Calling close again after failure still sees Init because failure restores state.
        let err = leader.close_connection().await.unwrap_err();
        assert!(
            err.to_string()
                .contains("can not close connection in state: Init")
        );

        assert!(leader.flush().await.is_err());
        assert!(leader.start_traffic().await.is_err());
        assert!(leader.get_client_finished_vd(vec![0; 32]).await.is_err());
        assert!(leader.get_server_finished_vd(vec![0; 32]).await.is_err());
        assert!(leader.finish_server_handshake(vec![0; 32]).await.is_err());
    }
}
