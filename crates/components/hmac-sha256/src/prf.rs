use crate::{
    MSMode, PrfConfig, PrfError, PrfOutput, SessionKeys,
    hmac::{IPAD, OPAD, compute_partial, compute_partial_padded},
    util::merge_outputs,
};
use mpz_vm_core::{
    Vm,
    memory::{
        Array, FromRaw, ToRaw, Vector,
        binary::{Binary, U8},
    },
};
use std::fmt::Debug;
use tracing::instrument;

mod function;
use function::{PrfFunction, PrfKind};

/// PRF for computing TLS 1.2 HMAC-SHA256 PRF.
#[derive(Debug)]
pub struct Prf {
    config: PrfConfig,
    state: State,
    client_random: Option<[u8; 32]>,
}

#[derive(Debug)]
pub(crate) enum State {
    Initialized,
    Setup {
        /// `None` when running in [`MSMode::Direct`] — the master secret is
        /// supplied directly by the caller and has no PRF to flush.
        master_secret: Option<Box<PrfFunction>>,
        key_expansion: Box<PrfFunction>,
        client_finished: Box<PrfFunction>,
        server_finished: Box<PrfFunction>,
    },
    Complete,
    Error,
}

impl State {
    pub(crate) fn take(&mut self) -> State {
        std::mem::replace(self, State::Error)
    }
}

impl Prf {
    /// Creates a new instance of the PRF.
    ///
    /// # Arguments
    ///
    /// * `config` - The PRF configuration.
    pub fn new(config: PrfConfig) -> Prf {
        Self {
            config,
            state: State::Initialized,
            client_random: None,
        }
    }

    /// Allocates resources for the PRF, deriving the master secret from a
    /// pre-master secret.
    ///
    /// Use this when [`PrfConfig::ms`] is [`MSMode::Standard`] or
    /// [`MSMode::Extended`].
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `pms` - The pre-master secret, zero-padded to a 64-byte SHA-256 block.
    #[instrument(level = "debug", skip_all, err)]
    pub fn alloc_pms(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms: Array<U8, 64>,
    ) -> Result<PrfOutput, PrfError> {
        if matches!(self.config.ms, MSMode::Direct) {
            return Err(PrfError::config(
                "alloc_pms called with MSMode::Direct; use alloc_ms",
            ));
        }

        let State::Initialized = self.state.take() else {
            return Err(PrfError::state("PRF not in initialized state"));
        };

        let pms: Vector<U8> = pms.into();

        let outer_partial_pms = compute_partial_padded(vm, pms, OPAD)?;
        let inner_partial_pms = compute_partial_padded(vm, pms, IPAD)?;

        let kind = PrfKind::MasterSecret {
            extended: matches!(self.config.ms, MSMode::Extended),
        };
        let master_secret = PrfFunction::alloc(
            self.config.network,
            kind,
            vm,
            outer_partial_pms,
            inner_partial_pms,
        )?;
        let ms = master_secret.output();
        let ms = merge_outputs(vm, ms, 48)?;

        self.alloc_post_ms(vm, ms, Some(Box::new(master_secret)))
    }

    /// Allocates resources for the PRF using a caller-supplied master secret,
    /// skipping the PMS → MS derivation.
    ///
    /// Use this when [`PrfConfig::ms`] is [`MSMode::Direct`].
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `ms` - The master secret.
    #[instrument(level = "debug", skip_all, err)]
    pub fn alloc_ms(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        ms: Array<U8, 48>,
    ) -> Result<PrfOutput, PrfError> {
        if !matches!(self.config.ms, MSMode::Direct) {
            return Err(PrfError::config(
                "alloc_ms called without MSMode::Direct; use alloc_pms",
            ));
        }

        let State::Initialized = self.state.take() else {
            return Err(PrfError::state("PRF not in initialized state"));
        };

        let ms: Vector<U8> = ms.into();
        self.alloc_post_ms(vm, ms, None)
    }

    fn alloc_post_ms(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        ms: Vector<U8>,
        master_secret: Option<Box<PrfFunction>>,
    ) -> Result<PrfOutput, PrfError> {
        let outer_partial_ms = compute_partial(vm, ms, OPAD)?;
        let inner_partial_ms = compute_partial(vm, ms, IPAD)?;

        let key_expansion = PrfFunction::alloc(
            self.config.network,
            PrfKind::KeyExpansion,
            vm,
            outer_partial_ms.clone(),
            inner_partial_ms.clone(),
        )?;
        let client_finished = PrfFunction::alloc(
            self.config.network,
            PrfKind::ClientFinished,
            vm,
            outer_partial_ms.clone(),
            inner_partial_ms.clone(),
        )?;
        let server_finished = PrfFunction::alloc(
            self.config.network,
            PrfKind::ServerFinished,
            vm,
            outer_partial_ms.clone(),
            inner_partial_ms.clone(),
        )?;

        let keys = get_session_keys(key_expansion.output(), vm)?;
        let cf_vd = get_client_finished_vd(client_finished.output(), vm)?;
        let sf_vd = get_server_finished_vd(server_finished.output(), vm)?;

        let output = PrfOutput { keys, cf_vd, sf_vd };

        self.state = State::Setup {
            master_secret,
            key_expansion: Box::new(key_expansion),
            client_finished: Box::new(client_finished),
            server_finished: Box::new(server_finished),
        };

        Ok(output)
    }

    /// Sets the client random.
    ///
    /// # Arguments
    ///
    /// * `random` - The client random.
    #[instrument(level = "debug", skip_all)]
    pub fn set_client_random(&mut self, random: [u8; 32]) {
        self.client_random = Some(random);
    }

    /// Sets the server random.
    ///
    /// # Arguments
    ///
    /// * `random` - The server random.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_server_random(&mut self, random: [u8; 32]) -> Result<(), PrfError> {
        let State::Setup {
            master_secret,
            key_expansion,
            ..
        } = &mut self.state
        else {
            return Err(PrfError::state("PRF not set up"));
        };

        let client_random = self
            .client_random
            .expect("Client random should have been set by now");
        let server_random = random;

        if matches!(self.config.ms, MSMode::Standard) {
            let master_secret = master_secret
                .as_mut()
                .expect("master_secret circuit should be set in MSMode::Standard");
            let mut seed_ms = client_random.to_vec();
            seed_ms.extend_from_slice(&server_random);
            master_secret.set_start_seed(seed_ms);
        }

        let mut seed_ke = server_random.to_vec();
        seed_ke.extend_from_slice(&client_random);
        key_expansion.set_start_seed(seed_ke);

        Ok(())
    }

    /// Sets the session hash.
    ///
    /// This is used for Extended Master Secret (RFC 7627).
    ///
    /// # Arguments
    ///
    /// * `seed` - The session hash.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_session_hash(&mut self, seed: Vec<u8>) -> Result<(), PrfError> {
        let State::Setup { master_secret, .. } = &mut self.state else {
            return Err(PrfError::state("PRF not set up"));
        };

        if !matches!(self.config.ms, MSMode::Extended) {
            return Err(PrfError::config(
                "session hash should only be set in EMS mode",
            ));
        }

        let master_secret = master_secret
            .as_mut()
            .expect("master_secret circuit should be set in MSMode::Extended");
        master_secret.set_start_seed(seed);
        Ok(())
    }

    /// Sets the client finished handshake hash.
    ///
    /// # Arguments
    ///
    /// * `handshake_hash` - The handshake transcript hash.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_cf_hash(&mut self, handshake_hash: [u8; 32]) -> Result<(), PrfError> {
        let State::Setup {
            client_finished, ..
        } = &mut self.state
        else {
            return Err(PrfError::state("PRF not setup"));
        };

        let seed_cf = handshake_hash.to_vec();
        client_finished.set_start_seed(seed_cf);

        Ok(())
    }

    /// Sets the server finished handshake hash.
    ///
    /// # Arguments
    ///
    /// * `handshake_hash` - The handshake transcript hash.
    #[instrument(level = "debug", skip_all, err)]
    pub fn set_sf_hash(&mut self, handshake_hash: [u8; 32]) -> Result<(), PrfError> {
        let State::Setup {
            server_finished, ..
        } = &mut self.state
        else {
            return Err(PrfError::state("PRF not setup"));
        };

        let seed_sf = handshake_hash.to_vec();
        server_finished.set_start_seed(seed_sf);

        Ok(())
    }

    /// Returns if the PRF needs to be flushed.
    pub fn wants_flush(&self) -> bool {
        match &self.state {
            State::Initialized => false,
            State::Setup {
                master_secret,
                key_expansion,
                client_finished,
                server_finished,
            } => {
                master_secret.as_ref().is_some_and(|ms| ms.wants_flush())
                    || key_expansion.wants_flush()
                    || client_finished.wants_flush()
                    || server_finished.wants_flush()
            }
            State::Complete => false,
            State::Error => false,
        }
    }

    /// Flushes the PRF.
    pub fn flush(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), PrfError> {
        self.state = match self.state.take() {
            State::Setup {
                mut master_secret,
                mut key_expansion,
                mut client_finished,
                mut server_finished,
            } => {
                if let Some(ms) = master_secret.as_mut()
                    && ms.wants_flush()
                {
                    ms.flush(vm)?;
                }
                if key_expansion.wants_flush() {
                    key_expansion.flush(vm)?;
                }
                if client_finished.wants_flush() {
                    client_finished.flush(vm)?;
                }
                if server_finished.wants_flush() {
                    server_finished.flush(vm)?;
                }

                let ms_done = master_secret.as_ref().is_none_or(|ms| ms.is_done());
                if ms_done
                    && key_expansion.is_done()
                    && client_finished.is_done()
                    && server_finished.is_done()
                {
                    State::Complete
                } else {
                    State::Setup {
                        master_secret,
                        key_expansion,
                        client_finished,
                        server_finished,
                    }
                }
            }
            other => other,
        };

        Ok(())
    }
}

fn get_session_keys(
    output: Vec<Array<U8, 32>>,
    vm: &mut dyn Vm<Binary>,
) -> Result<SessionKeys, PrfError> {
    let mut keys = merge_outputs(vm, output, 40)?;
    debug_assert!(keys.len() == 40, "session keys len should be 40");

    let server_iv = Array::<U8, 4>::try_from(keys.split_off(36)).unwrap();
    let client_iv = Array::<U8, 4>::try_from(keys.split_off(32)).unwrap();
    let server_write_key = Array::<U8, 16>::try_from(keys.split_off(16)).unwrap();
    let client_write_key = Array::<U8, 16>::try_from(keys).unwrap();

    let session_keys = SessionKeys {
        client_write_key,
        server_write_key,
        client_iv,
        server_iv,
    };

    Ok(session_keys)
}

fn get_client_finished_vd(
    output: Vec<Array<U8, 32>>,
    vm: &mut dyn Vm<Binary>,
) -> Result<Array<U8, 12>, PrfError> {
    let cf_vd = merge_outputs(vm, output, 12)?;
    let cf_vd = <Array<U8, 12> as FromRaw<Binary>>::from_raw(cf_vd.to_raw());

    Ok(cf_vd)
}

fn get_server_finished_vd(
    output: Vec<Array<U8, 32>>,
    vm: &mut dyn Vm<Binary>,
) -> Result<Array<U8, 12>, PrfError> {
    let sf_vd = merge_outputs(vm, output, 12)?;
    let sf_vd = <Array<U8, 12> as FromRaw<Binary>>::from_raw(sf_vd.to_raw());

    Ok(sf_vd)
}
