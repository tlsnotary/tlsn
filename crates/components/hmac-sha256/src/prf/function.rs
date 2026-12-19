//! P_hash for the TLS 1.2 PRF, in Normal or Reduced mode.
//!
//! Both modes run the same `A(i)`/`P(i)` schedule. They differ only in how a
//! message's inner HMAC block is produced:
//!
//! * Normal: the inner compression runs in the VM on a public message ref.
//! * Reduced: `inner_partial` is revealed once and each message is hashed
//!   locally, leaving only the outer compression in the VM.

use crate::{NetworkMode, PrfError, hmac::hmac_sha256, sha256, state_to_bytes};
use mpz_core::bitvec::BitVec;
use mpz_hash::sha256::Sha256;
use mpz_vm_core::{
    Vm,
    memory::{
        Array, DecodeFutureTyped, MemoryExt, Vector, ViewExt,
        binary::{Binary, U8},
    },
};
use std::collections::VecDeque;

/// The PRF outputs used by TLS 1.2, with their labels and lengths.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PrfKind {
    MasterSecret { extended: bool },
    KeyExpansion,
    ClientFinished,
    ServerFinished,
}

impl PrfKind {
    pub(crate) fn label(self) -> &'static [u8] {
        match self {
            Self::MasterSecret { extended: false } => b"master secret",
            Self::MasterSecret { extended: true } => b"extended master secret",
            Self::KeyExpansion => b"key expansion",
            Self::ClientFinished => b"client finished",
            Self::ServerFinished => b"server finished",
        }
    }

    pub(crate) fn output_len(self) -> usize {
        match self {
            Self::MasterSecret { .. } => 48,
            Self::KeyExpansion => 40,
            Self::ClientFinished | Self::ServerFinished => 12,
        }
    }

    pub(crate) fn seed_len(self) -> usize {
        match self {
            Self::MasterSecret { extended: false } => 64,
            Self::MasterSecret { extended: true } => 32,
            Self::KeyExpansion => 64,
            Self::ClientFinished | Self::ServerFinished => 32,
        }
    }
}

#[derive(Debug)]
pub(crate) struct PrfFunction {
    /// The PRF label, e.g. `"master secret"` or `"key expansion"`.
    label: &'static [u8],
    /// Number of 32-byte `P_hash` blocks needed for the output length.
    iterations: usize,
    /// `label || seed`, set by [`Self::set_start_seed`] once the caller knows
    /// the handshake inputs.
    start_seed_label: Option<Vec<u8>>,
    /// Mode-specific evaluation state.
    state: State,
    /// Preallocated `A(i)` evaluations. Their outputs are chained into the
    /// next round; Reduced mode also consumes them in order while flushing.
    a: VecDeque<Eval>,
    /// Preallocated `P(i)` evaluations whose outputs form the PRF result.
    p: VecDeque<Eval>,
    /// Public `label || seed` VM reference, assigned on flush in Normal mode.
    seed_label_ref: Option<Vector<U8>>,
}

#[derive(Debug)]
enum State {
    Normal { computing: bool },
    Reduced(ReducedState),
}

#[derive(Debug)]
enum ReducedState {
    InnerPartial {
        inner_partial: DecodeFutureTyped<BitVec, [u32; 8]>,
    },
    ComputeA {
        iter: usize,
        inner_partial: [u32; 8],
        msg: Vec<u8>,
    },
    ComputeP {
        iter: usize,
        inner_partial: [u32; 8],
        a_output: DecodeFutureTyped<BitVec, [u8; 32]>,
    },
    Done,
}

/// One HMAC evaluation in the P_hash schedule.
#[derive(Debug)]
struct Eval {
    inner_local: Array<U8, 32>,
    output: Array<U8, 32>,
    /// Reduced-mode `A(i)` outputs must be decoded for the next local hash.
    decoded: Option<DecodeFutureTyped<BitVec, [u8; 32]>>,
}

impl Eval {
    fn normal(
        vm: &mut dyn Vm<Binary>,
        outer_partial: Sha256,
        mut inner_partial: Sha256,
        msg: &[Vector<U8>],
    ) -> Result<Self, PrfError> {
        msg.iter().for_each(|m| inner_partial.update(m));
        inner_partial.compress(vm)?;
        let inner_local = inner_partial.finalize(vm)?;
        let output = hmac_sha256(vm, outer_partial, inner_local)?;

        Ok(Self {
            inner_local,
            output,
            decoded: None,
        })
    }

    fn reduced(vm: &mut dyn Vm<Binary>, outer_partial: Sha256) -> Result<Self, PrfError> {
        let inner_local: Array<U8, 32> = vm.alloc().map_err(PrfError::vm)?;
        vm.mark_public(inner_local).map_err(PrfError::vm)?;
        let output = hmac_sha256(vm, outer_partial, inner_local)?;

        Ok(Self {
            inner_local,
            output,
            decoded: None,
        })
    }
}

impl PrfFunction {
    pub(crate) fn alloc(
        network: NetworkMode,
        kind: PrfKind,
        vm: &mut dyn Vm<Binary>,
        outer_partial: Sha256,
        inner_partial: Sha256,
    ) -> Result<Self, PrfError> {
        let label = kind.label();
        let output_len = kind.output_len();
        let seed_len = kind.seed_len();
        assert!(output_len > 0, "cannot compute 0 bytes for prf");

        let iterations = output_len.div_ceil(32);
        let mut a = VecDeque::with_capacity(iterations);
        let mut p = VecDeque::with_capacity(iterations);

        let (state, seed_label_ref) = match network {
            NetworkMode::Normal => {
                let seed_label_ref: Vector<U8> =
                    vm.alloc_vec(label.len() + seed_len).map_err(PrfError::vm)?;
                vm.mark_public(seed_label_ref).map_err(PrfError::vm)?;

                let mut msg_a = seed_label_ref;
                for _ in 0..iterations {
                    let a_eval =
                        Eval::normal(vm, outer_partial.clone(), inner_partial.clone(), &[msg_a])?;
                    msg_a = Vector::<U8>::from(a_eval.output);
                    a.push_back(a_eval);

                    let p_eval = Eval::normal(
                        vm,
                        outer_partial.clone(),
                        inner_partial.clone(),
                        &[msg_a, seed_label_ref],
                    )?;
                    p.push_back(p_eval);
                }

                (State::Normal { computing: true }, Some(seed_label_ref))
            }
            NetworkMode::Reduced => {
                let (inner_partial, _) = inner_partial
                    .state()
                    .expect("state should be set for inner_partial");
                let inner_partial = vm.decode(inner_partial).map_err(PrfError::vm)?;

                for _ in 0..iterations {
                    // A(i) must be revealed before the next local hash.
                    let mut a_eval = Eval::reduced(vm, outer_partial.clone())?;
                    a_eval.decoded = Some(vm.decode(a_eval.output).map_err(PrfError::vm)?);
                    a.push_back(a_eval);

                    p.push_back(Eval::reduced(vm, outer_partial.clone())?);
                }

                (
                    State::Reduced(ReducedState::InnerPartial { inner_partial }),
                    None,
                )
            }
        };

        Ok(Self {
            label,
            iterations,
            start_seed_label: None,
            state,
            a,
            p,
            seed_label_ref,
        })
    }

    pub(crate) fn wants_flush(&self) -> bool {
        !self.is_done() && self.start_seed_label.is_some()
    }

    pub(crate) fn flush(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), PrfError> {
        loop {
            let Self {
                state,
                a,
                p,
                start_seed_label,
                seed_label_ref,
                iterations,
                ..
            } = self;

            match state {
                State::Normal { computing } => {
                    if *computing {
                        let seed_ref = seed_label_ref
                            .as_ref()
                            .expect("normal PRF has a seed label reference");
                        let value = start_seed_label
                            .clone()
                            .expect("Start seed should have been set");

                        vm.assign(*seed_ref, value).map_err(PrfError::vm)?;
                        vm.commit(*seed_ref).map_err(PrfError::vm)?;

                        *computing = false;
                    }

                    return Ok(());
                }
                State::Reduced(ReducedState::InnerPartial { inner_partial }) => {
                    let Some(inner_partial) = inner_partial.try_recv().map_err(PrfError::vm)?
                    else {
                        return Ok(());
                    };

                    let msg = start_seed_label
                        .clone()
                        .expect("Start seed should have been set");
                    *state = State::Reduced(ReducedState::ComputeA {
                        iter: 1,
                        inner_partial,
                        msg,
                    });
                }
                State::Reduced(ReducedState::ComputeA {
                    iter,
                    inner_partial,
                    msg,
                }) => {
                    let iter = *iter;
                    let inner_partial = *inner_partial;
                    let msg = msg.clone();

                    let eval = a.pop_front().expect("Prf AHash should be present");
                    assign_inner_local(vm, eval.inner_local, inner_partial, &msg)?;
                    let a_output = eval
                        .decoded
                        .expect("AHash output should have a decode future");

                    *state = State::Reduced(ReducedState::ComputeP {
                        iter,
                        inner_partial,
                        a_output,
                    });
                }
                State::Reduced(ReducedState::ComputeP {
                    iter,
                    inner_partial,
                    a_output,
                }) => {
                    let Some(a_output) = a_output.try_recv().map_err(PrfError::vm)? else {
                        return Ok(());
                    };
                    let iter = *iter;
                    let inner_partial = *inner_partial;

                    let p_eval = p.pop_front().expect("Prf PHash should be present");
                    let mut msg = a_output.to_vec();
                    msg.extend_from_slice(
                        start_seed_label
                            .as_ref()
                            .expect("Start seed should have been set"),
                    );
                    assign_inner_local(vm, p_eval.inner_local, inner_partial, &msg)?;

                    if iter == *iterations {
                        *state = State::Reduced(ReducedState::Done);
                    } else {
                        *state = State::Reduced(ReducedState::ComputeA {
                            iter: iter + 1,
                            inner_partial,
                            msg: a_output.to_vec(),
                        });
                    }
                }
                State::Reduced(ReducedState::Done) => return Ok(()),
            }
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        match &self.state {
            State::Normal { computing } => !*computing,
            State::Reduced(ReducedState::Done) => true,
            State::Reduced(_) => false,
        }
    }

    pub(crate) fn set_start_seed(&mut self, seed: Vec<u8>) {
        let mut start_seed_label = self.label.to_vec();
        start_seed_label.extend_from_slice(&seed);

        self.start_seed_label = Some(start_seed_label);
    }

    pub(crate) fn output(&self) -> Vec<Array<U8, 32>> {
        self.p.iter().map(|p| p.output).collect()
    }
}

fn assign_inner_local(
    vm: &mut dyn Vm<Binary>,
    inner_local: Array<U8, 32>,
    inner_partial: [u32; 8],
    msg: &[u8],
) -> Result<(), PrfError> {
    let value = state_to_bytes(sha256(inner_partial, 64, msg));

    vm.assign(inner_local, value).map_err(PrfError::vm)?;
    vm.commit(inner_local).map_err(PrfError::vm)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        MSMode, NetworkMode, PrfConfig,
        hmac::compute_partial,
        prf::function::{PrfFunction, PrfKind},
        test_utils::phash,
    };
    use mpz_common::context::test_st_context;
    use mpz_ideal_vm::IdealVm;
    use mpz_vm_core::{
        Execute,
        memory::{Array, MemoryExt, ViewExt, binary::U8},
    };
    use rand::{RngExt, rngs::ThreadRng};

    const IPAD: [u8; 64] = [0x36; 64];
    const OPAD: [u8; 64] = [0x5c; 64];

    #[tokio::test]
    async fn test_phash_reduced() {
        let config = PrfConfig::new(NetworkMode::Reduced, MSMode::Standard);
        test_phash(config).await;
    }

    #[tokio::test]
    async fn test_phash_reduced_ems() {
        let config = PrfConfig::new(NetworkMode::Reduced, MSMode::Extended);
        test_phash(config).await;
    }

    #[tokio::test]
    async fn test_phash_normal() {
        let config = PrfConfig::new(NetworkMode::Normal, MSMode::Standard);
        test_phash(config).await;
    }

    #[tokio::test]
    async fn test_phash_normal_ems() {
        let config = PrfConfig::new(NetworkMode::Normal, MSMode::Extended);
        test_phash(config).await;
    }

    async fn test_phash(config: PrfConfig) {
        let mut rng = ThreadRng::default();

        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut leader = IdealVm::new();
        let mut follower = IdealVm::new();

        let key: [u8; 32] = rng.random();

        let kind = match config.ms {
            MSMode::Standard => PrfKind::MasterSecret { extended: false },
            MSMode::Extended => PrfKind::MasterSecret { extended: true },
            MSMode::Direct => unreachable!("test_phash is never parameterised with MSMode::Direct"),
        };
        let label = kind.label();
        let seed_len = kind.seed_len();
        let start_seed: Vec<u8> = vec![42; seed_len];

        let mut label_seed = label.to_vec();
        label_seed.extend_from_slice(&start_seed);
        let iterations = kind.output_len().div_ceil(32);

        let leader_key: Array<U8, 32> = leader.alloc().unwrap();
        leader.mark_public(leader_key).unwrap();
        leader.assign(leader_key, key).unwrap();
        leader.commit(leader_key).unwrap();

        let outer_partial_leader = compute_partial(&mut leader, leader_key.into(), OPAD).unwrap();
        let inner_partial_leader = compute_partial(&mut leader, leader_key.into(), IPAD).unwrap();

        let mut prf = PrfFunction::alloc(
            config.network,
            kind,
            &mut leader,
            outer_partial_leader,
            inner_partial_leader,
        )
        .unwrap();
        prf.set_start_seed(start_seed.clone());

        let mut prf_out_leader = vec![];
        for p in prf.output() {
            let p_out = leader.decode(p).unwrap();
            prf_out_leader.push(p_out)
        }

        let follower_key: Array<U8, 32> = follower.alloc().unwrap();
        follower.mark_public(follower_key).unwrap();
        follower.assign(follower_key, key).unwrap();
        follower.commit(follower_key).unwrap();

        let outer_partial_follower =
            compute_partial(&mut follower, follower_key.into(), OPAD).unwrap();
        let inner_partial_follower =
            compute_partial(&mut follower, follower_key.into(), IPAD).unwrap();

        let mut prf_follower = PrfFunction::alloc(
            config.network,
            kind,
            &mut follower,
            outer_partial_follower,
            inner_partial_follower,
        )
        .unwrap();
        prf_follower.set_start_seed(start_seed.clone());

        let mut prf_out_follower = vec![];
        for p in prf_follower.output() {
            let p_out = follower.decode(p).unwrap();
            prf_out_follower.push(p_out)
        }

        while prf.wants_flush() || prf_follower.wants_flush() {
            tokio::try_join!(
                async {
                    prf.flush(&mut leader).unwrap();
                    leader.execute_all(&mut ctx_a).await
                },
                async {
                    prf_follower.flush(&mut follower).unwrap();
                    follower.execute_all(&mut ctx_b).await
                }
            )
            .unwrap();
        }

        assert_eq!(prf_out_leader.len(), iterations);
        assert_eq!(prf_out_leader.len(), prf_out_follower.len());

        let prf_result_leader: Vec<u8> = prf_out_leader
            .iter_mut()
            .flat_map(|p| p.try_recv().unwrap().unwrap())
            .collect();
        let prf_result_follower: Vec<u8> = prf_out_follower
            .iter_mut()
            .flat_map(|p| p.try_recv().unwrap().unwrap())
            .collect();

        let expected = phash(key.to_vec(), &label_seed, iterations);

        assert_eq!(prf_result_leader, prf_result_follower);
        assert_eq!(prf_result_leader, expected)
    }
}
