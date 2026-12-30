//! This module implements the key exchange logic.

use std::{fmt::Debug, sync::Arc};

use async_trait::async_trait;
use rand::{distr::StandardUniform, prelude::Distribution};
use serio::{sink::SinkExt, stream::IoStreamExt};
use tokio::sync::Mutex;
use tracing::instrument;

use mpz_common::{Context, Flush};
use mpz_core::{Block, bitvec::BitVec};
use mpz_memory_core::{
    Array, DecodeFutureTyped, FromRaw, MemoryExt, Vector, ViewExt,
    binary::{Binary, U8},
};
use mpz_ole::{Receiver as OLEReceiver, Sender as OLESender};
use mpz_ot::{
    rcot::{RCOTReceiver, RCOTSender},
    rot::{
        any::{AnyReceiver, AnySender},
        randomize::{RandomizeRCOTReceiver, RandomizeRCOTSender},
    },
};
use mpz_share_conversion::{
    AdditiveToMultiplicative, MultiplicativeToAdditive, ShareConversionReceiver,
    ShareConversionSender, ShareConvert,
};
use mpz_vm_core::{CallBuilder, CallableExt, Vm};

use crate::{
    KeyExchange, KeyExchangeError, KeyExchangeField, PublicKey as KePublicKey, Role,
    circuit::{build_pms_circuit, build_pms_pad_circuit},
    point_addition::derive_x_coord_share,
};

/// Share-conversion sender built from an RCOT sender.
type SenderConverter<S, F> =
    ShareConversionSender<OLESender<AnySender<RandomizeRCOTSender<S>>, F>, F>;

/// Share-conversion receiver built from an RCOT receiver.
type ReceiverConverter<R, F> =
    ShareConversionReceiver<OLEReceiver<AnyReceiver<RandomizeRCOTReceiver<R>>, F>, F>;

fn sender_converter<S, F>(cot: S) -> SenderConverter<S, F> {
    ShareConversionSender::new(OLESender::new(
        Block::random(&mut rand::rng()),
        AnySender::new(RandomizeRCOTSender::new(cot)),
    ))
}

fn receiver_converter<R, F>(cot: R) -> ReceiverConverter<R, F> {
    ShareConversionReceiver::new(OLEReceiver::new(AnyReceiver::new(
        RandomizeRCOTReceiver::new(cot),
    )))
}

/// VM-side resources produced by [`KeyExchange::alloc_vm`] and consumed by
/// [`KeyExchange::assign`].
///
/// These are kept separate from [`State`] because they can be allocated
/// independently of the MPC resources, in either order.
#[derive(Debug)]
struct VmResources {
    share_a0: Vector<U8>,
    share_b0: Vector<U8>,
    share_a1: Vector<U8>,
    share_b1: Vector<U8>,
    eq: Vector<U8>,
}

/// MPC-side progress of the protocol.
///
/// This is independent of whether the VM resources have been allocated: a key
/// exchange can be [`Allocated`](Self::Allocated), [`Setup`](Self::Setup) or
/// [`Computed`](Self::Computed) without a VM allocation, and the VM resources
/// can be allocated at any point before [`assign`](KeyExchange::assign).
#[derive(Debug)]
enum State<F: KeyExchangeField> {
    /// No MPC resources have been allocated yet.
    Initialized,
    /// MPC resources are allocated; the protocol has not started.
    Allocated,
    /// `setup` is complete.
    Setup {
        follower_key: F::PublicKey,
    },
    /// `compute_shares` is complete.
    Computed {
        pms_0: F,
        pms_1: F,
    },
    /// `assign` is complete.
    EqualityCheck {
        eq: DecodeFutureTyped<BitVec, Vec<u8>>,
    },
    Complete,
    Error,
}

impl<F: KeyExchangeField> State<F> {
    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::Error)
    }
}

/// An MPC key exchange protocol.
///
/// The field is a type parameter so that the share conversion and PMS
/// arithmetic use the curve's base field.
#[derive(Debug)]
pub struct MpcKeyExchange<F, C0, C1>
where
    F: KeyExchangeField,
{
    /// Share conversion protocol 0.
    converter_0: Arc<Mutex<C0>>,
    /// Share conversion protocol 1.
    converter_1: Arc<Mutex<C1>>,
    role: Role,
    /// The MPC-side state of the protocol.
    state: State<F>,
    /// VM-side resources, allocated independently of [`Self::state`].
    vm_resources: Option<VmResources>,
    /// This party's private key.
    private_key: F::SecretKey,
    /// Server's public key.
    server_key: Option<F::PublicKey>,
}

impl<F, C0, C1> MpcKeyExchange<F, C0, C1>
where
    F: KeyExchangeField,
    C0: ShareConvert<F> + Flush + Send + 'static,
    C1: ShareConvert<F> + Flush + Send + 'static,
{
    /// Creates a new [`MpcKeyExchange`] for the given field.
    pub fn new_with_field(role: Role, converter_0: C0, converter_1: C1) -> Self {
        let private_key = F::random_secret();

        Self {
            converter_0: Arc::new(Mutex::new(converter_0)),
            converter_1: Arc::new(Mutex::new(converter_1)),
            role,
            state: State::Initialized,
            vm_resources: None,
            private_key,
            server_key: None,
        }
    }

    /// Creates a new [`MpcKeyExchange`] from pre-built share converters.
    pub fn from_converters(role: Role, converter_0: C0, converter_1: C1) -> Self {
        Self::new_with_field(role, converter_0, converter_1)
    }

    fn alloc_mpc_impl(&mut self) -> Result<(), KeyExchangeError> {
        let State::Initialized = self.state.take() else {
            return Err(KeyExchangeError::state(
                "MPC resources are already allocated or the protocol has started",
            ));
        };

        let mut converter_0 = self.converter_0.try_lock().unwrap();
        let mut converter_1 = self.converter_1.try_lock().unwrap();

        // 2 A2M, 1 M2A.
        MultiplicativeToAdditive::alloc(&mut *converter_0, 1)
            .map_err(KeyExchangeError::share_conversion)?;
        MultiplicativeToAdditive::alloc(&mut *converter_1, 1)
            .map_err(KeyExchangeError::share_conversion)?;

        AdditiveToMultiplicative::alloc(&mut *converter_0, 2)
            .map_err(KeyExchangeError::share_conversion)?;
        AdditiveToMultiplicative::alloc(&mut *converter_1, 2)
            .map_err(KeyExchangeError::share_conversion)?;

        self.state = State::Allocated;

        Ok(())
    }

    fn alloc_vm_impl(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms_out: Array<U8, 64>,
    ) -> Result<(), KeyExchangeError> {
        if self.vm_resources.is_some() {
            return Err(KeyExchangeError::state(
                "VM resources are already allocated",
            ));
        }

        // The VM resources can be allocated at any point before `assign`.
        match &self.state {
            State::Initialized
            | State::Allocated
            | State::Setup { .. }
            | State::Computed { .. } => {}
            _ => {
                return Err(KeyExchangeError::state(
                    "cannot allocate VM resources after assignment",
                ));
            }
        }

        match alloc_vm_resources::<F>(self.role, vm, pms_out) {
            Ok(resources) => {
                self.vm_resources = Some(resources);
                Ok(())
            }
            Err(err) => {
                // Allocation is not retryable once the VM state was touched.
                self.state = State::Error;
                Err(err)
            }
        }
    }

    fn set_server_key_impl(&mut self, server_key: F::PublicKey) {
        self.server_key = Some(server_key);
    }

    fn server_key_impl(&self) -> Option<F::PublicKey> {
        self.server_key.clone()
    }

    fn client_key_impl(&self) -> Result<F::PublicKey, KeyExchangeError> {
        let Role::Leader = self.role else {
            return Err(KeyExchangeError::role("follower does not learn client key"));
        };

        let State::Setup { follower_key } = &self.state else {
            return Err(KeyExchangeError::state(
                "leader should be in setup state for returning the client key",
            ));
        };

        let public_key = F::public_key(&self.private_key);

        F::key_combine(&public_key, follower_key)
    }

    async fn setup_impl(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError> {
        let State::Allocated = self.state.take() else {
            return Err(KeyExchangeError::state(
                "setup requires the MPC resources to be allocated first",
            ));
        };

        let public_key = F::public_key(&self.private_key);
        let public_key_bytes = F::key_to_sec1(&public_key);
        let role = self.role;
        let mut converter_0 = self.converter_0.clone().try_lock_owned().unwrap();
        let mut converter_1 = self.converter_1.clone().try_lock_owned().unwrap();

        let (follower_key, _, _) = ctx
            .try_join3(
                move |ctx| {
                    Box::pin(async move {
                        let bytes = match role {
                            Role::Leader => ctx.io_mut().expect_next().await?,
                            Role::Follower => {
                                ctx.io_mut().send(public_key_bytes.clone()).await?;
                                public_key_bytes
                            }
                        };

                        F::key_from_sec1(&bytes)
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        converter_0
                            .flush(ctx)
                            .await
                            .map_err(KeyExchangeError::share_conversion)
                    })
                },
                move |ctx| {
                    Box::pin(async move {
                        converter_1
                            .flush(ctx)
                            .await
                            .map_err(KeyExchangeError::share_conversion)
                    })
                },
            )
            .await??;

        self.state = State::Setup { follower_key };

        Ok(())
    }

    async fn compute_shares_impl(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError> {
        let State::Setup { .. } = self.state.take() else {
            return Err(KeyExchangeError::state(
                "cannot compute shares before performing setup",
            ));
        };

        let server_key = self
            .server_key
            .clone()
            .ok_or_else(|| KeyExchangeError::role("server key is not set"))?;

        let (pms_0, pms_1) = compute_ec_shares::<F, C0, C1>(
            ctx,
            self.role,
            self.converter_0.clone(),
            self.converter_1.clone(),
            self.private_key.clone(),
            server_key,
        )
        .await?;

        self.state = State::Computed { pms_0, pms_1 };

        Ok(())
    }

    fn assign_impl(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), KeyExchangeError> {
        // Check this before transitioning the state, so that a missing VM
        // allocation does not poison an otherwise valid exchange.
        if self.vm_resources.is_none() {
            return Err(KeyExchangeError::state(
                "assign requires the VM resources to be allocated first",
            ));
        }

        let State::Computed { pms_0, pms_1 } = self.state.take() else {
            return Err(KeyExchangeError::state(
                "should be in Computed state to assign pms",
            ));
        };

        let VmResources {
            share_a0,
            share_b0,
            share_a1,
            share_b1,
            eq,
        } = self
            .vm_resources
            .take()
            .expect("VM resources checked above");

        let share_0_bytes = pms_0.to_be_bytes();
        let share_1_bytes = pms_1.to_be_bytes();

        match self.role {
            Role::Leader => {
                vm.assign(share_a0, share_0_bytes)
                    .map_err(KeyExchangeError::vm)?;
                vm.commit(share_a0).map_err(KeyExchangeError::vm)?;

                vm.assign(share_a1, share_1_bytes)
                    .map_err(KeyExchangeError::vm)?;
                vm.commit(share_a1).map_err(KeyExchangeError::vm)?;

                vm.commit(share_b0).map_err(KeyExchangeError::vm)?;
                vm.commit(share_b1).map_err(KeyExchangeError::vm)?;
            }
            Role::Follower => {
                vm.assign(share_b0, share_0_bytes)
                    .map_err(KeyExchangeError::vm)?;
                vm.commit(share_b0).map_err(KeyExchangeError::vm)?;

                vm.assign(share_b1, share_1_bytes)
                    .map_err(KeyExchangeError::vm)?;
                vm.commit(share_b1).map_err(KeyExchangeError::vm)?;

                vm.commit(share_a0).map_err(KeyExchangeError::vm)?;
                vm.commit(share_a1).map_err(KeyExchangeError::vm)?;
            }
        }

        let eq = vm.decode(eq).map_err(KeyExchangeError::vm)?;

        self.state = State::EqualityCheck { eq };

        Ok(())
    }

    async fn finalize_impl(&mut self) -> Result<(), KeyExchangeError> {
        let State::EqualityCheck { eq } = self.state.take() else {
            return Err(KeyExchangeError::state(
                "can not finalize before PMS is computed",
            ));
        };

        let eq = eq.await.map_err(KeyExchangeError::vm)?;

        if eq.iter().any(|byte| *byte != 0) {
            return Err(KeyExchangeError::share_conversion("PMS values not equal"));
        }

        self.state = State::Complete;

        Ok(())
    }
}

/// Allocates the VM-side resources of the key exchange.
///
/// This is independent of the MPC-resource allocation in `alloc_mpc_impl`: it
/// does not touch the share-conversion converters.
fn alloc_vm_resources<F: KeyExchangeField>(
    role: Role,
    vm: &mut dyn Vm<Binary>,
    pms_out: Array<U8, 64>,
) -> Result<VmResources, KeyExchangeError> {
    let byte_size = F::BYTE_SIZE;

    let alloc_share = |vm: &mut dyn Vm<Binary>| -> Result<Vector<U8>, KeyExchangeError> {
        vm.alloc_vec(byte_size).map_err(KeyExchangeError::vm)
    };

    let (share_a0, share_b0, share_a1, share_b1) = match role {
        Role::Leader => {
            let share_a0 = alloc_share(vm)?;
            vm.mark_private(share_a0).map_err(KeyExchangeError::vm)?;

            let share_b0 = alloc_share(vm)?;
            vm.mark_blind(share_b0).map_err(KeyExchangeError::vm)?;

            let share_a1 = alloc_share(vm)?;
            vm.mark_private(share_a1).map_err(KeyExchangeError::vm)?;

            let share_b1 = alloc_share(vm)?;
            vm.mark_blind(share_b1).map_err(KeyExchangeError::vm)?;

            (share_a0, share_b0, share_a1, share_b1)
        }
        Role::Follower => {
            let share_a0 = alloc_share(vm)?;
            vm.mark_blind(share_a0).map_err(KeyExchangeError::vm)?;

            let share_b0 = alloc_share(vm)?;
            vm.mark_private(share_b0).map_err(KeyExchangeError::vm)?;

            let share_a1 = alloc_share(vm)?;
            vm.mark_blind(share_a1).map_err(KeyExchangeError::vm)?;

            let share_b1 = alloc_share(vm)?;
            vm.mark_private(share_b1).map_err(KeyExchangeError::vm)?;

            (share_a0, share_b0, share_a1, share_b1)
        }
    };

    let p_constant: Vector<U8> = vm.alloc_vec(byte_size).map_err(KeyExchangeError::vm)?;
    vm.mark_public(p_constant).map_err(KeyExchangeError::vm)?;
    vm.assign(p_constant, F::PRIME.to_vec())
        .map_err(KeyExchangeError::vm)?;
    vm.commit(p_constant).map_err(KeyExchangeError::vm)?;

    let pms_call = CallBuilder::new(build_pms_circuit(byte_size))
        .arg(share_a0)
        .arg(share_b0)
        .arg(share_a1)
        .arg(share_b1)
        .arg(p_constant)
        .build()
        .map_err(KeyExchangeError::vm)?;

    let output = vm.call_raw(pms_call).map_err(KeyExchangeError::vm)?;
    let bit_size = byte_size * 8;
    let (pms, rest) = output.split_at(bit_size);
    let (_, eq) = rest.split_at(bit_size);

    let pms = <Vector<U8> as FromRaw<Binary>>::from_raw(pms);
    let padding_len = 64 - byte_size;
    let padding: Vector<U8> = vm.alloc_vec(padding_len).map_err(KeyExchangeError::vm)?;
    vm.mark_public(padding).map_err(KeyExchangeError::vm)?;
    vm.assign(padding, vec![0u8; padding_len])
        .map_err(KeyExchangeError::vm)?;
    vm.commit(padding).map_err(KeyExchangeError::vm)?;

    let pad_call = CallBuilder::new(build_pms_pad_circuit(byte_size))
        .arg(pms)
        .arg(padding)
        .build()
        .map_err(KeyExchangeError::vm)?;
    vm.call_into(pad_call, pms_out)
        .map_err(KeyExchangeError::vm)?;

    Ok(VmResources {
        share_a0,
        share_b0,
        share_a1,
        share_b1,
        eq: <Vector<U8> as FromRaw<Binary>>::from_raw(eq),
    })
}

impl<F> MpcKeyExchange<F, (), ()>
where
    F: KeyExchangeField + serio::Serialize + serio::Deserialize,
    StandardUniform: Distribution<F>,
{
    /// Creates a new [`MpcKeyExchange`] for curve `F`, building the
    /// share-conversion converters from the given RCOT sender/receiver.
    ///
    /// The two roles use opposite converter orientations, so the concrete type
    /// differs between them; the result is returned boxed as
    /// `KeyExchange + Send + Sync`.
    pub fn from_cot<CS, CR>(
        role: Role,
        cot_send: CS,
        cot_recv: CR,
    ) -> Box<dyn KeyExchange<Key = KePublicKey> + Send + Sync>
    where
        CS: RCOTSender<Block> + Flush + Send + Sync + 'static,
        CR: RCOTReceiver<bool, Block> + Flush + Send + Sync + 'static,
    {
        match role {
            Role::Leader => Box::new(MpcKeyExchange::<F, _, _>::from_converters(
                Role::Leader,
                sender_converter::<CS, F>(cot_send),
                receiver_converter::<CR, F>(cot_recv),
            )),
            Role::Follower => Box::new(MpcKeyExchange::<F, _, _>::from_converters(
                Role::Follower,
                receiver_converter::<CR, F>(cot_recv),
                sender_converter::<CS, F>(cot_send),
            )),
        }
    }
}

#[async_trait]
impl<F, C0, C1> KeyExchange for MpcKeyExchange<F, C0, C1>
where
    F: KeyExchangeField,
    C0: ShareConvert<F> + Flush + Send + 'static,
    C1: ShareConvert<F> + Flush + Send + 'static,
{
    type Key = KePublicKey;

    #[instrument(level = "debug", skip_all, err)]
    fn alloc_mpc(&mut self) -> Result<(), KeyExchangeError> {
        self.alloc_mpc_impl()
    }

    #[instrument(level = "debug", skip_all, err)]
    fn alloc_vm(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms_out: Array<U8, 64>,
    ) -> Result<(), KeyExchangeError> {
        self.alloc_vm_impl(vm, pms_out)
    }

    #[instrument(level = "debug", skip_all, err)]
    fn set_server_key(&mut self, server_key: KePublicKey) -> Result<(), KeyExchangeError> {
        if server_key.curve() != F::CURVE {
            return Err(KeyExchangeError::key("unexpected server key curve"));
        }

        let server_key = F::key_from_sec1(server_key.sec1())?;

        self.set_server_key_impl(server_key);
        Ok(())
    }

    fn server_key(&self) -> Option<KePublicKey> {
        self.server_key_impl()
            .map(|key| KePublicKey::new(F::CURVE, F::key_to_sec1(&key)))
    }

    #[instrument(level = "debug", skip_all, err)]
    fn local_key(&self) -> Result<KePublicKey, KeyExchangeError> {
        let key = F::public_key(&self.private_key);
        Ok(KePublicKey::new(F::CURVE, F::key_to_sec1(&key)))
    }

    #[instrument(level = "debug", skip_all, err)]
    fn client_key(&self) -> Result<KePublicKey, KeyExchangeError> {
        let key = self.client_key_impl()?;
        Ok(KePublicKey::new(F::CURVE, F::key_to_sec1(&key)))
    }

    #[instrument(level = "debug", skip_all, err)]
    async fn setup(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError> {
        self.setup_impl(ctx).await
    }

    #[instrument(level = "debug", skip_all, err)]
    async fn compute_shares(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError> {
        self.compute_shares_impl(ctx).await
    }

    #[instrument(level = "trace", skip_all, err)]
    fn assign(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), KeyExchangeError> {
        self.assign_impl(vm)
    }

    #[instrument(level = "debug", skip_all, err)]
    async fn finalize(&mut self) -> Result<(), KeyExchangeError> {
        self.finalize_impl().await
    }
}

async fn compute_ec_shares<F, C0, C1>(
    ctx: &mut Context,
    role: Role,
    converter_0: Arc<Mutex<C0>>,
    converter_1: Arc<Mutex<C1>>,
    private_key: F::SecretKey,
    server_key: F::PublicKey,
) -> Result<(F, F), KeyExchangeError>
where
    F: KeyExchangeField,
    C0: ShareConvert<F> + Flush + Send + 'static,
    C1: ShareConvert<F> + Flush + Send + 'static,
{
    // Compute the leader's/follower's share of the pre-master secret.
    let coords = F::ecdh_coords(&private_key, &server_key)?;

    let mut converter_0 = converter_0.try_lock_owned().unwrap();
    let mut converter_1 = converter_1.try_lock_owned().unwrap();
    let (pms_share_0, pms_share_1) = ctx
        .try_join(
            move |ctx| {
                Box::pin(async move {
                    derive_x_coord_share::<F, _>(ctx, role, &mut *converter_0, coords).await
                })
            },
            move |ctx| {
                Box::pin(async move {
                    derive_x_coord_share::<F, _>(ctx, role, &mut *converter_1, coords).await
                })
            },
        )
        .await??;

    Ok((pms_share_0, pms_share_1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Curve, error::ErrorRepr};
    use mpz_common::context::test_st_context;
    use mpz_core::Block;
    use mpz_fields::{Field, UniformRand, p256::P256};
    use mpz_ideal_vm::IdealVm;
    use mpz_share_conversion::ideal::{
        IdealShareConvertReceiver, IdealShareConvertSender, ideal_share_convert,
    };
    use mpz_vm_core::{CallableExt, Execute};
    use p256::{
        NonZeroScalar, PublicKey, Sec1Point as EncodedPoint, SecretKey, elliptic_curve::Generate,
    };
    use rand::rngs::StdRng;
    use rand_core::SeedableRng;
    use rstest::*;

    impl<F: KeyExchangeField, C0, C1> MpcKeyExchange<F, C0, C1> {
        fn set_pms_0(&mut self, pms: F) {
            let State::Computed { pms_0, .. } = &mut self.state else {
                panic!("Can only set the PMS share in the computed state")
            };
            *pms_0 = pms;
        }
    }

    #[tokio::test]
    async fn test_key_exchange() {
        let mut rng = StdRng::seed_from_u64(0);
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let leader_private_key = SecretKey::generate_from_rng(&mut rng);
        let follower_private_key = SecretKey::generate_from_rng(&mut rng);

        let server_secret_key = &NonZeroScalar::generate_from_rng(&mut rng);
        let server_public_key = PublicKey::from_secret_scalar(server_secret_key);

        let expected_client_public_key = PublicKey::from_affine(
            (leader_private_key.public_key().to_projective()
                + follower_private_key.public_key().to_projective())
            .to_affine(),
        )
        .unwrap();

        let (mut leader, mut follower) = create_pair();
        leader.private_key = leader_private_key.clone();
        follower.private_key = follower_private_key.clone();

        let leader_pms_out: Array<U8, 64> = gen_vm.alloc_output().unwrap();
        let follower_pms_out: Array<U8, 64> = ev.alloc_output().unwrap();

        leader.alloc(&mut gen_vm, leader_pms_out).unwrap();
        follower.alloc(&mut ev, follower_pms_out).unwrap();

        tokio::try_join!(leader.setup(&mut ctx_a), follower.setup(&mut ctx_b)).unwrap();

        let client_public_key = leader.client_key().unwrap();
        assert_eq!(
            client_public_key.sec1(),
            EncodedPoint::from(expected_client_public_key).as_bytes()
        );

        let mut leader_pms = gen_vm.decode(leader_pms_out).unwrap();
        let mut follower_pms = ev.decode(follower_pms_out).unwrap();

        let server_key = KePublicKey::new(
            Curve::P256,
            EncodedPoint::from(server_public_key).to_bytes().to_vec(),
        );
        leader.set_server_key(server_key.clone()).unwrap();
        follower.set_server_key(server_key).unwrap();

        let (leader_pms, follower_pms) = tokio::join!(
            async {
                leader.compute_shares(&mut ctx_a).await.unwrap();
                leader.assign(&mut gen_vm).unwrap();

                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();

                leader.finalize().await.unwrap();

                leader_pms.try_recv().unwrap().unwrap()
            },
            async {
                follower.compute_shares(&mut ctx_b).await.unwrap();
                follower.assign(&mut ev).unwrap();

                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();

                follower.finalize().await.unwrap();

                follower_pms.try_recv().unwrap().unwrap()
            }
        );

        let expected_ecdh_x =
            p256::ecdh::diffie_hellman(server_secret_key, expected_client_public_key.as_affine());
        let expected_ecdh_x = expected_ecdh_x.raw_secret_bytes().to_vec();

        assert_eq!(leader_pms, follower_pms);
        assert_eq!(&leader_pms[..32], expected_ecdh_x.as_slice());
    }

    /// Exercises the split allocation path: setup and share computation run
    /// without any VM resources, and the VM is allocated afterwards.
    #[tokio::test]
    async fn test_key_exchange_split_alloc() {
        let mut rng = StdRng::seed_from_u64(0);
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let leader_private_key = SecretKey::generate_from_rng(&mut rng);
        let follower_private_key = SecretKey::generate_from_rng(&mut rng);
        let server_secret_key = &NonZeroScalar::generate_from_rng(&mut rng);
        let server_public_key = PublicKey::from_secret_scalar(server_secret_key);

        let expected_client_public_key = PublicKey::from_affine(
            (leader_private_key.public_key().to_projective()
                + follower_private_key.public_key().to_projective())
            .to_affine(),
        )
        .unwrap();

        let (mut leader, mut follower) = create_pair();
        leader.private_key = leader_private_key;
        follower.private_key = follower_private_key;

        let server_key = KePublicKey::new(
            Curve::P256,
            EncodedPoint::from(server_public_key).to_bytes().to_vec(),
        );
        leader.set_server_key(server_key.clone()).unwrap();
        follower.set_server_key(server_key).unwrap();

        // Only the MPC resources are allocated at first.
        leader.alloc_mpc().unwrap();
        follower.alloc_mpc().unwrap();

        // Setup and share computation must work without a VM allocation.
        tokio::try_join!(leader.setup(&mut ctx_a), follower.setup(&mut ctx_b)).unwrap();
        let client_public_key = leader.client_key().unwrap();
        assert_eq!(
            client_public_key.sec1(),
            EncodedPoint::from(expected_client_public_key).as_bytes()
        );

        tokio::try_join!(
            leader.compute_shares(&mut ctx_a),
            follower.compute_shares(&mut ctx_b)
        )
        .unwrap();

        // Allocate the VM resources late, after the shares were computed.
        let leader_pms_out: Array<U8, 64> = gen_vm.alloc_output().unwrap();
        let follower_pms_out: Array<U8, 64> = ev.alloc_output().unwrap();
        leader.alloc_vm(&mut gen_vm, leader_pms_out).unwrap();
        follower.alloc_vm(&mut ev, follower_pms_out).unwrap();

        let mut leader_pms = gen_vm.decode(leader_pms_out).unwrap();
        let mut follower_pms = ev.decode(follower_pms_out).unwrap();

        let (leader_pms, follower_pms) = tokio::join!(
            async {
                leader.assign(&mut gen_vm).unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();
                leader.finalize().await.unwrap();
                leader_pms.try_recv().unwrap().unwrap()
            },
            async {
                follower.assign(&mut ev).unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();
                follower.finalize().await.unwrap();
                follower_pms.try_recv().unwrap().unwrap()
            }
        );

        let expected_ecdh_x =
            p256::ecdh::diffie_hellman(server_secret_key, expected_client_public_key.as_affine());

        assert_eq!(leader_pms, follower_pms);
        assert_eq!(
            &leader_pms[..32],
            expected_ecdh_x.raw_secret_bytes().as_slice()
        );
    }

    #[tokio::test]
    async fn test_alloc_state_errors() {
        let mut vm = IdealVm::new();

        // setup requires alloc_mpc.
        let (mut leader, _follower) = create_pair();
        let (mut ctx, _) = test_st_context(8);
        assert!(leader.setup(&mut ctx).await.is_err());

        // compute_shares requires setup.
        let (mut leader, _follower) = create_pair();
        let (mut ctx, _) = test_st_context(8);
        assert!(leader.compute_shares(&mut ctx).await.is_err());

        // assign requires alloc_vm.
        let (mut leader, _follower) = create_pair();
        assert!(leader.assign(&mut vm).is_err());

        // set_server_key rejects a key from a different curve.
        let (mut leader, _follower) = create_pair();
        assert!(
            leader
                .set_server_key(KePublicKey::new(Curve::P384, Vec::new()))
                .is_err()
        );

        // alloc_mpc may only happen once.
        let (mut leader, _follower) = create_pair();
        leader.alloc_mpc().unwrap();
        assert!(leader.alloc_mpc().is_err());

        // alloc_vm may be called before alloc_mpc.
        let (mut leader, _follower) = create_pair();
        let pms_out: Array<U8, 64> = vm.alloc_output().unwrap();
        leader.alloc_vm(&mut vm, pms_out).unwrap();
        leader.alloc_mpc().unwrap();

        // alloc_vm may only happen once.
        let (mut leader, _follower) = create_pair();
        let pms_out: Array<U8, 64> = vm.alloc_output().unwrap();
        leader.alloc_vm(&mut vm, pms_out).unwrap();
        let pms_out: Array<U8, 64> = vm.alloc_output().unwrap();
        assert!(leader.alloc_vm(&mut vm, pms_out).is_err());
    }

    #[tokio::test]
    async fn test_compute_ec_shares() {
        let mut rng = StdRng::seed_from_u64(0);
        let (mut ctx_leader, mut ctx_follower) = test_st_context(8);
        let (leader_converter_0, follower_converter_0) = ideal_share_convert(Block::ZERO);
        let (follower_converter_1, leader_converter_1) = ideal_share_convert(Block::ZERO);

        let leader_converter_0 = Arc::new(Mutex::new(leader_converter_0));
        let leader_converter_1 = Arc::new(Mutex::new(leader_converter_1));
        let follower_converter_0 = Arc::new(Mutex::new(follower_converter_0));
        let follower_converter_1 = Arc::new(Mutex::new(follower_converter_1));

        let leader_private_key = SecretKey::generate_from_rng(&mut rng);
        let follower_private_key = SecretKey::generate_from_rng(&mut rng);
        let server_private_key = NonZeroScalar::generate_from_rng(&mut rng);
        let server_public_key = PublicKey::from_secret_scalar(&server_private_key);

        let client_public_key = PublicKey::from_affine(
            (leader_private_key.public_key().to_projective()
                + follower_private_key.public_key().to_projective())
            .to_affine(),
        )
        .unwrap();

        let ((leader_share_0, leader_share_1), (follower_share_0, follower_share_1)) =
            tokio::try_join!(
                compute_ec_shares::<P256, _, _>(
                    &mut ctx_leader,
                    Role::Leader,
                    leader_converter_0,
                    leader_converter_1,
                    leader_private_key,
                    server_public_key
                ),
                compute_ec_shares::<P256, _, _>(
                    &mut ctx_follower,
                    Role::Follower,
                    follower_converter_0,
                    follower_converter_1,
                    follower_private_key,
                    server_public_key
                )
            )
            .unwrap();

        let expected_ecdh_x =
            p256::ecdh::diffie_hellman(server_private_key, client_public_key.as_affine());

        assert_eq!(
            (leader_share_0 + follower_share_0).to_be_bytes(),
            expected_ecdh_x.raw_secret_bytes().to_vec()
        );
        assert_eq!(
            (leader_share_1 + follower_share_1).to_be_bytes(),
            expected_ecdh_x.raw_secret_bytes().to_vec()
        );

        assert_ne!(leader_share_0, follower_share_0);
        assert_ne!(leader_share_1, follower_share_1);
    }

    enum Malicious {
        Leader,
        Follower,
    }

    #[rstest]
    #[case::malicious_leader(Malicious::Leader)]
    #[case::malicious_follower(Malicious::Follower)]
    #[tokio::test]
    async fn test_malicious_key_exchange(#[case] malicious: Malicious) {
        let mut rng = StdRng::seed_from_u64(0);
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut gen_vm = IdealVm::new();
        let mut ev = IdealVm::new();

        let leader_private_key = SecretKey::generate_from_rng(&mut rng);
        let follower_private_key = SecretKey::generate_from_rng(&mut rng);
        let server_public_key =
            PublicKey::from_secret_scalar(&NonZeroScalar::generate_from_rng(&mut rng));
        let expected_client_public_key = PublicKey::from_affine(
            (leader_private_key.public_key().to_projective()
                + follower_private_key.public_key().to_projective())
            .to_affine(),
        )
        .unwrap();

        let (mut leader, mut follower) = create_pair();
        leader.private_key = leader_private_key.clone();
        follower.private_key = follower_private_key.clone();

        let leader_pms_out: Array<U8, 64> = gen_vm.alloc_output().unwrap();
        let follower_pms_out: Array<U8, 64> = ev.alloc_output().unwrap();

        leader.alloc(&mut gen_vm, leader_pms_out).unwrap();
        follower.alloc(&mut ev, follower_pms_out).unwrap();

        tokio::try_join!(leader.setup(&mut ctx_a), follower.setup(&mut ctx_b)).unwrap();

        let client_public_key = leader.client_key().unwrap();
        assert_eq!(
            client_public_key.sec1(),
            EncodedPoint::from(expected_client_public_key).as_bytes()
        );

        let bad_pms_share = P256::rand(&mut rng);

        let (leader_err, follower_err) = tokio::join!(
            async {
                leader
                    .set_server_key(KePublicKey::new(
                        Curve::P256,
                        EncodedPoint::from(server_public_key).to_bytes().to_vec(),
                    ))
                    .unwrap();
                leader.compute_shares(&mut ctx_a).await.unwrap();

                // Replace the leader's share with a different value.
                if let Malicious::Leader = malicious {
                    leader.set_pms_0(bad_pms_share);
                }

                leader.assign(&mut gen_vm).unwrap();

                gen_vm.flush(&mut ctx_a).await.unwrap();
                gen_vm.execute(&mut ctx_a).await.unwrap();
                gen_vm.flush(&mut ctx_a).await.unwrap();

                leader.finalize().await
            },
            async {
                follower
                    .set_server_key(KePublicKey::new(
                        Curve::P256,
                        EncodedPoint::from(server_public_key).to_bytes().to_vec(),
                    ))
                    .unwrap();
                follower.compute_shares(&mut ctx_b).await.unwrap();

                // Replace the follower's share with a different value.
                if let Malicious::Follower = malicious {
                    follower.set_pms_0(bad_pms_share);
                }

                follower.assign(&mut ev).unwrap();

                ev.flush(&mut ctx_b).await.unwrap();
                ev.execute(&mut ctx_b).await.unwrap();
                ev.flush(&mut ctx_b).await.unwrap();

                follower.finalize().await
            }
        );

        match malicious {
            Malicious::Leader => assert!(matches!(
                follower_err.unwrap_err().0,
                ErrorRepr::ShareConversion(_)
            )),
            Malicious::Follower => assert!(matches!(
                leader_err.unwrap_err().0,
                ErrorRepr::ShareConversion(_)
            )),
        }
    }

    #[tokio::test]
    async fn test_circuit() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let gen_vm = IdealVm::new();
        let ev = IdealVm::new();

        let share_a0_bytes = [5_u8; 32];
        let share_a1_bytes = [2_u8; 32];

        let share_b0_bytes = [3_u8; 32];
        let share_b1_bytes = [6_u8; 32];

        let (res_gen, res_ev) = tokio::join!(
            async move {
                let mut vm = gen_vm;

                let p_constant: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_public(p_constant).unwrap();
                vm.assign(p_constant, <[u8; 32]>::try_from(P256::PRIME).unwrap())
                    .unwrap();
                vm.commit(p_constant).unwrap();

                let share_a0: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_private(share_a0).unwrap();

                let share_b0: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_blind(share_b0).unwrap();

                let share_a1: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_private(share_a1).unwrap();

                let share_b1: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_blind(share_b1).unwrap();

                let pms_circuit = build_pms_circuit(32);
                let pms_call = CallBuilder::new(pms_circuit)
                    .arg(share_a0)
                    .arg(share_b0)
                    .arg(share_a1)
                    .arg(share_b1)
                    .arg(p_constant)
                    .build()
                    .unwrap();

                let (_, _, eq): (Array<U8, 32>, Array<U8, 32>, Array<U8, 32>) =
                    vm.call(pms_call).unwrap();

                vm.assign(share_a0, share_a0_bytes).unwrap();
                vm.commit(share_a0).unwrap();

                vm.assign(share_a1, share_a1_bytes).unwrap();
                vm.commit(share_a1).unwrap();

                vm.commit(share_b0).unwrap();
                vm.commit(share_b1).unwrap();

                let check = vm.decode(eq).unwrap();

                vm.flush(&mut ctx_a).await.unwrap();
                vm.execute(&mut ctx_a).await.unwrap();
                vm.flush(&mut ctx_a).await.unwrap();
                check.await
            },
            async {
                let mut vm = ev;
                let p_constant: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_public(p_constant).unwrap();
                vm.assign(p_constant, <[u8; 32]>::try_from(P256::PRIME).unwrap())
                    .unwrap();
                vm.commit(p_constant).unwrap();

                let share_a0: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_blind(share_a0).unwrap();

                let share_b0: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_private(share_b0).unwrap();

                let share_a1: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_blind(share_a1).unwrap();

                let share_b1: Array<U8, 32> = vm.alloc().unwrap();
                vm.mark_private(share_b1).unwrap();

                let pms_circuit = build_pms_circuit(32);
                let pms_call = CallBuilder::new(pms_circuit)
                    .arg(share_a0)
                    .arg(share_b0)
                    .arg(share_a1)
                    .arg(share_b1)
                    .arg(p_constant)
                    .build()
                    .unwrap();

                let (_, _, eq): (Array<U8, 32>, Array<U8, 32>, Array<U8, 32>) =
                    vm.call(pms_call).unwrap();

                vm.assign(share_b0, share_b0_bytes).unwrap();
                vm.commit(share_b0).unwrap();

                vm.assign(share_b1, share_b1_bytes).unwrap();
                vm.commit(share_b1).unwrap();

                vm.commit(share_a0).unwrap();
                vm.commit(share_a1).unwrap();

                let check = vm.decode(eq).unwrap();

                vm.flush(&mut ctx_b).await.unwrap();
                vm.execute(&mut ctx_b).await.unwrap();
                vm.flush(&mut ctx_b).await.unwrap();
                check.await
            }
        );

        let res_gen = res_gen.unwrap();
        let res_ev = res_ev.unwrap();

        assert_eq!(res_gen, res_ev);
        assert_eq!(res_gen, [0_u8; 32]);
    }

    #[allow(clippy::type_complexity)]
    fn create_pair() -> (
        MpcKeyExchange<P256, IdealShareConvertSender<P256>, IdealShareConvertReceiver<P256>>,
        MpcKeyExchange<P256, IdealShareConvertReceiver<P256>, IdealShareConvertSender<P256>>,
    ) {
        let (leader_converter_0, follower_converter_0) = ideal_share_convert(Block::ZERO);
        let (follower_converter_1, leader_converter_1) = ideal_share_convert(Block::ZERO);

        let leader =
            MpcKeyExchange::from_converters(Role::Leader, leader_converter_0, leader_converter_1);

        let follower = MpcKeyExchange::from_converters(
            Role::Follower,
            follower_converter_0,
            follower_converter_1,
        );

        (leader, follower)
    }
}
