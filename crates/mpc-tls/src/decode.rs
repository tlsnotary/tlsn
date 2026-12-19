use std::{
    array::from_fn,
    future::Future,
    pin::Pin,
    task::{Context, Poll, ready},
};

use crate::Role;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    DecodeError, DecodeFutureTyped,
    binary::{Binary, U8},
};
use mpz_vm_core::{Vm, VmError, prelude::*};
use pin_project_lite::pin_project;
use rand::RngExt;

pin_project! {
    /// Supports decoding into additive shares.
    #[project = OneTimePadSharedProj]
    pub(crate) enum OneTimePadShared<T> {
        Leader {
            otp: T,
        },
        Follower {
            #[pin] value: DecodeFutureTyped<BitVec, T>,
            otp: T,
        }
    }
}

impl<const N: usize> OneTimePadShared<[u8; N]> {
    pub(crate) fn new(
        role: Role,
        value: Array<U8, N>,
        vm: &mut dyn Vm<Binary>,
    ) -> Result<Self, VmError> {
        let mut rng = rand::rng();
        let otp: [u8; N] = from_fn(|_| rng.random());
        match role {
            Role::Leader => {
                let masked = vm.mask_private(value, otp)?;
                let masked = vm.mask_blind(masked)?;
                _ = vm.decode(masked)?;

                Ok(Self::Leader { otp })
            }
            Role::Follower => {
                let masked = vm.mask_blind(value)?;
                let masked = vm.mask_private(masked, otp)?;
                let value = vm.decode(masked)?;

                Ok(Self::Follower { value, otp })
            }
        }
    }
}

impl Future for OneTimePadShared<[u8; 16]> {
    type Output = Result<[u8; 16], DecodeError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            OneTimePadSharedProj::Leader { otp } => Poll::Ready(Ok(*otp)),
            OneTimePadSharedProj::Follower { value, otp } => {
                let mut value = ready!(value.poll(cx))?;
                value.iter_mut().zip(otp).for_each(|(a, b)| *a ^= *b);
                Poll::Ready(Ok(value))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mpz_common::{Context, context::test_st_context};
    use mpz_ideal_vm::IdealVm;
    use mpz_memory_core::binary::U8;
    use mpz_vm_core::prelude::*;

    use super::OneTimePadShared;
    use crate::Role;

    fn public_value<const N: usize>(vm: &mut IdealVm, value: [u8; N]) -> Array<U8, N> {
        let value_ref = vm.alloc().unwrap();
        vm.mark_public(value_ref).unwrap();
        vm.assign(value_ref, value).unwrap();
        vm.commit(value_ref).unwrap();

        value_ref
    }

    async fn run_vms(
        leader: &mut IdealVm,
        leader_ctx: &mut Context,
        follower: &mut IdealVm,
        follower_ctx: &mut Context,
    ) {
        let (leader_res, follower_res) = tokio::join!(
            leader.execute_all(leader_ctx),
            follower.execute_all(follower_ctx),
        );

        leader_res.unwrap();
        follower_res.unwrap();
    }

    #[tokio::test]
    async fn shared_reveals_additive_shares() {
        let (mut leader_ctx, mut follower_ctx) = test_st_context(8);
        let mut leader_vm = IdealVm::new();
        let mut follower_vm = IdealVm::new();

        let value = [0xA5u8; 16];
        let leader_value = public_value(&mut leader_vm, value);
        let follower_value = public_value(&mut follower_vm, value);

        let leader = OneTimePadShared::new(Role::Leader, leader_value, &mut leader_vm).unwrap();
        let follower =
            OneTimePadShared::new(Role::Follower, follower_value, &mut follower_vm).unwrap();

        run_vms(
            &mut leader_vm,
            &mut leader_ctx,
            &mut follower_vm,
            &mut follower_ctx,
        )
        .await;

        let leader_share = leader.await.unwrap();
        let follower_share = follower.await.unwrap();

        let combined: [u8; 16] = std::array::from_fn(|i| leader_share[i] ^ follower_share[i]);

        assert_eq!(combined, value);
    }
}
