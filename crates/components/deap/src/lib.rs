//! Dual-execution with Asymmetric Privacy (DEAP) protocol.

#![deny(missing_docs, unreachable_pub, unused_must_use)]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

mod map;

use std::{mem, sync::Arc};

use async_trait::async_trait;
use mpz_common::Context;
use mpz_core::bitvec::BitVec;
use mpz_vm_core::{
    Call, Callable, Execute, Vm, VmError,
    memory::{DecodeFuture, Memory, Repr, Slice, View, binary::Binary},
};
use rangeset::{ops::Set, set::RangeSet};
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard};

type Error = DeapError;

/// The role of the DEAP VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Role {
    Leader,
    Follower,
}

/// DEAP VM.
#[derive(Debug)]
pub struct Deap<Mpc, Zk> {
    role: Role,
    mpc: Arc<Mutex<Mpc>>,
    zk: Arc<Mutex<Zk>>,
    /// Mapping between the memories of the MPC and ZK VMs.
    memory_map: map::MemoryMap,
    /// Ranges of the follower's private inputs in the MPC VM.
    follower_input_ranges: RangeSet<usize>,
    /// Private inputs of the follower in the MPC VM.
    follower_inputs: Vec<Slice>,
    /// Outputs of the follower from the ZK VM. The references
    /// correspond to the MPC VM.
    outputs: Vec<(Slice, DecodeFuture<BitVec>)>,
}

impl<Mpc, Zk> Deap<Mpc, Zk> {
    /// Creates a new DEAP VM.
    pub fn new(role: Role, mpc: Mpc, zk: Zk) -> Self {
        Self {
            role,
            mpc: Arc::new(Mutex::new(mpc)),
            zk: Arc::new(Mutex::new(zk)),
            memory_map: map::MemoryMap::default(),
            follower_input_ranges: RangeSet::default(),
            follower_inputs: Vec::default(),
            outputs: Vec::default(),
        }
    }

    /// Returns the MPC and ZK VMs.
    pub fn into_inner(self) -> (Mpc, Zk) {
        (
            Arc::into_inner(self.mpc).unwrap().into_inner(),
            Arc::into_inner(self.zk).unwrap().into_inner(),
        )
    }

    /// Returns a mutable reference to the ZK VM.
    ///
    /// # Panics
    ///
    /// Panics if the mutex is locked by another thread.
    pub fn zk(&self) -> MutexGuard<'_, Zk> {
        self.zk.try_lock().unwrap()
    }

    /// Returns an owned mutex guard to the ZK VM.
    ///
    /// # Panics
    ///
    /// Panics if the mutex is locked by another thread.
    pub fn zk_owned(&self) -> OwnedMutexGuard<Zk> {
        self.zk.clone().try_lock_owned().unwrap()
    }

    /// Translates a value from the MPC VM address space to the ZK VM address
    /// space.
    pub fn translate<T: Repr<Binary>>(&self, value: T) -> Result<T, VmError> {
        self.memory_map.try_get(value.to_raw()).map(T::from_raw)
    }

    #[cfg(test)]
    fn mpc(&self) -> MutexGuard<'_, Mpc> {
        self.mpc.try_lock().unwrap()
    }
}

impl<Mpc, Zk> Deap<Mpc, Zk>
where
    Mpc: Vm<Binary> + Send + 'static,
    Zk: Vm<Binary> + Send + 'static,
{
    /// Finalizes the DEAP VM.
    ///
    /// This reveals all private inputs of the follower.
    pub async fn finalize(&mut self, ctx: &mut Context) -> Result<(), VmError> {
        let mut mpc = self.mpc.try_lock().unwrap();
        let mut zk = self.zk.try_lock().unwrap();

        // Decode the private inputs of the follower.
        //
        // # Security
        //
        // This assumes that the decoding process is authenticated from the
        // leader's perspective. In the case of garbled circuits, the
        // leader should be the generator such that the follower proves
        // their inputs using their committed MACs.
        let input_futs = self
            .follower_inputs
            .iter()
            .map(|&input| mpc.decode_raw(input))
            .collect::<Result<Vec<_>, _>>()?;

        mpc.execute_all(ctx).await?;

        // Assign inputs to the ZK VM.
        for (mut decode, &input) in input_futs.into_iter().zip(&self.follower_inputs) {
            let input = self.memory_map.try_get(input)?;

            // Follower has already assigned the inputs.
            if let Role::Leader = self.role {
                let value = decode
                    .try_recv()
                    .map_err(VmError::memory)?
                    .expect("input should be decoded");
                zk.assign_raw(input, value)?;
            }

            // Now the follower's inputs are public.
            zk.commit_raw(input)?;
        }

        zk.execute_all(ctx).await.map_err(VmError::execute)?;

        // Follower verifies the outputs are consistent.
        if let Role::Follower = self.role {
            for (output, mut value) in mem::take(&mut self.outputs) {
                // If the output is not available in the MPC VM, we did not
                // execute and decode it. Therefore, we do not
                // need to check for equality.
                //
                // This can occur if some function was preprocessed but
                // ultimately not used.
                if let Some(mpc_output) = mpc.get_raw(output)? {
                    let zk_output = value
                        .try_recv()
                        .map_err(VmError::memory)?
                        .expect("output should be decoded");

                    // Asserts equality of all the output values from both VMs.
                    if zk_output != mpc_output {
                        return Err(VmError::execute(Error::from(ErrorRepr::EqualityCheck)));
                    }
                }
            }
        }

        Ok(())
    }
}

impl<Mpc, Zk> Memory<Binary> for Deap<Mpc, Zk>
where
    Mpc: Memory<Binary, Error = VmError>,
    Zk: Memory<Binary, Error = VmError>,
{
    type Error = VmError;

    fn is_alloc_raw(&self, slice: Slice) -> bool {
        self.mpc.try_lock().unwrap().is_alloc_raw(slice)
    }

    fn alloc_raw(&mut self, size: usize) -> Result<Slice, VmError> {
        let mpc_slice = self.mpc.try_lock().unwrap().alloc_raw(size)?;
        let zk_slice = self.zk.try_lock().unwrap().alloc_raw(size)?;

        self.memory_map.insert(mpc_slice, zk_slice);

        Ok(mpc_slice)
    }

    fn is_assigned_raw(&self, slice: Slice) -> bool {
        self.mpc.try_lock().unwrap().is_assigned_raw(slice)
    }

    fn assign_raw(&mut self, slice: Slice, data: BitVec) -> Result<(), VmError> {
        self.mpc
            .try_lock()
            .unwrap()
            .assign_raw(slice, data.clone())?;

        self.zk
            .try_lock()
            .unwrap()
            .assign_raw(self.memory_map.try_get(slice)?, data)
    }

    fn is_committed_raw(&self, slice: Slice) -> bool {
        self.mpc.try_lock().unwrap().is_committed_raw(slice)
    }

    fn commit_raw(&mut self, slice: Slice) -> Result<(), VmError> {
        let slice_range = slice.to_range();

        // Follower's private inputs are not committed in the ZK VM until
        // finalization.
        let input_minus_follower = slice_range.difference(&self.follower_input_ranges);
        let mut zk = self.zk.try_lock().unwrap();
        for input in input_minus_follower {
            zk.commit_raw(
                self.memory_map
                    .try_get(Slice::from_range_unchecked(input))?,
            )?;
        }

        self.mpc.try_lock().unwrap().commit_raw(slice)
    }

    fn get_raw(&self, slice: Slice) -> Result<Option<BitVec>, VmError> {
        self.mpc.try_lock().unwrap().get_raw(slice)
    }

    fn decode_raw(&mut self, slice: Slice) -> Result<DecodeFuture<BitVec>, VmError> {
        let zk_slice = self.memory_map.try_get(slice)?;

        // Decode on the MPC VM first. It is the authoritative VM and is the
        // one which rejects slices that cannot be decoded, such as
        // explicitly allocated outputs. Rejecting before touching the ZK VM
        // keeps a failed decode from registering a future on only one side.
        let fut = self.mpc.try_lock().unwrap().decode_raw(slice)?;
        let zk_fut = self.zk.try_lock().unwrap().decode_raw(zk_slice)?;
        self.outputs.push((slice, zk_fut));

        Ok(fut)
    }
}

impl<Mpc, Zk> View<Binary> for Deap<Mpc, Zk>
where
    Mpc: View<Binary, Error = VmError>,
    Zk: View<Binary, Error = VmError>,
{
    type Error = VmError;

    fn mark_public_raw(&mut self, slice: Slice) -> Result<(), VmError> {
        self.mpc.try_lock().unwrap().mark_public_raw(slice)?;
        self.zk
            .try_lock()
            .unwrap()
            .mark_public_raw(self.memory_map.try_get(slice)?)
    }

    fn mark_private_raw(&mut self, slice: Slice) -> Result<(), VmError> {
        let mut zk = self.zk.try_lock().unwrap();
        let mut mpc = self.mpc.try_lock().unwrap();
        match self.role {
            Role::Leader => {
                mpc.mark_private_raw(slice)?;
                zk.mark_private_raw(self.memory_map.try_get(slice)?)?;
            }
            Role::Follower => {
                mpc.mark_private_raw(slice)?;
                // Follower's private inputs will become public during
                // finalization.
                zk.mark_public_raw(self.memory_map.try_get(slice)?)?;
                self.follower_input_ranges.union_mut(slice.to_range());
                self.follower_inputs.push(slice);
            }
        }

        Ok(())
    }

    fn mark_blind_raw(&mut self, slice: Slice) -> Result<(), VmError> {
        let mut zk = self.zk.try_lock().unwrap();
        let mut mpc = self.mpc.try_lock().unwrap();
        match self.role {
            Role::Leader => {
                mpc.mark_blind_raw(slice)?;
                // Follower's private inputs will become public during
                // finalization.
                zk.mark_public_raw(self.memory_map.try_get(slice)?)?;
                self.follower_input_ranges.union_mut(slice.to_range());
                self.follower_inputs.push(slice);
            }
            Role::Follower => {
                mpc.mark_blind_raw(slice)?;
                zk.mark_blind_raw(self.memory_map.try_get(slice)?)?;
            }
        }

        Ok(())
    }
}

impl<Mpc, Zk> Callable<Binary> for Deap<Mpc, Zk>
where
    Mpc: Vm<Binary>,
    Zk: Vm<Binary>,
{
    fn call_raw(&mut self, call: Call) -> Result<Slice, VmError> {
        let (circ, inputs) = call.clone().into_parts();
        let mut builder = Call::builder(circ);

        for input in inputs {
            builder = builder.arg(self.memory_map.try_get(input)?);
        }

        let zk_call = builder.build().expect("call should be valid");

        let output = self.mpc.try_lock().unwrap().call_raw(call)?;
        let zk_output = self.zk.try_lock().unwrap().call_raw(zk_call)?;

        self.memory_map.insert(output, zk_output);

        Ok(output)
    }

    fn alloc_output_raw(&mut self, size: usize) -> Result<Slice, VmError> {
        // Both VMs must allocate the output as an output, not just as
        // ordinary memory, so that calls can later produce it with
        // `call_with_output_raw`.
        let mpc_output = self.mpc.try_lock().unwrap().alloc_output_raw(size)?;
        let zk_output = self.zk.try_lock().unwrap().alloc_output_raw(size)?;

        self.memory_map.insert(mpc_output, zk_output);

        Ok(mpc_output)
    }

    fn call_with_output_raw(&mut self, call: Call, output: Slice) -> Result<(), VmError> {
        let (circ, inputs) = call.clone().into_parts();
        let mut builder = Call::builder(circ);

        for input in inputs {
            builder = builder.arg(self.memory_map.try_get(input)?);
        }

        let zk_call = builder.build().expect("call should be valid");
        let zk_output = self.memory_map.try_get(output)?;

        self.mpc
            .try_lock()
            .unwrap()
            .call_with_output_raw(call, output)?;
        self.zk
            .try_lock()
            .unwrap()
            .call_with_output_raw(zk_call, zk_output)?;

        Ok(())
    }
}

#[async_trait]
impl<Mpc, Zk> Execute for Deap<Mpc, Zk>
where
    Mpc: Execute + Send + 'static,
    Zk: Execute + Send + 'static,
{
    fn wants_flush(&self) -> bool {
        self.mpc.try_lock().unwrap().wants_flush() || self.zk.try_lock().unwrap().wants_flush()
    }

    async fn flush(&mut self, ctx: &mut Context) -> Result<(), VmError> {
        let mut zk = self.zk.clone().try_lock_owned().unwrap();
        let mut mpc = self.mpc.clone().try_lock_owned().unwrap();
        ctx.try_join(
            move |ctx| Box::pin(async move { zk.flush(ctx).await }),
            move |ctx| Box::pin(async move { mpc.flush(ctx).await }),
        )
        .await
        .map_err(VmError::execute)??;

        Ok(())
    }

    fn wants_preprocess(&self) -> bool {
        self.mpc.try_lock().unwrap().wants_preprocess()
            || self.zk.try_lock().unwrap().wants_preprocess()
    }

    async fn preprocess(&mut self, ctx: &mut Context) -> Result<(), VmError> {
        let mut zk = self.zk.clone().try_lock_owned().unwrap();
        let mut mpc = self.mpc.clone().try_lock_owned().unwrap();
        ctx.try_join(
            move |ctx| Box::pin(async move { zk.preprocess(ctx).await }),
            move |ctx| Box::pin(async move { mpc.preprocess(ctx).await }),
        )
        .await
        .map_err(VmError::execute)??;

        Ok(())
    }

    fn wants_execute(&self) -> bool {
        self.mpc.try_lock().unwrap().wants_execute()
    }

    async fn execute(&mut self, ctx: &mut Context) -> Result<(), VmError> {
        // Only MPC VM is executed until finalization.
        self.mpc.try_lock().unwrap().execute(ctx).await
    }
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub(crate) struct DeapError(#[from] ErrorRepr);

#[derive(Debug, thiserror::Error)]
enum ErrorRepr {
    #[error("equality check failed")]
    EqualityCheck,
}

#[cfg(test)]
mod tests {
    use mpz_circuits::AES128;
    use mpz_common::context::test_st_context;
    use mpz_ideal_vm::IdealVm;
    use mpz_vm_core::{
        memory::{Array, binary::U8},
        prelude::*,
    };

    use super::*;

    #[tokio::test]
    async fn test_deap() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);

        let leader_mpc = IdealVm::new();
        let leader_zk = IdealVm::new();
        let follower_mpc = IdealVm::new();
        let follower_zk = IdealVm::new();

        let mut leader = Deap::new(Role::Leader, leader_mpc, leader_zk);
        let mut follower = Deap::new(Role::Follower, follower_mpc, follower_zk);

        let (ct_leader, ct_follower) = futures::join!(
            async {
                let key: Array<U8, 16> = leader.alloc().unwrap();
                let msg: Array<U8, 16> = leader.alloc().unwrap();

                leader.mark_private(key).unwrap();
                leader.mark_blind(msg).unwrap();
                leader.assign(key, [42u8; 16]).unwrap();
                leader.commit(key).unwrap();
                leader.commit(msg).unwrap();

                let ct: Array<U8, 16> = leader
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let ct = leader.decode(ct).unwrap();

                leader.flush(&mut ctx_a).await.unwrap();
                leader.execute(&mut ctx_a).await.unwrap();
                leader.flush(&mut ctx_a).await.unwrap();
                leader.finalize(&mut ctx_a).await.unwrap();

                ct.await.unwrap()
            },
            async {
                let key: Array<U8, 16> = follower.alloc().unwrap();
                let msg: Array<U8, 16> = follower.alloc().unwrap();

                follower.mark_blind(key).unwrap();
                follower.mark_private(msg).unwrap();
                follower.assign(msg, [69u8; 16]).unwrap();
                follower.commit(key).unwrap();
                follower.commit(msg).unwrap();

                let ct: Array<U8, 16> = follower
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let ct = follower.decode(ct).unwrap();

                follower.flush(&mut ctx_b).await.unwrap();
                follower.execute(&mut ctx_b).await.unwrap();
                follower.flush(&mut ctx_b).await.unwrap();
                follower.finalize(&mut ctx_b).await.unwrap();

                ct.await.unwrap()
            }
        );

        assert_eq!(ct_leader, ct_follower);
    }

    #[tokio::test]
    async fn test_deap_call_with_output() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);

        let leader_mpc = IdealVm::new();
        let leader_zk = IdealVm::new();
        let follower_mpc = IdealVm::new();
        let follower_zk = IdealVm::new();

        let mut leader = Deap::new(Role::Leader, leader_mpc, leader_zk);
        let mut follower = Deap::new(Role::Follower, follower_mpc, follower_zk);

        let (ct_leader, ct_follower) = futures::join!(
            async {
                let key: Array<U8, 16> = leader.alloc().unwrap();
                let msg: Array<U8, 16> = leader.alloc().unwrap();
                // The boundary is allocated as an output and consumed as an
                // input before its producer is submitted.
                let boundary: Array<U8, 16> = leader.alloc_output().unwrap();

                leader.mark_private(key).unwrap();
                leader.mark_blind(msg).unwrap();
                leader.assign(key, [42u8; 16]).unwrap();
                leader.commit(key).unwrap();
                leader.commit(msg).unwrap();

                let ct: Array<U8, 16> = leader
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                leader
                    .call_into(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                        boundary,
                    )
                    .unwrap();

                let ct = leader.decode(ct).unwrap();

                leader.flush(&mut ctx_a).await.unwrap();
                leader.execute(&mut ctx_a).await.unwrap();
                leader.flush(&mut ctx_a).await.unwrap();
                leader.finalize(&mut ctx_a).await.unwrap();

                ct.await.unwrap()
            },
            async {
                let key: Array<U8, 16> = follower.alloc().unwrap();
                let msg: Array<U8, 16> = follower.alloc().unwrap();
                let boundary: Array<U8, 16> = follower.alloc_output().unwrap();

                follower.mark_blind(key).unwrap();
                follower.mark_private(msg).unwrap();
                follower.assign(msg, [69u8; 16]).unwrap();
                follower.commit(key).unwrap();
                follower.commit(msg).unwrap();

                let ct: Array<U8, 16> = follower
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(boundary)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();

                follower
                    .call_into(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                        boundary,
                    )
                    .unwrap();

                let ct = follower.decode(ct).unwrap();

                follower.flush(&mut ctx_b).await.unwrap();
                follower.execute(&mut ctx_b).await.unwrap();
                follower.flush(&mut ctx_b).await.unwrap();
                follower.finalize(&mut ctx_b).await.unwrap();

                ct.await.unwrap()
            }
        );

        assert_eq!(ct_leader, ct_follower);
    }

    #[tokio::test]
    async fn test_deap_desync_memory() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);

        let leader_mpc = IdealVm::new();
        let leader_zk = IdealVm::new();
        let follower_mpc = IdealVm::new();
        let follower_zk = IdealVm::new();

        let mut leader = Deap::new(Role::Leader, leader_mpc, leader_zk);
        let mut follower = Deap::new(Role::Follower, follower_mpc, follower_zk);

        // Desynchronize the memories.
        let _ = leader.zk().alloc_raw(1).unwrap();
        let _ = follower.zk().alloc_raw(1).unwrap();

        let (ct_leader, ct_follower) = futures::join!(
            async {
                let key: Array<U8, 16> = leader.alloc().unwrap();
                let msg: Array<U8, 16> = leader.alloc().unwrap();

                leader.mark_private(key).unwrap();
                leader.mark_blind(msg).unwrap();
                leader.assign(key, [42u8; 16]).unwrap();
                leader.commit(key).unwrap();
                leader.commit(msg).unwrap();

                let ct: Array<U8, 16> = leader
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let ct = leader.decode(ct).unwrap();

                leader.flush(&mut ctx_a).await.unwrap();
                leader.execute(&mut ctx_a).await.unwrap();
                leader.flush(&mut ctx_a).await.unwrap();
                leader.finalize(&mut ctx_a).await.unwrap();

                ct.await.unwrap()
            },
            async {
                let key: Array<U8, 16> = follower.alloc().unwrap();
                let msg: Array<U8, 16> = follower.alloc().unwrap();

                follower.mark_blind(key).unwrap();
                follower.mark_private(msg).unwrap();
                follower.assign(msg, [69u8; 16]).unwrap();
                follower.commit(key).unwrap();
                follower.commit(msg).unwrap();

                let ct: Array<U8, 16> = follower
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let ct = follower.decode(ct).unwrap();

                follower.flush(&mut ctx_b).await.unwrap();
                follower.execute(&mut ctx_b).await.unwrap();
                follower.flush(&mut ctx_b).await.unwrap();
                follower.finalize(&mut ctx_b).await.unwrap();

                ct.await.unwrap()
            }
        );

        assert_eq!(ct_leader, ct_follower);
    }

    // Tests that the leader can not use different inputs in each VM without
    // detection by the follower.
    #[test]
    fn test_deap_translate_and_into_inner() {
        use mpz_vm_core::memory::ToRaw;

        let mut deap = Deap::new(Role::Leader, IdealVm::new(), IdealVm::new());
        let value: Array<U8, 16> = deap.alloc().unwrap();

        let translated = deap.translate(value).unwrap();
        assert_eq!(translated.to_raw().len(), value.to_raw().len());

        // The translated handle is allocated in the ZK VM.
        let (mpc, zk) = deap.into_inner();
        assert!(zk.is_alloc_raw(translated.to_raw()));
        assert!(mpc.is_alloc_raw(value.to_raw()));
    }

    #[tokio::test]
    async fn test_malicious() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);

        let leader_mpc = IdealVm::new();
        let leader_zk = IdealVm::new();
        let follower_mpc = IdealVm::new();
        let follower_zk = IdealVm::new();

        let mut leader = Deap::new(Role::Leader, leader_mpc, leader_zk);
        let mut follower = Deap::new(Role::Follower, follower_mpc, follower_zk);

        let (_, follower_res) = futures::join!(
            async {
                let key: Array<U8, 16> = leader.alloc().unwrap();
                let msg: Array<U8, 16> = leader.alloc().unwrap();

                leader.mark_private(key).unwrap();
                leader.mark_blind(msg).unwrap();

                // Use different inputs in each VM.
                leader.mpc().assign(key, [42u8; 16]).unwrap();
                leader
                    .zk
                    .try_lock()
                    .unwrap()
                    .assign(key, [69u8; 16])
                    .unwrap();

                leader.commit(key).unwrap();
                leader.commit(msg).unwrap();

                let ct: Array<U8, 16> = leader
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                let ct = leader.decode(ct).unwrap();

                leader.flush(&mut ctx_a).await.unwrap();
                leader.execute(&mut ctx_a).await.unwrap();
                leader.flush(&mut ctx_a).await.unwrap();
                leader.finalize(&mut ctx_a).await.unwrap();

                ct.await.unwrap()
            },
            async {
                let key: Array<U8, 16> = follower.alloc().unwrap();
                let msg: Array<U8, 16> = follower.alloc().unwrap();

                follower.mark_blind(key).unwrap();
                follower.mark_private(msg).unwrap();
                follower.assign(msg, [69u8; 16]).unwrap();
                follower.commit(key).unwrap();
                follower.commit(msg).unwrap();

                let ct: Array<U8, 16> = follower
                    .call(
                        Call::builder(AES128.clone())
                            .arg(key)
                            .arg(msg)
                            .build()
                            .unwrap(),
                    )
                    .unwrap();
                drop(follower.decode(ct).unwrap());

                follower.flush(&mut ctx_b).await.unwrap();
                follower.execute(&mut ctx_b).await.unwrap();
                follower.flush(&mut ctx_b).await.unwrap();
                follower.finalize(&mut ctx_b).await
            }
        );

        assert!(follower_res.is_err());
    }
}
