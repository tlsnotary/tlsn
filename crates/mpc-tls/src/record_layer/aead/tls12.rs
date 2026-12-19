//! TLS 1.2 record AEAD state.

use cipher::{
    Cipher, CtrBlock, Keystream, NonceInput,
    aes::{Aes128Tls12, ExplicitNonce},
};
use mpz_memory_core::{
    Vector,
    binary::{Binary, U8},
};
use mpz_vm_core::{Vm, prelude::*};

use super::{AeadError, Block, Ctr, START_CTR, parse_nonce};
use crate::{Role, decode::OneTimePadShared};

#[allow(clippy::type_complexity)]
pub(super) struct Backend {
    keystream: Keystream<ExplicitNonce, Ctr, Block>,
    j0s: Vec<(
        CtrBlock<ExplicitNonce, Ctr, Block>,
        OneTimePadShared<[u8; 16]>,
    )>,
}

impl Backend {
    pub(super) fn alloc(
        aes: &mut Aes128Tls12,
        vm: &mut dyn Vm<Binary>,
        role: Role,
        records: usize,
        len: usize,
    ) -> Result<Self, AeadError> {
        let mut j0s = Vec::with_capacity(records);
        for _ in 0..records {
            let j0 = aes.alloc_ctr_block(vm)?;
            let j0_shared = OneTimePadShared::<[u8; 16]>::new(role, j0.output, vm)?;

            j0s.push((j0, j0_shared));
        }

        Ok(Self {
            keystream: aes.alloc_keystream(vm, len)?,
            j0s,
        })
    }

    pub(super) fn apply_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
        input: Vector<U8>,
    ) -> Result<Vector<U8>, AeadError> {
        let nonce_public = parse_nonce::<8>(nonce_public)?;
        let keystream = self.keystream.consume(input.len())?;
        let output = keystream.apply(vm, input)?;

        let mut ctr = START_CTR..;
        keystream.assign(vm, nonce_public, move || {
            ctr.next().expect("range is unbounded").to_be_bytes()
        })?;

        Ok(output)
    }

    pub(super) fn take_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
        len: usize,
    ) -> Result<Vector<U8>, AeadError> {
        let nonce_public = parse_nonce::<8>(nonce_public)?;
        let keystream = self.keystream.consume(len)?;

        let mut ctr = START_CTR..;
        keystream.assign(vm, nonce_public, move || {
            ctr.next().expect("range is unbounded").to_be_bytes()
        })?;

        Ok(keystream.to_vector(vm, len)?)
    }

    pub(super) fn assign_j0(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        nonce_public: Vec<u8>,
    ) -> Result<OneTimePadShared<[u8; 16]>, AeadError> {
        let nonce_public = parse_nonce::<8>(nonce_public)?;
        let (j0, j0_shared) = self.j0s.pop().expect("j0 length was checked");

        j0.nonce.assign(vm, nonce_public)?;
        vm.assign(j0.counter, 1u32.to_be_bytes())?;
        vm.commit(j0.counter)?;

        Ok(j0_shared)
    }

    pub(super) fn j0_capacity(&self) -> usize {
        self.j0s.len()
    }
}
