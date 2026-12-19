//! TLS 1.3 AES-CTR.

use async_trait::async_trait;
use mpz_circuits::circuits::xor;
use mpz_memory_core::{
    Array, Vector,
    binary::{Binary, U8},
};
use mpz_vm_core::{Call, Vm, prelude::*};
use std::sync::Arc;

use super::{
    core::{Aes128, KeySchedule, post_ks},
    error::{AesError, ErrorKind},
};
use crate::{Cipher, CipherError, CtrBlock, Keystream, NonceInput};

/// The public sequence-number pad used by TLS 1.3 AES-GCM.
///
/// This is `0^4 || seq`; it is XORed with the secret write IV to form the
/// nonce. The pad itself is public and is not carried on the wire.
#[derive(Debug, Clone, Copy)]
pub struct SeqPad {
    pad: Array<U8, 12>,
}

impl NonceInput for SeqPad {
    type Clear = [u8; 12];

    fn assign(&self, vm: &mut dyn Vm<Binary>, pad: [u8; 12]) -> Result<(), CipherError> {
        vm.assign(self.pad, pad).map_err(CipherError::new)?;
        vm.commit(self.pad).map_err(CipherError::new)?;
        Ok(())
    }
}

/// AES-128 in TLS 1.3 counter mode.
///
/// The 16-byte AES input is `(iv(12) XOR seq_pad(12)) || counter(4)`, where
/// `iv` is the secret write IV, `seq_pad` is the public sequence-number pad
/// `0^4 || seq`, and `counter` is the public 4-byte block counter.
#[derive(Default, Debug)]
pub struct Aes128Tls13 {
    core: Aes128,
    iv: Option<Array<U8, 12>>,
}

impl Aes128Tls13 {
    fn ctr_block(
        vm: &mut dyn Vm<Binary>,
        ks: KeySchedule,
        iv: Array<U8, 12>,
        seq_pad: Array<U8, 12>,
        counter: Array<U8, 4>,
    ) -> Result<Array<U8, 16>, AesError> {
        let nonce: Vector<U8> = vm
            .call(
                Call::builder(Arc::new(xor(96)))
                    .arg(iv)
                    .arg(seq_pad)
                    .build()
                    .expect("xor call should be valid"),
            )
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        let nonce_iv = nonce.get(0..4).expect("nonce slice 0..4 is in bounds");
        let nonce_rest = nonce.get(4..12).expect("nonce slice 4..12 is in bounds");

        post_ks(vm, ks, nonce_iv, nonce_rest, counter)
    }
}

#[async_trait]
impl Cipher for Aes128Tls13 {
    type Error = AesError;
    type Key = Array<U8, 16>;
    type Iv = Array<U8, 12>;
    type NoncePublic = SeqPad;
    type Counter = Array<U8, 4>;
    type Block = Array<U8, 16>;

    fn set_key(&mut self, key: Array<U8, 16>) {
        self.core.set_key(key);
    }

    fn set_iv(&mut self, iv: Array<U8, 12>) {
        self.iv = Some(iv);
    }

    fn key(&self) -> Option<&Array<U8, 16>> {
        self.core.key()
    }

    fn iv(&self) -> Option<&Array<U8, 12>> {
        self.iv.as_ref()
    }

    fn alloc_block(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        input: Array<U8, 16>,
    ) -> Result<Self::Block, Self::Error> {
        self.core.alloc_block(vm, input)
    }

    fn alloc_ctr_block(
        &mut self,
        vm: &mut dyn Vm<Binary>,
    ) -> Result<CtrBlock<Self::NoncePublic, Self::Counter, Self::Block>, Self::Error> {
        let iv = self
            .iv
            .ok_or_else(|| AesError::new(ErrorKind::Iv, "tls 1.3 iv not set"))?;

        let seq_pad: Array<U8, 12> = vm
            .alloc()
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
        vm.mark_public(seq_pad)
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        let counter: Array<U8, 4> = vm
            .alloc()
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
        vm.mark_public(counter)
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        let ks = self.core.key_schedule(vm)?;
        let output = Self::ctr_block(vm, ks, iv, seq_pad, counter)?;

        Ok(CtrBlock {
            nonce: SeqPad { pad: seq_pad },
            counter,
            output,
        })
    }

    fn alloc_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        len: usize,
    ) -> Result<Keystream<Self::NoncePublic, Self::Counter, Self::Block>, Self::Error> {
        let iv = self
            .iv
            .ok_or_else(|| AesError::new(ErrorKind::Iv, "tls 1.3 iv not set"))?;

        let block_count = len.div_ceil(16);

        let inputs = (0..block_count)
            .map(|_| {
                let seq_pad: Array<U8, 12> = vm
                    .alloc()
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
                let counter: Array<U8, 4> = vm
                    .alloc()
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

                vm.mark_public(seq_pad)
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
                vm.mark_public(counter)
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

                Ok((seq_pad, counter))
            })
            .collect::<Result<Vec<_>, AesError>>()?;

        let blocks = inputs
            .into_iter()
            .map(|(seq_pad, counter)| {
                let ks = self.core.key_schedule(vm)?;
                let output = Self::ctr_block(vm, ks, iv, seq_pad, counter)?;

                Ok(CtrBlock {
                    nonce: SeqPad { pad: seq_pad },
                    counter,
                    output,
                })
            })
            .collect::<Result<Vec<_>, AesError>>()?;

        Ok(Keystream::new(&blocks))
    }
}
