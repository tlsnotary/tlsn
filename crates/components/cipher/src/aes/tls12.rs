//! TLS 1.2 AES-CTR.

use async_trait::async_trait;
use mpz_memory_core::{
    Array,
    binary::{Binary, U8},
};
use mpz_vm_core::{Vm, prelude::*};

use super::{
    core::{Aes128, post_ks},
    error::{AesError, ErrorKind},
};
use crate::{Cipher, CipherError, CtrBlock, Keystream, NonceInput};

/// The public explicit nonce used by TLS 1.2 AES-GCM.
///
/// This is the per-record nonce carried on the wire; the secret fixed IV is
/// held by [`Aes128Tls12`].
#[derive(Debug, Clone, Copy)]
pub struct ExplicitNonce {
    nonce: Array<U8, 8>,
}

impl NonceInput for ExplicitNonce {
    type Clear = [u8; 8];

    fn assign(&self, vm: &mut dyn Vm<Binary>, nonce: [u8; 8]) -> Result<(), CipherError> {
        vm.assign(self.nonce, nonce).map_err(CipherError::new)?;
        vm.commit(self.nonce).map_err(CipherError::new)?;
        Ok(())
    }
}

/// AES-128 in TLS 1.2 counter mode.
///
/// The 16-byte AES input is `iv(4) || explicit_nonce(8) || counter(4)`, where
/// `iv` is the secret fixed IV and `explicit_nonce` is the public per-record
/// nonce carried on the wire.
#[derive(Default, Debug)]
pub struct Aes128Tls12 {
    core: Aes128,
    iv: Option<Array<U8, 4>>,
}

#[async_trait]
impl Cipher for Aes128Tls12 {
    type Error = AesError;
    type Key = Array<U8, 16>;
    type Iv = Array<U8, 4>;
    type NoncePublic = ExplicitNonce;
    type Counter = Array<U8, 4>;
    type Block = Array<U8, 16>;

    fn set_key(&mut self, key: Array<U8, 16>) {
        self.core.set_key(key);
    }

    fn set_iv(&mut self, iv: Array<U8, 4>) {
        self.iv = Some(iv);
    }

    fn key(&self) -> Option<&Array<U8, 16>> {
        self.core.key()
    }

    fn iv(&self) -> Option<&Array<U8, 4>> {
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
            .ok_or_else(|| AesError::new(ErrorKind::Iv, "iv not set"))?;

        let explicit_nonce: Array<U8, 8> = vm
            .alloc()
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
        vm.mark_public(explicit_nonce)
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        let counter: Array<U8, 4> = vm
            .alloc()
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
        vm.mark_public(counter)
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        let ks = self.core.key_schedule(vm)?;
        let output = post_ks(vm, ks, iv, explicit_nonce, counter)?;

        Ok(CtrBlock {
            nonce: ExplicitNonce {
                nonce: explicit_nonce,
            },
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
            .ok_or_else(|| AesError::new(ErrorKind::Iv, "iv not set"))?;

        let block_count = len.div_ceil(16);

        let inputs = (0..block_count)
            .map(|_| {
                let explicit_nonce: Array<U8, 8> = vm
                    .alloc()
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
                let counter: Array<U8, 4> = vm
                    .alloc()
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

                vm.mark_public(explicit_nonce)
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;
                vm.mark_public(counter)
                    .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

                Ok((explicit_nonce, counter))
            })
            .collect::<Result<Vec<_>, AesError>>()?;

        let blocks = inputs
            .into_iter()
            .map(|(explicit_nonce, counter)| {
                let ks = self.core.key_schedule(vm)?;
                let output = post_ks(vm, ks, iv, explicit_nonce, counter)?;

                Ok(CtrBlock {
                    nonce: ExplicitNonce {
                        nonce: explicit_nonce,
                    },
                    counter,
                    output,
                })
            })
            .collect::<Result<Vec<_>, AesError>>()?;

        Ok(Keystream::new(&blocks))
    }
}
