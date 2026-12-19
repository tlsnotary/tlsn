//! Shared AES-128 mechanics.

use mpz_circuits::{AES128_KS, AES128_POST_KS};
use mpz_memory_core::{
    Array, ToRaw,
    binary::{Binary, U8},
};
use mpz_vm_core::{Call, Vm, prelude::*};

use super::error::{AesError, ErrorKind};

/// AES key schedule: 11 round keys, 16 bytes each.
pub(crate) type KeySchedule = Array<U8, 176>;

/// Computes AES-128.
#[derive(Default, Debug)]
pub struct Aes128 {
    key: Option<Array<U8, 16>>,
    key_schedule: Option<KeySchedule>,
}

impl Aes128 {
    /// Sets the AES key.
    pub fn set_key(&mut self, key: Array<U8, 16>) {
        self.key = Some(key);
    }

    /// Returns the key reference.
    pub fn key(&self) -> Option<&Array<U8, 16>> {
        self.key.as_ref()
    }

    /// Computes a single block in ECB mode.
    pub fn alloc_block(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        input: Array<U8, 16>,
    ) -> Result<Array<U8, 16>, AesError> {
        let ks = self.key_schedule(vm)?;

        let output = vm
            .call(
                Call::builder(AES128_POST_KS.clone())
                    .arg(ks)
                    .arg(input)
                    .build()
                    .expect("call should be valid"),
            )
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        Ok(output)
    }

    /// Returns the key schedule, allocating it on first use.
    pub(crate) fn key_schedule(
        &mut self,
        vm: &mut dyn Vm<Binary>,
    ) -> Result<KeySchedule, AesError> {
        self.key
            .ok_or_else(|| AesError::new(ErrorKind::Key, "key not set"))?;

        if self.key_schedule.is_none() {
            self.key_schedule = Some(self.alloc_key_schedule(vm)?);
        }

        Ok(*self.key_schedule.as_ref().expect("key schedule was set"))
    }

    // Allocates the key schedule. Expects the key to be already set.
    fn alloc_key_schedule(&self, vm: &mut dyn Vm<Binary>) -> Result<KeySchedule, AesError> {
        let ks: KeySchedule = vm
            .call(
                Call::builder(AES128_KS.clone())
                    .arg(self.key.expect("key is set"))
                    .build()
                    .expect("call should be valid"),
            )
            .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

        Ok(ks)
    }
}

/// Runs AES with `ks` on a block assembled by concatenating `a`, `b`, and `c`.
pub(crate) fn post_ks<A, B, C>(
    vm: &mut dyn Vm<Binary>,
    ks: KeySchedule,
    a: A,
    b: B,
    c: C,
) -> Result<Array<U8, 16>, AesError>
where
    A: ToRaw,
    B: ToRaw,
    C: ToRaw,
{
    let output = vm
        .call(
            Call::builder(AES128_POST_KS.clone())
                .arg(ks)
                .arg(a)
                .arg(b)
                .arg(c)
                .build()
                .expect("call should be valid"),
        )
        .map_err(|err| AesError::new(ErrorKind::Vm, err))?;

    Ok(output)
}
