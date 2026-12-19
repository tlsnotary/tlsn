//! This crate provides implementations of 2PC ciphers for encryption with a
//! shared key.
//!
//! Both parties can work together to encrypt and decrypt messages with
//! different visibility configurations. See [`Cipher`] and [`Keystream`] for
//! more information on the interface.

#![deny(missing_docs, unreachable_pub, unused_must_use)]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

pub mod aes;

use async_trait::async_trait;
use mpz_circuits::circuits::xor;
use mpz_memory_core::{
    MemoryExt, Repr, Slice, StaticSize, ToRaw, Vector,
    binary::{Binary, U8},
};
use mpz_vm_core::{Call, CallBuilder, CallError, Vm, prelude::*};
use std::{collections::VecDeque, sync::Arc};

/// The public component of a counter-mode nonce.
///
/// A [`NonceInput`] owns the VM references it needs and decides how they are
/// assigned (and therefore their visibility). This keeps the visibility policy
/// with the cipher implementation rather than with [`Keystream`]. The public
/// component may be a single reference (e.g. `Array<U8, N>`) or a value
/// decomposed into several parts.
pub trait NonceInput: Copy {
    /// Clear representation supplied by the caller to assign the nonce.
    type Clear: Copy;

    /// Assigns and commits the public nonce component.
    fn assign(&self, vm: &mut dyn Vm<Binary>, nonce: Self::Clear) -> Result<(), CipherError>;
}

/// Provides computation of 2PC ciphers in counter and ECB mode.
///
/// After setting `key` and `iv` allows to compute the keystream via
/// [`Cipher::alloc`] or a single block in ECB mode via
/// [`Cipher::assign_block`]. [`Keystream`] provides more tooling to compute the
/// final cipher output in counter mode.
#[async_trait]
pub trait Cipher {
    /// The error type for the cipher.
    type Error: std::error::Error + Send + Sync + 'static;
    /// Cipher key.
    type Key;
    /// Cipher IV.
    type Iv;
    /// Public nonce component.
    type NoncePublic: NonceInput;
    /// Cipher counter.
    type Counter;
    /// Cipher block.
    type Block;

    /// Sets the key.
    fn set_key(&mut self, key: Self::Key);

    /// Sets the initialization vector.
    fn set_iv(&mut self, iv: Self::Iv);

    /// Returns the key reference.
    fn key(&self) -> Option<&Self::Key>;

    /// Returns the iv reference.
    fn iv(&self) -> Option<&Self::Iv>;

    /// Allocates a single block in ECB mode.
    fn alloc_block(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        input: Self::Block,
    ) -> Result<Self::Block, Self::Error>;

    /// Allocates a single block in counter mode.
    #[allow(clippy::type_complexity)]
    fn alloc_ctr_block(
        &mut self,
        vm: &mut dyn Vm<Binary>,
    ) -> Result<CtrBlock<Self::NoncePublic, Self::Counter, Self::Block>, Self::Error>;

    /// Allocates a keystream in counter mode.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine to allocate into.
    /// * `len` - Length of the stream in bytes.
    #[allow(clippy::type_complexity)]
    fn alloc_keystream(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        len: usize,
    ) -> Result<Keystream<Self::NoncePublic, Self::Counter, Self::Block>, Self::Error>;
}

/// A block in counter mode.
#[derive(Debug, Clone, Copy)]
pub struct CtrBlock<N, C, O> {
    /// Public nonce component.
    pub nonce: N,
    /// Counter reference.
    pub counter: C,
    /// Output reference.
    pub output: O,
}

/// The keystream of the cipher.
///
/// Can be used to XOR with the cipher input to operate the cipher in counter
/// mode.
pub struct Keystream<N, C, O> {
    /// Sequential keystream blocks. Outputs are stored in contiguous memory.
    blocks: VecDeque<CtrBlock<N, C, O>>,
}

impl<N, C, O> Default for Keystream<N, C, O> {
    fn default() -> Self {
        Self {
            blocks: VecDeque::new(),
        }
    }
}

impl<N, C, O> Keystream<N, C, O>
where
    N: NonceInput,
    C: Repr<Binary> + StaticSize<Binary> + Copy,
    O: Repr<Binary> + StaticSize<Binary> + Copy,
{
    /// Creates a new keystream from the provided blocks.
    pub fn new(blocks: &[CtrBlock<N, C, O>]) -> Self {
        Self {
            blocks: VecDeque::from_iter(blocks.iter().copied()),
        }
    }

    /// Consumes keystream material.
    ///
    /// Returns the consumed keystream material, leaving the remaining material
    /// in place.
    ///
    /// # Arguments
    ///
    /// * `len` - Length of the keystream in bytes to return.
    pub fn consume(&mut self, len: usize) -> Result<Self, CipherError> {
        let block_count = len.div_ceil(self.block_size());

        if block_count > self.blocks.len() {
            return Err(CipherError::new("insufficient keystream"));
        }

        let blocks = self.blocks.split_off(self.blocks.len() - block_count);

        Ok(Self { blocks })
    }

    /// Applies the keystream to the provided input.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `input` - Input data.
    pub fn apply(
        &self,
        vm: &mut dyn Vm<Binary>,
        input: Vector<U8>,
    ) -> Result<Vector<U8>, CipherError> {
        if input.len() != self.len() {
            return Err(CipherError::new("input length must match keystream length"));
        } else if self.blocks.is_empty() {
            return Err(CipherError::new("no keystream material available"));
        }

        let xor = Arc::new(xor(self.block_size() * 8));
        let mut pos = 0;
        let mut outputs = Vec::with_capacity(self.blocks.len());
        for block in &self.blocks {
            let call = CallBuilder::new(xor.clone())
                .arg(block.output)
                .arg(
                    input
                        .get(pos..pos + self.block_size())
                        .expect("input length was checked"),
                )
                .build()?;
            let output: Vector<U8> = vm.call(call).map_err(CipherError::new)?;
            outputs.push(output);
            pos += self.block_size();
        }

        let output = flatten_blocks(vm, outputs.iter().map(|block| block.to_raw()))?;

        Ok(output)
    }

    /// Returns `len` bytes of the keystream as a vector.
    pub fn to_vector(
        &self,
        vm: &mut dyn Vm<Binary>,
        len: usize,
    ) -> Result<Vector<U8>, CipherError> {
        if len == 0 {
            return Err(CipherError::new("length must be greater than 0"));
        } else if self.blocks.is_empty() {
            return Err(CipherError::new("no keystream material available"));
        }

        let block_count = len.div_ceil(self.block_size());
        if block_count != self.blocks.len() {
            return Err(CipherError::new("length does not match keystream length"));
        }

        let mut keystream =
            flatten_blocks(vm, self.blocks.iter().map(|block| block.output.to_raw()))?;
        keystream.truncate(len);

        Ok(keystream)
    }

    /// Assigns the keystream inputs.
    ///
    /// # Arguments
    ///
    /// * `vm` - Virtual machine.
    /// * `nonce` - Public nonce component.
    /// * `ctr` - Counter function. The provided function will be called to
    ///   assign the counter values for each block.
    pub fn assign(
        &self,
        vm: &mut dyn Vm<Binary>,
        nonce: N::Clear,
        mut ctr: impl FnMut() -> C::Clear,
    ) -> Result<(), CipherError>
    where
        C::Clear: Copy,
    {
        for block in &self.blocks {
            block.nonce.assign(vm, nonce)?;
            vm.assign(block.counter, ctr()).map_err(CipherError::new)?;
            vm.commit(block.counter).map_err(CipherError::new)?;
        }

        Ok(())
    }

    /// Returns the block size in bytes.
    fn block_size(&self) -> usize {
        O::SIZE / 8
    }

    /// Returns the length of the keystream in bytes.
    fn len(&self) -> usize {
        self.block_size() * self.blocks.len()
    }
}

fn flatten_blocks(
    vm: &mut dyn Vm<Binary>,
    blocks: impl IntoIterator<Item = Slice>,
) -> Result<Vector<U8>, CipherError> {
    use mpz_circuits::CircuitBuilder;

    let blocks = blocks.into_iter().collect::<Vec<_>>();
    let len: usize = blocks.iter().map(|block| block.len()).sum();

    let mut builder = CircuitBuilder::new();
    for _ in 0..len {
        let i = builder.add_input();
        let o = builder.add_id_gate(i);
        builder.add_output(o);
    }

    let circuit = builder.build().expect("flatten circuit should be valid");

    let mut builder = Call::builder(Arc::new(circuit));
    for block in blocks {
        builder = builder.arg(block);
    }

    let call = builder.build().map_err(CipherError::new)?;

    vm.call(call).map_err(CipherError::new)
}

/// A cipher error.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct CipherError {
    #[source]
    source: Box<dyn std::error::Error + Send + Sync>,
}

impl CipherError {
    pub(crate) fn new<E>(source: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self {
            source: source.into(),
        }
    }
}

impl From<CallError> for CipherError {
    fn from(value: CallError) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_ideal_vm::IdealVm;
    use mpz_memory_core::binary::U8;

    #[derive(Debug, Clone, Copy)]
    struct DummyNonce;

    impl NonceInput for DummyNonce {
        type Clear = ();

        fn assign(&self, _vm: &mut dyn Vm<Binary>, _nonce: ()) -> Result<(), CipherError> {
            Ok(())
        }
    }

    type TestKeystream = Keystream<DummyNonce, Array<U8, 4>, Array<U8, 16>>;

    fn one_block_keystream(vm: &mut IdealVm) -> TestKeystream {
        let counter: Array<U8, 4> = vm.alloc().unwrap();
        let output: Array<U8, 16> = vm.alloc().unwrap();
        TestKeystream::new(&[CtrBlock {
            nonce: DummyNonce,
            counter,
            output,
        }])
    }

    #[test]
    fn keystream_consume_and_to_vector_validate_lengths() {
        let mut vm = IdealVm::new();
        let mut ks = one_block_keystream(&mut vm);

        // One block can satisfy up to 16 bytes, not 32.
        assert!(ks.consume(32).is_err());
        assert!(ks.consume(16).is_ok());

        let ks = one_block_keystream(&mut vm);
        let err = ks.to_vector(&mut vm, 0).unwrap_err();
        assert!(err.to_string().contains("length must be greater than 0"));

        let err = ks.to_vector(&mut vm, 32).unwrap_err();
        assert!(
            err.to_string()
                .contains("length does not match keystream length")
        );

        let empty = TestKeystream::default();
        let err = empty.to_vector(&mut vm, 16).unwrap_err();
        assert!(err.to_string().contains("no keystream material available"));
    }

    #[test]
    fn keystream_apply_validates_input_and_empty_material() {
        let mut vm = IdealVm::new();
        let ks = one_block_keystream(&mut vm);
        let short: Vector<U8> = vm.alloc_vec(8).unwrap();
        let err = ks.apply(&mut vm, short).unwrap_err();
        assert!(
            err.to_string()
                .contains("input length must match keystream length")
        );

        let empty = TestKeystream::default();
        let zero: Vector<U8> = vm.alloc_vec(0).unwrap();
        let err = empty.apply(&mut vm, zero).unwrap_err();
        assert!(err.to_string().contains("no keystream material available"));
    }
}
