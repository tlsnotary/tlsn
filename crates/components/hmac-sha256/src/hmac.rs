//! HMAC-SHA256 primitive and its Normal/Reduced evaluation engines.
//!
//! HMAC-SHA256 is defined as
//!
//! HMAC(m) = H((key' xor opad) || H((key' xor ipad) || m))
//!
//! * H     - SHA256 hash function
//! * key'  - key padded with zero bytes to 64 bytes (we do not support longer
//!   keys)
//! * opad  - 64 bytes of 0x5c
//! * ipad  - 64 bytes of 0x36
//! * m     - message
//!
//! This implementation computes HMAC-SHA256 using intermediate results
//! `outer_partial` and `inner_local`. Then HMAC(m) = H(outer_partial ||
//! inner_local)
//!
//! * `outer_partial`   - key' xor opad
//! * `inner_local`     - H((key' xor ipad) || m)

use crate::{NetworkMode, PrfError, sha256, state_to_bytes};
use mpz_circuits::circuits::xor;
use mpz_core::bitvec::BitVec;
use mpz_hash::sha256::Sha256;
use mpz_vm_core::{
    Call, CallableExt, Vm,
    memory::{
        Array, DecodeFutureTyped, MemoryExt, Vector, ViewExt,
        binary::{Binary, U8, U32},
    },
};
use std::sync::Arc;

pub(crate) const IPAD: [u8; 64] = [0x36; 64];
pub(crate) const OPAD: [u8; 64] = [0x5c; 64];

/// Computes HMAC-SHA256
///
/// # Arguments
///
/// * `vm` - The virtual machine.
/// * `outer_partial` - (key' xor opad)
/// * `inner_local` - H((key' xor ipad) || m)
pub(crate) fn hmac_sha256(
    vm: &mut dyn Vm<Binary>,
    mut outer_partial: Sha256,
    inner_local: Array<U8, 32>,
) -> Result<Array<U8, 32>, PrfError> {
    outer_partial.update(&inner_local.into());
    outer_partial.compress(vm)?;
    outer_partial.finalize(vm).map_err(PrfError::from)
}

/// Depending on the provided `mask` computes and returns `outer_partial` or
/// `inner_partial` for HMAC-SHA256.
///
/// # Arguments
///
/// * `vm` - Virtual machine.
/// * `key` - Key to pad and xor.
/// * `mask`- Mask used for padding.
pub(crate) fn compute_partial(
    vm: &mut dyn Vm<Binary>,
    key: Vector<U8>,
    mask: [u8; 64],
) -> Result<Sha256, PrfError> {
    let xor = Arc::new(xor(8 * 64));

    let additional_len = 64 - key.len();
    let padding = vec![0_u8; additional_len];

    let padding_ref: Vector<U8> = vm.alloc_vec(additional_len).map_err(PrfError::vm)?;
    vm.mark_public(padding_ref).map_err(PrfError::vm)?;
    vm.assign(padding_ref, padding).map_err(PrfError::vm)?;
    vm.commit(padding_ref).map_err(PrfError::vm)?;

    let mask_ref: Array<U8, 64> = vm.alloc().map_err(PrfError::vm)?;
    vm.mark_public(mask_ref).map_err(PrfError::vm)?;
    vm.assign(mask_ref, mask).map_err(PrfError::vm)?;
    vm.commit(mask_ref).map_err(PrfError::vm)?;

    let xor = Call::builder(xor)
        .arg(key)
        .arg(padding_ref)
        .arg(mask_ref)
        .build()
        .map_err(PrfError::vm)?;
    let key_padded: Vector<U8> = vm.call(xor).map_err(PrfError::vm)?;

    let mut sha = Sha256::new_with_init(vm)?;
    sha.update(&key_padded);
    sha.compress(vm)?;
    Ok(sha)
}

/// Computes the partial HMAC-SHA256 state from a pre-padded 64-byte key block.
///
/// `key_padded` must already be exactly one SHA-256 block. The HMAC `mask` is
/// applied directly, so no length-dependent padding or curve-specific branching
/// is needed here.
pub(crate) fn compute_partial_padded(
    vm: &mut dyn Vm<Binary>,
    key_padded: Vector<U8>,
    mask: [u8; 64],
) -> Result<Sha256, PrfError> {
    let mask_ref: Array<U8, 64> = vm.alloc().map_err(PrfError::vm)?;
    vm.mark_public(mask_ref).map_err(PrfError::vm)?;
    vm.assign(mask_ref, mask).map_err(PrfError::vm)?;
    vm.commit(mask_ref).map_err(PrfError::vm)?;

    let call = Call::builder(Arc::new(xor(8 * 64)))
        .arg(key_padded)
        .arg(mask_ref)
        .build()
        .map_err(PrfError::vm)?;

    let key_masked: Vector<U8> = vm.call(call).map_err(PrfError::vm)?;

    let mut sha = Sha256::new_with_init(vm)?;
    sha.update(&key_masked);
    sha.compress(vm)?;
    Ok(sha)
}

/// The HMAC key material shared by one or more evaluations.
#[derive(Debug)]
pub(crate) enum HmacKey {
    /// Both pad states are kept as VM references and every message is hashed
    /// in the VM.
    Normal { inner: Sha256, outer: Sha256 },
    /// `inner_partial` is revealed once; `inner_local` can then be computed
    /// locally for any public message.
    Reduced {
        outer: Sha256,
        decoded: Option<[u32; 8]>,
        decode: DecodeFutureTyped<BitVec, [u32; 8]>,
    },
}

impl HmacKey {
    /// Prepares a key from a secret VM array.
    pub(crate) fn new(
        vm: &mut dyn Vm<Binary>,
        key: Array<U8, 32>,
        mode: NetworkMode,
    ) -> Result<Self, PrfError> {
        let key: Vector<U8> = key.into();

        let inner = compute_partial(vm, key, IPAD)?;
        let outer = compute_partial(vm, key, OPAD)?;

        match mode {
            NetworkMode::Normal => Ok(HmacKey::Normal { inner, outer }),
            NetworkMode::Reduced => {
                let (state, _) = inner.state().expect("inner partial has state");
                // Start the reveal immediately so it can resolve while other
                // compressions are still in flight.
                let decode = vm.decode(state).map_err(PrfError::vm)?;
                Ok(HmacKey::Reduced {
                    outer,
                    decoded: None,
                    decode,
                })
            }
        }
    }

    pub(crate) fn decoded(&self) -> Option<[u32; 8]> {
        match self {
            HmacKey::Reduced { decoded, .. } => *decoded,
            HmacKey::Normal { .. } => None,
        }
    }

    pub(crate) fn flush(&mut self) -> Result<(), PrfError> {
        if let HmacKey::Reduced {
            decoded, decode, ..
        } = self
            && decoded.is_none()
            && let Some(state) = decode.try_recv().map_err(PrfError::vm)?
        {
            *decoded = Some(state);
        }

        Ok(())
    }
}

/// A single HMAC evaluation keyed by one of the [`HmacKey`]s.
#[derive(Debug)]
pub(crate) enum HmacNode {
    Normal {
        msg: Vector<U8>,
        msg_value: Option<Vec<u8>>,
        output: Array<U8, 32>,
        done: bool,
    },
    Reduced {
        key: usize,
        msg_len: usize,
        msg_value: Option<Vec<u8>>,
        inner_local: Array<U8, 32>,
        output: Array<U8, 32>,
        done: bool,
    },
}

impl HmacNode {
    /// Allocates an evaluation under a prepared key.
    pub(crate) fn new(
        vm: &mut dyn Vm<Binary>,
        key: &HmacKey,
        key_idx: usize,
        msg_len: usize,
    ) -> Result<Self, PrfError> {
        match key {
            HmacKey::Normal { inner, outer } => {
                let msg: Vector<U8> = vm.alloc_vec(msg_len).map_err(PrfError::vm)?;
                vm.mark_public(msg).map_err(PrfError::vm)?;

                // Queue the whole HMAC. `msg` is assigned on flush.
                let mut inner = inner.clone();
                inner.update(&msg);
                inner.compress(vm)?;
                let inner_local = inner.finalize(vm)?;
                let output = hmac_sha256(vm, outer.clone(), inner_local)?;

                Ok(HmacNode::Normal {
                    msg,
                    msg_value: None,
                    output,
                    done: false,
                })
            }
            HmacKey::Reduced { outer, .. } => {
                let inner_local: Array<U8, 32> = vm.alloc().map_err(PrfError::vm)?;
                vm.mark_public(inner_local).map_err(PrfError::vm)?;

                // Only the outer compression runs in the VM. `inner_local` is
                // assigned locally on flush, once `inner_partial` is known.
                let output = hmac_sha256(vm, outer.clone(), inner_local)?;

                Ok(HmacNode::Reduced {
                    key: key_idx,
                    msg_len,
                    msg_value: None,
                    inner_local,
                    output,
                    done: false,
                })
            }
        }
    }

    pub(crate) fn set_msg(&mut self, value: Vec<u8>) {
        let expected = match self {
            HmacNode::Normal { msg, .. } => msg.len(),
            HmacNode::Reduced { msg_len, .. } => *msg_len,
        };
        debug_assert_eq!(value.len(), expected, "message length mismatch");

        match self {
            HmacNode::Normal { msg_value, .. } | HmacNode::Reduced { msg_value, .. } => {
                *msg_value = Some(value);
            }
        }
    }

    pub(crate) fn has_msg(&self) -> bool {
        match self {
            HmacNode::Normal { msg_value, .. } | HmacNode::Reduced { msg_value, .. } => {
                msg_value.is_some()
            }
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        match self {
            HmacNode::Normal { done, .. } | HmacNode::Reduced { done, .. } => *done,
        }
    }

    pub(crate) fn wants_flush(&self) -> bool {
        self.has_msg() && !self.is_done()
    }

    pub(crate) fn output(&self) -> Array<U8, 32> {
        match self {
            HmacNode::Normal { output, .. } | HmacNode::Reduced { output, .. } => *output,
        }
    }

    pub(crate) fn flush(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        keys: &[HmacKey],
    ) -> Result<(), PrfError> {
        if self.is_done() {
            return Ok(());
        }

        match self {
            HmacNode::Normal {
                msg,
                msg_value,
                done,
                ..
            } => {
                let Some(value) = msg_value.take() else {
                    return Ok(());
                };

                vm.assign(*msg, value).map_err(PrfError::vm)?;
                vm.commit(*msg).map_err(PrfError::vm)?;
                *done = true;
            }
            HmacNode::Reduced {
                key,
                msg_len,
                msg_value,
                inner_local,
                done,
                ..
            } => {
                let Some(state) = keys[*key].decoded() else {
                    return Ok(());
                };
                let Some(value) = msg_value.take() else {
                    return Ok(());
                };
                debug_assert_eq!(value.len(), *msg_len);

                let inner_local_value = state_to_bytes(sha256(state, 64, &value));
                vm.assign(*inner_local, inner_local_value)
                    .map_err(PrfError::vm)?;
                vm.commit(*inner_local).map_err(PrfError::vm)?;
                *done = true;
            }
        }

        Ok(())
    }
}

/// Computes `C(SHA256_IV, (key || 0^32) xor mask)` locally.
pub(crate) fn local_partial(key: &[u8; 32], mask: &[u8; 64]) -> [u32; 8] {
    let mut block = [0_u8; 64];
    for ((byte, key), mask) in block[..32].iter_mut().zip(key).zip(&mask[..32]) {
        *byte = key ^ mask;
    }
    block[32..].copy_from_slice(&mask[32..]);

    compress_block(block)
}

/// Builds a [`Sha256`] positioned after one already-compressed block.
pub(crate) fn public_state(vm: &mut dyn Vm<Binary>, state: [u32; 8]) -> Result<Sha256, PrfError> {
    let state_ref: Array<U32, 8> = vm.alloc().map_err(PrfError::vm)?;
    vm.mark_public(state_ref).map_err(PrfError::vm)?;
    vm.assign(state_ref, state).map_err(PrfError::vm)?;
    vm.commit(state_ref).map_err(PrfError::vm)?;

    Ok(Sha256::new_from_state(state_ref, 1))
}

/// One SHA-256 compression of a full block starting from the IV.
fn compress_block(block: [u8; 64]) -> [u32; 8] {
    const SHA256_IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let mut state = SHA256_IV;
    sha2::block_api::compress256(&mut state, &[block]);
    state
}

#[cfg(test)]
mod tests {
    use crate::{
        hmac::hmac_sha256,
        sha256, state_to_bytes,
        test_utils::{compute_inner_local, compute_outer_partial},
    };
    use mpz_common::context::test_st_context;
    use mpz_hash::sha256::Sha256;
    use mpz_ideal_vm::IdealVm;
    use mpz_vm_core::{
        Execute,
        memory::{
            Array, MemoryExt, ViewExt,
            binary::{U8, U32},
        },
    };

    #[test]
    fn test_hmac_reference() {
        let (inputs, references) = test_fixtures();

        for (input, &reference) in inputs.iter().zip(references.iter()) {
            let outer_partial = compute_outer_partial(input.0.clone());
            let inner_local = compute_inner_local(input.0.clone(), &input.1);

            let hmac = sha256(outer_partial, 64, &state_to_bytes(inner_local));

            assert_eq!(state_to_bytes(hmac), reference);
        }
    }

    #[tokio::test]
    async fn test_hmac_circuit() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut leader = IdealVm::new();
        let mut follower = IdealVm::new();

        let (inputs, references) = test_fixtures();
        for (input, &reference) in inputs.iter().zip(references.iter()) {
            let outer_partial = compute_outer_partial(input.0.clone());
            let inner_local = compute_inner_local(input.0.clone(), &input.1);

            let outer_partial_leader: Array<U32, 8> = leader.alloc().unwrap();
            leader.mark_public(outer_partial_leader).unwrap();
            leader.assign(outer_partial_leader, outer_partial).unwrap();
            leader.commit(outer_partial_leader).unwrap();

            let inner_local_leader: Array<U8, 32> = leader.alloc().unwrap();
            leader.mark_public(inner_local_leader).unwrap();
            leader
                .assign(inner_local_leader, state_to_bytes(inner_local))
                .unwrap();
            leader.commit(inner_local_leader).unwrap();

            let hmac_leader = hmac_sha256(
                &mut leader,
                Sha256::new_from_state(outer_partial_leader, 1),
                inner_local_leader,
            )
            .unwrap();
            let hmac_leader = leader.decode(hmac_leader).unwrap();

            let outer_partial_follower: Array<U32, 8> = follower.alloc().unwrap();
            follower.mark_public(outer_partial_follower).unwrap();
            follower
                .assign(outer_partial_follower, outer_partial)
                .unwrap();
            follower.commit(outer_partial_follower).unwrap();

            let inner_local_follower: Array<U8, 32> = follower.alloc().unwrap();
            follower.mark_public(inner_local_follower).unwrap();
            follower
                .assign(inner_local_follower, state_to_bytes(inner_local))
                .unwrap();
            follower.commit(inner_local_follower).unwrap();

            let hmac_follower = hmac_sha256(
                &mut follower,
                Sha256::new_from_state(outer_partial_follower, 1),
                inner_local_follower,
            )
            .unwrap();
            let hmac_follower = follower.decode(hmac_follower).unwrap();

            let (hmac_leader, hmac_follower) = tokio::try_join!(
                async {
                    leader.execute_all(&mut ctx_a).await.unwrap();
                    hmac_leader.await
                },
                async {
                    follower.execute_all(&mut ctx_b).await.unwrap();
                    hmac_follower.await
                }
            )
            .unwrap();

            assert_eq!(hmac_leader, hmac_follower);
            assert_eq!(hmac_leader, reference);
        }
    }

    #[allow(clippy::type_complexity)]
    fn test_fixtures() -> (Vec<(Vec<u8>, Vec<u8>)>, Vec<[u8; 32]>) {
        let test_vectors: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap(),
                hex::decode("4869205468657265").unwrap(),
            ),
            (
                hex::decode("4a656665").unwrap(),
                hex::decode("7768617420646f2079612077616e7420666f72206e6f7468696e673f").unwrap(),
            ),
        ];
        let expected: Vec<[u8; 32]> = vec![
            hex::decode("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .unwrap()
                .try_into()
                .unwrap(),
            hex::decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
                .unwrap()
                .try_into()
                .unwrap(),
        ];

        (test_vectors, expected)
    }
}
