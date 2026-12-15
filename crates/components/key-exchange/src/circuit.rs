//! This module provides the circuits used in the key exchange protocol.

use mpz_circuits::{Circuit, CircuitBuilder, Feed, Node, ops::add_mod};
use std::sync::Arc;

/// Circuit for combining additive shares of the PMS, twice
///
/// # Inputs
///
/// 0. PMS_SHARE_A0: `byte_size` bytes PMS Additive Share
/// 1. PMS_SHARE_B0: `byte_size` bytes PMS Additive Share
/// 2. PMS_SHARE_A1: `byte_size` bytes PMS Additive Share
/// 3. PMS_SHARE_B1: `byte_size` bytes PMS Additive Share
/// 4. MODULUS: `byte_size` bytes field modulus
///
/// # Outputs
/// 0. PMS_0: Pre-master Secret = PMS_SHARE_A0 + PMS_SHARE_B0
/// 1. PMS_1: Pre-master Secret = PMS_SHARE_A1 + PMS_SHARE_B1
/// 2. EQ: Equality check of PMS_0 and PMS_1
pub(crate) fn build_pms_circuit(byte_size: usize) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();

    let bit_size = byte_size * 8;

    let share_a0 = (0..bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();
    let share_b0 = (0..bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();
    let share_a1 = (0..bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();
    let share_b1 = (0..bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();

    let modulus = (0..bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();

    /// assumes input is provided as big endian
    fn to_little_endian(input: &[Node<Feed>]) -> Vec<Node<Feed>> {
        let mut le_lsb0_output = vec![];
        for node in input.as_chunks::<8>().0.iter().rev() {
            for &bit in node.iter() {
                le_lsb0_output.push(bit);
            }
        }
        le_lsb0_output
    }

    let pms_0 = add_mod(
        &mut builder,
        &to_little_endian(&share_a0),
        &to_little_endian(&share_b0),
        &to_little_endian(&modulus),
    );

    // return output as big endian
    for node in pms_0.as_chunks::<8>().0.iter().rev() {
        for &bit in node.iter() {
            builder.add_output(bit);
        }
    }

    let pms_1 = add_mod(
        &mut builder,
        &to_little_endian(&share_a1),
        &to_little_endian(&share_b1),
        &to_little_endian(&modulus),
    );

    // return output as big endian
    for node in pms_1.as_chunks::<8>().0.iter().rev() {
        for &bit in node.iter() {
            builder.add_output(bit);
        }
    }

    for (a, b) in pms_0.into_iter().zip(pms_1) {
        let out = builder.add_xor_gate(a, b);
        builder.add_output(out);
    }

    Arc::new(builder.build().expect("pms circuit is valid"))
}

/// Circuit that zero-extends a raw PMS into a 64-byte SHA-256 key block.
///
/// # Inputs
///
/// 0. PMS: `byte_size` bytes
/// 1. PADDING: `64 - byte_size` bytes, expected to be all zero
///
/// # Outputs
///
/// 0. Padded PMS: 64 bytes (`PMS || PADDING`)
pub(crate) fn build_pms_pad_circuit(byte_size: usize) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();

    let bit_size = byte_size * 8;
    let pms = (0..bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();
    let padding = (0..64 * 8 - bit_size)
        .map(|_| builder.add_input())
        .collect::<Vec<_>>();

    for bit in pms.into_iter().chain(padding) {
        let out = builder.add_id_gate(bit);
        builder.add_output(out);
    }

    Arc::new(builder.build().expect("pms padding circuit is valid"))
}
