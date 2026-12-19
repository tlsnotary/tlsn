//! GHASH methods.

// This module belongs in tls/core. It was moved out here temporarily.

use ghash::{
    GHash,
    universal_hash::{KeyInit, UniversalHash as UniversalHashReference},
};

/// Computes a GHASH tag.
pub(crate) fn ghash(aad: &[u8], ciphertext: &[u8], key: &[u8; 16]) -> [u8; 16] {
    let mut ghash = GHash::new(key.into());
    ghash.update_padded(&build_ghash_data(aad.to_vec(), ciphertext.to_owned()));
    let out = ghash.finalize();
    out.into()
}

/// Builds padded data for GHASH.
pub(crate) fn build_ghash_data(mut aad: Vec<u8>, mut ciphertext: Vec<u8>) -> Vec<u8> {
    let associated_data_bitlen = (aad.len() as u64) * 8;
    let text_bitlen = (ciphertext.len() as u64) * 8;

    let len_block = ((associated_data_bitlen as u128) << 64) + (text_bitlen as u128);

    // Pad data to be a multiple of 16 bytes.
    let aad_padded_block_count = (aad.len() / 16) + !aad.len().is_multiple_of(16) as usize;
    aad.resize(aad_padded_block_count * 16, 0);

    let ciphertext_padded_block_count =
        (ciphertext.len() / 16) + !ciphertext.len().is_multiple_of(16) as usize;
    ciphertext.resize(ciphertext_padded_block_count * 16, 0);

    let mut data: Vec<u8> = Vec::with_capacity(aad.len() + ciphertext.len() + 16);
    data.extend(aad);
    data.extend(ciphertext);
    data.extend_from_slice(&len_block.to_be_bytes());

    data
}

#[cfg(test)]
mod tests {
    use super::build_ghash_data;

    #[test]
    fn build_ghash_data_pads_and_appends_bit_lengths() {
        // Empty inputs still produce only the 16-byte length block.
        let data = build_ghash_data(Vec::new(), Vec::new());
        assert_eq!(data, vec![0u8; 16]);

        // Aligned AAD/ciphertext need no extra padding.
        let data = build_ghash_data(vec![1u8; 16], vec![2u8; 32]);
        assert_eq!(data.len(), 16 + 32 + 16);
        assert_eq!(&data[..16], &[1u8; 16]);
        assert_eq!(&data[16..48], &[2u8; 32]);
        // Length block: aad=16*8=128 bits, ct=32*8=256 bits.
        let mut expected_len = [0u8; 16];
        expected_len[..8].copy_from_slice(&128u64.to_be_bytes());
        expected_len[8..].copy_from_slice(&256u64.to_be_bytes());
        assert_eq!(&data[48..], &expected_len);

        // Unaligned AAD/ciphertext are zero-padded to full blocks.
        let data = build_ghash_data(vec![1u8; 1], vec![2u8; 15]);
        assert_eq!(data.len(), 16 + 16 + 16);
        assert_eq!(data[0], 1);
        assert_eq!(&data[1..16], &[0u8; 15]);
        assert_eq!(&data[16..31], &[2u8; 15]);
        assert_eq!(data[31], 0);
    }
}
