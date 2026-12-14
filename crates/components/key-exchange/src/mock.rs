//! This module provides mock types for key exchange leader and follower and a
//! function to create such a pair.

use crate::{MpcKeyExchange, Role};
use mpz_core::Block;
use mpz_fields::p256::P256;
use mpz_share_conversion::ideal::{
    IdealShareConvertReceiver, IdealShareConvertSender, ideal_share_convert,
};

/// A mock key exchange instance.
pub type MockKeyExchange =
    MpcKeyExchange<P256, IdealShareConvertSender<P256>, IdealShareConvertReceiver<P256>>;

/// Creates a mock pair of key exchange leader and follower.
pub fn create_mock_key_exchange_pair() -> (MockKeyExchange, MockKeyExchange) {
    let (leader_converter_0, follower_converter_0) = ideal_share_convert(Block::ZERO);
    let (follower_converter_1, leader_converter_1) = ideal_share_convert(Block::ZERO);

    let leader =
        MpcKeyExchange::from_converters(Role::Leader, leader_converter_0, leader_converter_1);

    let follower =
        MpcKeyExchange::from_converters(Role::Follower, follower_converter_1, follower_converter_0);

    (leader, follower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyExchange;

    #[test]
    fn test_mock_is_ke() {
        let (leader, follower) = create_mock_key_exchange_pair();

        fn is_key_exchange<T: KeyExchange>(_: T) {}

        is_key_exchange(leader);
        is_key_exchange(follower);
    }
}
