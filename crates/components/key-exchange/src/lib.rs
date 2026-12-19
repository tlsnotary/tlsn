//! # The Key Exchange Protocol
//!
//! This crate implements a key exchange protocol with 3 parties, namely server,
//! leader and follower. The goal is to end up with a shared secret (ECDH)
//! between the server and the client. The client in this context is leader and
//! follower combined, which means that each of them will end up with a share of
//! the shared secret. The leader will do all the necessary communication
//! with the server alone and forward all messages from and to the follower.
//!
//! A detailed description of this protocol can be found in our documentation
//! <https://tlsnotary.org/docs/mpc/key_exchange>.

#![deny(missing_docs, unreachable_pub, unused_must_use)]
#![deny(clippy::all)]
#![forbid(unsafe_code)]

mod circuit;
mod deferred;
pub(crate) mod error;
mod exchange;
pub mod field;
#[cfg(feature = "mock")]
pub mod mock;
pub(crate) mod point_addition;

pub use deferred::PendingKeyExchange;
pub use error::KeyExchangeError;
pub use exchange::MpcKeyExchange;
pub use field::KeyExchangeField;

use async_trait::async_trait;
use mpz_common::Context;
use mpz_memory_core::{
    Array,
    binary::{Binary, U8},
};
use mpz_vm_core::Vm;

/// Identifier of the curve a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Curve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
}

impl Curve {
    /// Returns the size of a field element in bytes.
    pub const fn byte_size(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }
}

/// A key-exchange public key.
///
/// This is the crate's own key type, so the [`KeyExchange`] trait is not tied
/// to a particular elliptic-curve crate. The key is stored in its uncompressed
/// SEC1 encoding, tagged with the curve it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    curve: Curve,
    sec1: Vec<u8>,
}

impl PublicKey {
    /// Creates a new public key from its curve and uncompressed SEC1 encoding.
    pub fn new(curve: Curve, sec1: impl Into<Vec<u8>>) -> Self {
        Self {
            curve,
            sec1: sec1.into(),
        }
    }

    /// Returns the curve this key belongs to.
    pub fn curve(&self) -> Curve {
        self.curve
    }

    /// Returns the uncompressed SEC1 encoding of this key.
    pub fn sec1(&self) -> &[u8] {
        &self.sec1
    }

    /// Combines two public key shares of the same curve using EC point
    /// addition.
    pub fn combine(&self, other: &Self) -> Result<Self, KeyExchangeError> {
        if self.curve != other.curve {
            return Err(KeyExchangeError::key(
                "cannot combine public keys from different curves",
            ));
        }

        let sec1 = match self.curve {
            Curve::P256 => {
                let a =
                    p256::PublicKey::from_sec1_bytes(&self.sec1).map_err(KeyExchangeError::key)?;
                let b =
                    p256::PublicKey::from_sec1_bytes(&other.sec1).map_err(KeyExchangeError::key)?;
                let sum = p256::PublicKey::from_affine(
                    (a.to_projective() + b.to_projective()).to_affine(),
                )
                .map_err(KeyExchangeError::key)?;
                p256::EncodedPoint::from(sum).to_bytes().to_vec()
            }
            Curve::P384 => {
                let a =
                    p384::PublicKey::from_sec1_bytes(&self.sec1).map_err(KeyExchangeError::key)?;
                let b =
                    p384::PublicKey::from_sec1_bytes(&other.sec1).map_err(KeyExchangeError::key)?;
                let sum = p384::PublicKey::from_affine(
                    (a.to_projective() + b.to_projective()).to_affine(),
                )
                .map_err(KeyExchangeError::key)?;
                p384::EncodedPoint::from(sum).to_bytes().to_vec()
            }
        };

        Ok(Self {
            curve: self.curve,
            sec1,
        })
    }
}

/// Role in the key exchange protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Leader.
    Leader,
    /// Follower.
    Follower,
}

/// A trait for the 3-party key exchange protocol.
#[async_trait]
pub trait KeyExchange {
    /// Public key type used by this key exchange implementation.
    type Key;

    /// Allocates the MPC resources needed by the key exchange.
    ///
    /// These resources are independent of the VM: [`setup`](Self::setup) and
    /// [`compute_shares`](Self::compute_shares) can be called after this
    /// without having allocated the VM resources via
    /// [`alloc_vm`](Self::alloc_vm).
    fn alloc_mpc(&mut self) -> Result<(), KeyExchangeError>;

    /// Allocates the VM resources needed by the key exchange and produces the
    /// padded PMS into `pms_out`.
    ///
    /// This may be called before or after [`alloc_mpc`](Self::alloc_mpc), but
    /// must be called before [`assign`](Self::assign).
    fn alloc_vm(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms_out: Array<U8, 64>,
    ) -> Result<(), KeyExchangeError>;

    /// Allocates the MPC and VM resources needed by the key exchange.
    ///
    /// This is a convenience wrapper around [`alloc_mpc`](Self::alloc_mpc) and
    /// [`alloc_vm`](Self::alloc_vm), in that order.
    fn alloc(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        pms_out: Array<U8, 64>,
    ) -> Result<(), KeyExchangeError> {
        self.alloc_mpc()?;
        self.alloc_vm(vm, pms_out)
    }

    /// Sets the server's public key.
    fn set_server_key(&mut self, server_key: Self::Key) -> Result<(), KeyExchangeError>;

    /// Gets the server's public key.
    fn server_key(&self) -> Option<Self::Key>;

    /// Returns this party's own public key share.
    ///
    /// Unlike [`client_key`](Self::client_key), this does not combine the
    /// leader and follower shares.
    fn local_key(&self) -> Result<Self::Key, KeyExchangeError>;

    /// Computes the client's public key.
    ///
    /// The client's public key in this context is the combined public key (EC
    /// point addition) of the leader's public key and the follower's public
    /// key.
    fn client_key(&self) -> Result<Self::Key, KeyExchangeError>;

    /// Returns the client public keys for all configured curves.
    ///
    /// This is used when a protocol must advertise key shares for every
    /// possible curve before the peer selects one. Implementations that only
    /// perform one key exchange return a single key via [`Self::client_key`].
    fn client_keys(&self) -> Result<Vec<Self::Key>, KeyExchangeError> {
        Ok(vec![self.client_key()?])
    }

    /// Performs one-time setup for the key exchange protocol.
    ///
    /// Requires the MPC resources allocated by
    /// [`alloc_mpc`](Self::alloc_mpc); the VM resources are not needed.
    async fn setup(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError>;

    /// Computes the shares of the PMS.
    ///
    /// Requires [`setup`](Self::setup) to have completed. The VM resources are
    /// not needed, so this may be called before [`alloc_vm`](Self::alloc_vm).
    async fn compute_shares(&mut self, ctx: &mut Context) -> Result<(), KeyExchangeError>;

    /// Assigns the PMS shares to the VM.
    ///
    /// Requires both [`compute_shares`](Self::compute_shares) and the VM
    /// resources allocated by [`alloc_vm`](Self::alloc_vm).
    fn assign(&mut self, vm: &mut dyn Vm<Binary>) -> Result<(), KeyExchangeError>;

    /// Finalizes the key exchange protocol.
    async fn finalize(&mut self) -> Result<(), KeyExchangeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_combine_rejects_different_curves() {
        let p256 = PublicKey::new(Curve::P256, vec![0u8; 65]);
        let p384 = PublicKey::new(Curve::P384, vec![0u8; 97]);

        let err = p256.combine(&p384).unwrap_err();
        assert!(err.to_string().contains("different curves"));
    }

    #[test]
    fn public_key_combine_rejects_malformed_encodings() {
        let malformed = [
            vec![],
            vec![0x00],
            vec![0x02; 32],
            vec![0x04; 33],
            vec![0x04; 65],
            vec![0xff; 65],
        ];

        for bytes in malformed {
            let key = PublicKey::new(Curve::P256, bytes.clone());
            assert!(
                key.combine(&key).is_err(),
                "malformed key should be rejected: {bytes:?}"
            );
        }

        for bytes in [vec![], vec![0x04; 97], vec![0xff; 97]] {
            let key = PublicKey::new(Curve::P384, bytes.clone());
            assert!(
                key.combine(&key).is_err(),
                "malformed P-384 key should be rejected: {bytes:?}"
            );
        }
    }
}
