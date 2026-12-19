//! Curve abstraction for the key exchange protocol.
//!
//! The key exchange uses the curve's base field for share conversion. This
//! trait provides the field-specific parsing and the elliptic-curve key
//! operations needed by the protocol.

use std::fmt::Debug;

use mpz_fields::Field;
use p256::{EncodedPoint, PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use p384::{
    EncodedPoint as P384EncodedPoint, PublicKey as P384PublicKey, SecretKey as P384SecretKey,
};
use rand06_compat::Rand0_6CompatExt;

use crate::{Curve, KeyExchangeError};

/// The curve and base field used by a key exchange instance.
pub trait KeyExchangeField: Field {
    /// The curve this field belongs to.
    const CURVE: Curve;

    /// The prime modulus of the field, big-endian.
    const PRIME: &'static [u8];

    /// Public key type of the curve.
    type PublicKey: Clone + Debug + Send + Sync + 'static;

    /// Secret key type of the curve.
    type SecretKey: Clone + Debug + Send + Sync + 'static;

    /// Converts a big-endian coordinate into a field element.
    fn from_be_bytes(bytes: &[u8]) -> Result<Self, KeyExchangeError>;

    /// Generates a random secret key.
    fn random_secret() -> Self::SecretKey;

    /// Returns the public key corresponding to `secret`.
    fn public_key(secret: &Self::SecretKey) -> Self::PublicKey;

    /// Parses a public key from its SEC1 encoding.
    fn key_from_sec1(bytes: &[u8]) -> Result<Self::PublicKey, KeyExchangeError>;

    /// Encodes a public key as SEC1 bytes.
    fn key_to_sec1(key: &Self::PublicKey) -> Vec<u8>;

    /// Combines two public keys using elliptic-curve point addition.
    fn key_combine(
        a: &Self::PublicKey,
        b: &Self::PublicKey,
    ) -> Result<Self::PublicKey, KeyExchangeError>;

    /// Computes the affine `[x, y]` coordinates of the ECDH shared point.
    fn ecdh_coords(
        secret: &Self::SecretKey,
        peer: &Self::PublicKey,
    ) -> Result<[Self; 2], KeyExchangeError>;
}

impl KeyExchangeField for mpz_fields::p256::P256 {
    const CURVE: Curve = Curve::P256;

    const PRIME: &'static [u8] = &[
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF,
    ];

    type PublicKey = P256PublicKey;

    type SecretKey = P256SecretKey;

    fn from_be_bytes(bytes: &[u8]) -> Result<Self, KeyExchangeError> {
        let mut bytes = bytes.to_vec();
        bytes.reverse();

        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| KeyExchangeError::key("invalid P-256 coordinate length"))?;

        Self::try_from(bytes).map_err(KeyExchangeError::key)
    }

    fn random_secret() -> Self::SecretKey {
        P256SecretKey::random(&mut rand::rng().compat())
    }

    fn public_key(secret: &Self::SecretKey) -> Self::PublicKey {
        secret.public_key()
    }

    fn key_from_sec1(bytes: &[u8]) -> Result<Self::PublicKey, KeyExchangeError> {
        P256PublicKey::from_sec1_bytes(bytes).map_err(KeyExchangeError::key)
    }

    fn key_to_sec1(key: &Self::PublicKey) -> Vec<u8> {
        EncodedPoint::from(*key).to_bytes().to_vec()
    }

    fn key_combine(
        a: &Self::PublicKey,
        b: &Self::PublicKey,
    ) -> Result<Self::PublicKey, KeyExchangeError> {
        P256PublicKey::from_affine((a.to_projective() + b.to_projective()).to_affine())
            .map_err(KeyExchangeError::key)
    }

    fn ecdh_coords(
        secret: &Self::SecretKey,
        peer: &Self::PublicKey,
    ) -> Result<[Self; 2], KeyExchangeError> {
        // Compute the shared point, mirroring `diffie_hellman` without the
        // shared-secret wrapper so we can extract both coordinates.
        let shared = (peer.to_projective() * secret.to_nonzero_scalar().as_ref()).to_affine();
        let point =
            EncodedPoint::from(P256PublicKey::from_affine(shared).map_err(KeyExchangeError::key)?);

        let x = point
            .x()
            .ok_or_else(|| KeyExchangeError::key("shared point is an identity point"))?;
        let y = point.y().ok_or_else(|| {
            KeyExchangeError::key("shared point is an identity or compressed point")
        })?;

        Ok([
            Self::from_be_bytes(x.as_slice())?,
            Self::from_be_bytes(y.as_slice())?,
        ])
    }
}

impl KeyExchangeField for mpz_fields::p384::P384 {
    const CURVE: Curve = Curve::P384;

    const PRIME: &'static [u8] = &[
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF,
        0xFF, 0xFF, 0xFF,
    ];

    type PublicKey = P384PublicKey;

    type SecretKey = P384SecretKey;

    fn from_be_bytes(bytes: &[u8]) -> Result<Self, KeyExchangeError> {
        let mut bytes = bytes.to_vec();
        bytes.reverse();

        let bytes: [u8; 48] = bytes
            .try_into()
            .map_err(|_| KeyExchangeError::key("invalid P-384 coordinate length"))?;

        Self::try_from(bytes).map_err(KeyExchangeError::key)
    }

    fn random_secret() -> Self::SecretKey {
        P384SecretKey::random(&mut rand::rng().compat())
    }

    fn public_key(secret: &Self::SecretKey) -> Self::PublicKey {
        secret.public_key()
    }

    fn key_from_sec1(bytes: &[u8]) -> Result<Self::PublicKey, KeyExchangeError> {
        P384PublicKey::from_sec1_bytes(bytes).map_err(KeyExchangeError::key)
    }

    fn key_to_sec1(key: &Self::PublicKey) -> Vec<u8> {
        P384EncodedPoint::from(*key).to_bytes().to_vec()
    }

    fn key_combine(
        a: &Self::PublicKey,
        b: &Self::PublicKey,
    ) -> Result<Self::PublicKey, KeyExchangeError> {
        P384PublicKey::from_affine((a.to_projective() + b.to_projective()).to_affine())
            .map_err(KeyExchangeError::key)
    }

    fn ecdh_coords(
        secret: &Self::SecretKey,
        peer: &Self::PublicKey,
    ) -> Result<[Self; 2], KeyExchangeError> {
        let shared = (peer.to_projective() * secret.to_nonzero_scalar().as_ref()).to_affine();
        let point = P384EncodedPoint::from(
            P384PublicKey::from_affine(shared).map_err(KeyExchangeError::key)?,
        );

        let x = point
            .x()
            .ok_or_else(|| KeyExchangeError::key("shared point is an identity point"))?;
        let y = point.y().ok_or_else(|| {
            KeyExchangeError::key("shared point is an identity or compressed point")
        })?;

        Ok([
            Self::from_be_bytes(x.as_slice())?,
            Self::from_be_bytes(y.as_slice())?,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p256_ecdh_roundtrip() {
        type P256 = mpz_fields::p256::P256;

        let a = P256::random_secret();
        let b = P256::random_secret();
        let a_pub = P256::public_key(&a);
        let b_pub = P256::public_key(&b);

        let [ax, ay] = P256::ecdh_coords(&a, &b_pub).unwrap();
        let [bx, by] = P256::ecdh_coords(&b, &a_pub).unwrap();
        assert_eq!(ax, bx);
        assert_eq!(ay, by);

        let shared = p256::ecdh::diffie_hellman(a.to_nonzero_scalar(), b_pub.as_affine());
        assert_eq!(
            ax.to_be_bytes().as_slice(),
            shared.raw_secret_bytes().as_slice()
        );

        let bytes = P256::key_to_sec1(&a_pub);
        let parsed = P256::key_from_sec1(&bytes).unwrap();
        assert_eq!(a_pub, parsed);

        let combined = P256::key_combine(&a_pub, &b_pub).unwrap();
        let expected_combined =
            P256PublicKey::from_affine((a_pub.to_projective() + b_pub.to_projective()).to_affine())
                .unwrap();
        assert_eq!(combined, expected_combined);
    }

    #[test]
    fn test_field_key_parsing_errors() {
        type P256 = mpz_fields::p256::P256;
        type P384 = mpz_fields::p384::P384;

        assert!(P256::from_be_bytes(&[0u8; 31]).is_err());
        assert!(P384::from_be_bytes(&[0u8; 47]).is_err());
        assert!(P256::key_from_sec1(&[0u8; 5]).is_err());
        assert!(P384::key_from_sec1(&[0u8; 5]).is_err());
    }

    #[test]
    fn test_p384_ecdh_roundtrip() {
        type P384 = mpz_fields::p384::P384;

        let a = P384::random_secret();
        let b = P384::random_secret();
        let a_pub = P384::public_key(&a);
        let b_pub = P384::public_key(&b);

        let [ax, ay] = P384::ecdh_coords(&a, &b_pub).unwrap();
        let [bx, by] = P384::ecdh_coords(&b, &a_pub).unwrap();
        assert_eq!(ax, bx);
        assert_eq!(ay, by);

        let shared = p384::ecdh::diffie_hellman(a.to_nonzero_scalar(), b_pub.as_affine());
        assert_eq!(
            ax.to_be_bytes().as_slice(),
            shared.raw_secret_bytes().as_slice()
        );

        let bytes = P384::key_to_sec1(&a_pub);
        let parsed = P384::key_from_sec1(&bytes).unwrap();
        assert_eq!(a_pub, parsed);

        let combined = P384::key_combine(&a_pub, &b_pub).unwrap();
        let expected_combined =
            P384PublicKey::from_affine((a_pub.to_projective() + b_pub.to_projective()).to_affine())
                .unwrap();
        assert_eq!(combined, expected_combined);
    }
}
