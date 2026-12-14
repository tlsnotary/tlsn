//! This module implements a secure two-party computation protocol for adding
//! two private EC points and secret-sharing the resulting x coordinate (the
//! shares are field elements of the field underlying the elliptic curve). This
//! protocol has semi-honest security.
//!
//! The protocol is described in
//! <https://tlsnotary.org/docs/mpc/key_exchange>

use crate::{KeyExchangeError, KeyExchangeField, Role};
use mpz_common::{Context, Flush};
use mpz_share_conversion::{AdditiveToMultiplicative, MultiplicativeToAdditive, ShareConvert};

/// Derives the x-coordinate share of an elliptic curve point.
///
/// `coords` are the affine `[x, y]` coordinates of the point.
pub(crate) async fn derive_x_coord_share<F, Conv>(
    ctx: &mut Context,
    role: Role,
    converter: &mut Conv,
    coords: [F; 2],
) -> Result<F, KeyExchangeError>
where
    F: KeyExchangeField,
    Conv: ShareConvert<F> + Flush + Send,
    <Conv as AdditiveToMultiplicative<F>>::Future: Send,
    <Conv as MultiplicativeToAdditive<F>>::Future: Send,
{
    let [x, y] = coords;

    // Follower negates their share coordinates.
    let inputs = match role {
        Role::Leader => vec![y, x],
        Role::Follower => vec![-y, -x],
    };

    let a2m = converter
        .queue_to_multiplicative(&inputs)
        .map_err(KeyExchangeError::share_conversion)?;

    converter
        .flush(ctx)
        .await
        .map_err(KeyExchangeError::share_conversion)?;

    let [a, b] = a2m
        .await
        .map_err(KeyExchangeError::share_conversion)?
        .shares
        .try_into()
        .expect("output is same length as input");

    let c = a * b
        .inverse()
        .expect("field element should not be zero when inverting");
    let c = c * c;

    let m2a = converter
        .queue_to_additive(&[c])
        .map_err(KeyExchangeError::share_conversion)?;

    converter
        .flush(ctx)
        .await
        .map_err(KeyExchangeError::share_conversion)?;

    let d = m2a
        .await
        .map_err(KeyExchangeError::share_conversion)?
        .shares[0];

    let x_r = d + -x;

    Ok(x_r)
}

#[cfg(test)]
mod tests {
    use super::*;

    use mpz_common::context::test_st_context;
    use mpz_core::Block;
    use mpz_fields::{Field, p256::P256};
    use mpz_share_conversion::ideal::ideal_share_convert;
    use p256::{
        EncodedPoint, NonZeroScalar, ProjectivePoint, PublicKey,
        elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
    };
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    /// Decomposes the x and y coordinates of a SEC1 encoded point.
    fn decompose_point<F: KeyExchangeField>(
        point: EncodedPoint,
    ) -> Result<[F; 2], KeyExchangeError> {
        let x = point
            .x()
            .ok_or_else(|| KeyExchangeError::key("key share is an identity point"))?;
        let y = point
            .y()
            .ok_or_else(|| KeyExchangeError::key("key share is an identity point or compressed"))?;

        let x = F::from_be_bytes(x.as_slice())?;
        let y = F::from_be_bytes(y.as_slice())?;

        Ok([x, y])
    }

    #[tokio::test]
    async fn test_point_addition() {
        let (mut ctx_a, mut ctx_b) = test_st_context(8);
        let mut rng = StdRng::seed_from_u64(0);

        let p1: [u8; 32] = rng.random();
        let p2: [u8; 32] = rng.random();

        let p1 = curve_point_from_be_bytes(p1);
        let p2 = curve_point_from_be_bytes(p2);

        let p = add_curve_points(&p1, &p2);

        let p1 = decompose_point::<P256>(p1).unwrap();
        let p2 = decompose_point::<P256>(p2).unwrap();

        let (mut c_a, mut c_b) = ideal_share_convert(Block::ZERO);

        let (a, b) = tokio::try_join!(
            derive_x_coord_share::<P256, _>(&mut ctx_a, Role::Leader, &mut c_a, p1),
            derive_x_coord_share::<P256, _>(&mut ctx_b, Role::Follower, &mut c_b, p2)
        )
        .unwrap();

        let [expected_x, _] = decompose_point::<P256>(p).unwrap();

        assert_eq!(expected_x, a + b);
    }

    #[test]
    fn test_decompose_point() {
        let mut rng = StdRng::seed_from_u64(0);

        let p_expected: [u8; 32] = rng.random();
        let p_expected = curve_point_from_be_bytes(p_expected);

        let p256: [P256; 2] = decompose_point::<P256>(p_expected).unwrap();

        let x: [u8; 32] = p256[0].to_be_bytes().try_into().unwrap();
        let y: [u8; 32] = p256[1].to_be_bytes().try_into().unwrap();

        let p = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);

        assert_eq!(p_expected, p);
    }

    fn curve_point_from_be_bytes(bytes: [u8; 32]) -> EncodedPoint {
        let scalar = NonZeroScalar::from_repr(bytes.into()).unwrap();
        let pk = PublicKey::from_secret_scalar(&scalar);
        pk.to_encoded_point(false)
    }

    fn add_curve_points(p1: &EncodedPoint, p2: &EncodedPoint) -> EncodedPoint {
        let p1 = ProjectivePoint::from_encoded_point(p1).unwrap();
        let p2 = ProjectivePoint::from_encoded_point(p2).unwrap();
        let p = p1 + p2;
        p.to_encoded_point(false)
    }
}
