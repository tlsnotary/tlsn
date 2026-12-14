//! Key-exchange curve selection.

use serde::{Deserialize, Serialize};

/// A key-exchange curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Curve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
}

impl Curve {
    /// Returns this curve's bit in a [`Curves`] set.
    const fn bit(self) -> u8 {
        match self {
            Self::P256 => 1 << 0,
            Self::P384 => 1 << 1,
        }
    }
}

/// A set of key-exchange curves.
///
/// Construct one by adding curves:
///
/// ```
/// # use tlsn_core::config::{Curve, Curves};
/// let curves = Curves::new().add(Curve::P256).add(Curve::P384);
/// assert!(curves.contains(Curve::P384));
/// ```
///
/// The default set contains all supported curves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Vec<Curve>", into = "Vec<Curve>")]
pub struct Curves(u8);

impl Curves {
    /// Creates an empty set.
    pub const fn new() -> Self {
        Self(0)
    }

    /// Adds `curve` to the set.
    pub const fn add(self, curve: Curve) -> Self {
        Self(self.0 | curve.bit())
    }

    /// Removes `curve` from the set.
    pub const fn remove(self, curve: Curve) -> Self {
        Self(self.0 & !curve.bit())
    }

    /// Returns whether the set contains `curve`.
    pub const fn contains(self, curve: Curve) -> bool {
        self.0 & curve.bit() != 0
    }

    /// Returns whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterates over the curves in the set.
    pub fn iter(self) -> impl Iterator<Item = Curve> {
        [Curve::P256, Curve::P384]
            .into_iter()
            .filter(move |curve| self.contains(*curve))
    }
}

impl Default for Curves {
    /// The default set contains P-256.
    fn default() -> Self {
        Self::new().add(Curve::P256)
    }
}

impl From<Curve> for Curves {
    fn from(curve: Curve) -> Self {
        Self::new().add(curve)
    }
}

impl From<Vec<Curve>> for Curves {
    fn from(curves: Vec<Curve>) -> Self {
        curves.into_iter().collect()
    }
}

impl From<Curves> for Vec<Curve> {
    fn from(curves: Curves) -> Self {
        curves.iter().collect()
    }
}

impl<const N: usize> From<[Curve; N]> for Curves {
    fn from(curves: [Curve; N]) -> Self {
        curves.into_iter().collect()
    }
}

impl FromIterator<Curve> for Curves {
    fn from_iter<I: IntoIterator<Item = Curve>>(iter: I) -> Self {
        iter.into_iter()
            .fold(Self::new(), |acc, curve| acc.add(curve))
    }
}

impl Extend<Curve> for Curves {
    fn extend<I: IntoIterator<Item = Curve>>(&mut self, iter: I) {
        for curve in iter {
            *self = self.add(curve);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_curves_set_operations() {
        let mut curves = Curves::new();
        assert!(curves.is_empty());
        assert_eq!(curves.iter().count(), 0);

        curves.extend([Curve::P384, Curve::P256, Curve::P384]);
        assert!(!curves.is_empty());
        assert!(curves.contains(Curve::P256));
        assert!(curves.contains(Curve::P384));
        // Iteration is canonical regardless of insertion order.
        assert_eq!(
            curves.iter().collect::<Vec<_>>(),
            vec![Curve::P256, Curve::P384]
        );
        assert_eq!(Vec::<Curve>::from(curves), vec![Curve::P256, Curve::P384]);

        assert_eq!(Curves::from(Curve::P384), Curves::new().add(Curve::P384));
        assert_eq!(Curves::from([Curve::P384, Curve::P256]), curves);
        assert_eq!(
            Curves::from(vec![Curve::P384, Curve::P256, Curve::P384]),
            curves
        );
        assert_eq!(curves.remove(Curve::P256), Curves::from(Curve::P384));
        assert!(
            Curves::new()
                .add(Curve::P256)
                .remove(Curve::P256)
                .is_empty()
        );
    }

    #[test]
    fn test_curves_default() {
        assert_eq!(Curves::default(), Curves::from(Curve::P256));
    }

    #[test]
    fn test_curves_serde_roundtrip() {
        let curves = Curves::from([Curve::P384, Curve::P256]);
        let bytes = bincode::serialize(&curves).unwrap();
        let decoded: Curves = bincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded, curves);
    }
}
