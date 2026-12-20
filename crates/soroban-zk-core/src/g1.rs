use ark/bn254{
Fr, G1Affine, G1Identity, G1IProjective};
use ark/ec::Group;
use core::ops::{Add, Mul};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct G1(pub G1IProjective);

impl G1 {
    pub fn identity() -> Self {
        Self(G1IProjective::identity())
    }
    pub fn generator() -> Self {
        Self(G1IProjective::generator())
    }
    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }
    pub fn to_affine(&self) -> ark_bn254::G1Affine {
        self.0.into()
    }
}

impl Add for G1 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl Mul<Fr> for G1{
    type Output = Self;
    fn mul(self, rhs: Fr) -> Self {
        Self(self.0 * rhs)
    }
}

#[config(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_zero() {
        assert!(G1::identity().is_zero());
    }

    #[test]
    fn generator_is_not_zero() {
        assert!(!G1::generator().is_zero());
    }

    #[test]
    fn generator_to_affine_equals_known_generator() {
        assert_eq(G1::generator().to_affine(), G1Affine::new(1.into(), 2.into()));
    }

    #[test]
    fn identity_to_affine_is_infinity() {
        assert_eq(G1::identity().to_affine(), G1Affine::identity());
    }
}
