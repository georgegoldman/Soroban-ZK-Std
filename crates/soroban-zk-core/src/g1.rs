use ark_bn254::{Fr, G1Projective};
use ark_ec::PrimeGroup;
use ark_ff::Zero;
use core::ops::{Add, Mul};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct G1(pub G1Projective);

impl G1 {
    pub fn identity() -> Self {
        Self(G1Projective::zero())
    }
    pub fn generator() -> Self {
        Self(G1Projective::generator())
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

impl Mul<Fr> for G1 {
    type Output = Self;
    fn mul(self, rhs: Fr) -> Self {
        Self(self.0 * rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::G1;
    use ark_bn254::Fq;
    use ark_ec::AffineRepr;
    use ark_ff::Zero;

    #[test]
    fn identity_is_zero() {
        assert!(G1::identity().is_zero());
    }

    #[test]
    fn generator_is_not_zero() {
        assert!(!G1::generator().is_zero());
    }

    #[test]
    fn generator_to_affine_is_the_bn254_generator() {
        let generator = G1::generator().to_affine();

        assert_eq!(generator.x, Fq::from(1u64));
        assert_eq!(generator.y, Fq::from(2u64));
    }

    #[test]
    fn identity_to_affine_is_the_point_at_infinity() {
        let identity = G1::identity().to_affine();

        assert!(identity.is_zero());
        assert!(identity.x.is_zero());
        assert!(identity.y.is_zero());
    }
}
