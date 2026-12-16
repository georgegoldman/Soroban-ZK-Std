use crate::{Bn254, ZkError};
use ethnum::u256;

/// A BN254 scalar field element guaranteed to be in the range `[0, r)`.
/// Construct exclusively via [`SafeFrom`] to enforce field bounds without panicking.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Fr(u256);

impl Fr {
    /// Returns the inner `u256` representation of the field element.
    #[inline(always)]
    pub fn inner(&self) -> u256 {
        self.0
    }
}

/// Constant-time, fallible conversion into a cryptographic type.
pub trait SafeFrom<T>: Sized {
    fn safe_from(val: T) -> Result<Self, ZkError>;
}

impl SafeFrom<u256> for Fr {
    #[inline(always)]
    fn safe_from(val: u256) -> Result<Self, ZkError> {
        // Constant-time check: val < Bn254::FR_MODULUS.
        //
        // `overflowing_sub` underflows (wraps, overflow == true) exactly when
        // val < FR_MODULUS, i.e. when val is a valid scalar field element.
        // This must check the *scalar* field modulus (r), not the base field
        // modulus (q, `FQ_MODULUS`) — q > r, so checking against q would let
        // out-of-range scalars in [r, q) pass as valid Fr elements.
        let (_, in_field) = val.overflowing_sub(Bn254::FR_MODULUS);
        if in_field {
            Ok(Fr(val))
        } else {
            Err(ZkError::InvalidFieldElement)
        }
    }
}

/// Regression tests for issue #647: the BN254 scalar field modulus `r` and the
/// base coordinate field modulus `q` must never be conflated. Both are 254-bit
/// primes sharing the same top 128 bits, so an accidental swap is invisible in
/// most arithmetic — only an explicit ordering / distinctness assertion catches
/// it.
#[cfg(test)]
mod modulus_distinctness_tests {
    use super::*;

    /// Scalar field modulus r (order of G1/G2), per EIP-196 / CAP-0074:
    /// `0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`.
    const FR_MODULUS_EIP196: u256 = u256::from_words(
        0x30644e72e131a029b85045b68181585d_u128,
        0x2833e84879b9709143e1f593f0000001_u128,
    );

    /// Base field modulus q, per EIP-196 / CAP-0074:
    /// `0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47`.
    const FQ_MODULUS_EIP196: u256 = u256::from_words(
        0x30644e72e131a029b85045b68181585d_u128,
        0x97816a916871ca8d3c208c16d87cfd47_u128,
    );

    #[test]
    fn fr_modulus_matches_eip196_hex() {
        assert_eq!(Bn254::FR_MODULUS, FR_MODULUS_EIP196);
        assert_eq!(
            Bn254::FR_MODULUS.to_be_bytes(),
            FR_MODULUS_EIP196.to_be_bytes()
        );
    }

    #[test]
    fn fq_modulus_matches_eip196_hex() {
        assert_eq!(Bn254::FQ_MODULUS, FQ_MODULUS_EIP196);
        assert_eq!(
            Bn254::FQ_MODULUS.to_be_bytes(),
            FQ_MODULUS_EIP196.to_be_bytes()
        );
    }

    #[test]
    fn fr_modulus_is_strictly_less_than_fq_modulus() {
        assert!(
            Bn254::FR_MODULUS < Bn254::FQ_MODULUS,
            "scalar field modulus r must be smaller than base field modulus q"
        );
        assert!(Bn254::FQ_MODULUS > Bn254::FR_MODULUS);
    }

    #[test]
    fn moduli_are_distinct() {
        assert_ne!(Bn254::FR_MODULUS, Bn254::FQ_MODULUS);
        assert_ne!(
            Bn254::FR_MODULUS.to_be_bytes(),
            Bn254::FQ_MODULUS.to_be_bytes()
        );
    }

    #[test]
    fn moduli_share_high_half_but_differ_in_low_half() {
        // The two primes share their upper 128 bits, which is why a mix-up
        // went unnoticed: only the low limbs distinguish r from q.
        let (fr_hi, fr_lo) = Bn254::FR_MODULUS.into_words();
        let (fq_hi, fq_lo) = Bn254::FQ_MODULUS.into_words();
        assert_eq!(fr_hi, fq_hi);
        assert_ne!(fr_lo, fq_lo);
        assert!(fr_lo < fq_lo);
    }
}

#[cfg(test)]
mod fr_safe_from_tests {
    use super::*;

    #[test]
    fn safe_from_max_valid_scalar_succeeds() {
        // FR_MODULUS - 1 is the largest valid Fr element.
        let val = Bn254::FR_MODULUS - u256::from(1u8);
        let fr = Fr::safe_from(val).expect("FR_MODULUS - 1 should be a valid Fr element");
        assert_eq!(fr.inner(), val);
    }

    #[test]
    fn safe_from_rejects_scalar_modulus() {
        // FR_MODULUS itself is out of range: valid elements are [0, r).
        let result = Fr::safe_from(Bn254::FR_MODULUS);
        assert_eq!(result, Err(ZkError::InvalidFieldElement));
    }

    #[test]
    fn safe_from_rejects_base_field_modulus_minus_one() {
        // FQ_MODULUS - 1 lies in [r, q), which must never be accepted as a
        // scalar: this is exactly the malleability gap the base-vs-scalar
        // modulus mixup would have permitted.
        let result = Fr::safe_from(Bn254::FQ_MODULUS - u256::from(1u8));
        assert_eq!(result, Err(ZkError::InvalidFieldElement));
    }
}
