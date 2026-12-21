// SPDX-License-Identifier: Apache-2.0

//! Property tests for `DensePolynomial::evaluate` (Issue #844).
//!
//! Cross-checks the Horner evaluator against a naive reference evaluator that
//! sums `c_i * x^i` term by term using the same BN254 field arithmetic.

use ethnum::u256;
use proptest::prelude::*;
use soroban_zk_core::{Bn254, DensePolynomial};

/// Degree range covered by the property tests: 0..=16 inclusive.
const MAX_COEFFS: usize = 17;

fn fr_from_bytes(bytes: [u8; 32]) -> u256 {
    u256::from_be_bytes(bytes) % Bn254::FR_MODULUS
}

fn zero() -> u256 {
    u256::from(0u8)
}

fn one() -> u256 {
    u256::from(1u8)
}

/// Naive reference evaluator: `sum_i c_i * x^i` in the BN254 scalar field.
///
/// Uses the same `Bn254::add` / `Bn254::mul` helpers as the implementation so
/// the test checks the evaluation algorithm, not the field arithmetic itself.
fn naive_evaluate(coeffs: &[u256], x: u256) -> u256 {
    let mut sum = zero();
    let mut x_pow = one();
    for &coeff in coeffs {
        sum = Bn254::add(sum, Bn254::mul(coeff, x_pow));
        x_pow = Bn254::mul(x_pow, x);
    }
    sum
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Random dense polynomials of degree 0..=16 evaluated at a random point
    /// must match the naive `c_i * x^i` sum.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn dense_polynomial_evaluate_matches_naive_reference(
        degree in 0usize..=16,
        coeff_bytes in prop::collection::vec(any::<[u8; 32]>(), 17),
        x_bytes in any::<[u8; 32]>(),
    ) {
        let coeffs: Vec<u256> = coeff_bytes[..=degree]
            .iter()
            .map(|bytes| fr_from_bytes(*bytes))
            .collect();
        let poly = DensePolynomial::<MAX_COEFFS>::from_coefficients_slice(&coeffs)
            .expect("degree <= 16 fits MAX_COEFFS");
        let x = fr_from_bytes(x_bytes);

        prop_assert_eq!(poly.evaluate(x), naive_evaluate(&coeffs, x));
    }

    /// Constant polynomials (degree 0) evaluate to the constant at any point.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn dense_polynomial_constant_evaluates_to_constant(
        c_bytes in any::<[u8; 32]>(),
        x_bytes in any::<[u8; 32]>(),
    ) {
        let c = fr_from_bytes(c_bytes);
        let poly = DensePolynomial::<MAX_COEFFS>::from_coefficients_slice(&[c])
            .expect("single coefficient fits MAX_COEFFS");
        let x = fr_from_bytes(x_bytes);

        prop_assert_eq!(poly.evaluate(x), c);
        prop_assert_eq!(poly.evaluate(x), naive_evaluate(&[c], x));
    }
}

#[test]
fn dense_polynomial_zero_evaluates_to_zero() {
    let zero_poly = DensePolynomial::<MAX_COEFFS>::zero();
    let empty_poly = DensePolynomial::<MAX_COEFFS>::from_coefficients_slice(&[])
        .expect("empty coefficient slice is the zero polynomial");
    let all_zero_poly = DensePolynomial::<MAX_COEFFS>::from_coefficients_slice(&[zero(); 5])
        .expect("all-zero coefficients are the zero polynomial");

    for x in [zero(), one(), u256::from(2u8), u256::from(123_456_789u64)] {
        assert_eq!(zero_poly.evaluate(x), zero());
        assert_eq!(empty_poly.evaluate(x), zero());
        assert_eq!(all_zero_poly.evaluate(x), zero());
    }
    assert!(zero_poly.is_zero());
    assert!(empty_poly.is_zero());
    assert!(all_zero_poly.is_zero());
}

#[test]
fn dense_polynomial_constant_cases_match_naive_reference() {
    let constants = [zero(), one(), Bn254::FR_MODULUS - one()];
    let points = [zero(), one(), u256::from(7u8), u256::from(42u64)];

    for &c in &constants {
        let poly = DensePolynomial::<MAX_COEFFS>::from_coefficients_slice(&[c])
            .expect("single coefficient fits MAX_COEFFS");
        assert_eq!(poly.degree(), 0);
        for x in points {
            assert_eq!(poly.evaluate(x), c);
            assert_eq!(poly.evaluate(x), naive_evaluate(&[c], x));
        }
    }

    let one_poly = DensePolynomial::<MAX_COEFFS>::one();
    for x in points {
        assert_eq!(one_poly.evaluate(x), one());
    }
}
