//! Bounded, allocation-free multilinear Sumcheck primitives over BN254 Fr.
//!
//! This module provides the verification-side arithmetic needed by
//! multilinear-sumcheck proof systems (notably Noir / Barretenberg UltraHonk):
//!
//! * [`MultilinearPolynomial`] and [`multilinear_evaluate`] evaluate the
//!   multilinear extension (MLE) of a table over `{0, 1}^d` at an arbitrary
//!   field point, using only fixed-size stack buffers.
//! * [`evaluate_univariate`] interpolates a round univariate polynomial from
//!   its evaluations on `{0, 1, ..., d}` (degree `<= MAX_UNIVARIATE_EVALS - 1`)
//!   using barycentric Lagrange interpolation with one field inversion.
//! * [`verify_sumcheck_round`], [`verify_sumcheck`] and
//!   [`verify_multilinear_sumcheck`] check the Sumcheck consistency equation
//!   `g(0) + g(1) == target` for each round and carry the target to the next
//!   round.
//!
//! Every public function is `no_std`, allocation-free, bounded by compile-time
//! constants, and returns `Result<T, ZkError>` instead of panicking on hostile
//! input. All field elements are validated to be canonical (`< r`).

use ethnum::u256;

use crate::{Bn254, ZkError};

/// Maximum number of table entries accepted by [`multilinear_evaluate`].
/// The table length must be a power of two, so this supports up to 8 variables.
pub const MAX_MULTILINEAR_TERMS: usize = 256;

/// Maximum number of variables (`log2(MAX_MULTILINEAR_TERMS)`).
pub const MAX_MULTILINEAR_VARS: usize = 8;

/// Maximum number of evaluations of a round univariate polynomial
/// (maximum polynomial degree is `MAX_UNIVARIATE_EVALS - 1 = 15`).
/// UltraHonk uses 8 evaluation points (`0..=7`, degree 7).
pub const MAX_UNIVARIATE_EVALS: usize = 16;

/// Maximum number of Sumcheck rounds (matches UltraHonk's padded `log_n <= 28`).
pub const MAX_SUMCHECK_ROUNDS: usize = 28;

/// Maximum length accepted by [`batch_inverse`].
pub const MAX_BATCH_INVERSE: usize = 128;

#[inline(always)]
fn zero() -> u256 {
    u256::from(0u8)
}

#[inline(always)]
fn one() -> u256 {
    u256::from(1u8)
}

#[inline(always)]
fn is_canonical_scalar(value: u256) -> bool {
    value < Bn254::FR_MODULUS
}

/// Returns `Some(log2(n))` when `n` is a non-zero power of two.
#[inline]
fn exact_log2(n: usize) -> Option<usize> {
    if n == 0 || !n.is_power_of_two() {
        None
    } else {
        Some(n.trailing_zeros() as usize)
    }
}

/// A bounded multilinear polynomial given by its evaluations on the boolean
/// hypercube `{0, 1}^d`, stored in a fixed-size stack array.
///
/// Index `i` of `evals` represents the point whose bit `j` is `(i >> j) & 1`,
/// i.e. `point[0]` is the least-significant (first-folded) variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultilinearPolynomial<const MAX_TERMS: usize> {
    evals: [u256; MAX_TERMS],
    len: usize,
}

impl<const MAX_TERMS: usize> MultilinearPolynomial<MAX_TERMS> {
    /// Builds a multilinear polynomial from `2^d` evaluations.
    ///
    /// Rejects empty, non-power-of-two, over-capacity, or non-canonical input.
    pub fn from_evals(evals: &[u256]) -> Result<Self, ZkError> {
        if exact_log2(evals.len()).is_none() || evals.len() > MAX_TERMS {
            return Err(ZkError::InvalidInput);
        }
        for &value in evals {
            if !is_canonical_scalar(value) {
                return Err(ZkError::InvalidFieldElement);
            }
        }
        let mut table = [zero(); MAX_TERMS];
        table[..evals.len()].copy_from_slice(evals);
        Ok(Self {
            evals: table,
            len: evals.len(),
        })
    }

    /// Number of stored evaluations (`2^d`).
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no evaluations are stored (only possible for a zero-capacity
    /// type; built values are always non-empty).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of variables `d = log2(len)`.
    pub fn num_vars(&self) -> usize {
        exact_log2(self.len).unwrap_or(0)
    }

    /// Borrows the `2^d` evaluations.
    pub fn evals(&self) -> &[u256] {
        &self.evals[..self.len]
    }

    /// Evaluates the multilinear extension at `point`.
    ///
    /// `point.len()` must equal [`Self::num_vars`] and every coordinate must be
    /// a canonical BN254 Fr element.
    pub fn evaluate(&self, point: &[u256]) -> Result<u256, ZkError> {
        let vars = exact_log2(self.len).ok_or(ZkError::InvalidInput)?;
        if point.len() != vars {
            return Err(ZkError::InvalidInput);
        }
        for &coordinate in point {
            if !is_canonical_scalar(coordinate) {
                return Err(ZkError::InvalidFieldElement);
            }
        }

        let mut scratch = [zero(); MAX_TERMS];
        scratch[..self.len].copy_from_slice(&self.evals[..self.len]);
        let mut active = self.len;

        for &coordinate in point {
            let half = active / 2;
            for i in 0..half {
                let a = scratch[2 * i];
                let b = scratch[2 * i + 1];
                let interpolated = Bn254::add(a, Bn254::mul(coordinate, Bn254::sub(b, a)));
                scratch[i] = interpolated;
            }
            active = half;
        }

        Ok(scratch[0])
    }
}

/// Evaluates the multilinear extension of `table` at `point`.
///
/// `table.len()` must be a non-zero power of two and at most
/// [`MAX_MULTILINEAR_TERMS`]; `point.len()` must equal `log2(table.len())`.
/// Uses one fixed stack buffer and never allocates.
pub fn multilinear_evaluate(table: &[u256], point: &[u256]) -> Result<u256, ZkError> {
    let vars = exact_log2(table.len()).ok_or(ZkError::InvalidInput)?;
    if table.len() > MAX_MULTILINEAR_TERMS || vars > MAX_MULTILINEAR_VARS {
        return Err(ZkError::InvalidInput);
    }
    if point.len() != vars {
        return Err(ZkError::InvalidInput);
    }
    for &value in table {
        if !is_canonical_scalar(value) {
            return Err(ZkError::InvalidFieldElement);
        }
    }
    for &coordinate in point {
        if !is_canonical_scalar(coordinate) {
            return Err(ZkError::InvalidFieldElement);
        }
    }

    let mut scratch = [zero(); MAX_MULTILINEAR_TERMS];
    scratch[..table.len()].copy_from_slice(table);
    let mut active = table.len();

    for &coordinate in point {
        let half = active / 2;
        for i in 0..half {
            let a = scratch[2 * i];
            let b = scratch[2 * i + 1];
            scratch[i] = Bn254::add(a, Bn254::mul(coordinate, Bn254::sub(b, a)));
        }
        active = half;
    }

    Ok(scratch[0])
}

/// Montgomery batch inversion over BN254 Fr.
///
/// Computes `out[i] = values[i]^-1` for every `i` using one field inversion
/// and `3 * (n - 1)` multiplications. `values.len()` must equal `out.len()`,
/// must not exceed [`MAX_BATCH_INVERSE`], and must contain no zero element.
pub fn batch_inverse(values: &[u256], out: &mut [u256]) -> Result<(), ZkError> {
    let n = values.len();
    if n != out.len() {
        return Err(ZkError::InvalidInput);
    }
    if n > MAX_BATCH_INVERSE {
        return Err(ZkError::InvalidInput);
    }
    if n == 0 {
        return Ok(());
    }
    for &value in values {
        if !is_canonical_scalar(value) {
            return Err(ZkError::InvalidFieldElement);
        }
        if value == zero() {
            return Err(ZkError::InvalidFieldElement);
        }
    }

    let mut prefix = values[0];
    out[0] = prefix;
    for i in 1..n {
        prefix = Bn254::mul(prefix, values[i]);
        out[i] = prefix;
    }

    let mut inv_acc = Bn254::invert(prefix);
    for i in (1..n).rev() {
        out[i] = Bn254::mul(inv_acc, out[i - 1]);
        inv_acc = Bn254::mul(inv_acc, values[i]);
    }
    out[0] = inv_acc;
    Ok(())
}

/// Lagrange denominator `d_i = prod_{j != i} (i - j)` over Fr.
fn lagrange_denominator(i: usize, n: usize) -> u256 {
    let mut product = one();
    for j in 0..n {
        if j == i {
            continue;
        }
        let diff = if i > j {
            u256::from((i - j) as u64)
        } else {
            Bn254::sub(zero(), u256::from((j - i) as u64))
        };
        product = Bn254::mul(product, diff);
    }
    product
}

/// Evaluates the unique polynomial of degree `< evaluations.len()` whose values
/// at `0, 1, ..., evaluations.len() - 1` are `evaluations`.
///
/// Uses barycentric Lagrange interpolation with a single batch inversion.
/// Returns [`ZkError::ConstraintUnsatisfied`] never; malformed input returns
/// [`ZkError::InvalidInput`] / [`ZkError::InvalidFieldElement`].
pub fn evaluate_univariate(evaluations: &[u256], x: u256) -> Result<u256, ZkError> {
    let n = evaluations.len();
    if !(2..=MAX_UNIVARIATE_EVALS).contains(&n) {
        return Err(ZkError::InvalidInput);
    }
    if !is_canonical_scalar(x) {
        return Err(ZkError::InvalidFieldElement);
    }
    for &value in evaluations {
        if !is_canonical_scalar(value) {
            return Err(ZkError::InvalidFieldElement);
        }
    }

    // Short-circuit when the evaluation point is on the interpolation domain.
    for (i, &value) in evaluations.iter().enumerate() {
        if x == u256::from(i as u64) {
            return Ok(value);
        }
    }

    let mut denominators = [zero(); MAX_UNIVARIATE_EVALS];
    let mut inverses = [zero(); MAX_UNIVARIATE_EVALS];
    let mut b_poly = one();
    for (i, slot) in denominators.iter_mut().enumerate().take(n) {
        let diff = Bn254::sub(x, u256::from(i as u64));
        b_poly = Bn254::mul(b_poly, diff);
        *slot = Bn254::mul(lagrange_denominator(i, n), diff);
    }
    batch_inverse(&denominators[..n], &mut inverses[..n])?;

    let mut sum = zero();
    for (value, inv) in evaluations.iter().zip(inverses.iter()) {
        sum = Bn254::add(sum, Bn254::mul(*value, *inv));
    }
    Ok(Bn254::mul(b_poly, sum))
}

/// Checks the Sumcheck round consistency equation `g(0) + g(1) == target`.
///
/// Returns [`ZkError::ConstraintUnsatisfied`] when the equation does not hold.
pub fn check_round_sum(evaluations: &[u256], target: u256) -> Result<(), ZkError> {
    let n = evaluations.len();
    if !(2..=MAX_UNIVARIATE_EVALS).contains(&n) {
        return Err(ZkError::InvalidInput);
    }
    if !is_canonical_scalar(target) {
        return Err(ZkError::InvalidFieldElement);
    }
    for &value in evaluations {
        if !is_canonical_scalar(value) {
            return Err(ZkError::InvalidFieldElement);
        }
    }
    let lhs = Bn254::add(evaluations[0], evaluations[1]);
    if lhs == target {
        Ok(())
    } else {
        Err(ZkError::ConstraintUnsatisfied)
    }
}

/// Verifies one Sumcheck round and returns the next target `g(challenge)`.
///
/// Checks `g(0) + g(1) == target`, then evaluates the round univariate at
/// `challenge` using [`evaluate_univariate`].
pub fn verify_sumcheck_round(
    evaluations: &[u256],
    target: u256,
    challenge: u256,
) -> Result<u256, ZkError> {
    check_round_sum(evaluations, target)?;
    evaluate_univariate(evaluations, challenge)
}

/// Runs the Sumcheck round loop over a flat array of round univariates.
///
/// `round_univariates` stores `challenges.len()` consecutive rounds, each with
/// `evals_per_round` evaluations on `0..evals_per_round`. Returns the final
/// round target, which the caller compares with the oracle/relation evaluation.
pub fn verify_sumcheck(
    claimed_sum: u256,
    round_univariates: &[u256],
    evals_per_round: usize,
    challenges: &[u256],
) -> Result<u256, ZkError> {
    let rounds = challenges.len();
    if rounds == 0 || rounds > MAX_SUMCHECK_ROUNDS {
        return Err(ZkError::InvalidInput);
    }
    if !(2..=MAX_UNIVARIATE_EVALS).contains(&evals_per_round) {
        return Err(ZkError::InvalidInput);
    }
    let expected_len = rounds
        .checked_mul(evals_per_round)
        .ok_or(ZkError::InvalidInput)?;
    if round_univariates.len() != expected_len {
        return Err(ZkError::InvalidInput);
    }
    if !is_canonical_scalar(claimed_sum) {
        return Err(ZkError::InvalidFieldElement);
    }

    let mut target = claimed_sum;
    for (round, &challenge) in challenges.iter().enumerate() {
        let start = round * evals_per_round;
        let end = start + evals_per_round;
        let evaluations = round_univariates
            .get(start..end)
            .ok_or(ZkError::InvalidInput)?;
        target = verify_sumcheck_round(evaluations, target, challenge)?;
    }
    Ok(target)
}

/// Verifies a full multilinear Sumcheck transcript against a claimed final
/// evaluation.
///
/// `point` holds the round challenges (one per variable). Returns
/// [`ZkError::ConstraintUnsatisfied`] when the transcript is inconsistent with
/// `final_evaluation`.
pub fn verify_multilinear_sumcheck(
    claimed_sum: u256,
    round_univariates: &[u256],
    evals_per_round: usize,
    point: &[u256],
    final_evaluation: u256,
) -> Result<(), ZkError> {
    if !is_canonical_scalar(final_evaluation) {
        return Err(ZkError::InvalidFieldElement);
    }
    let final_target = verify_sumcheck(claimed_sum, round_univariates, evals_per_round, point)?;
    if final_target == final_evaluation {
        Ok(())
    } else {
        Err(ZkError::ConstraintUnsatisfied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fr(value: u64) -> u256 {
        u256::from(value)
    }

    fn expect_ok(result: Result<u256, ZkError>) -> u256 {
        match result {
            Ok(value) => value,
            Err(_) => u256::from(0xdead_u32),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn multilinear_evaluate_matches_hand_computation() {
        // f(x0, x1) = 1 + x0 + 2*x1 with x0 = LSB, x1 = MSB.
        let table = [fr(1), fr(2), fr(3), fr(4)];
        let point = [fr(5), fr(7)];
        // 1 + 5 + 2*7 = 20.
        assert_eq!(multilinear_evaluate(&table, &point), Ok(fr(20)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn multilinear_evaluate_single_variable_and_constant() {
        // Constant table over 1 variable: f(x) = 9.
        assert_eq!(multilinear_evaluate(&[fr(9), fr(9)], &[fr(123)]), Ok(fr(9)));
        // 0 variables: the value itself.
        assert_eq!(multilinear_evaluate(&[fr(42)], &[]), Ok(fr(42)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn multilinear_evaluate_matches_struct_wrapper() {
        let table = [fr(1), fr(2), fr(3), fr(4)];
        let point = [fr(5), fr(7)];
        let poly =
            MultilinearPolynomial::<4>::from_evals(&table).unwrap_or_else(|_| unreachable!());
        assert_eq!(poly.num_vars(), 2);
        assert_eq!(poly.evaluate(&point), multilinear_evaluate(&table, &point));
    }

    #[test]
    fn multilinear_evaluate_rejects_bad_shape_and_values() {
        // Empty table, non-power-of-two table, wrong point length, out-of-range
        // coordinate and out-of-range table entry must all be rejected.
        assert_eq!(multilinear_evaluate(&[], &[]), Err(ZkError::InvalidInput));
        assert_eq!(
            multilinear_evaluate(&[fr(1), fr(2), fr(3)], &[fr(4), fr(5)]),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            multilinear_evaluate(&[fr(1), fr(2)], &[]),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            multilinear_evaluate(&[fr(1), Bn254::FR_MODULUS], &[fr(2)]),
            Err(ZkError::InvalidFieldElement)
        );
        assert_eq!(
            multilinear_evaluate(&[fr(1), fr(2)], &[Bn254::FR_MODULUS]),
            Err(ZkError::InvalidFieldElement)
        );
        // Exceeds the fixed stack cap.
        let too_large = [fr(1); MAX_MULTILINEAR_TERMS * 2];
        let point = [fr(0); MAX_MULTILINEAR_VARS + 1];
        assert_eq!(
            multilinear_evaluate(&too_large, &point),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            MultilinearPolynomial::<4>::from_evals(&[fr(1), fr(2), fr(3)]),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn univariate_evaluate_recovers_quadratic() {
        // g(x) = 3x^2 + 2x + 5, evaluated at x = 0..=7.
        let mut evals = [fr(0); 8];
        for (i, slot) in evals.iter_mut().enumerate() {
            let x = fr(i as u64);
            let x2 = Bn254::mul(x, x);
            *slot = Bn254::add(
                Bn254::add(Bn254::mul(fr(3), x2), Bn254::mul(fr(2), x)),
                fr(5),
            );
        }
        // Domain points short-circuit.
        for (i, &expected) in evals.iter().enumerate() {
            assert_eq!(evaluate_univariate(&evals, fr(i as u64)), Ok(expected));
        }
        // Off-domain: g(7) = 3*49 + 14 + 5 = 166; g(100) = 30205.
        assert_eq!(evaluate_univariate(&evals, fr(100)), Ok(fr(30205)));
        assert_eq!(evaluate_univariate(&[fr(5), fr(9)], fr(4)), Ok(fr(21)));
    }

    #[test]
    fn univariate_evaluate_rejects_bad_shape_and_values() {
        assert_eq!(evaluate_univariate(&[], fr(1)), Err(ZkError::InvalidInput));
        assert_eq!(
            evaluate_univariate(&[fr(1)], fr(1)),
            Err(ZkError::InvalidInput)
        );
        let too_many = [fr(1); MAX_UNIVARIATE_EVALS + 1];
        assert_eq!(
            evaluate_univariate(&too_many, fr(1)),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            evaluate_univariate(&[fr(1), fr(2)], Bn254::FR_MODULUS),
            Err(ZkError::InvalidFieldElement)
        );
        assert_eq!(
            evaluate_univariate(&[fr(1), Bn254::FR_MODULUS], fr(7)),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn sumcheck_round_checks_and_advances_target() {
        // g(x) = 3x^2 + 2x + 5: g(0) + g(1) = 5 + 10 = 15; g(7) = 166.
        let mut evals = [fr(0); 8];
        for (i, slot) in evals.iter_mut().enumerate() {
            let x = fr(i as u64);
            let x2 = Bn254::mul(x, x);
            *slot = Bn254::add(
                Bn254::add(Bn254::mul(fr(3), x2), Bn254::mul(fr(2), x)),
                fr(5),
            );
        }
        assert_eq!(check_round_sum(&evals, fr(15)), Ok(()));
        assert_eq!(
            check_round_sum(&evals, fr(16)),
            Err(ZkError::ConstraintUnsatisfied)
        );
        assert_eq!(verify_sumcheck_round(&evals, fr(15), fr(7)), Ok(fr(166)));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn verify_sumcheck_two_round_multilinear_transcript() {
        // f(x0, x1) = 1 + x0 + 2*x1 over table [1, 2, 3, 4].
        // Sum over hypercube = 10; round0 g0(X) = 4 + 2X; round1 g1(X) = (1+u0) + 2X
        // with u0 = 5 -> g1(X) = 6 + 2X; u1 = 7 -> f(5, 7) = 20.
        let uni = [fr(4), fr(6), fr(6), fr(8)];
        assert_eq!(
            verify_sumcheck(fr(10), &uni, 2, &[fr(5), fr(7)]),
            Ok(fr(20))
        );
        assert_eq!(
            verify_multilinear_sumcheck(fr(10), &uni, 2, &[fr(5), fr(7)], fr(20)),
            Ok(())
        );
        assert_eq!(
            verify_multilinear_sumcheck(fr(10), &uni, 2, &[fr(5), fr(7)], fr(21)),
            Err(ZkError::ConstraintUnsatisfied)
        );
        // Wrong claimed sum is caught in round 0.
        assert_eq!(
            verify_sumcheck(fr(11), &uni, 2, &[fr(5), fr(7)]),
            Err(ZkError::ConstraintUnsatisfied)
        );
    }

    #[test]
    fn verify_sumcheck_rejects_bad_dimensions() {
        let uni = [fr(1), fr(2)];
        assert_eq!(
            verify_sumcheck(fr(3), &uni, 2, &[]),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            verify_sumcheck(fr(3), &uni, 1, &[fr(4)]),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            verify_sumcheck(fr(3), &uni, 2, &[fr(4), fr(5)]),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            verify_sumcheck(fr(3), &uni, 2, &[fr(4); MAX_SUMCHECK_ROUNDS + 1]),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            verify_sumcheck(Bn254::FR_MODULUS, &uni, 2, &[fr(4)]),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_inverse_round_trips_and_rejects_zero() {
        let values = [fr(2), fr(3), fr(5), fr(7)];
        let mut inverses = [fr(0); 4];
        assert_eq!(batch_inverse(&values, &mut inverses), Ok(()));
        for (value, inverse) in values.iter().zip(inverses.iter()) {
            assert_eq!(Bn254::mul(*value, *inverse), one());
        }
        let mut bad = [fr(0); 3];
        assert_eq!(
            batch_inverse(&[fr(2), fr(0), fr(5)], &mut bad),
            Err(ZkError::InvalidFieldElement)
        );
        assert_eq!(batch_inverse(&[fr(2), fr(3)], &mut bad[..2]), Ok(()));
        assert_eq!(
            batch_inverse(&[fr(2), fr(3)], &mut bad[..3]),
            Err(ZkError::InvalidInput)
        );
        let too_many = [one(); MAX_BATCH_INVERSE + 1];
        let mut out = [zero(); MAX_BATCH_INVERSE + 1];
        assert_eq!(
            batch_inverse(&too_many, &mut out),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(batch_inverse(&[], &mut []), Ok(()));
    }

    #[test]
    fn expect_ok_does_not_mask_errors() {
        // Sanity check for the local test helper: a real Ok is returned as-is,
        // while an Err maps to the sentinel value.
        assert_eq!(expect_ok(Ok(fr(5))), fr(5));
        assert_eq!(
            expect_ok(Err(ZkError::InvalidInput)),
            u256::from(0xdead_u32)
        );
        assert_eq!(zero(), u256::from(0u8));
    }
}
