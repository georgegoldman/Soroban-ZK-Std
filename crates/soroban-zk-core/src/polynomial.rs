use core::cmp::max;
use core::convert::TryFrom;
use ethnum::u256;

use crate::{Bn254, ZkError};

/// Dense BN254 polynomials with a compile-time cap on coefficient storage.
///
/// `MAX_COEFFS` bounds the canonical coefficient count. The `len` field tracks
/// how many leading coefficients are valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DensePolynomial<const MAX_COEFFS: usize> {
    pub coeffs: [u256; MAX_COEFFS],
    pub len: usize,
}

/// Sparse BN254 polynomials with a compile-time cap on term storage.
///
/// `MAX_TERMS` bounds the canonical `(exponent, coefficient)` term count. The
/// `len` field tracks how many leading entries are valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparsePolynomial<const MAX_TERMS: usize> {
    pub terms: [(usize, u256); MAX_TERMS],
    pub len: usize,
}

fn zero() -> u256 {
    u256::from(0u8)
}

fn one() -> u256 {
    u256::from(1u8)
}

fn canonical_len(values: &[u256]) -> usize {
    let mut len = values.len();
    while len > 0 && values[len - 1] == zero() {
        len -= 1;
    }
    len
}

impl<const MAX_COEFFS: usize> DensePolynomial<MAX_COEFFS> {
    pub fn from_coefficients_slice(coeffs: &[u256]) -> Result<Self, ZkError> {
        let len = canonical_len(coeffs);
        if len > MAX_COEFFS {
            return Err(ZkError::InvalidInput);
        }

        let mut out = [zero(); MAX_COEFFS];
        out[..len].copy_from_slice(&coeffs[..len]);

        Ok(Self { coeffs: out, len })
    }

    pub fn zero() -> Self {
        Self {
            coeffs: [zero(); MAX_COEFFS],
            len: 0,
        }
    }

    pub fn one() -> Self {
        if MAX_COEFFS == 0 {
            panic!();
        }

        let mut coeffs = [zero(); MAX_COEFFS];
        coeffs[0] = one();

        Self { coeffs, len: 1 }
    }

    pub fn is_zero(&self) -> bool {
        self.len == 0
    }

    pub fn degree(&self) -> usize {
        if self.is_zero() {
            0
        } else {
            self.len - 1
        }
    }

    pub fn coeffs(&self) -> &[u256] {
        &self.coeffs[..self.len]
    }

    pub fn evaluate(&self, x: u256) -> u256 {
        if self.is_zero() {
            return zero();
        }

        let mut result = zero();
        for coeff in self.coeffs().iter().rev() {
            result = Bn254::mul(result, x);
            result = Bn254::add(result, *coeff);
        }
        result
    }

    pub fn add(&self, other: &Self) -> Self {
        let len = max(self.len, other.len);
        debug_assert!(len <= MAX_COEFFS);

        let mut coeffs = [zero(); MAX_COEFFS];
        for (i, slot) in coeffs.iter_mut().enumerate().take(len) {
            let a = if i < self.len { self.coeffs[i] } else { zero() };
            let b = if i < other.len {
                other.coeffs[i]
            } else {
                zero()
            };
            *slot = Bn254::add(a, b);
        }

        Self {
            coeffs,
            len: canonical_len(&coeffs[..len]),
        }
    }

    pub fn sub(&self, other: &Self) -> Self {
        let len = max(self.len, other.len);
        debug_assert!(len <= MAX_COEFFS);

        let mut coeffs = [zero(); MAX_COEFFS];
        for (i, slot) in coeffs.iter_mut().enumerate().take(len) {
            let a = if i < self.len { self.coeffs[i] } else { zero() };
            let b = if i < other.len {
                other.coeffs[i]
            } else {
                zero()
            };
            *slot = Bn254::sub(a, b);
        }

        Self {
            coeffs,
            len: canonical_len(&coeffs[..len]),
        }
    }

    pub fn try_mul(&self, other: &Self) -> Result<Self, ZkError> {
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero());
        }

        let len = self.len + other.len - 1;
        if len > MAX_COEFFS {
            return Err(ZkError::InvalidInput);
        }

        let mut coeffs = [zero(); MAX_COEFFS];
        for i in 0..self.len {
            for j in 0..other.len {
                let product = Bn254::mul(self.coeffs[i], other.coeffs[j]);
                coeffs[i + j] = Bn254::add(coeffs[i + j], product);
            }
        }

        Ok(Self { coeffs, len })
    }

    pub fn mul(&self, other: &Self) -> Self {
        match self.try_mul(other) {
            Ok(poly) => poly,
            Err(_) => panic!(),
        }
    }

    pub fn scalar_mul(&self, scalar: u256) -> Self {
        let mut coeffs = [zero(); MAX_COEFFS];
        for (i, slot) in coeffs.iter_mut().enumerate().take(self.len) {
            *slot = Bn254::mul(self.coeffs[i], scalar);
        }

        Self {
            coeffs,
            len: canonical_len(&coeffs[..self.len]),
        }
    }

    /// Divides `p(X) - p(z)` by `(X - z)` using Ruffini synthetic division.
    ///
    /// Returns `(quotient, remainder)` where `remainder == p(z)` and
    /// `p(X) == quotient(X) * (X - z) + remainder` in `Fr[X]`.
    pub fn div_by_linear(&self, z: u256) -> Result<(Self, u256), ZkError> {
        let mut quotient_coeffs = [zero(); MAX_COEFFS];
        let (q_len, remainder) = ruffini_divide_by_linear(self.coeffs(), z, &mut quotient_coeffs)?;
        Ok((
            Self {
                coeffs: quotient_coeffs,
                len: q_len,
            },
            remainder,
        ))
    }
}

impl<const MAX_TERMS: usize> SparsePolynomial<MAX_TERMS> {
    pub fn from_terms_slice(terms: &[(usize, u256)]) -> Result<Self, ZkError> {
        let mut out = [(0usize, zero()); MAX_TERMS];
        let mut len = 0;

        for &(exp, coeff) in terms {
            if coeff == zero() {
                continue;
            }

            let mut insert_at = 0;
            while insert_at < len && out[insert_at].0 < exp {
                insert_at += 1;
            }

            if insert_at < len && out[insert_at].0 == exp {
                let new_coeff = Bn254::add(out[insert_at].1, coeff);
                if new_coeff == zero() {
                    for i in insert_at..(len - 1) {
                        out[i] = out[i + 1];
                    }
                    len -= 1;
                } else {
                    out[insert_at].1 = new_coeff;
                }
                continue;
            }

            if len == MAX_TERMS {
                return Err(ZkError::InvalidInput);
            }

            for i in (insert_at..len).rev() {
                out[i + 1] = out[i];
            }
            out[insert_at] = (exp, coeff);
            len += 1;
        }

        Ok(Self { terms: out, len })
    }

    pub fn zero() -> Self {
        Self {
            terms: [(0usize, zero()); MAX_TERMS],
            len: 0,
        }
    }

    pub fn is_zero(&self) -> bool {
        self.len == 0
    }

    pub fn degree(&self) -> usize {
        if self.is_zero() {
            0
        } else {
            self.terms[self.len - 1].0
        }
    }

    pub fn terms(&self) -> &[(usize, u256)] {
        &self.terms[..self.len]
    }

    pub fn evaluate(&self, x: u256) -> u256 {
        let mut result = zero();

        for &(exp, coeff) in self.terms() {
            let x_pow = if exp == 0 {
                one()
            } else {
                Bn254::pow(x, u256::from(exp as u128))
            };
            let term = Bn254::mul(coeff, x_pow);
            result = Bn254::add(result, term);
        }

        result
    }
}

impl<const MAX_COEFFS: usize, const MAX_TERMS: usize> TryFrom<&SparsePolynomial<MAX_TERMS>>
    for DensePolynomial<MAX_COEFFS>
{
    type Error = ZkError;

    fn try_from(value: &SparsePolynomial<MAX_TERMS>) -> Result<Self, Self::Error> {
        if value.is_zero() {
            return Ok(Self::zero());
        }

        let degree = value.degree();
        if degree + 1 > MAX_COEFFS {
            return Err(ZkError::InvalidInput);
        }

        let mut coeffs = [zero(); MAX_COEFFS];
        for &(exp, coeff) in value.terms() {
            coeffs[exp] = coeff;
        }

        Ok(Self {
            coeffs,
            len: degree + 1,
        })
    }
}

impl<const MAX_COEFFS: usize, const MAX_TERMS: usize> TryFrom<&DensePolynomial<MAX_COEFFS>>
    for SparsePolynomial<MAX_TERMS>
{
    type Error = ZkError;

    fn try_from(value: &DensePolynomial<MAX_COEFFS>) -> Result<Self, Self::Error> {
        let mut out = [(0usize, zero()); MAX_TERMS];
        let mut len = 0;

        for (exp, coeff) in value.coeffs().iter().copied().enumerate() {
            if coeff == zero() {
                continue;
            }

            if len == MAX_TERMS {
                return Err(ZkError::InvalidInput);
            }

            out[len] = (exp, coeff);
            len += 1;
        }

        Ok(Self { terms: out, len })
    }
}

/// Two-adicity of the BN254 scalar field `Fr`: `2^28 | (r - 1)`.
pub const FR_TWO_ADICITY: u32 = 28;

/// Primitive `2^28`-th root of unity in BN254 `Fr`:
/// `5^((r - 1) / 2^28) mod r`.
pub const FR_TWO_ADIC_ROOT_OF_UNITY: u256 = u256::from_words(
    0x2a3c09f0a58a7e8500e0a7eb8ef62abc_u128,
    0x402d111e41112ed49bd61b6e725b19f0_u128,
);

fn validate_field_elements(values: &[u256]) -> Result<(), ZkError> {
    for &v in values {
        if v >= Bn254::FR_MODULUS {
            return Err(ZkError::InvalidFieldElement);
        }
    }
    Ok(())
}

/// Returns the canonical primitive `n`-th root of unity in BN254 `Fr`.
///
/// `n` must be a non-zero power of two with `n <= 2^28`.
pub fn primitive_root_of_unity(n: usize) -> Result<u256, ZkError> {
    if n == 0 || !n.is_power_of_two() {
        return Err(ZkError::InvalidInput);
    }

    let log_n = n.trailing_zeros();
    if log_n > FR_TWO_ADICITY {
        return Err(ZkError::InvalidInput);
    }

    let mut root = FR_TWO_ADIC_ROOT_OF_UNITY;
    for _ in 0..(FR_TWO_ADICITY - log_n) {
        root = Bn254::mul(root, root);
    }
    Ok(root)
}

/// Validates that `omega` is a primitive `n`-th root of unity in BN254 `Fr`,
/// i.e. `omega^n == 1` and (for `n > 1`) `omega^(n/2) != 1`.
pub fn validate_root_of_unity(omega: u256, n: usize) -> Result<(), ZkError> {
    if n == 0 || !n.is_power_of_two() {
        return Err(ZkError::InvalidInput);
    }
    if omega >= Bn254::FR_MODULUS {
        return Err(ZkError::InvalidFieldElement);
    }

    let one_val = one();
    if n == 1 {
        return if omega == one_val {
            Ok(())
        } else {
            Err(ZkError::InvalidInput)
        };
    }

    // Since n = 2^k with k >= 1, compute omega^(2^(k-1)) = omega^(n/2) by
    // repeated squaring, verify it is != 1, then square once more to verify
    // omega^n == 1.
    let log_n = n.trailing_zeros();
    let mut acc = omega;
    for _ in 0..(log_n - 1) {
        acc = Bn254::mul(acc, acc);
    }
    if acc == one_val {
        return Err(ZkError::InvalidInput);
    }
    acc = Bn254::mul(acc, acc);
    if acc != one_val {
        return Err(ZkError::InvalidInput);
    }

    Ok(())
}

/// Performs an in-place bit-reversal permutation on a power-of-two slice.
///
/// Swaps `values[i]` with `values[bit_reverse(i, log2(n))]` without heap
/// allocation or panics.
pub fn bit_reverse_permute(values: &mut [u256]) -> Result<(), ZkError> {
    let n = values.len();
    if n == 0 || !n.is_power_of_two() {
        return Err(ZkError::InvalidInput);
    }
    if n <= 2 {
        return Ok(());
    }

    let shift = usize::BITS - n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> shift;
        if i < j {
            values.swap(i, j);
        }
    }
    Ok(())
}

/// Core iterative Radix-2 Cooley-Tukey DIT butterfly pass.
///
/// Caller must have already validated `values.len()` is a non-zero power of two,
/// `omega` is a primitive `n`-th root of unity, and all elements are `< FR_MODULUS`.
fn ntt_core_unchecked(values: &mut [u256], omega: u256) {
    let n = values.len();
    if n <= 1 {
        return;
    }

    let log_n = n.trailing_zeros();
    let shift = usize::BITS - log_n;
    for i in 0..n {
        let j = i.reverse_bits() >> shift;
        if i < j {
            values.swap(i, j);
        }
    }

    let one_val = one();
    let mut len = 2usize;
    let mut stage = 1u32;
    while len <= n {
        let half = len / 2;
        // w_len = omega^(n / len) = omega^(2^(log_n - stage))
        let mut w_len = omega;
        for _ in 0..(log_n - stage) {
            w_len = Bn254::mul(w_len, w_len);
        }

        for chunk in values.chunks_exact_mut(len) {
            let mut w = one_val;
            for j in 0..half {
                let u = chunk[j];
                let v = Bn254::mul(chunk[j + half], w);
                chunk[j] = Bn254::add(u, v);
                chunk[j + half] = Bn254::sub(u, v);
                w = Bn254::mul(w, w_len);
            }
        }

        len <<= 1;
        stage += 1;
    }
}

/// Computes the forward Radix-2 Cooley-Tukey Number Theoretic Transform in place.
///
/// Transforms coefficients `(a_0, ..., a_{n-1})` into evaluations
/// `(a(1), a(omega), ..., a(omega^{n-1}))` over BN254 `Fr`.
pub fn ntt_in_place(values: &mut [u256], omega: u256) -> Result<(), ZkError> {
    let n = values.len();
    validate_root_of_unity(omega, n)?;
    validate_field_elements(values)?;
    ntt_core_unchecked(values, omega);
    Ok(())
}

/// Computes the inverse Radix-2 Cooley-Tukey Number Theoretic Transform in place.
///
/// Transforms evaluations `(a(1), a(omega), ..., a(omega^{n-1}))` back into
/// polynomial coefficients `(a_0, ..., a_{n-1})` over BN254 `Fr`.
pub fn intt_in_place(values: &mut [u256], omega: u256) -> Result<(), ZkError> {
    let n = values.len();
    validate_root_of_unity(omega, n)?;
    validate_field_elements(values)?;
    if n == 1 {
        return Ok(());
    }

    let omega_inv = Bn254::invert(omega);
    ntt_core_unchecked(values, omega_inv);

    let n_inv = Bn254::invert(u256::from(n as u128));
    for v in values.iter_mut() {
        *v = Bn254::mul(*v, n_inv);
    }
    Ok(())
}

/// Evaluates a polynomial in place on the coset `coset_shift * <omega>`.
///
/// Transforms coefficients `(a_0, ..., a_{n-1})` into evaluations
/// `(a(g), a(g * omega), ..., a(g * omega^{n-1}))` where `g = coset_shift`.
pub fn coset_ntt_in_place(
    values: &mut [u256],
    omega: u256,
    coset_shift: u256,
) -> Result<(), ZkError> {
    let n = values.len();
    validate_root_of_unity(omega, n)?;
    if coset_shift >= Bn254::FR_MODULUS {
        return Err(ZkError::InvalidFieldElement);
    }
    if coset_shift == zero() {
        return Err(ZkError::InvalidInput);
    }
    validate_field_elements(values)?;

    let mut shift_pow = one();
    for v in values.iter_mut() {
        *v = Bn254::mul(*v, shift_pow);
        shift_pow = Bn254::mul(shift_pow, coset_shift);
    }

    ntt_core_unchecked(values, omega);
    Ok(())
}

/// Interpolates a polynomial in place from evaluations on the coset `coset_shift * <omega>`.
///
/// Inverse of [`coset_ntt_in_place`].
pub fn coset_intt_in_place(
    values: &mut [u256],
    omega: u256,
    coset_shift: u256,
) -> Result<(), ZkError> {
    let n = values.len();
    validate_root_of_unity(omega, n)?;
    if coset_shift >= Bn254::FR_MODULUS {
        return Err(ZkError::InvalidFieldElement);
    }
    if coset_shift == zero() {
        return Err(ZkError::InvalidInput);
    }
    validate_field_elements(values)?;

    if n > 1 {
        let omega_inv = Bn254::invert(omega);
        ntt_core_unchecked(values, omega_inv);

        let n_inv = Bn254::invert(u256::from(n as u128));
        let shift_inv = Bn254::invert(coset_shift);
        let mut scale = n_inv;
        for v in values.iter_mut() {
            *v = Bn254::mul(*v, scale);
            scale = Bn254::mul(scale, shift_inv);
        }
    }
    Ok(())
}

/// Multiplies two polynomials in `O(n log n)` using in-place Radix-2 NTT/INTT.
///
/// Both `a` and `b` must have the same power-of-two length `n`, zero-padded so
/// that `n >= deg(a) + deg(b) + 1`. The product coefficients are written into
/// `a` (and `b` is overwritten with its NTT evaluations).
pub fn poly_mul_ntt_in_place(a: &mut [u256], b: &mut [u256], omega: u256) -> Result<(), ZkError> {
    let n = a.len();
    if n != b.len() {
        return Err(ZkError::InvalidInput);
    }
    validate_root_of_unity(omega, n)?;
    validate_field_elements(a)?;
    validate_field_elements(b)?;

    if n == 1 {
        a[0] = Bn254::mul(a[0], b[0]);
        return Ok(());
    }

    ntt_core_unchecked(a, omega);
    ntt_core_unchecked(b, omega);
    for (ai, bi) in a.iter_mut().zip(b.iter()) {
        *ai = Bn254::mul(*ai, *bi);
    }

    let omega_inv = Bn254::invert(omega);
    ntt_core_unchecked(a, omega_inv);
    let n_inv = Bn254::invert(u256::from(n as u128));
    for ai in a.iter_mut() {
        *ai = Bn254::mul(*ai, n_inv);
    }
    Ok(())
}

/// Computes `(p(X) - p(z)) / (X - z)` using allocation-free Ruffini synthetic division.
///
/// Writes the canonical quotient coefficients into `quotient_out` (zeroing any
/// unused trailing entries) and returns `(quotient_len, remainder)` where
/// `remainder == p(z)` and `p(X) == q(X) * (X - z) + remainder`.
pub fn ruffini_divide_by_linear(
    coeffs: &[u256],
    z: u256,
    quotient_out: &mut [u256],
) -> Result<(usize, u256), ZkError> {
    if z >= Bn254::FR_MODULUS {
        return Err(ZkError::InvalidFieldElement);
    }
    validate_field_elements(coeffs)?;

    let len = canonical_len(coeffs);
    if len == 0 {
        for slot in quotient_out.iter_mut() {
            *slot = zero();
        }
        return Ok((0, zero()));
    }
    if len == 1 {
        for slot in quotient_out.iter_mut() {
            *slot = zero();
        }
        return Ok((0, coeffs[0]));
    }

    let q_len = len - 1;
    if quotient_out.len() < q_len {
        return Err(ZkError::InvalidInput);
    }

    let mut acc = coeffs[len - 1];
    quotient_out[q_len - 1] = acc;
    for i in (0..(q_len - 1)).rev() {
        acc = Bn254::add(coeffs[i + 1], Bn254::mul(acc, z));
        quotient_out[i] = acc;
    }
    let remainder = Bn254::add(coeffs[0], Bn254::mul(acc, z));

    for slot in quotient_out[q_len..].iter_mut() {
        *slot = zero();
    }

    Ok((canonical_len(&quotient_out[..q_len]), remainder))
}

#[cfg(test)]
mod tests {
    use super::*;

    type Dense4 = DensePolynomial<4>;
    type Sparse4 = SparsePolynomial<4>;

    #[test]
    fn dense_strips_trailing_zeros_and_respects_bound() {
        let poly = Dense4::from_coefficients_slice(&[one(), zero(), zero()]).unwrap();
        assert_eq!(poly.coeffs(), &[one()]);
        assert_eq!(poly.degree(), 0);
    }

    #[test]
    fn dense_rejects_over_limit_after_canonicalization() {
        let coeffs = [one(), one(), one(), one(), one()];
        assert_eq!(
            Dense4::from_coefficients_slice(&coeffs),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn sparse_combines_duplicates_and_filters_zeroes() {
        let poly =
            Sparse4::from_terms_slice(&[(0, one()), (2, one()), (2, zero()), (2, one())]).unwrap();

        assert_eq!(poly.terms(), &[(0, one()), (2, Bn254::add(one(), one()))]);
    }

    #[test]
    fn sparse_rejects_over_limit_after_dedup() {
        let terms = [(0, one()), (1, one()), (2, one()), (3, one()), (4, one())];

        assert_eq!(
            Sparse4::from_terms_slice(&terms),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn dense_and_sparse_conversions_round_trip() {
        let dense = Dense4::from_coefficients_slice(&[one(), zero(), one()]).unwrap();
        let sparse: Sparse4 = Sparse4::try_from(&dense).unwrap();
        let dense_round_trip: Dense4 = Dense4::try_from(&sparse).unwrap();

        assert_eq!(dense_round_trip, dense);
    }

    #[test]
    fn dense_multiplication_enforces_bound() {
        let a = DensePolynomial::<3>::from_coefficients_slice(&[one(), one(), one()]).unwrap();
        let b = DensePolynomial::<3>::from_coefficients_slice(&[one(), one(), one()]).unwrap();

        assert_eq!(a.try_mul(&b), Err(ZkError::InvalidInput));
    }

    // ─── NTT, INTT, Coset NTT, Poly Mul, and Ruffini Division Tests ─────

    use ark_bn254::Fr as ArkFr;
    use ark_ff::{BigInteger, FftField, PrimeField};
    use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
    use proptest::prelude::*;

    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    fn u256_to_ark_fr(x: u256) -> ArkFr {
        ArkFr::from_be_bytes_mod_order(&x.to_be_bytes())
    }

    fn ark_fr_to_u256(x: ArkFr) -> u256 {
        let bytes = x.into_bigint().to_bytes_be();
        let mut arr = [0u8; 32];
        let start = 32 - bytes.len();
        arr[start..].copy_from_slice(&bytes);
        u256::from_be_bytes(arr)
    }

    #[test]
    fn two_adic_root_matches_arkworks() {
        let ark_root = ark_fr_to_u256(ArkFr::TWO_ADIC_ROOT_OF_UNITY);
        assert_eq!(FR_TWO_ADIC_ROOT_OF_UNITY, ark_root);
        assert_eq!(ArkFr::TWO_ADICITY, FR_TWO_ADICITY);
    }

    #[test]
    fn primitive_root_of_unity_valid_and_invalid_sizes() {
        assert_eq!(primitive_root_of_unity(0), Err(ZkError::InvalidInput));
        assert_eq!(primitive_root_of_unity(3), Err(ZkError::InvalidInput));
        assert_eq!(primitive_root_of_unity(6), Err(ZkError::InvalidInput));

        for &n in &[1usize, 2, 4, 8, 16, 256, 1024] {
            let omega = primitive_root_of_unity(n).expect("valid power-of-two size");
            assert_eq!(validate_root_of_unity(omega, n), Ok(()));
            let domain = Radix2EvaluationDomain::<ArkFr>::new(n).expect("ark domain");
            assert_eq!(omega, ark_fr_to_u256(domain.group_gen));
        }
    }

    #[test]
    fn validate_root_of_unity_rejects_bad_inputs() {
        assert_eq!(validate_root_of_unity(one(), 0), Err(ZkError::InvalidInput));
        assert_eq!(validate_root_of_unity(one(), 3), Err(ZkError::InvalidInput));
        assert_eq!(
            validate_root_of_unity(Bn254::FR_MODULUS, 4),
            Err(ZkError::InvalidFieldElement)
        );
        // For n = 1, only omega = 1 is valid.
        assert_eq!(validate_root_of_unity(one(), 1), Ok(()));
        assert_eq!(
            validate_root_of_unity(u256::from(2u8), 1),
            Err(ZkError::InvalidInput)
        );
        // For n = 4, omega = 1 satisfies omega^4 = 1 but fails omega^2 != 1.
        assert_eq!(validate_root_of_unity(one(), 4), Err(ZkError::InvalidInput));
        // For n = 4, omega = -1 (2nd root of unity) fails omega^2 != 1.
        let neg_one = Bn254::FR_MODULUS - one();
        assert_eq!(
            validate_root_of_unity(neg_one, 4),
            Err(ZkError::InvalidInput)
        );
        // Arbitrary non-root fails omega^n == 1.
        assert_eq!(
            validate_root_of_unity(u256::from(5u8), 4),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn bit_reverse_permute_basic_and_involution() {
        assert_eq!(bit_reverse_permute(&mut []), Err(ZkError::InvalidInput));
        let mut bad = [one(), one(), one()];
        assert_eq!(bit_reverse_permute(&mut bad), Err(ZkError::InvalidInput));

        let mut single = [u256::from(7u8)];
        bit_reverse_permute(&mut single).unwrap();
        assert_eq!(single, [u256::from(7u8)]);

        let mut vals: [u256; 8] = core::array::from_fn(|i| u256::from(i as u8));
        bit_reverse_permute(&mut vals).unwrap();
        let expected: [u256; 8] = [0u8, 4, 2, 6, 1, 5, 3, 7].map(u256::from);
        assert_eq!(vals, expected);

        // Applying twice restores the original order.
        bit_reverse_permute(&mut vals).unwrap();
        let orig: [u256; 8] = core::array::from_fn(|i| u256::from(i as u8));
        assert_eq!(vals, orig);
    }

    #[test]
    fn ntt_and_intt_round_trip_and_negative_cases() {
        // n = 1 boundary case
        let mut single = [u256::from(42u8)];
        ntt_in_place(&mut single, one()).unwrap();
        assert_eq!(single, [u256::from(42u8)]);
        intt_in_place(&mut single, one()).unwrap();
        assert_eq!(single, [u256::from(42u8)]);

        // Direct evaluation check for n = 4
        let omega = primitive_root_of_unity(4).unwrap();
        let coeffs = [
            u256::from(3u8),
            u256::from(5u8),
            u256::from(7u8),
            u256::from(11u8),
        ];
        let poly = DensePolynomial::<4>::from_coefficients_slice(&coeffs).unwrap();
        let mut evals = coeffs;
        ntt_in_place(&mut evals, omega).unwrap();

        let mut w_pow = one();
        for eval in evals {
            assert_eq!(eval, poly.evaluate(w_pow));
            w_pow = Bn254::mul(w_pow, omega);
        }

        intt_in_place(&mut evals, omega).unwrap();
        assert_eq!(evals, coeffs);

        // Reject out-of-field element
        let mut bad_elem = [zero(), Bn254::FR_MODULUS, zero(), zero()];
        assert_eq!(
            ntt_in_place(&mut bad_elem, omega),
            Err(ZkError::InvalidFieldElement)
        );
        assert_eq!(
            intt_in_place(&mut bad_elem, omega),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    fn coset_ntt_and_intt_round_trip_and_rejections() {
        let omega = primitive_root_of_unity(8).unwrap();
        let shift = u256::from(5u8);
        let coeffs: [u256; 8] = [1u8, 2, 3, 4, 5, 6, 7, 8].map(u256::from);
        let poly = DensePolynomial::<8>::from_coefficients_slice(&coeffs).unwrap();

        let mut buf = coeffs;
        coset_ntt_in_place(&mut buf, omega, shift).unwrap();

        let mut w_pow = one();
        for eval in buf {
            let point = Bn254::mul(shift, w_pow);
            assert_eq!(eval, poly.evaluate(point));
            w_pow = Bn254::mul(w_pow, omega);
        }

        coset_intt_in_place(&mut buf, omega, shift).unwrap();
        assert_eq!(buf, coeffs);

        // Negative cases
        assert_eq!(
            coset_ntt_in_place(&mut buf, omega, zero()),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            coset_ntt_in_place(&mut buf, omega, Bn254::FR_MODULUS),
            Err(ZkError::InvalidFieldElement)
        );
        assert_eq!(
            coset_intt_in_place(&mut buf, omega, zero()),
            Err(ZkError::InvalidInput)
        );
        assert_eq!(
            coset_intt_in_place(&mut buf, omega, Bn254::FR_MODULUS),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    fn poly_mul_ntt_matches_schoolbook_and_rejects_mismatch() {
        let a_coeffs = [u256::from(2u8), u256::from(3u8), u256::from(5u8)];
        let b_coeffs = [u256::from(7u8), u256::from(11u8), u256::from(13u8)];

        let a_dense = DensePolynomial::<8>::from_coefficients_slice(&a_coeffs).unwrap();
        let b_dense = DensePolynomial::<8>::from_coefficients_slice(&b_coeffs).unwrap();
        let expected = a_dense.try_mul(&b_dense).unwrap();

        let mut a_buf = [zero(); 8];
        let mut b_buf = [zero(); 8];
        a_buf[..3].copy_from_slice(&a_coeffs);
        b_buf[..3].copy_from_slice(&b_coeffs);

        let omega = primitive_root_of_unity(8).unwrap();
        poly_mul_ntt_in_place(&mut a_buf, &mut b_buf, omega).unwrap();
        let got = DensePolynomial::<8>::from_coefficients_slice(&a_buf).unwrap();
        assert_eq!(got, expected);

        // Mismatched lengths rejected
        let mut short = [zero(); 4];
        assert_eq!(
            poly_mul_ntt_in_place(&mut a_buf, &mut short, omega),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn ruffini_division_happy_boundary_and_error_cases() {
        let mut q = [zero(); 4];

        // Zero polynomial
        assert_eq!(
            ruffini_divide_by_linear(&[], u256::from(9u8), &mut q),
            Ok((0, zero()))
        );

        // Constant polynomial
        assert_eq!(
            ruffini_divide_by_linear(&[u256::from(17u8)], u256::from(9u8), &mut q),
            Ok((0, u256::from(17u8)))
        );

        // p(X) = 2 + 3X + 5X^2 + 7X^3, z = 4
        let coeffs = [
            u256::from(2u8),
            u256::from(3u8),
            u256::from(5u8),
            u256::from(7u8),
        ];
        let z = u256::from(4u8);
        let poly = DensePolynomial::<4>::from_coefficients_slice(&coeffs).unwrap();
        let (quot, rem) = poly.div_by_linear(z).unwrap();
        assert_eq!(rem, poly.evaluate(z));

        // Verify q(X) * (X - z) + rem == p(X)
        let neg_z = Bn254::sub(zero(), z);
        let linear = DensePolynomial::<4>::from_coefficients_slice(&[neg_z, one()]).unwrap();
        let rem_poly = DensePolynomial::<4>::from_coefficients_slice(&[rem]).unwrap();
        let reconstructed = quot.try_mul(&linear).unwrap().add(&rem_poly);
        assert_eq!(reconstructed, poly);

        // Boundary: z = FR_MODULUS - 1
        let max_z = Bn254::FR_MODULUS - one();
        let (quot_max, rem_max) = poly.div_by_linear(max_z).unwrap();
        assert_eq!(rem_max, poly.evaluate(max_z));
        let neg_max_z = Bn254::sub(zero(), max_z);
        let lin_max = DensePolynomial::<4>::from_coefficients_slice(&[neg_max_z, one()]).unwrap();
        let rem_max_poly = DensePolynomial::<4>::from_coefficients_slice(&[rem_max]).unwrap();
        assert_eq!(quot_max.try_mul(&lin_max).unwrap().add(&rem_max_poly), poly);

        // Buffer too small
        let mut tiny = [zero(); 2];
        assert_eq!(
            ruffini_divide_by_linear(&coeffs, z, &mut tiny),
            Err(ZkError::InvalidInput)
        );

        // Out-of-field z or coeff
        assert_eq!(
            ruffini_divide_by_linear(&coeffs, Bn254::FR_MODULUS, &mut q),
            Err(ZkError::InvalidFieldElement)
        );
        let bad_coeffs = [zero(), Bn254::FR_MODULUS];
        assert_eq!(
            ruffini_divide_by_linear(&bad_coeffs, z, &mut q),
            Err(ZkError::InvalidFieldElement)
        );
    }

    fn arb_fr() -> impl Strategy<Value = u256> {
        (any::<u128>(), any::<u128>())
            .prop_map(|(hi, lo)| u256::from_words(hi, lo) % Bn254::FR_MODULUS)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn proptest_ntt_intt_matches_ark_poly(
            log_n in 0u32..=5u32,
            raw_coeffs in proptest::collection::vec(arb_fr(), 32),
        ) {
            let n = 1usize << log_n;
            let coeffs: Vec<u256> = raw_coeffs[..n].to_vec();
            let omega = primitive_root_of_unity(n).unwrap();
            let domain = Radix2EvaluationDomain::<ArkFr>::new(n).unwrap();

            let mut ours = coeffs.clone();
            ntt_in_place(&mut ours, omega).unwrap();

            let ark_in: Vec<ArkFr> = coeffs.iter().copied().map(u256_to_ark_fr).collect();
            let ark_evals = domain.fft(&ark_in);
            let expected: Vec<u256> = ark_evals.iter().copied().map(ark_fr_to_u256).collect();
            prop_assert_eq!(&ours, &expected);

            intt_in_place(&mut ours, omega).unwrap();
            let ark_back = domain.ifft(&ark_evals);
            let expected_back: Vec<u256> = ark_back.iter().copied().map(ark_fr_to_u256).collect();
            prop_assert_eq!(&ours, &expected_back);
            prop_assert_eq!(&ours, &coeffs);
        }

        #[test]
        fn proptest_coset_ntt_matches_ark_poly(
            log_n in 0u32..=5u32,
            raw_coeffs in proptest::collection::vec(arb_fr(), 32),
            shift in arb_fr().prop_filter("non-zero coset shift", |&x| x != u256::from(0u8)),
        ) {
            let n = 1usize << log_n;
            let coeffs: Vec<u256> = raw_coeffs[..n].to_vec();
            let omega = primitive_root_of_unity(n).unwrap();
            let domain = Radix2EvaluationDomain::<ArkFr>::new(n)
                .unwrap()
                .get_coset(u256_to_ark_fr(shift))
                .unwrap();

            let mut ours = coeffs.clone();
            coset_ntt_in_place(&mut ours, omega, shift).unwrap();

            let ark_in: Vec<ArkFr> = coeffs.iter().copied().map(u256_to_ark_fr).collect();
            let ark_evals = domain.fft(&ark_in);
            let expected: Vec<u256> = ark_evals.iter().copied().map(ark_fr_to_u256).collect();
            prop_assert_eq!(&ours, &expected);

            coset_intt_in_place(&mut ours, omega, shift).unwrap();
            prop_assert_eq!(&ours, &coeffs);
        }

        #[test]
        fn proptest_poly_mul_ntt_matches_schoolbook(
            a_raw in proptest::collection::vec(arb_fr(), 1..=8),
            b_raw in proptest::collection::vec(arb_fr(), 1..=8),
        ) {
            let a_dense = DensePolynomial::<16>::from_coefficients_slice(&a_raw).unwrap();
            let b_dense = DensePolynomial::<16>::from_coefficients_slice(&b_raw).unwrap();
            let expected = a_dense.try_mul(&b_dense).unwrap();

            let mut a_buf = [zero(); 16];
            let mut b_buf = [zero(); 16];
            a_buf[..a_raw.len()].copy_from_slice(&a_raw);
            b_buf[..b_raw.len()].copy_from_slice(&b_raw);

            let omega = primitive_root_of_unity(16).unwrap();
            poly_mul_ntt_in_place(&mut a_buf, &mut b_buf, omega).unwrap();
            let got = DensePolynomial::<16>::from_coefficients_slice(&a_buf).unwrap();
            prop_assert_eq!(got, expected);
        }

        #[test]
        fn proptest_ruffini_division_identity(
            coeffs in proptest::collection::vec(arb_fr(), 0..=16),
            z in arb_fr(),
        ) {
            let poly = DensePolynomial::<16>::from_coefficients_slice(&coeffs).unwrap();
            let (quot, rem) = poly.div_by_linear(z).unwrap();

            prop_assert_eq!(rem, poly.evaluate(z));

            let neg_z = Bn254::sub(zero(), z);
            let linear = DensePolynomial::<16>::from_coefficients_slice(&[neg_z, one()]).unwrap();
            let rem_poly = DensePolynomial::<16>::from_coefficients_slice(&[rem]).unwrap();
            let reconstructed = quot.try_mul(&linear).unwrap().add(&rem_poly);
            prop_assert_eq!(reconstructed, poly);
        }
    }
}
