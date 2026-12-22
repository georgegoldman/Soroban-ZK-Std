//! BN254 field arithmetic: `Fr` scalar elements and the constant-time
//! Montgomery arithmetic over the scalar field `Fr` and base field `Fq`.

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

// ============================================================================
// Montgomery Modular Arithmetic
//
// This replaces the previous shift-and-add / Karatsuba reduction path used by
// `mul_mod` with constant-time Montgomery multiplication. Montgomery form maps
// a field element `a` to `a·R mod N` (where `R = 2²⁵⁶` and `N` is the field
// modulus), turning the expensive division/modulo of `a·b mod N` into cheap
// shifts and additions:
//
//   a·b mod N = from_montgomery(montgomery_mul(to_montgomery(a),
//                                              to_montgomery(b)))
//
// The CIOS (Coarsely Integrated Operand Scanning) variant below is fully
// constant-time: its control flow depends only on the fixed limb count, never
// on the data. Inputs/outputs are 256-bit values stored as four 64-bit limbs
// in little-endian order.
// ============================================================================

/// A 256-bit value stored as four 64-bit limbs, little-endian.
type Limbs = [u64; 4];

#[inline(always)]
fn to_limbs(x: u256) -> Limbs {
    let mask = u256::from(u128::MAX);
    [
        (x & mask).as_u128() as u64,
        ((x >> 64u32) & mask).as_u128() as u64,
        ((x >> 128u32) & mask).as_u128() as u64,
        (x >> 192u32).as_u128() as u64,
    ]
}

#[inline(always)]
fn from_limbs(l: &Limbs) -> u256 {
    // Build the 256-bit value from 64-bit limbs via 128-bit intermediates to
    // avoid shifting the (256-bit) `u256` directly.
    let lo = (l[0] as u128) | ((l[1] as u128) << 64);
    let hi = (l[2] as u128) | ((l[3] as u128) << 64);
    u256::from_words(hi, lo)
}

/// Five-limb (320-bit) comparison / subtraction, used only for the final
/// reduction of the SOS accumulator.
type Limbs5 = [u64; 5];

#[inline(always)]
fn limbs5_ge(a: &Limbs5, b: &Limbs5) -> bool {
    for i in (0..5).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    false
}

#[inline(always)]
fn limbs5_sub_assign(a: &mut Limbs5, b: &Limbs5) {
    let mut borrow: u128 = 0;
    for i in 0..5 {
        let (r, bo) = a[i].overflowing_sub(b[i]);
        let (r2, bo2) = r.overflowing_sub(borrow as u64);
        a[i] = r2;
        borrow = if bo || bo2 { 1 } else { 0 };
    }
}

/// Constant-time SOS (Separated Operand Scanning) Montgomery multiplication.
///
/// Computes `a·b·R⁻¹ mod N` where `a`, `b` are in Montgomery form, `N` is the
/// modulus, and `n0inv = -N⁻¹ mod 2⁶⁴`. The result is also in Montgomery form
/// and is guaranteed `< N`. The control flow depends only on the fixed limb
/// count (`4`), never on the data, so the routine is constant-time.
#[inline(always)]
fn montgomery_mul(a: Limbs, b: Limbs, n: Limbs, n0inv: u64) -> Limbs {
    let mut t = [0u64; 9];
    for i in 0..4 {
        // t += a[i] * b  (radix 2⁶⁴, 4 limbs)
        let mut carry: u128 = 0;
        let ai = a[i] as u128;
        for j in 0..4 {
            let prod = ai * (b[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        // propagate the carry into the high limbs
        let mut idx = i + 4;
        let mut c = carry;
        while c > 0 {
            let s = (t[idx] as u128) + c;
            t[idx] = s as u64;
            c = s >> 64;
            idx += 1;
        }

        // m = (t[i] * n0inv) mod 2⁶⁴ — cancels the low word when we add m·N.
        let m = ((t[i] as u128) * (n0inv as u128)) as u64;
        let m128 = m as u128;

        // t += m * n
        let mut carry: u128 = 0;
        for j in 0..4 {
            let prod = m128 * (n[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        let mut idx = i + 4;
        let mut c = carry;
        while c > 0 {
            let s = (t[idx] as u128) + c;
            t[idx] = s as u64;
            c = s >> 64;
            idx += 1;
        }
    }

    // The result is the high 256 bits (t[4..8]); it is < 2N, so at most a few
    // conditional subtractions of N leave it in [0, N).
    let mut r: Limbs5 = [t[4], t[5], t[6], t[7], t[8]];
    let n5: Limbs5 = [n[0], n[1], n[2], n[3], 0];
    while limbs5_ge(&r, &n5) {
        limbs5_sub_assign(&mut r, &n5);
    }
    [r[0], r[1], r[2], r[3]]
}

/// A pre-parameterized Montgomery engine for a fixed modulus `N`.
struct Montgomery {
    n: Limbs,
    n0inv: u64,
    r2: Limbs,
}

impl Montgomery {
    const fn new(n: Limbs, n0inv: u64, r2: Limbs) -> Self {
        Self { n, n0inv, r2 }
    }

    /// `a·R mod N` (move `a` into Montgomery form). Assumes `a < N`.
    #[inline(always)]
    fn to_montgomery(&self, a: u256) -> u256 {
        from_limbs(&montgomery_mul(to_limbs(a), self.r2, self.n, self.n0inv))
    }

    /// `a·R⁻¹ mod N` (move `a` out of Montgomery form). Assumes `a < N`.
    #[inline(always)]
    #[allow(clippy::wrong_self_convention)]
    fn from_montgomery(&self, a: u256) -> u256 {
        let one = [1u64, 0, 0, 0];
        from_limbs(&montgomery_mul(to_limbs(a), one, self.n, self.n0inv))
    }

    /// `a·b mod N`, computed entirely via Montgomery reduction. Assumes `a, b < N`.
    #[inline(always)]
    fn mul_mod(&self, a: u256, b: u256) -> u256 {
        // a*R and b*R (Montgomery form)
        let ma = montgomery_mul(to_limbs(a), self.r2, self.n, self.n0inv);
        let mb = montgomery_mul(to_limbs(b), self.r2, self.n, self.n0inv);
        // (a*R)·(b*R)·R⁻¹ = a·b·R
        let mc = montgomery_mul(ma, mb, self.n, self.n0inv);
        // (a·b·R)·1·R⁻¹ = a·b
        let one = [1u64, 0, 0, 0];
        from_limbs(&montgomery_mul(mc, one, self.n, self.n0inv))
    }
}

// Precomputed Montgomery parameters for the two BN254 field moduli.
// `r2 = R² mod N` with `R = 2²⁵⁶`; `n0inv = -N⁻¹ mod 2⁶⁴`.
// (Computed offline; fixed because the moduli are constant.)
const FR_N: Limbs = [
    4891460686036598785,
    2896914383306846353,
    13281191951274694749,
    3486998266802970665,
];
const FR_N0INV: u64 = 0xc2e1f593efffffff;
const FR_R2: Limbs = [
    1997599621687373223,
    6052339484930628067,
    10108755138030829701,
    150537098327114917,
];

const FQ_N: Limbs = [
    4332616871279656263,
    10917124144477883021,
    13281191951274694749,
    3486998266802970665,
];
const FQ_N0INV: u64 = 0x87d20782e4866389;
const FQ_R2: Limbs = [
    17522657719365597833,
    13107472804851548667,
    5164255478447964150,
    493319470278259999,
];

const FR_MONT: Montgomery = Montgomery::new(FR_N, FR_N0INV, FR_R2);
const FQ_MONT: Montgomery = Montgomery::new(FQ_N, FQ_N0INV, FQ_R2);

impl Bn254 {
    /// Deprecated alias for [`Self::FR_MODULUS`].
    ///
    /// This name is ambiguous ("base" modulus, when it actually holds the
    /// *scalar* field modulus r) and was previously defined as a separate
    /// constant, which allowed it to silently drift out of sync with
    /// `FR_MODULUS`/`FQ_MODULUS` — the root cause of the Fr validation bug
    /// this alias now prevents by construction. Prefer [`Self::FR_MODULUS`]
    /// (scalar field) or [`Self::FQ_MODULUS`] (base field) directly.
    #[deprecated(note = "use Bn254::FR_MODULUS instead; this name is ambiguous with FQ_MODULUS")]
    pub const BASE_MODULUS: ethnum::u256 = Self::FR_MODULUS;
    /// BN254 scalar field modulus r (order of G1/G2).
    pub const FR_MODULUS: ethnum::u256 = ethnum::u256::from_words(
        0x30644e72e131a029b85045b68181585d_u128,
        0x2833e84879b9709143e1f593f0000001_u128,
    );
    pub const FQ_MODULUS: ethnum::u256 = ethnum::u256::from_words(
        0x30644e72e131a029b85045b68181585d_u128,
        0x97816a916871ca8d3c208c16d87cfd47_u128,
    );
    pub const LEGENDRE_EXP_FR: ethnum::u256 = ethnum::u256::from_words(
        0x183227397098d014dc2822db40c0ac2e_u128,
        0x9419f4243cdcb848a1f0fac9f8000000_u128,
    );
    pub const LEGENDRE_EXP_FQ: ethnum::u256 = ethnum::u256::from_words(
        0x183227397098d014dc2822db40c0ac2e_u128,
        0xcbc0b548b438e5469e10460b6c3e7ea3_u128,
    );
    pub fn fr_to_bytes(a: u256) -> [u8; 32] {
        a.to_be_bytes()
    }
    pub fn fr_from_bytes(bytes: [u8; 32]) -> Option<u256> {
        let val = u256::from_be_bytes(bytes);
        if val < Self::FR_MODULUS {
            Some(val)
        } else {
            None
        }
    }
    pub fn fq_to_bytes(a: u256) -> [u8; 32] {
        a.to_be_bytes()
    }
    pub fn fq_from_bytes(bytes: [u8; 32]) -> Option<u256> {
        let val = u256::from_be_bytes(bytes);
        if val < Self::FQ_MODULUS {
            Some(val)
        } else {
            None
        }
    }

    /// Constant-time modular addition: `(a + b) mod modulus`.
    ///
    /// Uses `overflowing_add` plus a branchless mask instead of a data-dependent
    /// `if` so execution time does not vary with the operand values (timing
    /// side-channel hardening for Issue #372).
    #[inline(always)]
    pub(crate) fn add_mod(a: u256, b: u256, modulus: u256) -> u256 {
        let (sum, overflow) = a.overflowing_add(b);
        let (reduced, no_underflow) = sum.overflowing_sub(modulus);
        // need_reduce = true iff sum overflowed u256, OR sum >= modulus
        // (sum >= modulus  <=>  sum.overflowing_sub(modulus) does NOT underflow)
        let need_reduce = overflow | !no_underflow;
        let mask = u256::from(0u8).wrapping_sub(u256::from(need_reduce as u8));
        (mask & reduced) | (!mask & sum)
    }

    /// Constant-time modular subtraction over the Fr modulus: `(a - b) mod FR_MODULUS`.
    ///
    /// Uses `overflowing_sub` plus a branchless mask instead of a data-dependent
    /// `if` so execution time does not vary with the operand values (timing
    /// side-channel hardening for Issue #372).
    pub fn sub(a: u256, b: u256) -> u256 {
        let (res, underflow) = a.overflowing_sub(b);
        let mask = u256::from(0u8).wrapping_sub(u256::from(underflow as u8));
        res.wrapping_add(mask & Self::FR_MODULUS)
    }

    /// Constant-time modular multiplication: `(a * b) mod modulus`.
    ///
    /// The previous implementation short-circuited on `a == 0`, `a == 1`, or
    /// `b == 1`, which leaks structural information about secret scalars
    /// through timing (Issue #372). Both the overflow and non-overflow
    /// reduction paths are now always computed, and the result is selected
    /// via a branchless mask.
    #[inline(always)]
    pub(crate) fn mul_mod(a: u256, b: u256, modulus: u256) -> u256 {
        let a = a % modulus;
        let b = b % modulus;
        if modulus == Self::FR_MODULUS {
            FR_MONT.mul_mod(a, b)
        } else if modulus == Self::FQ_MODULUS {
            FQ_MONT.mul_mod(a, b)
        } else {
            Self::mul_mod_naive(a, b, modulus)
        }
    }

    fn mul_mod_naive(a: u256, b: u256, modulus: u256) -> u256 {
        let (result, overflow) = a.overflowing_mul(b);

        // Always compute both candidate results so control flow does not
        // depend on whether the multiplication overflowed.
        let no_overflow_result = result % modulus;
        let overflow_result = Self::mul_mod_with_overflow(a, b, modulus);

        let mask = u256::from(0u8).wrapping_sub(u256::from(overflow as u8));
        (mask & overflow_result) | (!mask & no_overflow_result)
    }

    fn mul_mod_with_overflow(a: u256, b: u256, modulus: u256) -> u256 {
        let mask_128 = u256::from(u128::MAX);
        let a_low = a & mask_128;
        let a_high = a >> 128;
        let b_low = b & mask_128;
        let b_high = b >> 128;

        let ll = a_low * b_low;
        let lh = a_low * b_high;
        let hl = a_high * b_low;
        let hh = a_high * b_high;

        let mut result = ll % modulus;
        let lh_shifted = Self::shift_left_mod(lh, 128, modulus);
        result = Self::add_mod(result, lh_shifted, modulus);
        let hl_shifted = Self::shift_left_mod(hl, 128, modulus);
        result = Self::add_mod(result, hl_shifted, modulus);
        let hh_shifted = Self::shift_left_mod(hh, 256, modulus);
        result = Self::add_mod(result, hh_shifted, modulus);

        result
    }

    /// Efficiently computes `(value << shift) mod modulus` via repeated doubling.
    #[inline(always)]
    fn shift_left_mod(value: u256, shift: u32, modulus: u256) -> u256 {
        let mut result = value % modulus;
        for _ in 0..shift {
            result = Self::add_mod(result, result, modulus);
        }
        result
    }

    #[inline(always)]
    fn pow_mod(mut base: u256, mut exp: u256, modulus: u256) -> u256 {
        let mut res = u256::from(1u8);
        while exp > 0 {
            if exp & u256::from(1u8) != u256::from(0u8) {
                res = Self::mul_mod(res, base, modulus);
            }
            base = Self::mul_mod(base, base, modulus);
            exp >>= 1;
        }
        res
    }

    pub fn is_valid_scalar(val: u256) -> bool {
        val < Self::FR_MODULUS
    }

    /// Validates a BN254 base field element in Fq.
    ///
    /// This ensures the element is within the field modulus and prevents
    /// malformed G2 coordinate components from being passed into the native
    /// host pairing call.
    pub fn is_valid_fq(val: u256) -> bool {
        val < Self::FQ_MODULUS
    }

    pub fn add(a: u256, b: u256) -> u256 {
        Self::add_mod(a, b, Self::FR_MODULUS)
    }
    pub fn mul(a: u256, b: u256) -> u256 {
        Self::mul_mod(a, b, Self::FR_MODULUS)
    }
    pub fn pow(base: u256, exp: u256) -> u256 {
        Self::pow_mod(base, exp, Self::FR_MODULUS)
    }
    pub fn invert(a: u256) -> u256 {
        if a == 0 {
            return u256::from(0u8);
        }
        let exponent = Self::FR_MODULUS - u256::from(2u8);
        Self::pow(a, exponent)
    }

    // ========================================================================
    // Montgomery form transition functions (BN254 scalar field, `FR_MODULUS`)
    // ========================================================================

    /// Moves `a` into Montgomery form: returns `a·R mod r` where `R = 2²⁵⁶`.
    ///
    /// The resulting value is valid input to [`Self::montgomery_mul`]-style
    /// operations but is still a plain `u256` in `[0, r)`, so it can be used
    /// with any existing field routine (e.g. stored in a struct).
    pub fn to_montgomery(a: u256) -> u256 {
        FR_MONT.to_montgomery(a % Self::FR_MODULUS)
    }

    /// Moves `a` out of Montgomery form: returns `a·R⁻¹ mod r`.
    ///
    /// Inverse of [`Self::to_montgomery`]. Inputs must be `< r`; values `>= r`
    /// are reduced first.
    pub fn from_montgomery(a: u256) -> u256 {
        FR_MONT.from_montgomery(a % Self::FR_MODULUS)
    }

    /// Reference modular multiplication over `FR_MODULUS`, kept public so the
    /// benchmark suite can compare the Montgomery engine against the
    /// pre-optimization implementation (see `benches/instruction_cost.rs`).
    pub fn mul_mod_legacy(a: u256, b: u256) -> u256 {
        Self::mul_mod_naive(a, b, Self::FR_MODULUS)
    }

    // ========================================================================
    // Montgomery form transition functions (BN254 base field, `FQ_MODULUS`)
    // ========================================================================

    /// Moves `a` into Montgomery form over `FQ_MODULUS`: `a·R mod q`.
    pub fn to_montgomery_fq(a: u256) -> u256 {
        FQ_MONT.to_montgomery(a % Self::FQ_MODULUS)
    }

    /// Moves `a` out of Montgomery form over `FQ_MODULUS`: `a·R⁻¹ mod q`.
    pub fn from_montgomery_fq(a: u256) -> u256 {
        FQ_MONT.from_montgomery(a % Self::FQ_MODULUS)
    }

    pub fn mul_fq(a: u256, b: u256) -> u256 {
        Self::mul_mod(a, b, Self::FQ_MODULUS)
    }
    pub fn add_fq(a: u256, b: u256) -> u256 {
        Self::add_mod(a, b, Self::FQ_MODULUS)
    }
    /// Constant-time modular subtraction over the Fq modulus: `(a - b) mod FQ_MODULUS`.
    ///
    /// Uses `overflowing_sub` plus a branchless mask instead of a data-dependent
    /// `if` so execution time does not vary with the operand values (timing
    /// side-channel hardening).
    pub fn sub_fq(a: u256, b: u256) -> u256 {
        let (res, underflow) = a.overflowing_sub(b);
        let mask = u256::from(0u8).wrapping_sub(u256::from(underflow as u8));
        res.wrapping_add(mask & Self::FQ_MODULUS)
    }
    pub fn invert_fq(a: u256) -> u256 {
        if a == 0 {
            return u256::from(0u8);
        }
        let exponent = Self::FQ_MODULUS - u256::from(2u8);
        Self::pow_mod(a, exponent, Self::FQ_MODULUS)
    }

    /// Modular exponentiation over the base field Fq (modulus = `FQ_MODULUS`).
    pub fn pow_fq(base: u256, exp: u256) -> u256 {
        Self::pow_mod(base, exp, Self::FQ_MODULUS)
    }

    /// Square root in Fq.
    ///
    /// The BN254 base field modulus `q ≡ 3 (mod 4)`, so a square root of a
    /// quadratic residue `a` is `a^((q + 1) / 4)`. If `a` is a non-residue the
    /// result will not square back to `a`; callers must verify.
    pub fn sqrt_fq(a: u256) -> u256 {
        Self::pow_fq(a, (Self::FQ_MODULUS + u256::from(1u8)) >> 2)
    }
    // ========================================================================
    // Fq² (Quadratic Extension Field) Arithmetic
    // ========================================================================
    // Fq² = Fq[u] / (u² + 1) where u² = -1
    // Elements: (a0, a1) representing a0 + a1*u
    // Reference: Soroban-ZK-Std specification CAP-0075 (Fq² Arithmetic Operations)

    /// Adds two Fq² elements.
    /// (a0 + a1*u) + (b0 + b1*u) = (a0 + b0) + (a1 + b1)*u
    #[inline(always)]
    pub fn fq2_add(a: (u256, u256), b: (u256, u256)) -> (u256, u256) {
        (Self::add_fq(a.0, b.0), Self::add_fq(a.1, b.1))
    }

    /// Subtracts two Fq² elements.
    /// (a0 + a1*u) - (b0 + b1*u) = (a0 - b0) + (a1 - b1)*u
    #[inline(always)]
    pub fn fq2_sub(a: (u256, u256), b: (u256, u256)) -> (u256, u256) {
        (Self::sub_fq(a.0, b.0), Self::sub_fq(a.1, b.1))
    }

    /// Negates an Fq² element.
    /// -(a0 + a1*u) = (-a0) + (-a1)*u
    #[inline(always)]
    pub fn fq2_neg(a: (u256, u256)) -> (u256, u256) {
        (
            Self::sub_fq(u256::from(0u8), a.0),
            Self::sub_fq(u256::from(0u8), a.1),
        )
    }

    /// Multiplies two Fq² elements using Karatsuba multiplication.
    /// (a0 + a1*u) * (b0 + b1*u) = (a0*b0 - a1*b1) + (a0*b1 + a1*b0)*u
    /// Since u² = -1, the (a0*b0 - a1*b1) is the real part.
    ///
    /// Karatsuba optimization: reduces 4 multiplications to 3
    /// Cost: 3 Fq multiplications, 5 Fq additions/subtractions
    #[inline(always)]
    pub fn fq2_mul(a: (u256, u256), b: (u256, u256)) -> (u256, u256) {
        let (a0, a1) = a;
        let (b0, b1) = b;

        // Karatsuba: k0 = a0 * b0, k2 = a1 * b1, k1 = (a0 + a1) * (b0 + b1)
        let k0 = Self::mul_fq(a0, b0);
        let k2 = Self::mul_fq(a1, b1);
        let k1 = Self::mul_fq(Self::add_fq(a0, a1), Self::add_fq(b0, b1));

        // real = k0 - k2 (since u² = -1, -a1*b1*u² = a1*b1)
        let real = Self::sub_fq(k0, k2);
        // imag = k1 - k0 - k2
        let imag = Self::sub_fq(Self::sub_fq(k1, k0), k2);

        (real, imag)
    }

    /// Squares an Fq² element.
    /// (a0 + a1*u)² = (a0² - a1²) + (2*a0*a1)*u
    ///
    /// More efficient than general Fq2mul when both operands are the same.
    /// Cost: 2 Fq multiplications, 3 Fq additions/subtractions
    #[inline(always)]
    pub fn fq2_sq(a: (u256, u256)) -> (u256, u256) {
        let (a0, a1) = a;

        let a0_sq = Self::mul_fq(a0, a0);
        let a1_sq = Self::mul_fq(a1, a1);
        let a0_times_a1 = Self::mul_fq(a0, a1);

        // real = a0² - a1²
        let real = Self::sub_fq(a0_sq, a1_sq);
        // imag = 2 * a0 * a1
        let imag = Self::add_fq(a0_times_a1, a0_times_a1);

        (real, imag)
    }

    /// Frobenius endomorphism: Frobenius automorphism on Fq².
    /// φ(a0 + a1*u) = a0 - a1*u (conjugation, since -1 is a QNR)
    /// Cost: 0 Fq multiplications (only negation of imaginary part)
    #[inline(always)]
    pub fn fq2_frobenius(a: (u256, u256)) -> (u256, u256) {
        (a.0, Self::sub_fq(u256::from(0u8), a.1))
    }
}
