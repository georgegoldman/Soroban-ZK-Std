//! Boolean gadgets over the BN254 scalar field Fr.
//! All arithmetic is modular: no raw u256 subtraction, no panics.

use ethnum::U256;

// ADAPT: change this path to where ZkError really lives (from the grep above)
use crate::ZkError;

/// BN254 scalar field modulus r.
pub const FR_MODULUS: U256 = U256::from_words(
    0x30644e72e131a029b85045b68181585d,
    0x2833e84879b9709143e1f593f0000001,
);

// ADAPT: change InvalidInput to a real variant of your ZkError
const ERR: ZkError = ZkError::InvalidInput;

#[inline]
fn fr_add(a: U256, b: U256) -> U256 {
    // a, b < r < 2^254, so a + b cannot overflow u256
    let s = a + b;
    if s >= FR_MODULUS {
        s - FR_MODULUS
    } else {
        s
    }
}

#[inline]
fn fr_sub(a: U256, b: U256) -> U256 {
    // a, b < r. Add r first so the subtraction can never underflow.
    if a >= b {
        a - b
    } else {
        (a + FR_MODULUS) - b
    }
}

fn fr_mul(a: U256, b: U256) -> U256 {
    // double-and-add, built only from fr_add
    let mut acc = U256::ZERO;
    let mut base = a;
    let mut k = b;
    while k != U256::ZERO {
        if (k & U256::ONE) == U256::ONE {
            acc = fr_add(acc, base);
        }
        base = fr_add(base, base);
        k = k >> 1;
    }
    acc
}

#[inline]
fn check_canonical(x: U256) -> Result<(), ZkError> {
    if x >= FR_MODULUS {
        Err(ERR)
    } else {
        Ok(())
    }
}

#[inline]
fn check_bit(x: U256) -> Result<(), ZkError> {
    if x != U256::ZERO && x != U256::ONE {
        Err(ERR)
    } else {
        Ok(())
    }
}

/// not(a) = 1 - a
pub fn not(a: U256) -> Result<U256, ZkError> {
    check_canonical(a)?;
    check_bit(a)?;
    Ok(fr_sub(U256::ONE, a))
}

/// and(a, b) = a * b
pub fn and(a: U256, b: U256) -> Result<U256, ZkError> {
    check_canonical(a)?;
    check_canonical(b)?;
    check_bit(a)?;
    check_bit(b)?;
    Ok(fr_mul(a, b))
}

/// or(a, b) = a + b - a*b
pub fn or(a: U256, b: U256) -> Result<U256, ZkError> {
    check_canonical(a)?;
    check_canonical(b)?;
    check_bit(a)?;
    check_bit(b)?;
    Ok(fr_sub(fr_add(a, b), fr_mul(a, b)))
}

/// xor(a, b) = a + b - 2*a*b
pub fn xor(a: U256, b: U256) -> Result<U256, ZkError> {
    check_canonical(a)?;
    check_canonical(b)?;
    check_bit(a)?;
    check_bit(b)?;
    let ab = fr_mul(a, b);
    Ok(fr_sub(fr_add(a, b), fr_add(ab, ab)))
}

/// nand(a, b) = 1 - a*b
pub fn nand(a: U256, b: U256) -> Result<U256, ZkError> {
    check_canonical(a)?;
    check_canonical(b)?;
    check_bit(a)?;
    check_bit(b)?;
    Ok(fr_sub(U256::ONE, fr_mul(a, b)))
}

/// mux(s, a, b) = a + s * (b - a)  (mod r)
/// s must be 0 or 1; a, b must be < FR_MODULUS.
/// Never underflows, even when b < a.
pub fn mux(s: U256, a: U256, b: U256) -> Result<U256, ZkError> {
    check_bit(s)?;
    check_canonical(a)?;
    check_canonical(b)?;
    let diff = fr_sub(b, a);
    let prod = fr_mul(s, diff);
    Ok(fr_add(a, prod))
}

#[cfg(test)]
mod test {
    use super::*;

    fn u(n: u128) -> U256 {
        U256::new(n)
    }
    fn max() -> U256 {
        FR_MODULUS - U256::ONE
    }

    #[test]
    fn mux_b_less_than_a() {
        assert_eq!(mux(u(0), u(100), u(5)), Ok(u(100)));
        assert_eq!(mux(u(1), u(100), u(5)), Ok(u(5)));
    }

    #[test]
    fn mux_max_a_zero_b() {
        assert_eq!(mux(u(0), max(), u(0)), Ok(max()));
        assert_eq!(mux(u(1), max(), u(0)), Ok(u(0)));
    }

    #[test]
    fn mux_a_less_than_b_and_equal() {
        assert_eq!(mux(u(0), u(5), u(100)), Ok(u(5)));
        assert_eq!(mux(u(1), u(5), u(100)), Ok(u(100)));
        assert_eq!(mux(u(1), u(7), u(7)), Ok(u(7)));
    }

    #[test]
    fn mux_rejects_non_binary_selector() {
        assert!(mux(u(2), u(1), u(2)).is_err());
        assert!(mux(FR_MODULUS, u(1), u(2)).is_err());
    }

    #[test]
    fn mux_rejects_non_canonical_inputs() {
        assert!(mux(u(0), FR_MODULUS, u(1)).is_err());
        assert!(mux(u(1), u(1), FR_MODULUS).is_err());
    }

    #[test]
    fn mux_property_selects_correct_branch() {
        let vals = [u(0), u(1), u(5), u(100), max() - U256::ONE, max()];
        for &a in vals.iter() {
            for &b in vals.iter() {
                assert_eq!(mux(u(0), a, b), Ok(a));
                assert_eq!(mux(u(1), a, b), Ok(b));
            }
        }
    }

    #[test]
    fn not_works_and_rejects() {
        assert_eq!(not(u(0)), Ok(u(1)));
        assert_eq!(not(u(1)), Ok(u(0)));
        assert!(not(u(2)).is_err());
    }

    #[test]
    fn truth_tables() {
        for a in 0u128..=1 {
            for b in 0u128..=1 {
                assert_eq!(and(u(a), u(b)), Ok(u(a & b)));
                assert_eq!(or(u(a), u(b)), Ok(u(a | b)));
                assert_eq!(xor(u(a), u(b)), Ok(u(a ^ b)));
                assert_eq!(nand(u(a), u(b)), Ok(u(1 - (a & b))));
            }
        }
        assert!(and(u(2), u(1)).is_err());
        assert!(or(u(1), u(2)).is_err());
        assert!(xor(u(3), u(1)).is_err());
        assert!(nand(u(1), u(9)).is_err());
    }
}