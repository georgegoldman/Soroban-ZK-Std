//! Offline BN254 checks used by every command.
//!
//! Field elements are kept as 32-byte big-endian arrays (the encoding used by
//! `soroban_zk_std` and EIP-196/197). Validation goes through arkworks:
//! canonical (`< p` / `< r`), on-curve, and G2 prime-order subgroup checks.

use ark_bn254::{Fq, Fq2, Fr, G1Affine as ArkG1, G2Affine as ArkG2};
use ark_ff::{BigInt, PrimeField};
use serde_json::Value;

/// BN254 base-field modulus `p`, big-endian hex.
pub const P_HEX: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
/// BN254 scalar-field modulus `r`, big-endian hex.
pub const R_HEX: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

/// An affine G1 point (`x`, `y` big-endian), already validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G1 {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

/// An affine G2 point, already validated. Coordinates are `(c0, c1)` =
/// (real, imaginary), the `soroban_zk_std::G2Affine` tuple order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G2 {
    pub x: ([u8; 32], [u8; 32]),
    pub y: ([u8; 32], [u8; 32]),
}

impl G1 {
    /// `x || y`, 64 bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.x);
        out[32..].copy_from_slice(&self.y);
        out
    }
}

impl G2 {
    /// EIP-197 wire order `x.c1 || x.c0 || y.c1 || y.c0`, 128 bytes. This is
    /// the layout `Groth16Proof::from_bytes` reads.
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[..32].copy_from_slice(&self.x.1);
        out[32..64].copy_from_slice(&self.x.0);
        out[64..96].copy_from_slice(&self.y.1);
        out[96..].copy_from_slice(&self.y.0);
        out
    }
}

/// Parses a non-negative integer from a JSON value: a decimal string (the
/// SnarkJS / gnark default), a `0x` hex string, or a JSON integer.
pub fn parse_uint(v: &Value, what: &str) -> Result<[u8; 32], String> {
    match v {
        Value::String(s) => parse_uint_str(s.trim())
            .ok_or_else(|| format!("{what}: `{s}` is not a valid 256-bit unsigned integer")),
        Value::Number(n) => n.as_u64().map(u64_to_be).ok_or_else(|| {
            format!("{what}: `{n}` is not a non-negative integer (use a decimal string)")
        }),
        other => Err(format!(
            "{what}: expected an integer string, found {}",
            kind(other)
        )),
    }
}

fn u64_to_be(n: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&n.to_be_bytes());
    out
}

/// Parses a decimal or `0x`-prefixed hex string into 32 big-endian bytes.
/// Returns `None` on an empty string, a bad digit, or a value `>= 2^256`.
pub fn parse_uint_str(s: &str) -> Option<[u8; 32]> {
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => (h, 16u32),
        None => (s, 10u32),
    };
    if digits.is_empty() {
        return None;
    }
    let mut out = [0u8; 32];
    for ch in digits.chars() {
        let d = ch.to_digit(radix)?;
        // out = out * radix + d
        let mut carry = d;
        for byte in out.iter_mut().rev() {
            let v = u32::from(*byte) * radix + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(out)
}

/// Decodes a hex string (optional `0x`, surrounding whitespace ignored).
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Lower-case hex encoding without a prefix.
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0xf) as usize] as char);
    }
    s
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

fn to_bigint(be: &[u8; 32]) -> BigInt<4> {
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let start = 32 - 8 * (i + 1);
        let mut w = [0u8; 8];
        w.copy_from_slice(&be[start..start + 8]);
        *limb = u64::from_be_bytes(w);
    }
    BigInt::new(limbs)
}

/// A canonical base-field element (`< p`).
pub fn fq(be: &[u8; 32], what: &str) -> Result<Fq, String> {
    Fq::from_bigint(to_bigint(be))
        .ok_or_else(|| format!("{what}: not a canonical BN254 base-field element (must be < p)"))
}

/// A canonical scalar (`< r`).
pub fn check_scalar(be: &[u8; 32], what: &str) -> Result<(), String> {
    Fr::from_bigint(to_bigint(be))
        .map(|_| ())
        .ok_or_else(|| format!("{what}: scalar is not < r (BN254 scalar-field modulus 0x{R_HEX})"))
}

/// Validates an affine G1 point: canonical coordinates, not the identity, on
/// `y^2 = x^3 + 3`. G1 has cofactor 1, so on-curve implies in-subgroup.
pub fn g1(x: [u8; 32], y: [u8; 32], what: &str) -> Result<G1, String> {
    let fx = fq(&x, &format!("{what}.x"))?;
    let fy = fq(&y, &format!("{what}.y"))?;
    if x == [0u8; 32] && y == [0u8; 32] {
        return Err(format!("{what}: point at infinity is not allowed here"));
    }
    if !ArkG1::new_unchecked(fx, fy).is_on_curve() {
        return Err(format!(
            "{what}: not on the BN254 G1 curve (y^2 != x^3 + 3)"
        ));
    }
    Ok(G1 { x, y })
}

/// Validates an affine G2 point given as `(c0, c1)` pairs: canonical
/// coordinates, on the twist curve, and in the prime-order subgroup.
pub fn g2(x: ([u8; 32], [u8; 32]), y: ([u8; 32], [u8; 32]), what: &str) -> Result<G2, String> {
    let fx = Fq2::new(
        fq(&x.0, &format!("{what}.x.c0"))?,
        fq(&x.1, &format!("{what}.x.c1"))?,
    );
    let fy = Fq2::new(
        fq(&y.0, &format!("{what}.y.c0"))?,
        fq(&y.1, &format!("{what}.y.c1"))?,
    );
    if [x.0, x.1, y.0, y.1].iter().all(|c| *c == [0u8; 32]) {
        return Err(format!("{what}: point at infinity is not allowed here"));
    }
    let p = ArkG2::new_unchecked(fx, fy);
    if !p.is_on_curve() {
        let swapped = ArkG2::new_unchecked(Fq2::new(fx.c1, fx.c0), Fq2::new(fy.c1, fy.c0));
        let hint = if swapped.is_on_curve() {
            " (its c0/c1 look swapped: expected [c0, c1] = [real, imaginary], \
             not the EIP-197 / Solidity calldata order [c1, c0])"
        } else {
            ""
        };
        return Err(format!("{what}: not on the BN254 G2 curve{hint}"));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!(
            "{what}: on the curve but not in the G2 prime-order subgroup"
        ));
    }
    Ok(G2 { x, y })
}

/// Decodes and validates a G1 point from 64 big-endian bytes (`x || y`).
pub fn g1_from_bytes(b: &[u8], what: &str) -> Result<G1, String> {
    let (x, y) = (word(b, 0), word(b, 1));
    g1(x, y, what)
}

/// Decodes and validates a G2 point from 128 EIP-197 bytes
/// (`x.c1 || x.c0 || y.c1 || y.c0`).
pub fn g2_from_bytes(b: &[u8], what: &str) -> Result<G2, String> {
    g2((word(b, 1), word(b, 0)), (word(b, 3), word(b, 2)), what)
}

fn word(b: &[u8], i: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[32 * i..32 * (i + 1)]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_decimal_and_hex() {
        let d = parse_uint_str("10000000").unwrap_or([0xff; 32]);
        let h = parse_uint_str("0x989680").unwrap_or([0xff; 32]);
        assert_eq!(d, h);
        assert_eq!(d[29..], [0x98, 0x96, 0x80]);
        assert!(parse_uint_str("").is_none());
        assert!(parse_uint_str("12a").is_none());
        assert!(parse_uint_str("-1").is_none());
        // 2^256 overflows.
        let two_256 =
            "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert!(parse_uint_str(two_256).is_none());
    }

    #[test]
    fn parse_uint_and_str_accept_decimal_hex_and_zero() {
        use serde_json::json;

        for zero in ["0", "0000", "0x0", "0X0", "0x0000"] {
            assert_eq!(parse_uint_str(zero), Some([0u8; 32]), "str zero: {zero}");
            assert_eq!(
                parse_uint(&json!(zero), "z"),
                Ok([0u8; 32]),
                "json zero: {zero}"
            );
        }
        assert_eq!(parse_uint(&json!(0), "z"), Ok([0u8; 32]));

        // Decimal, lowercase/uppercase 0x prefix, mixed hex case, leading zeros.
        let expected_10m = u64_to_be(10_000_000);
        for repr in [
            "10000000",
            "0010000000",
            "0x989680",
            "0X989680",
            "0x00989680",
        ] {
            assert_eq!(parse_uint_str(repr), Some(expected_10m), "str 10m: {repr}");
            assert_eq!(
                parse_uint(&json!(repr), "v"),
                Ok(expected_10m),
                "json 10m: {repr}"
            );
        }
        assert_eq!(parse_uint(&json!(10_000_000u64), "v"), Ok(expected_10m));

        let mixed_hex = parse_uint_str("0xAbCdEf");
        assert_eq!(mixed_hex, parse_uint_str("11259375"));
        assert_eq!(mixed_hex, Some(u64_to_be(0xab_cdef)));
        assert_eq!(
            parse_uint(&json!("0xAbCdEf"), "v"),
            Ok(u64_to_be(0xab_cdef))
        );

        // u64::MAX as JSON number and strings.
        let u64_max_be = u64_to_be(u64::MAX);
        assert_eq!(parse_uint(&json!(u64::MAX), "v"), Ok(u64_max_be));
        assert_eq!(parse_uint_str("18446744073709551615"), Some(u64_max_be));
        assert_eq!(parse_uint_str("0xffffffffffffffff"), Some(u64_max_be));

        // 256-bit multi-limb decimal/hex equivalence (BN254 base-field modulus p).
        let p_dec = "21888242871839275222246405745257275088696311157297823662689037894645226208583";
        let p_hex = format!("0x{P_HEX}");
        let p_from_dec = parse_uint_str(p_dec);
        let p_from_hex = parse_uint_str(&p_hex);
        assert!(p_from_dec.is_some());
        assert_eq!(p_from_dec, p_from_hex);
        assert_eq!(parse_uint(&json!(p_dec), "p").ok(), p_from_dec);
        assert_eq!(parse_uint(&json!(p_hex), "p").ok(), p_from_hex);

        // 2^256 - 1 (largest valid 256-bit unsigned integer).
        let u256_max_dec =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let u256_max_hex = "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let u256_max_upper = "0XFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        for max_s in [u256_max_dec, u256_max_hex, u256_max_upper] {
            assert_eq!(parse_uint_str(max_s), Some([0xff; 32]), "max str: {max_s}");
            assert_eq!(
                parse_uint(&json!(max_s), "max"),
                Ok([0xff; 32]),
                "max json: {max_s}"
            );
        }
    }

    #[test]
    fn parse_uint_and_str_reject_overflow_at_and_above_2_pow_256() {
        use serde_json::json;

        let overflow_cases = [
            // Exact 2^256 in decimal and hex.
            "115792089237316195423570985008687907853269984665640564039457584007913129639936",
            "0x10000000000000000000000000000000000000000000000000000000000000000",
            "0X10000000000000000000000000000000000000000000000000000000000000000",
            // 2^256 + 1 in decimal and hex.
            "115792089237316195423570985008687907853269984665640564039457584007913129639937",
            "0x10000000000000000000000000000000000000000000000000000000000000001",
            // Well above 2^256.
            "999999999999999999999999999999999999999999999999999999999999999999999999999999",
            "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0",
            "0x100000000000000000000000000000000000000000000000000000000000000000",
        ];

        for raw in overflow_cases {
            assert_eq!(parse_uint_str(raw), None, "expected overflow: {raw}");
            assert!(
                matches!(
                    parse_uint(&json!(raw), "overflow_field"),
                    Err(ref msg)
                        if msg.contains("overflow_field")
                            && msg.contains("not a valid 256-bit unsigned integer")
                ),
                "expected parse_uint overflow error for {raw}"
            );
        }

        // JSON numbers above u64::MAX and floats are rejected as non-u64 JSON numbers.
        assert!(matches!(
            serde_json::from_str::<Value>("18446744073709551616"),
            Ok(ref v) if matches!(
                parse_uint(v, "big_num"),
                Err(ref msg) if msg.contains("big_num") && msg.contains("not a non-negative integer")
            )
        ));
        assert!(matches!(
            parse_uint(&json!(1.5), "float_num"),
            Err(ref msg) if msg.contains("float_num") && msg.contains("not a non-negative integer")
        ));
    }

    #[test]
    fn parse_uint_and_str_reject_negative_empty_and_whitespace() {
        use serde_json::json;

        // Negative strings and JSON integers.
        for neg_str in ["-1", "-0", "-0x1", "-0X1", "0x-1", " -1 "] {
            assert_eq!(parse_uint_str(neg_str), None, "str neg: {neg_str}");
            assert!(
                matches!(
                    parse_uint(&json!(neg_str), "neg"),
                    Err(ref msg)
                        if msg.contains("neg")
                            && msg.contains("not a valid 256-bit unsigned integer")
                ),
                "json neg str: {neg_str}"
            );
        }
        for neg_num in [json!(-1), json!(-42), json!(i64::MIN)] {
            assert!(
                matches!(
                    parse_uint(&neg_num, "neg_num"),
                    Err(ref msg)
                        if msg.contains("neg_num") && msg.contains("not a non-negative integer")
                ),
                "json neg num: {neg_num}"
            );
        }

        // Empty and prefix-only strings.
        for empty in ["", "0x", "0X"] {
            assert_eq!(parse_uint_str(empty), None, "str empty: {empty}");
            assert!(
                parse_uint(&json!(empty), "empty").is_err(),
                "json empty: {empty}"
            );
        }

        // parse_uint_str rejects all whitespace (leading, trailing, internal, whitespace-only).
        for ws in [
            " ", "\t", "\n", " 1", "1 ", " 1 ", "\t0x1", "0x1\n", "1 2", "1\t2", "0x 1", "0x1 2",
            "0 x1",
        ] {
            assert_eq!(parse_uint_str(ws), None, "str ws: {ws:?}");
        }

        // parse_uint trims outer whitespace on JSON strings, but rejects whitespace-only
        // and internal/post-prefix whitespace.
        assert_eq!(parse_uint(&json!(" 42 "), "ws"), Ok(u64_to_be(42)));
        assert_eq!(parse_uint(&json!("\t0x2a\n"), "ws"), Ok(u64_to_be(42)));
        assert_eq!(parse_uint(&json!("  0  "), "ws"), Ok([0u8; 32]));
        for bad_ws in [
            " ", "   ", "\t\r\n", " 0x ", " 0X ", "1 2", "1\t2", "0x 1", "0x1 2", "0 x1",
        ] {
            assert!(
                parse_uint(&json!(bad_ws), "bad_ws").is_err(),
                "json bad ws: {bad_ws:?}"
            );
        }

        // Bad digits and non-string/non-number JSON values.
        for bad_digits in ["+1", "12a", "0x1g", "abcdef"] {
            assert_eq!(parse_uint_str(bad_digits), None);
            assert!(parse_uint(&json!(bad_digits), "bad").is_err());
        }
        for other in [json!(null), json!(true), json!(false), json!([]), json!({})] {
            assert!(
                matches!(
                    parse_uint(&other, "kind"),
                    Err(ref msg)
                        if msg.contains("kind") && msg.contains("expected an integer string")
                ),
                "other json kind: {other}"
            );
        }
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(decode_hex(&encode_hex(&bytes)), Some(bytes.to_vec()));
        assert_eq!(decode_hex("0x0g"), None);
        assert_eq!(decode_hex("abc"), None);
    }

    #[test]
    fn generator_points_validate() {
        assert!(g1(u64_to_be(1), u64_to_be(2), "g").is_ok());
        assert!(g1(u64_to_be(1), u64_to_be(3), "g").is_err());
        assert!(g1([0; 32], [0; 32], "g").is_err());
    }

    #[test]
    fn scalar_bounds() {
        let r = parse_uint_str(&format!("0x{R_HEX}")).unwrap_or([0; 32]);
        assert!(check_scalar(&r, "s").is_err());
        let mut r_minus_1 = r;
        r_minus_1[31] -= 1;
        assert!(check_scalar(&r_minus_1, "s").is_ok());
        let p = parse_uint_str(&format!("0x{P_HEX}")).unwrap_or([0; 32]);
        assert!(fq(&p, "p").is_err());
    }
}
