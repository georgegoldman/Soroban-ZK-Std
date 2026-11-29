//! External ecosystem compatibility integration tests for Groth16 over BN254.
//!
//! Validates that deterministic SnarkJS (`verification_key.json`, `proof.json`,
//! `public.json`) and Gnark (`vk.json`, `proof.json`, `proof.bin`, `public.json`)
//! test vectors for 1-input and 3-input circuits parse cleanly into
//! [`Groth16VerifyingKey`] and [`Groth16Proof`] and verify via [`groth16_verify`].
//!
//! Also asserts explicit rejection for common ecosystem integration pitfalls:
//! - G2 `(c0, c1)` coordinates left un-swapped (swapping real `c0` and imaginary `c1`)
//! - Public signal incremented by `1`
//! - Negated `proof.pi_a` (`(x, p - y)`)
//! - Boundary and malformed input cases (scalar `>= r`, wrong public input count,
//!   corrupted binary proof length).

use ethnum::u256;
use soroban_sdk::Env;
use soroban_zk_core::{Bn254, G1Affine, ZkError};
use soroban_zk_std::{
    groth16_verify, groth16_verify_batch, G2Affine, Groth16Proof, Groth16VerifyingKey,
};

// ── Embedded SnarkJS test vectors (1-input and 3-input) ──────────────────────

const SNARKJS_1_VK: &str = include_str!("vectors/snarkjs_1input/verification_key.json");
const SNARKJS_1_PROOF: &str = include_str!("vectors/snarkjs_1input/proof.json");
const SNARKJS_1_PUBLIC: &str = include_str!("vectors/snarkjs_1input/public.json");

const SNARKJS_3_VK: &str = include_str!("vectors/snarkjs_3input/verification_key.json");
const SNARKJS_3_PROOF: &str = include_str!("vectors/snarkjs_3input/proof.json");
const SNARKJS_3_PUBLIC: &str = include_str!("vectors/snarkjs_3input/public.json");

// ── Embedded Gnark test vectors (1-input and 3-input, JSON + binary) ─────────

const GNARK_1_VK: &str = include_str!("vectors/gnark_1input/vk.json");
const GNARK_1_PROOF_JSON: &str = include_str!("vectors/gnark_1input/proof.json");
const GNARK_1_PROOF_BIN: &[u8] = include_bytes!("vectors/gnark_1input/proof.bin");
const GNARK_1_PUBLIC: &str = include_str!("vectors/gnark_1input/public.json");

const GNARK_3_VK: &str = include_str!("vectors/gnark_3input/vk.json");
const GNARK_3_PROOF_JSON: &str = include_str!("vectors/gnark_3input/proof.json");
const GNARK_3_PROOF_BIN: &[u8] = include_bytes!("vectors/gnark_3input/proof.bin");
const GNARK_3_PUBLIC: &str = include_str!("vectors/gnark_3input/public.json");

// ── Zero-dependency decimal / JSON artifact parsers ──────────────────────────

struct OwnedVk {
    alpha_g1: G1Affine,
    beta_g2: G2Affine,
    gamma_g2: G2Affine,
    delta_g2: G2Affine,
    ic: Vec<G1Affine>,
}

impl OwnedVk {
    fn as_vk(&self) -> Groth16VerifyingKey<'_> {
        Groth16VerifyingKey {
            alpha_g1: self.alpha_g1,
            beta_g2: self.beta_g2,
            gamma_g2: self.gamma_g2,
            delta_g2: self.delta_g2,
            ic: &self.ic,
        }
    }
}

fn parse_decimal_u256(s: &str) -> Result<u256, ZkError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(ZkError::DeserializationError);
    }
    u256::from_str_radix(trimmed, 10).map_err(|_| ZkError::DeserializationError)
}

/// Extracts all quoted decimal integer strings from a JSON fragment.
fn extract_quoted_numbers(fragment: &str) -> Result<Vec<u256>, ZkError> {
    let mut out = Vec::new();
    let bytes = fragment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if end >= bytes.len() {
                return Err(ZkError::DeserializationError);
            }
            let token = &fragment[start..end];
            if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
                out.push(parse_decimal_u256(token)?);
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

/// Locates the value slice corresponding to `"key":` inside a JSON document.
fn extract_json_field<'a>(json: &'a str, key: &str) -> Result<&'a str, ZkError> {
    let pattern = format!("\"{}\"", key);
    let pos = json.find(&pattern).ok_or(ZkError::DeserializationError)?;
    let after_key = &json[pos + pattern.len()..];
    let colon = after_key.find(':').ok_or(ZkError::DeserializationError)?;
    let rest = after_key[colon + 1..].trim_start();

    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return Err(ZkError::DeserializationError);
    }
    let open = bytes[0];
    let close = match open {
        b'[' => b']',
        b'{' => b'}',
        _ => return Err(ZkError::DeserializationError),
    };

    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Ok(&rest[..=idx]);
            }
        }
    }
    Err(ZkError::DeserializationError)
}

/// Parses a SnarkJS G1 array `["x", "y", "1"]`.
fn parse_snarkjs_g1(fragment: &str) -> Result<G1Affine, ZkError> {
    let nums = extract_quoted_numbers(fragment)?;
    if nums.len() < 2 {
        return Err(ZkError::DeserializationError);
    }
    Ok(G1Affine {
        x: nums[0],
        y: nums[1],
    })
}

/// Parses a SnarkJS G2 array `[["x_c0", "x_c1"], ["y_c0", "y_c1"], ["1", "0"]]`
/// into `G2Affine { x: (c0, c1), y: (c0, c1) }`.
///
/// Note: SnarkJS JSON encodes `[c0, c1]` (real before imaginary), whereas
/// EIP-197 / CAP-0074 binary byte layout uses `[c1, c0]` (imaginary before real).
/// [`G2Affine::to_bytes`] performs the `(c0, c1) -> (c1 || c0)` serialization.
fn parse_snarkjs_g2(fragment: &str) -> Result<G2Affine, ZkError> {
    let nums = extract_quoted_numbers(fragment)?;
    if nums.len() < 4 {
        return Err(ZkError::DeserializationError);
    }
    Ok(G2Affine {
        x: (nums[0], nums[1]),
        y: (nums[2], nums[3]),
    })
}

/// Parses a SnarkJS `verification_key.json` into [`OwnedVk`].
fn parse_snarkjs_vk(json: &str) -> Result<OwnedVk, ZkError> {
    let alpha_g1 = parse_snarkjs_g1(extract_json_field(json, "vk_alpha_1")?)?;
    let beta_g2 = parse_snarkjs_g2(extract_json_field(json, "vk_beta_2")?)?;
    let gamma_g2 = parse_snarkjs_g2(extract_json_field(json, "vk_gamma_2")?)?;
    let delta_g2 = parse_snarkjs_g2(extract_json_field(json, "vk_delta_2")?)?;

    let ic_raw = extract_json_field(json, "IC")?;
    let ic_nums = extract_quoted_numbers(ic_raw)?;
    if ic_nums.len() % 3 != 0 {
        return Err(ZkError::DeserializationError);
    }
    let mut ic = Vec::with_capacity(ic_nums.len() / 3);
    for chunk in ic_nums.chunks_exact(3) {
        ic.push(G1Affine {
            x: chunk[0],
            y: chunk[1],
        });
    }

    Ok(OwnedVk {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        ic,
    })
}

/// Parses a SnarkJS `proof.json` into [`Groth16Proof`].
fn parse_snarkjs_proof(json: &str) -> Result<Groth16Proof, ZkError> {
    let a = parse_snarkjs_g1(extract_json_field(json, "pi_a")?)?;
    let b = parse_snarkjs_g2(extract_json_field(json, "pi_b")?)?;
    let c = parse_snarkjs_g1(extract_json_field(json, "pi_c")?)?;
    Ok(Groth16Proof { a, b, c })
}

/// Parses a Gnark `vk.json` into [`OwnedVk`].
fn parse_gnark_vk(json: &str) -> Result<OwnedVk, ZkError> {
    let g1_sec = extract_json_field(json, "G1")?;
    let g2_sec = extract_json_field(json, "G2")?;

    let alpha_nums = extract_quoted_numbers(extract_json_field(g1_sec, "Alpha")?)?;
    if alpha_nums.len() != 2 {
        return Err(ZkError::DeserializationError);
    }
    let alpha_g1 = G1Affine {
        x: alpha_nums[0],
        y: alpha_nums[1],
    };

    let k_nums = extract_quoted_numbers(extract_json_field(g1_sec, "K")?)?;
    if k_nums.len() % 2 != 0 {
        return Err(ZkError::DeserializationError);
    }
    let mut ic = Vec::with_capacity(k_nums.len() / 2);
    for chunk in k_nums.chunks_exact(2) {
        ic.push(G1Affine {
            x: chunk[0],
            y: chunk[1],
        });
    }

    let parse_g2_obj = |field: &str| -> Result<G2Affine, ZkError> {
        let nums = extract_quoted_numbers(extract_json_field(g2_sec, field)?)?;
        if nums.len() != 4 {
            return Err(ZkError::DeserializationError);
        }
        Ok(G2Affine {
            x: (nums[0], nums[1]),
            y: (nums[2], nums[3]),
        })
    };

    Ok(OwnedVk {
        alpha_g1,
        beta_g2: parse_g2_obj("Beta")?,
        gamma_g2: parse_g2_obj("Gamma")?,
        delta_g2: parse_g2_obj("Delta")?,
        ic,
    })
}

/// Parses a Gnark `proof.json` (`Ar`, `Bs`, `Krs`) into [`Groth16Proof`].
fn parse_gnark_proof_json(json: &str) -> Result<Groth16Proof, ZkError> {
    let ar_nums = extract_quoted_numbers(extract_json_field(json, "Ar")?)?;
    let bs_nums = extract_quoted_numbers(extract_json_field(json, "Bs")?)?;
    let krs_nums = extract_quoted_numbers(extract_json_field(json, "Krs")?)?;
    if ar_nums.len() != 2 || bs_nums.len() != 4 || krs_nums.len() != 2 {
        return Err(ZkError::DeserializationError);
    }
    Ok(Groth16Proof {
        a: G1Affine {
            x: ar_nums[0],
            y: ar_nums[1],
        },
        b: G2Affine {
            x: (bs_nums[0], bs_nums[1]),
            y: (bs_nums[2], bs_nums[3]),
        },
        c: G1Affine {
            x: krs_nums[0],
            y: krs_nums[1],
        },
    })
}

/// Parses a `public.json` array of decimal strings into `Vec<u256>`.
fn parse_public_json(json: &str) -> Result<Vec<u256>, ZkError> {
    extract_quoted_numbers(json)
}

/// Simulates the classic G2 `(c0, c1)` coordinate ordering mistake where
/// SnarkJS `[c0, c1]` coordinates are mistakenly treated as already being in
/// EIP-197 `[c1, c0]` order (or swapped a second time).
fn swap_g2_c0_c1(p: G2Affine) -> G2Affine {
    G2Affine {
        x: (p.x.1, p.x.0),
        y: (p.y.1, p.y.0),
    }
}

/// Negates a BN254 G1 affine point: `-(x, y) = (x, p - y)`.
fn negate_g1(p: G1Affine) -> G1Affine {
    G1Affine {
        x: p.x,
        y: Bn254::P - p.y,
    }
}

// ── Happy-path tests ─────────────────────────────────────────────────────────

#[test]
fn test_snarkjs_1input_vector_verifies() {
    let env = Env::default();
    let owned_vk = parse_snarkjs_vk(SNARKJS_1_VK).expect("valid SnarkJS 1-input VK");
    let vk = owned_vk.as_vk();
    let proof = parse_snarkjs_proof(SNARKJS_1_PROOF).expect("valid SnarkJS 1-input proof");
    let public_inputs =
        parse_public_json(SNARKJS_1_PUBLIC).expect("valid SnarkJS 1-input public.json");

    assert_eq!(public_inputs.len(), 1);
    assert_eq!(groth16_verify(&env, &vk, &proof, &public_inputs), Ok(true));

    // Round-trip proof through 256-byte CAP-0074 / EIP-197 wire format
    let encoded = proof.to_bytes();
    let decoded = Groth16Proof::from_bytes(&encoded).expect("round-trip from_bytes");
    assert_eq!(proof, decoded);
    assert_eq!(
        groth16_verify(&env, &vk, &decoded, &public_inputs),
        Ok(true)
    );
}

#[test]
fn test_snarkjs_3input_vector_verifies() {
    let env = Env::default();
    let owned_vk = parse_snarkjs_vk(SNARKJS_3_VK).expect("valid SnarkJS 3-input VK");
    let vk = owned_vk.as_vk();
    let proof = parse_snarkjs_proof(SNARKJS_3_PROOF).expect("valid SnarkJS 3-input proof");
    let public_inputs =
        parse_public_json(SNARKJS_3_PUBLIC).expect("valid SnarkJS 3-input public.json");

    assert_eq!(public_inputs.len(), 3);
    assert_eq!(groth16_verify(&env, &vk, &proof, &public_inputs), Ok(true));
    assert_eq!(
        groth16_verify_batch(&env, &vk, &[proof], &[&public_inputs]),
        Ok(true)
    );
}

#[test]
fn test_gnark_1input_json_and_binary_vectors_verify() {
    let env = Env::default();
    let owned_vk = parse_gnark_vk(GNARK_1_VK).expect("valid Gnark 1-input VK");
    let vk = owned_vk.as_vk();
    let proof_from_json =
        parse_gnark_proof_json(GNARK_1_PROOF_JSON).expect("valid Gnark 1-input proof.json");
    let proof_from_bin =
        Groth16Proof::from_bytes(GNARK_1_PROOF_BIN).expect("valid Gnark 1-input proof.bin");
    let public_inputs = parse_public_json(GNARK_1_PUBLIC).expect("valid Gnark 1-input public.json");

    assert_eq!(public_inputs.len(), 1);
    assert_eq!(proof_from_json, proof_from_bin);
    assert_eq!(
        groth16_verify(&env, &vk, &proof_from_json, &public_inputs),
        Ok(true)
    );
    assert_eq!(
        groth16_verify(&env, &vk, &proof_from_bin, &public_inputs),
        Ok(true)
    );
}

#[test]
fn test_gnark_3input_json_and_binary_vectors_verify() {
    let env = Env::default();
    let owned_vk = parse_gnark_vk(GNARK_3_VK).expect("valid Gnark 3-input VK");
    let vk = owned_vk.as_vk();
    let proof_from_json =
        parse_gnark_proof_json(GNARK_3_PROOF_JSON).expect("valid Gnark 3-input proof.json");
    let proof_from_bin =
        Groth16Proof::from_bytes(GNARK_3_PROOF_BIN).expect("valid Gnark 3-input proof.bin");
    let public_inputs = parse_public_json(GNARK_3_PUBLIC).expect("valid Gnark 3-input public.json");

    assert_eq!(public_inputs.len(), 3);
    assert_eq!(proof_from_json, proof_from_bin);
    assert_eq!(
        groth16_verify(&env, &vk, &proof_from_json, &public_inputs),
        Ok(true)
    );
    assert_eq!(
        groth16_verify(&env, &vk, &proof_from_bin, &public_inputs),
        Ok(true)
    );
}

// ── Negative rejection tests required by specification ───────────────────────

#[test]
fn test_rejects_unswapped_g2_c0_c1_coordinates() {
    let env = Env::default();

    for (vk_str, proof_str, pub_str) in [
        (SNARKJS_1_VK, SNARKJS_1_PROOF, SNARKJS_1_PUBLIC),
        (SNARKJS_3_VK, SNARKJS_3_PROOF, SNARKJS_3_PUBLIC),
    ] {
        let owned_vk = parse_snarkjs_vk(vk_str).unwrap();
        let vk = owned_vk.as_vk();
        let proof = parse_snarkjs_proof(proof_str).unwrap();
        let public_inputs = parse_public_json(pub_str).unwrap();

        // 1. Un-swapped G2 coordinates in proof.pi_b (`(c1, c0)` instead of `(c0, c1)`)
        //    produces a point not on the BN254 G2 twist curve -> rejected with Err(InvalidInput).
        let mut bad_proof = proof;
        bad_proof.b = swap_g2_c0_c1(proof.b);
        let res_b = groth16_verify(&env, &vk, &bad_proof, &public_inputs);
        assert!(
            matches!(res_b, Err(ZkError::InvalidInput) | Ok(false)),
            "expected explicit rejection for un-swapped proof.pi_b G2 coords, got {:?}",
            res_b
        );
        assert_ne!(res_b, Ok(true));

        // Also verify `Groth16Proof::from_bytes` rejects raw bytes when B has c0 before c1
        let mut raw_bytes = proof.to_bytes();
        let unswapped_b = swap_g2_c0_c1(proof.b).to_bytes();
        raw_bytes[64..192].copy_from_slice(&unswapped_b);
        assert_eq!(
            Groth16Proof::from_bytes(&raw_bytes),
            Err(ZkError::InvalidG2Point)
        );

        // 2. Un-swapped G2 coordinates in VK (`beta_g2`, `gamma_g2`, `delta_g2`)
        let mut bad_vk = vk;
        bad_vk.beta_g2 = swap_g2_c0_c1(vk.beta_g2);
        assert_ne!(
            groth16_verify(&env, &bad_vk, &proof, &public_inputs),
            Ok(true)
        );

        let mut bad_vk_delta = vk;
        bad_vk_delta.delta_g2 = swap_g2_c0_c1(vk.delta_g2);
        assert_ne!(
            groth16_verify(&env, &bad_vk_delta, &proof, &public_inputs),
            Ok(true)
        );
    }
}

#[test]
fn test_rejects_incremented_public_signal() {
    let env = Env::default();

    // SnarkJS 1-input & 3-input
    for (vk_str, proof_str, pub_str) in [
        (SNARKJS_1_VK, SNARKJS_1_PROOF, SNARKJS_1_PUBLIC),
        (SNARKJS_3_VK, SNARKJS_3_PROOF, SNARKJS_3_PUBLIC),
    ] {
        let owned_vk = parse_snarkjs_vk(vk_str).unwrap();
        let vk = owned_vk.as_vk();
        let proof = parse_snarkjs_proof(proof_str).unwrap();
        let public_inputs = parse_public_json(pub_str).unwrap();

        for idx in 0..public_inputs.len() {
            let mut tampered = public_inputs.clone();
            tampered[idx] += u256::ONE;
            assert_eq!(
                groth16_verify(&env, &vk, &proof, &tampered),
                Ok(false),
                "incrementing public signal [{}] by 1 must fail verification",
                idx
            );
        }
    }

    // Gnark 1-input & 3-input
    for (vk_str, proof_bin, pub_str) in [
        (GNARK_1_VK, GNARK_1_PROOF_BIN, GNARK_1_PUBLIC),
        (GNARK_3_VK, GNARK_3_PROOF_BIN, GNARK_3_PUBLIC),
    ] {
        let owned_vk = parse_gnark_vk(vk_str).unwrap();
        let vk = owned_vk.as_vk();
        let proof = Groth16Proof::from_bytes(proof_bin).unwrap();
        let public_inputs = parse_public_json(pub_str).unwrap();

        for idx in 0..public_inputs.len() {
            let mut tampered = public_inputs.clone();
            tampered[idx] += u256::ONE;
            assert_eq!(
                groth16_verify(&env, &vk, &proof, &tampered),
                Ok(false),
                "incrementing Gnark public signal [{}] by 1 must fail verification",
                idx
            );
        }
    }
}

#[test]
fn test_rejects_negated_proof_pi_a() {
    let env = Env::default();

    // SnarkJS 1-input and 3-input
    for (vk_str, proof_str, pub_str) in [
        (SNARKJS_1_VK, SNARKJS_1_PROOF, SNARKJS_1_PUBLIC),
        (SNARKJS_3_VK, SNARKJS_3_PROOF, SNARKJS_3_PUBLIC),
    ] {
        let owned_vk = parse_snarkjs_vk(vk_str).unwrap();
        let vk = owned_vk.as_vk();
        let mut proof = parse_snarkjs_proof(proof_str).unwrap();
        let public_inputs = parse_public_json(pub_str).unwrap();

        proof.a = negate_g1(proof.a);
        assert!(
            Bn254::is_valid_g1(proof.a.x, proof.a.y),
            "negated pi_a remains on BN254 G1 curve"
        );
        assert_eq!(
            groth16_verify(&env, &vk, &proof, &public_inputs),
            Ok(false),
            "negated proof.pi_a must be rejected by pairing check"
        );
    }

    // Gnark 1-input and 3-input
    for (vk_str, proof_bin, pub_str) in [
        (GNARK_1_VK, GNARK_1_PROOF_BIN, GNARK_1_PUBLIC),
        (GNARK_3_VK, GNARK_3_PROOF_BIN, GNARK_3_PUBLIC),
    ] {
        let owned_vk = parse_gnark_vk(vk_str).unwrap();
        let vk = owned_vk.as_vk();
        let mut proof = Groth16Proof::from_bytes(proof_bin).unwrap();
        let public_inputs = parse_public_json(pub_str).unwrap();

        proof.a = negate_g1(proof.a);
        assert_eq!(
            groth16_verify(&env, &vk, &proof, &public_inputs),
            Ok(false),
            "negated Gnark proof.Ar must be rejected by pairing check"
        );
    }
}

// ── Boundary and malformed input tests ───────────────────────────────────────

#[test]
fn test_boundary_and_malformed_inputs_rejected() {
    let env = Env::default();
    let owned_vk = parse_snarkjs_vk(SNARKJS_1_VK).unwrap();
    let vk = owned_vk.as_vk();
    let proof = parse_snarkjs_proof(SNARKJS_1_PROOF).unwrap();

    // Public signal at scalar field modulus r -> Err(ZkError::InvalidFieldElement)
    assert_eq!(
        groth16_verify(&env, &vk, &proof, &[Bn254::R]),
        Err(ZkError::InvalidFieldElement)
    );

    // Public signal at max u256 -> Err(ZkError::InvalidFieldElement)
    assert_eq!(
        groth16_verify(&env, &vk, &proof, &[u256::MAX]),
        Err(ZkError::InvalidFieldElement)
    );

    // Public signal at boundary r - 1 is a valid scalar element but wrong witness -> Ok(false)
    assert_eq!(
        groth16_verify(&env, &vk, &proof, &[Bn254::R - u256::ONE]),
        Ok(false)
    );

    // Mismatched public inputs length -> Err(ZkError::InvalidInput)
    assert_eq!(
        groth16_verify(&env, &vk, &proof, &[]),
        Err(ZkError::InvalidInput)
    );
    assert_eq!(
        groth16_verify(&env, &vk, &proof, &[u256::ONE, u256::ONE]),
        Err(ZkError::InvalidInput)
    );

    // TruncatedGnark binary proof -> Err(ZkError::DeserializationError)
    assert_eq!(
        Groth16Proof::from_bytes(&GNARK_1_PROOF_BIN[..255]),
        Err(ZkError::DeserializationError)
    );
}
