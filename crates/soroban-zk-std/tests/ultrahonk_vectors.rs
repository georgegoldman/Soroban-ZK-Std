//! Noir / Barretenberg UltraHonk end-to-end test vectors (Issue #574).
//!
//! The fixtures were generated with the exact tooling documented in the issue:
//!
//! * Noir / `nargo` 1.0.0-beta.9 (`nargo compile`, `nargo execute`)
//! * Barretenberg `bb` 0.87.0 (`bb write_vk` and `bb prove` with
//!   `--scheme ultra_honk --oracle_hash keccak --output_format bytes`)
//!
//! The circuit is `fn main(x: pub Field, y: pub Field, z: Field) -> pub Field`
//! with `assert(x * x + y == z * z)` and witness `(3, 7, 4)`. Public inputs are
//! `x || y || z = 3 || 7 || 4` (three 32-byte big-endian words).
//!
//! A second valid witness `(1, 8, 3)` was also proved with `nargo` + `bb` to
//! produce a genuine mismatched public-input vector (`1 || 8 || 3`). Positive
//! tests verify the unmodified proof; negative tests use that vector plus
//! tampered proof, public inputs, and encodings and require rejection.

use soroban_sdk::Env;
use soroban_zk_core::ZkError;
use soroban_zk_std::ultrahonk::{
    generate_ultrahonk_challenges, has_default_pairing_points, parse_proof, parse_verification_key,
    validate_gemini_padding, validate_public_inputs_canonical, verify_ultrahonk,
    verify_ultrahonk_with_hash, UltraHonkHash, ULTRAHONK_PROOF_BYTES, ULTRAHONK_VK_BYTES,
};

const VK_HEX: &str = include_str!("fixtures/ultrahonk_vk.hex");
const PROOF_HEX: &str = include_str!("fixtures/ultrahonk_proof.hex");
const PUBLIC_INPUTS_HEX: &str = include_str!("fixtures/ultrahonk_public_inputs.hex");
const NEGATIVE_PUBLIC_INPUTS_HEX: &str =
    include_str!("fixtures/ultrahonk_negative_public_inputs.hex");

fn decode_hex(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(digits.len() / 2);
    let (pairs, _) = digits.as_chunks::<2>();
    for pair in pairs {
        let hi = (pair[0] as char).to_digit(16).expect("hex high nibble");
        let lo = (pair[1] as char).to_digit(16).expect("hex low nibble");
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

fn fixtures() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        decode_hex(VK_HEX),
        decode_hex(PROOF_HEX),
        decode_hex(PUBLIC_INPUTS_HEX),
    )
}

fn env() -> Env {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    env
}

// ── Positive vectors ────────────────────────────────────────────────────────

#[test]
fn nargo_bb_positive_vector_is_accepted() {
    let (vk, proof, public_inputs) = fixtures();
    assert_eq!(vk.len(), ULTRAHONK_VK_BYTES);
    assert_eq!(proof.len(), ULTRAHONK_PROOF_BYTES);
    assert_eq!(public_inputs.len(), 3 * 32);

    let env = env();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &public_inputs),
        Ok(true),
        "the genuine nargo+bb UltraKeccak proof must verify"
    );
}

#[test]
fn parsed_vector_has_expected_header_and_structure() {
    let (vk, proof, public_inputs) = fixtures();
    let parsed_vk = parse_verification_key(&vk).expect("VK parses");
    assert_eq!(parsed_vk.circuit_size, 4096);
    assert_eq!(parsed_vk.log_circuit_size, 12);
    assert_eq!(parsed_vk.public_inputs_size, 19);
    assert_eq!(parsed_vk.pub_inputs_offset, 1);

    let parsed_proof = parse_proof(&proof).expect("proof parses");
    assert!(has_default_pairing_points(&parsed_proof));
    assert_eq!(
        validate_gemini_padding(&parsed_proof, parsed_vk.log_circuit_size as usize),
        Ok(())
    );
    assert_eq!(validate_public_inputs_canonical(&public_inputs), Ok(()));

    // Public inputs are x = 3, y = 7, z = 4.
    assert_eq!(public_inputs[31], 3);
    assert_eq!(public_inputs[63], 7);
    assert_eq!(public_inputs[95], 4);
}

#[test]
fn transcript_challenges_bind_proof_and_public_inputs() {
    let (vk, proof, public_inputs) = fixtures();
    let env = env();
    let parsed_vk = parse_verification_key(&vk).expect("VK parses");
    let parsed_proof = parse_proof(&proof).expect("proof parses");

    let keccak = generate_ultrahonk_challenges(
        &env,
        &parsed_vk,
        &parsed_proof,
        &public_inputs,
        UltraHonkHash::Keccak,
    )
    .expect("Keccak challenges");

    let mut changed_inputs = public_inputs.clone();
    changed_inputs[95] = 5;
    let changed = generate_ultrahonk_challenges(
        &env,
        &parsed_vk,
        &parsed_proof,
        &changed_inputs,
        UltraHonkHash::Keccak,
    )
    .expect("changed challenges");
    assert_ne!(keccak, changed);

    // Both hash modes are deterministic and produce distinct challenge sets.
    let poseidon_a = generate_ultrahonk_challenges(
        &env,
        &parsed_vk,
        &parsed_proof,
        &public_inputs,
        UltraHonkHash::Poseidon2,
    )
    .expect("Poseidon2 challenges");
    let poseidon_b = generate_ultrahonk_challenges(
        &env,
        &parsed_vk,
        &parsed_proof,
        &public_inputs,
        UltraHonkHash::Poseidon2,
    )
    .expect("Poseidon2 challenges");
    assert_eq!(poseidon_a, poseidon_b);
    assert_ne!(
        poseidon_a.relation_parameters.eta,
        keccak.relation_parameters.eta
    );
}

// ── Negative vectors ────────────────────────────────────────────────────────

#[test]
fn negative_vector_bb_generated_mismatched_public_inputs_is_rejected() {
    let (vk, proof, _) = fixtures();
    let negative_inputs = decode_hex(NEGATIVE_PUBLIC_INPUTS_HEX);
    assert_eq!(negative_inputs.len(), 3 * 32);
    // Generated by nargo + bb for the valid witness (x, y, z) = (1, 8, 3).
    assert_eq!(negative_inputs[31], 1);
    assert_eq!(negative_inputs[63], 8);
    assert_eq!(negative_inputs[95], 3);
    let env = env();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &negative_inputs),
        Ok(false),
        "the proof for (3, 7, 4) must not verify against bb-generated public inputs for (1, 8, 3)"
    );
}

#[test]
fn negative_vector_wrong_public_input_is_rejected() {
    let (vk, proof, mut public_inputs) = fixtures();
    // Change the public output z from 4 to 5 while keeping the proof.
    public_inputs[95] = 5;
    let env = env();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &public_inputs),
        Ok(false),
        "a proof must not verify against different public inputs"
    );
}

#[test]
fn negative_vector_tampered_sumcheck_is_rejected() {
    let (vk, mut proof, public_inputs) = fixtures();
    // First sumcheck univariate starts after 16 pairing words + 8 G1 points
    // (each 128 bytes), i.e. at byte offset 16*32 + 8*128.
    let offset = 16 * 32 + 8 * 128;
    proof[offset + 31] ^= 0x01;
    let env = env();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &public_inputs),
        Ok(false),
        "a tampered round univariate must fail Sumcheck"
    );
}

#[test]
fn negative_vector_tampered_kzg_quotient_is_rejected() {
    let (vk, mut proof, public_inputs) = fixtures();
    // The KZG quotient is the last 128-byte G1 chunk.
    let offset = ULTRAHONK_PROOF_BYTES - 128;
    // Flipping a low bit of the x coordinate keeps the limb encoding
    // canonical; the point becomes off-curve and is rejected at parse time.
    proof[offset + 31] ^= 0x01;
    let env = env();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &public_inputs),
        Err(ZkError::DeserializationError)
    );
}

#[test]
fn negative_vector_truncated_and_extended_bytes_are_rejected() {
    let (vk, proof, public_inputs) = fixtures();
    let env = env();

    let mut short_proof = proof.clone();
    short_proof.pop();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &short_proof, &public_inputs),
        Err(ZkError::DeserializationError)
    );

    let mut long_proof = proof.clone();
    long_proof.push(0);
    assert_eq!(parse_proof(&long_proof), Err(ZkError::DeserializationError));

    let mut short_vk = vk.clone();
    short_vk.pop();
    assert_eq!(
        verify_ultrahonk(&env, &short_vk, &proof, &public_inputs),
        Err(ZkError::DeserializationError)
    );
}

#[test]
fn negative_vector_non_canonical_scalar_is_rejected() {
    let (_, mut proof, _) = fixtures();
    // Overwrite the first pairing-point word with 0xff..ff (>= Fr modulus).
    for byte in &mut proof[..32] {
        *byte = 0xff;
    }
    assert_eq!(parse_proof(&proof), Err(ZkError::DeserializationError));
}

#[test]
fn negative_vector_non_canonical_g1_limb_is_rejected() {
    let (_, mut proof, _) = fixtures();
    // First G1 point (w1) starts after the 16 pairing words; a non-zero byte
    // in the top 15 bytes of the low limb is non-canonical.
    let offset = 16 * 32;
    proof[offset] = 0x01;
    assert_eq!(parse_proof(&proof), Err(ZkError::DeserializationError));
}

#[test]
fn negative_vector_public_input_count_and_encoding_are_rejected() {
    let (vk, proof, public_inputs) = fixtures();
    let env = env();

    // Extra word changes the count (must be 3).
    let mut too_many = public_inputs.clone();
    too_many.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &too_many),
        Err(ZkError::InvalidInput)
    );

    // Non-32-byte-aligned public inputs.
    let mut misaligned = public_inputs.clone();
    misaligned.push(0);
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &misaligned),
        Err(ZkError::InvalidInput)
    );

    // Non-canonical public input (>= Fr modulus).
    let mut non_canonical = public_inputs.clone();
    for byte in &mut non_canonical[..32] {
        *byte = 0xff;
    }
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &non_canonical),
        Err(ZkError::InvalidFieldElement)
    );
}

#[test]
fn negative_vector_padding_and_hash_mode_are_rejected() {
    let (vk, proof, public_inputs) = fixtures();
    let env = env();

    // The Keccak proof must not verify under the alternative Poseidon2
    // transcript (challenges differ, so Sumcheck fails closed).
    assert_eq!(
        verify_ultrahonk_with_hash(&env, &vk, &proof, &public_inputs, UltraHonkHash::Poseidon2),
        Ok(false)
    );

    let parsed_vk = parse_verification_key(&vk).expect("VK parses");
    let mut parsed_proof = parse_proof(&proof).expect("proof parses");
    let unused_slot = parsed_vk.log_circuit_size as usize;
    parsed_proof.gemini_a_evaluations[unused_slot] =
        soroban_zk_core::Bn254::FR_MODULUS - ethnum::u256::from(1u8);
    assert_eq!(
        validate_gemini_padding(&parsed_proof, unused_slot),
        Err(ZkError::InvalidInput)
    );
}

#[test]
fn positive_vector_records_host_budget_under_400m() {
    let (vk, proof, public_inputs) = fixtures();
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    assert_eq!(
        verify_ultrahonk(&env, &vk, &proof, &public_inputs),
        Ok(true)
    );
    let cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let mem = env.cost_estimate().budget().memory_bytes_cost();
    std::println!("[ultrahonk] host CPU budget used: {cpu} insns, mem: {mem} bytes");
    // Issue #574 target: < 400M Soroban CPU instructions.
    assert!(
        cpu < 400_000_000,
        "UltraHonk verification exceeded the 400M instruction budget: {cpu}"
    );
}
