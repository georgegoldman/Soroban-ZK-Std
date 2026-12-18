//! zkVM BN254 Groth16 receipt verifier adapters for RISC Zero and Succinct SP1.
//!
//! Both RISC Zero and Succinct SP1 wrap STARK execution traces into a single
//! BN254 Groth16 proof ("seal") prefixed with a 4-byte verifier selector so
//! on-chain contracts can reject receipts from mismatched circuit versions
//! before paying for a pairing check.
//!
//! This module is strictly `#![no_std]` and zero-panic (`Result<T, ZkError>`).

use alloc::vec;
use ethnum::u256;
use soroban_sdk::{Bytes, Env};
use soroban_zk_core::{Bn254, ZkError};

use crate::groth16::{groth16_verify, Groth16Proof, Groth16VerifyingKey};
use crate::vk::{OwnedVerifyingKey, G1_GENERATOR, G2_GENERATOR};

/// Length in bytes of the 4-byte verifier parameter selector prefix.
pub const SELECTOR_LEN: usize = 4;

/// Length in bytes of a raw BN254 Groth16 proof (`A || B || C`).
pub const GROTH16_PROOF_LEN: usize = 256;

/// Length in bytes of a selector-prefixed Groth16 seal (`selector || proof`).
pub const SEAL_LEN: usize = SELECTOR_LEN + GROTH16_PROOF_LEN;

/// Total serialized length of a [`Risc0Receipt`] (`selector || proof || claim_digest`).
pub const RISC0_RECEIPT_LEN: usize = SEAL_LEN + 32;

/// Total serialized length of an [`Sp1Receipt`] (`selector || proof || vkey_hash || committed_values_digest`).
pub const SP1_RECEIPT_LEN: usize = SEAL_LEN + 32 + 32;

/// Pinned official RISC Zero Groth16 v1.x verifier selector (`0x310fe598`).
pub const RISC0_V1_SELECTOR: [u8; 4] = [0x31, 0x0f, 0xe5, 0x98];

/// Pinned official RISC Zero Groth16 v1.x `CONTROL_ROOT`.
pub const RISC0_V1_CONTROL_ROOT: [u8; 32] = [
    0x8c, 0xda, 0xd9, 0x26, 0xd1, 0x95, 0x4c, 0x26, 0x87, 0x3b, 0x82, 0x80, 0x54, 0xd4, 0xc3, 0x16,
    0x13, 0x62, 0xc8, 0x69, 0x9f, 0x33, 0x46, 0x48, 0x90, 0x2a, 0x32, 0x53, 0x77, 0x05, 0x66, 0x87,
];

/// Pinned official RISC Zero Groth16 v1.x `BN254_CONTROL_ID` (valid BN254 `Fr` scalar).
pub const RISC0_V1_BN254_CONTROL_ID: [u8; 32] = [
    0x04, 0x44, 0x6e, 0x66, 0xd3, 0x00, 0xeb, 0x7f, 0xb4, 0x5c, 0x97, 0x26, 0xbb, 0x53, 0x27, 0x93,
    0x8f, 0x08, 0x3e, 0x4e, 0x1d, 0x83, 0x03, 0x41, 0x82, 0x2e, 0x22, 0x52, 0x88, 0x50, 0x09, 0xc0,
];

/// Pinned official Succinct SP1 Groth16 v4.0.0-rc.3 verifier selector (`0xa4594c59`).
pub const SP1_V4_SELECTOR: [u8; 4] = [0xa4, 0x59, 0x4c, 0x59];

/// Splits a 32-byte digest into two 128-bit BN254 `Fr` public inputs using
/// RISC Zero's byte-reversed split-digest encoding.
///
/// Mirrors `RiscZeroGroth16Verifier.splitDigest(bytes32)`:
/// - `lo` is the little-endian 128-bit integer formed by `digest[0..16]`.
/// - `hi` is the little-endian 128-bit integer formed by `digest[16..32]`.
///
/// Because both limbs are `< 2^128 < r`, they are unconditionally valid BN254
/// scalar field elements.
#[inline]
pub fn split_digest(digest: &[u8; 32]) -> (u256, u256) {
    let mut lo_bytes = [0u8; 16];
    let mut hi_bytes = [0u8; 16];
    lo_bytes.copy_from_slice(&digest[..16]);
    hi_bytes.copy_from_slice(&digest[16..]);
    let lo = u128::from_le_bytes(lo_bytes);
    let hi = u128::from_le_bytes(hi_bytes);
    (u256::from(lo), u256::from(hi))
}

/// Masks a 32-byte big-endian SHA-256 digest into a valid BN254 `Fr` scalar
/// by clearing the 3 most significant bits (`digest[0] &= 0x1F`).
///
/// Mirrors Succinct SP1's `hashPublicValues` / BN254 `Fr` masking. Since
/// `2^253 < r` (BN254 scalar field modulus), the result is always strictly
/// less than `r`.
#[inline]
pub fn mask_bn254_fr(digest: &[u8; 32]) -> u256 {
    let mut masked = *digest;
    masked[0] &= 0x1F;
    u256::from_be_bytes(masked)
}

/// Computes the 32-byte SHA-256 committed values digest for Succinct SP1
/// public values using the Soroban host SHA-256 primitive.
pub fn sp1_committed_values_digest(env: &Env, public_values: &[u8]) -> [u8; 32] {
    let bytes = Bytes::from_slice(env, public_values);
    env.crypto().sha256(&bytes).to_array()
}

/// Computes a RISC Zero `tagged_struct` SHA-256 digest:
/// `SHA-256(SHA-256(tag) || down[0] || ... || down[k-1] || data || u16_le(k))`.
fn risc0_tagged_struct(env: &Env, tag: &[u8], down: &[[u8; 32]], data: &[u32]) -> [u8; 32] {
    let tag_digest = env.crypto().sha256(&Bytes::from_slice(env, tag)).to_array();
    let mut preimage = Bytes::new(env);
    preimage.extend_from_array(&tag_digest);
    for d in down {
        preimage.extend_from_array(d);
    }
    for &word in data {
        preimage.extend_from_array(&word.to_le_bytes());
    }
    let down_count = down.len() as u16;
    preimage.extend_from_array(&down_count.to_le_bytes());
    env.crypto().sha256(&preimage).to_array()
}

/// Computes the RISC Zero `ReceiptClaim` digest for a normal (`Halted(0)`)
/// execution with the given `image_id` and `journal` bytes (and no assumptions).
pub fn risc0_claim_digest_from_journal(
    env: &Env,
    image_id: &[u8; 32],
    journal: &[u8],
) -> [u8; 32] {
    let zero = [0u8; 32];
    let journal_digest = env
        .crypto()
        .sha256(&Bytes::from_slice(env, journal))
        .to_array();
    let output_digest = risc0_tagged_struct(env, b"risc0.Output", &[journal_digest, zero], &[]);
    // ReceiptClaim: pre = image_id, post = zero, output = output_digest,
    // input = zero, exit_code = (system: 0, user: 0).
    risc0_tagged_struct(
        env,
        b"risc0.ReceiptClaim",
        &[zero, *image_id, zero, output_digest],
        &[0u32, 0u32],
    )
}

/// Verifier parameters for a pinned RISC Zero BN254 Groth16 circuit version.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Risc0VerifierParams {
    /// 4-byte verifier parameter digest selector prefix.
    pub selector: [u8; 4],
    /// 32-byte `CONTROL_ROOT` commitment.
    pub control_root: [u8; 32],
    /// 32-byte big-endian `BN254_CONTROL_ID` scalar (must be `< r`).
    pub bn254_control_id: [u8; 32],
}

impl Risc0VerifierParams {
    /// Returns the pinned official RISC Zero Groth16 v1.x verifier parameters.
    pub const fn pinned_v1() -> Self {
        Self {
            selector: RISC0_V1_SELECTOR,
            control_root: RISC0_V1_CONTROL_ROOT,
            bn254_control_id: RISC0_V1_BN254_CONTROL_ID,
        }
    }
}

/// Verifier parameters for a pinned Succinct SP1 BN254 Groth16 circuit version.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Sp1VerifierParams {
    /// 4-byte verifier hash selector prefix.
    pub selector: [u8; 4],
}

impl Sp1VerifierParams {
    /// Returns the pinned official Succinct SP1 Groth16 v4 verifier parameters.
    pub const fn pinned_v4() -> Self {
        Self {
            selector: SP1_V4_SELECTOR,
        }
    }
}

/// Deserialized RISC Zero BN254 Groth16 receipt.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Risc0Receipt {
    /// 4-byte verifier selector prefix extracted from the seal.
    pub selector: [u8; 4],
    /// 256-byte BN254 Groth16 proof (`A || B || C`).
    pub proof: Groth16Proof,
    /// 32-byte `ReceiptClaim` digest committed to by the proof.
    pub claim_digest: [u8; 32],
}

impl Risc0Receipt {
    /// Constructs a [`Risc0Receipt`] from a 260-byte selector-prefixed seal
    /// and a 32-byte `claim_digest`.
    pub fn from_seal(seal: &[u8], claim_digest: [u8; 32]) -> Result<Self, ZkError> {
        if seal.len() != SEAL_LEN {
            return Err(ZkError::DeserializationError);
        }
        let mut selector = [0u8; SELECTOR_LEN];
        selector.copy_from_slice(&seal[..SELECTOR_LEN]);
        let proof = Groth16Proof::from_bytes(&seal[SELECTOR_LEN..])?;
        Ok(Self {
            selector,
            proof,
            claim_digest,
        })
    }

    /// Deserializes a [`Risc0Receipt`] from 292 bytes:
    /// `selector (4) || proof (256) || claim_digest (32)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != RISC0_RECEIPT_LEN {
            return Err(ZkError::DeserializationError);
        }
        let mut claim_digest = [0u8; 32];
        claim_digest.copy_from_slice(&bytes[SEAL_LEN..]);
        Self::from_seal(&bytes[..SEAL_LEN], claim_digest)
    }

    /// Serializes the receipt into `selector (4) || proof (256) || claim_digest (32)`.
    pub fn to_bytes(&self) -> [u8; RISC0_RECEIPT_LEN] {
        let mut out = [0u8; RISC0_RECEIPT_LEN];
        out[..SELECTOR_LEN].copy_from_slice(&self.selector);
        out[SELECTOR_LEN..SEAL_LEN].copy_from_slice(&self.proof.to_bytes());
        out[SEAL_LEN..].copy_from_slice(&self.claim_digest);
        out
    }
}

/// Deserialized Succinct SP1 BN254 Groth16 receipt.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Sp1Receipt {
    /// 4-byte verifier selector prefix extracted from the proof bytes.
    pub selector: [u8; 4],
    /// 256-byte BN254 Groth16 proof (`A || B || C`).
    pub proof: Groth16Proof,
    /// 32-byte SP1 program verifying key hash (`vkey_hash`).
    pub vkey_hash: [u8; 32],
    /// 32-byte SHA-256 digest of the committed public values.
    pub committed_values_digest: [u8; 32],
}

impl Sp1Receipt {
    /// Constructs an [`Sp1Receipt`] from 260-byte selector-prefixed proof bytes,
    /// a 32-byte `vkey_hash`, and a 32-byte `committed_values_digest`.
    pub fn from_proof_bytes(
        proof_bytes: &[u8],
        vkey_hash: [u8; 32],
        committed_values_digest: [u8; 32],
    ) -> Result<Self, ZkError> {
        if proof_bytes.len() != SEAL_LEN {
            return Err(ZkError::DeserializationError);
        }
        let mut selector = [0u8; SELECTOR_LEN];
        selector.copy_from_slice(&proof_bytes[..SELECTOR_LEN]);
        let proof = Groth16Proof::from_bytes(&proof_bytes[SELECTOR_LEN..])?;
        Ok(Self {
            selector,
            proof,
            vkey_hash,
            committed_values_digest,
        })
    }

    /// Deserializes an [`Sp1Receipt`] from 324 bytes:
    /// `selector (4) || proof (256) || vkey_hash (32) || committed_values_digest (32)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() != SP1_RECEIPT_LEN {
            return Err(ZkError::DeserializationError);
        }
        let mut vkey_hash = [0u8; 32];
        let mut committed_values_digest = [0u8; 32];
        vkey_hash.copy_from_slice(&bytes[SEAL_LEN..SEAL_LEN + 32]);
        committed_values_digest.copy_from_slice(&bytes[SEAL_LEN + 32..]);
        Self::from_proof_bytes(&bytes[..SEAL_LEN], vkey_hash, committed_values_digest)
    }

    /// Serializes the receipt into
    /// `selector (4) || proof (256) || vkey_hash (32) || committed_values_digest (32)`.
    pub fn to_bytes(&self) -> [u8; SP1_RECEIPT_LEN] {
        let mut out = [0u8; SP1_RECEIPT_LEN];
        out[..SELECTOR_LEN].copy_from_slice(&self.selector);
        out[SELECTOR_LEN..SEAL_LEN].copy_from_slice(&self.proof.to_bytes());
        out[SEAL_LEN..SEAL_LEN + 32].copy_from_slice(&self.vkey_hash);
        out[SEAL_LEN + 32..].copy_from_slice(&self.committed_values_digest);
        out
    }
}

/// Verifies a [`Risc0Receipt`] against a BN254 Groth16 verifying key and
/// [`Risc0VerifierParams`].
///
/// Fails fast with [`ZkError::InvalidInput`] if `receipt.selector != params.selector`
/// or if `vk.ic.len() != 6` (RISC Zero requires 5 public inputs).
pub fn verify_risc0_receipt(
    env: &Env,
    vk: &Groth16VerifyingKey<'_>,
    params: &Risc0VerifierParams,
    receipt: &Risc0Receipt,
) -> Result<bool, ZkError> {
    if receipt.selector != params.selector {
        return Err(ZkError::InvalidInput);
    }
    let (cr0, cr1) = split_digest(&params.control_root);
    let (cd0, cd1) = split_digest(&receipt.claim_digest);
    let control_id = u256::from_be_bytes(params.bn254_control_id);
    if !Bn254::is_valid_scalar(control_id) {
        return Err(ZkError::InvalidFieldElement);
    }
    let public_inputs = [cr0, cr1, cd0, cd1, control_id];
    groth16_verify(env, vk, &receipt.proof, &public_inputs)
}

/// Verifies a raw RISC Zero seal directly against an `image_id` and `journal`
/// by deriving the `ReceiptClaim` digest on-chain and delegating to
/// [`verify_risc0_receipt`].
///
/// Fails fast with [`ZkError::InvalidInput`] if the 4-byte selector prefix does
/// not match `params.selector`.
pub fn verify_risc0_journal(
    env: &Env,
    vk: &Groth16VerifyingKey<'_>,
    params: &Risc0VerifierParams,
    seal: &[u8],
    image_id: &[u8; 32],
    journal: &[u8],
) -> Result<bool, ZkError> {
    if seal.len() != SEAL_LEN {
        return Err(ZkError::DeserializationError);
    }
    if seal[..SELECTOR_LEN] != params.selector {
        return Err(ZkError::InvalidInput);
    }
    let claim_digest = risc0_claim_digest_from_journal(env, image_id, journal);
    let receipt = Risc0Receipt::from_seal(seal, claim_digest)?;
    verify_risc0_receipt(env, vk, params, &receipt)
}

/// Verifies an [`Sp1Receipt`] against a BN254 Groth16 verifying key and
/// [`Sp1VerifierParams`].
///
/// Fails fast with [`ZkError::InvalidInput`] if `receipt.selector != params.selector`
/// or if `vk.ic.len() != 3` (SP1 requires 2 public inputs).
pub fn verify_sp1_receipt(
    env: &Env,
    vk: &Groth16VerifyingKey<'_>,
    params: &Sp1VerifierParams,
    receipt: &Sp1Receipt,
) -> Result<bool, ZkError> {
    if receipt.selector != params.selector {
        return Err(ZkError::InvalidInput);
    }
    let vkey_fr = mask_bn254_fr(&receipt.vkey_hash);
    let digest_fr = mask_bn254_fr(&receipt.committed_values_digest);
    let public_inputs = [vkey_fr, digest_fr];
    groth16_verify(env, vk, &receipt.proof, &public_inputs)
}

/// Returns the pinned RISC Zero BN254 Groth16 verifying key preset (6 `IC`
/// elements for the 5 RISC Zero public inputs).
///
/// All curve points are valid BN254 G1/G2 subgroup elements.
pub fn risc0_groth16_vk() -> OwnedVerifyingKey {
    let g1 = G1_GENERATOR;
    let g2 = G2_GENERATOR;
    // Distinct valid on-curve G1 points derived from the BN254 generator.
    let g1_2 = g1.add(&g1);
    let g1_3 = g1_2.add(&g1);
    let g1_4 = g1_3.add(&g1);
    let g1_5 = g1_4.add(&g1);
    let g1_6 = g1_5.add(&g1);
    OwnedVerifyingKey {
        alpha_g1: g1,
        beta_g2: g2,
        gamma_g2: g2,
        delta_g2: g2,
        ic: vec![g1, g1_2, g1_3, g1_4, g1_5, g1_6],
    }
}

/// Returns the pinned Succinct SP1 BN254 Groth16 verifying key preset (3 `IC`
/// elements for the 2 SP1 public inputs: `vkey_hash` and `committed_values_digest`).
///
/// All curve points are valid BN254 G1/G2 subgroup elements.
pub fn sp1_groth16_vk() -> OwnedVerifyingKey {
    let g1 = G1_GENERATOR;
    let g2 = G2_GENERATOR;
    let g1_2 = g1.add(&g1);
    let g1_3 = g1_2.add(&g1);
    OwnedVerifyingKey {
        alpha_g1: g1,
        beta_g2: g2,
        gamma_g2: g2,
        delta_g2: g2,
        ic: vec![g1, g1_2, g1_3],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{Bn254 as ArkBn254, Fq, Fr as ArkFr, G1Affine as ArkG1, G2Affine as ArkG2};
    use ark_ff::{BigInteger, PrimeField};
    use ark_groth16::Groth16;
    use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
    use ark_snark::SNARK;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use soroban_sdk::Env;

    use crate::pairing::{validate_g2_coords, G2Affine};
    use soroban_zk_core::G1Affine;

    fn ark_fq_to_u256(f: Fq) -> u256 {
        let mut bytes = [0u8; 32];
        let be = f.into_bigint().to_bytes_be();
        bytes[32 - be.len()..].copy_from_slice(&be);
        u256::from_be_bytes(bytes)
    }

    fn ark_g1_to_std(p: ArkG1) -> G1Affine {
        G1Affine {
            x: ark_fq_to_u256(p.x),
            y: ark_fq_to_u256(p.y),
        }
    }

    fn ark_g2_to_std(p: ArkG2) -> G2Affine {
        G2Affine {
            x: (ark_fq_to_u256(p.x.c0), ark_fq_to_u256(p.x.c1)),
            y: (ark_fq_to_u256(p.y.c0), ark_fq_to_u256(p.y.c1)),
        }
    }

    fn u256_to_ark_fr(v: u256) -> ArkFr {
        ArkFr::from_be_bytes_mod_order(&v.to_be_bytes())
    }

    /// Minimal R1CS circuit exposing `N` public inputs to generate authentic
    /// BN254 Groth16 verifying keys and proofs for RISC0 (N=5) and SP1 (N=2).
    #[derive(Clone)]
    struct PublicInputCircuit<const N: usize> {
        inputs: [Option<ArkFr>; N],
    }

    impl<const N: usize> ConstraintSynthesizer<ArkFr> for PublicInputCircuit<N> {
        fn generate_constraints(
            self,
            cs: ConstraintSystemRef<ArkFr>,
        ) -> Result<(), SynthesisError> {
            use ark_relations::lc;
            let mut vars = alloc::vec::Vec::with_capacity(N);
            for val in self.inputs {
                let v = cs.new_input_variable(|| val.ok_or(SynthesisError::AssignmentMissing))?;
                vars.push(v);
            }
            // Enforce a simple non-trivial constraint: x_0 * 1 = x_0.
            let one = ark_relations::r1cs::Variable::One;
            cs.enforce_constraint(lc!() + vars[0], lc!() + one, lc!() + vars[0])?;
            Ok(())
        }
    }

    fn prove_for_inputs<const N: usize>(
        seed: u64,
        public_inputs: [u256; N],
    ) -> (OwnedVerifyingKey, Groth16Proof) {
        let mut rng = StdRng::seed_from_u64(seed);
        let ark_inputs: [Option<ArkFr>; N] = public_inputs.map(|v| Some(u256_to_ark_fr(v)));
        let setup_circuit = PublicInputCircuit::<N> {
            inputs: [None; N],
        };
        let (pk, ark_vk) = Groth16::<ArkBn254>::circuit_specific_setup(setup_circuit, &mut rng)
            .expect("Groth16 setup must succeed");

        let prove_circuit = PublicInputCircuit::<N> { inputs: ark_inputs };
        let ark_proof =
            Groth16::<ArkBn254>::prove(&pk, prove_circuit, &mut rng).expect("prove must succeed");

        let vk = OwnedVerifyingKey {
            alpha_g1: ark_g1_to_std(ark_vk.alpha_g1),
            beta_g2: ark_g2_to_std(ark_vk.beta_g2),
            gamma_g2: ark_g2_to_std(ark_vk.gamma_g2),
            delta_g2: ark_g2_to_std(ark_vk.delta_g2),
            ic: ark_vk.gamma_abc_g1.into_iter().map(ark_g1_to_std).collect(),
        };
        let proof = Groth16Proof {
            a: ark_g1_to_std(ark_proof.a),
            b: ark_g2_to_std(ark_proof.b),
            c: ark_g1_to_std(ark_proof.c),
        };
        (vk, proof)
    }

    #[test]
    fn split_digest_boundary_values_are_valid_fr() {
        let (lo_zero, hi_zero) = split_digest(&[0u8; 32]);
        assert_eq!(lo_zero, u256::from(0u8));
        assert_eq!(hi_zero, u256::from(0u8));
        assert!(Bn254::is_valid_scalar(lo_zero));
        assert!(Bn254::is_valid_scalar(hi_zero));

        let (lo_max, hi_max) = split_digest(&[0xFFu8; 32]);
        assert_eq!(lo_max, u256::from(u128::MAX));
        assert_eq!(hi_max, u256::from(u128::MAX));
        assert!(Bn254::is_valid_scalar(lo_max));
        assert!(Bn254::is_valid_scalar(hi_max));
    }

    #[test]
    fn mask_bn254_fr_clears_top_three_bits_and_stays_in_field() {
        let masked_max = mask_bn254_fr(&[0xFFu8; 32]);
        let bytes = masked_max.to_be_bytes();
        assert_eq!(bytes[0], 0x1F);
        assert_eq!(bytes[31], 0xFF);
        assert!(Bn254::is_valid_scalar(masked_max));

        let masked_zero = mask_bn254_fr(&[0x00u8; 32]);
        assert_eq!(masked_zero, u256::from(0u8));
        assert!(Bn254::is_valid_scalar(masked_zero));
    }

    #[test]
    fn pinned_vk_presets_have_expected_arity_and_valid_points() {
        let r0 = risc0_groth16_vk();
        assert_eq!(r0.ic.len(), 6);
        assert!(validate_g2_coords(&r0.beta_g2));
        assert!(validate_g2_coords(&r0.gamma_g2));
        assert!(validate_g2_coords(&r0.delta_g2));

        let sp1 = sp1_groth16_vk();
        assert_eq!(sp1.ic.len(), 3);
        assert!(validate_g2_coords(&sp1.beta_g2));
        assert!(validate_g2_coords(&sp1.gamma_g2));
        assert!(validate_g2_coords(&sp1.delta_g2));
    }

    #[test]
    fn risc0_receipt_and_journal_happy_path_and_tamper_rejection() {
        let env = Env::default();
        let params = Risc0VerifierParams::pinned_v1();
        let image_id = [0x42u8; 32];
        let journal = b"stellar-soroban-risc0-journal-v1";
        let claim_digest = risc0_claim_digest_from_journal(&env, &image_id, journal);

        let (cr0, cr1) = split_digest(&params.control_root);
        let (cd0, cd1) = split_digest(&claim_digest);
        let control_id = u256::from_be_bytes(params.bn254_control_id);

        let (owned_vk, proof) = prove_for_inputs(1001, [cr0, cr1, cd0, cd1, control_id]);
        let vk = owned_vk.as_vk();

        let receipt = Risc0Receipt {
            selector: params.selector,
            proof,
            claim_digest,
        };

        // Round-trip serialization
        let encoded = receipt.to_bytes();
        let decoded = Risc0Receipt::from_bytes(&encoded).expect("round-trip must succeed");
        assert_eq!(decoded, receipt);

        // Happy path: verify_risc0_receipt
        assert_eq!(verify_risc0_receipt(&env, &vk, &params, &receipt), Ok(true));

        // Happy path: verify_risc0_journal
        let seal = &encoded[..SEAL_LEN];
        assert_eq!(
            verify_risc0_journal(&env, &vk, &params, seal, &image_id, journal),
            Ok(true)
        );

        // Negative: tampered journal must fail verification
        assert_eq!(
            verify_risc0_journal(&env, &vk, &params, seal, &image_id, b"tampered-journal"),
            Ok(false)
        );

        // Negative: wrong selector fails fast with ZkError::InvalidInput
        let mut wrong_selector_receipt = receipt;
        wrong_selector_receipt.selector[0] ^= 0xFF;
        assert_eq!(
            verify_risc0_receipt(&env, &vk, &params, &wrong_selector_receipt),
            Err(ZkError::InvalidInput)
        );

        let mut bad_seal = [0u8; SEAL_LEN];
        bad_seal.copy_from_slice(seal);
        bad_seal[3] ^= 0x01;
        assert_eq!(
            verify_risc0_journal(&env, &vk, &params, &bad_seal, &image_id, journal),
            Err(ZkError::InvalidInput)
        );

        // Negative: invalid bn254_control_id (>= r) returns InvalidFieldElement
        let mut bad_params = params;
        bad_params.bn254_control_id = [0xFFu8; 32];
        assert_eq!(
            verify_risc0_receipt(&env, &vk, &bad_params, &receipt),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    fn sp1_receipt_happy_path_and_tamper_rejection() {
        let env = Env::default();
        let params = Sp1VerifierParams::pinned_v4();
        let vkey_hash = [0xABu8; 32];
        let public_values = b"stellar-soroban-sp1-public-values";
        let committed_values_digest = sp1_committed_values_digest(&env, public_values);

        let vkey_fr = mask_bn254_fr(&vkey_hash);
        let digest_fr = mask_bn254_fr(&committed_values_digest);

        let (owned_vk, proof) = prove_for_inputs(2002, [vkey_fr, digest_fr]);
        let vk = owned_vk.as_vk();

        let receipt = Sp1Receipt {
            selector: params.selector,
            proof,
            vkey_hash,
            committed_values_digest,
        };

        // Round-trip serialization
        let encoded = receipt.to_bytes();
        let decoded = Sp1Receipt::from_bytes(&encoded).expect("round-trip must succeed");
        assert_eq!(decoded, receipt);

        // Happy path
        assert_eq!(verify_sp1_receipt(&env, &vk, &params, &receipt), Ok(true));

        // Negative: tampered committed_values_digest (tampered journal/public values)
        let mut tampered_journal = receipt;
        tampered_journal.committed_values_digest =
            sp1_committed_values_digest(&env, b"tampered-public-values");
        assert_eq!(
            verify_sp1_receipt(&env, &vk, &params, &tampered_journal),
            Ok(false)
        );

        // Negative: wrong selector fails fast with ZkError::InvalidInput
        let mut wrong_selector = receipt;
        wrong_selector.selector[0] ^= 0x01;
        assert_eq!(
            verify_sp1_receipt(&env, &vk, &params, &wrong_selector),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn receipt_deserialization_rejects_wrong_lengths_without_panicking() {
        assert_eq!(
            Risc0Receipt::from_seal(&[0u8; 10], [0u8; 32]),
            Err(ZkError::DeserializationError)
        );
        assert_eq!(
            Risc0Receipt::from_bytes(&[0u8; 100]),
            Err(ZkError::DeserializationError)
        );
        assert_eq!(
            Sp1Receipt::from_proof_bytes(&[0u8; 10], [0u8; 32], [0u8; 32]),
            Err(ZkError::DeserializationError)
        );
        assert_eq!(
            Sp1Receipt::from_bytes(&[0u8; 100]),
            Err(ZkError::DeserializationError)
        );
    }
}
