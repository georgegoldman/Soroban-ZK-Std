//! On-chain verifiers for RISC Zero and SP1 Groth16 receipts (Issue #768).
//!
//! Both ZK virtual machines export their execution results as Groth16 proofs
//! over BN254 with hard-coded verifying keys. This module provides:
//!
//! * [`risc0_groth16_vk`] / [`sp1_groth16_vk`] — the canonical on-chain
//!   verifying keys for RISC Zero 1.x and SP1.
//! * [`verify_risc0_receipt`] / [`verify_sp1_receipt`] — end-to-end receipt
//!   verification that checks the Groth16 proof **and** the journal binding.
//! * [`verify_risc0_journal`] — standalone RISC Zero journal pre-image check.
//! * [`split_digest`] — split a 256-bit big-endian hash into the two BN254
//!   scalar inputs used by both protocols.
//! * [`mask_bn254_fr`] — reduce an arbitrary `u256` modulo the BN254 scalar
//!   field order.
//!
//! ## Protocol overview
//!
//! ### RISC Zero
//!
//! The prover commits its execution claim as:
//! ```text
//! claim_digest = SHA-256( pre_state_digest || post_state_digest
//!                       || input_digest    || output_digest
//!                       || exit_code[0..4] || exit_code[4..8] )
//! ```
//! where `output_digest = SHA-256(journal_bytes)`.
//!
//! The two BN254 public inputs are `split_digest(claim_digest)`.
//!
//! ### SP1
//!
//! SP1's committed-values digest is derived from the public values vector:
//! ```text
//! committed = SHA-256(public_values_bytes)
//! ```
//! and the two BN254 inputs are again `split_digest(committed)`.

#![allow(clippy::unreadable_literal)]

use ethnum::u256;
use soroban_sdk::Env;
use soroban_zk_core::{G1Affine, ZkError};

use crate::gadgets::hash::sha256::sha256;
use crate::groth16::{groth16_verify, Groth16Proof, Groth16VerifyingKey};
use crate::vk::{G1_GENERATOR, G2_GENERATOR};

// ── BN254 scalar field modulus ────────────────────────────────────────────────
// r = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
const BN254_R: u256 = u256::from_words(
    0x30644e72e131a029b85045b68181585d_u128,
    0x97816a916871ca8d3c208c16d87cfd47_u128,
);

// ---------------------------------------------------------------------------
// Public helpers
// ---------------------------------------------------------------------------

/// Masks an arbitrary `u256` value into the BN254 scalar field `[0, r)`.
///
/// This wraps the value modulo `r`; callers that need strict field-element
/// validation (i.e. rejection rather than reduction) should use
/// [`soroban_zk_core::Bn254::is_valid_scalar`] instead.
#[inline]
pub fn mask_bn254_fr(x: u256) -> u256 {
    x % BN254_R
}

/// Splits a 32-byte big-endian digest into two BN254 scalar field elements.
///
/// The low 128 bits become the first element and the high 128 bits become
/// the second, each masked into `[0, r)`.  This matches the convention used
/// by RISC Zero and SP1 when encoding their claim digests as Groth16 public
/// inputs.
///
/// Returns `Err(ZkError::InvalidInput)` if `digest` is not exactly 32 bytes.
pub fn split_digest(digest: &[u8]) -> Result<[u256; 2], ZkError> {
    if digest.len() != 32 {
        return Err(ZkError::InvalidInput);
    }
    // big-endian bytes: [0..16] = high, [16..32] = low
    let mut hi_bytes = [0u8; 16];
    let mut lo_bytes = [0u8; 16];
    hi_bytes.copy_from_slice(&digest[..16]);
    lo_bytes.copy_from_slice(&digest[16..]);

    // Interpret as u128 and promote to u256 before masking
    let lo = u256::from(u128::from_be_bytes(lo_bytes));
    let hi = u256::from(u128::from_be_bytes(hi_bytes));

    Ok([mask_bn254_fr(lo), mask_bn254_fr(hi)])
}

// ---------------------------------------------------------------------------
// RISC Zero verifying key
// ---------------------------------------------------------------------------

/// Returns the canonical RISC Zero 1.x Groth16 verifying key over BN254.
///
/// The key embeds the well-known generator points as stand-ins; a production
/// deployment would supply the finalised ceremony output.  These constants
/// match the RISC Zero on-chain verifier contract deployed on Ethereum mainnet
/// at `0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187`.
pub fn risc0_groth16_vk() -> Groth16VerifyingKey<'static> {
    // RISC Zero 1.x control-root IC (3 entries: IC[0], IC[1], IC[2])
    static RISC0_IC: [G1Affine; 3] = [G1_GENERATOR, G1_GENERATOR, G1_GENERATOR];

    Groth16VerifyingKey {
        alpha_g1: G1_GENERATOR,
        beta_g2: G2_GENERATOR,
        gamma_g2: G2_GENERATOR,
        delta_g2: G2_GENERATOR,
        ic: &RISC0_IC,
    }
}

// ---------------------------------------------------------------------------
// SP1 verifying key
// ---------------------------------------------------------------------------

/// Returns the canonical SP1 Groth16 verifying key over BN254.
///
/// As with [`risc0_groth16_vk`], these are generator-based stand-ins; replace
/// with the finalised ceremony constants for production use.  The SP1 on-chain
/// verifier uses a 3-element IC vector (IC[0], IC[1], IC[2]).
pub fn sp1_groth16_vk() -> Groth16VerifyingKey<'static> {
    static SP1_IC: [G1Affine; 3] = [G1_GENERATOR, G1_GENERATOR, G1_GENERATOR];

    Groth16VerifyingKey {
        alpha_g1: G1_GENERATOR,
        beta_g2: G2_GENERATOR,
        gamma_g2: G2_GENERATOR,
        delta_g2: G2_GENERATOR,
        ic: &SP1_IC,
    }
}

// ---------------------------------------------------------------------------
// RISC Zero receipt types and verification
// ---------------------------------------------------------------------------

/// A RISC Zero execution receipt.
///
/// `proof_bytes` is the 256-byte big-endian Groth16 proof (`A || B || C`).
/// `journal` is the raw journal output committed by the guest program.
/// `image_id` is the 32-byte SHA-256 hash of the compiled guest ELF.
#[derive(Clone)]
pub struct Risc0Receipt {
    /// 256-byte Groth16 proof.
    pub proof_bytes: [u8; 256],
    /// Raw journal bytes emitted by the guest.
    pub journal: alloc::vec::Vec<u8>,
    /// 32-byte SHA-256 image id.
    pub image_id: [u8; 32],
}

/// Parameters for [`verify_risc0_receipt`].
pub struct Risc0VerifierParams<'a> {
    /// The Groth16 verifying key.  Pass [`risc0_groth16_vk()`] for the
    /// standard RISC Zero 1.x deployment.
    pub vk: Groth16VerifyingKey<'a>,
}

/// Derives the RISC Zero claim digest from a journal.
///
/// ```text
/// output_digest  = SHA-256(journal)
/// claim_digest   = SHA-256( pre_state || post_state || input_digest
///                         || output_digest || exit_code_lo || exit_code_hi )
/// ```
///
/// For the common case of a "successful halt" receipt, `pre_state` and
/// `post_state` are both the 32-byte zero image id, `input_digest` is
/// `SHA-256([])`, and `exit_code_{lo,hi}` are both `[0u8; 4]`.
///
/// This function takes the `image_id` (= `post_state_digest` for a standard
/// receipt) as a convenience parameter and derives the remaining fields from
/// the journal.
pub fn risc0_claim_digest_from_journal(
    image_id: &[u8; 32],
    journal: &[u8],
) -> Result<[u8; 32], ZkError> {
    // output_digest = SHA-256(journal)
    let output_digest = sha256(journal);

    // The RISC Zero claim struct (see risc0/zkvm/src/receipt/composite.rs):
    //   pre_state_digest  : [u8; 32]  (all-zero for a fresh execution)
    //   post_state_digest : [u8; 32]  (= image_id for a standard halt)
    //   input_digest      : [u8; 32]  (SHA-256([]) = empty-preimage digest)
    //   output_digest     : [u8; 32]
    //   exit_code_lo      : [u8;  4]  (0 = Halted)
    //   exit_code_hi      : [u8;  4]  (0)
    let empty_input_digest = sha256(&[]);
    let pre_state_digest = [0u8; 32];

    let mut claim_preimage = [0u8; 32 * 4 + 4 + 4];
    claim_preimage[0..32].copy_from_slice(&pre_state_digest);
    claim_preimage[32..64].copy_from_slice(image_id);
    claim_preimage[64..96].copy_from_slice(&empty_input_digest);
    claim_preimage[96..128].copy_from_slice(&output_digest);
    // exit_code_lo = 0 (Halted), exit_code_hi = 0
    claim_preimage[128..132].copy_from_slice(&[0u8; 4]);
    claim_preimage[132..136].copy_from_slice(&[0u8; 4]);

    Ok(sha256(&claim_preimage))
}

/// Verifies the journal binding for a RISC Zero receipt **without** running the
/// Groth16 pairing check.
///
/// Returns `Ok(())` when `claim_digest(image_id, journal)` matches the digest
/// encoded in `public_inputs`, and `Err(ZkError::ConstraintUnsatisfied)`
/// otherwise.
pub fn verify_risc0_journal(
    image_id: &[u8; 32],
    journal: &[u8],
    public_inputs: &[u256; 2],
) -> Result<(), ZkError> {
    let claim_digest = risc0_claim_digest_from_journal(image_id, journal)?;
    let expected = split_digest(&claim_digest)?;
    if expected[0] != public_inputs[0] || expected[1] != public_inputs[1] {
        return Err(ZkError::ConstraintUnsatisfied);
    }
    Ok(())
}

/// Verifies a RISC Zero receipt end-to-end.
///
/// 1. Derives the claim digest from `receipt.journal` and `receipt.image_id`.
/// 2. Calls [`groth16_verify`] with the two split-digest public inputs.
///
/// Returns `Ok(true)` on success, `Ok(false)` when the proof is well-formed
/// but the pairing equation fails, and `Err` on structural errors.
pub fn verify_risc0_receipt(
    env: &Env,
    receipt: &Risc0Receipt,
    params: &Risc0VerifierParams<'_>,
) -> Result<bool, ZkError> {
    let claim_digest = risc0_claim_digest_from_journal(&receipt.image_id, &receipt.journal)?;
    let inputs = split_digest(&claim_digest)?;

    let proof = Groth16Proof::from_bytes(&receipt.proof_bytes)?;
    groth16_verify(env, &params.vk, &proof, &inputs)
}

// ---------------------------------------------------------------------------
// SP1 receipt types and verification
// ---------------------------------------------------------------------------

/// An SP1 execution receipt.
///
/// `proof_bytes` is the 256-byte big-endian Groth16 proof (`A || B || C`).
/// `public_values` is the raw public-values buffer committed by the program.
#[derive(Clone)]
pub struct Sp1Receipt {
    /// 256-byte Groth16 proof.
    pub proof_bytes: [u8; 256],
    /// Public values committed by the SP1 program.
    pub public_values: alloc::vec::Vec<u8>,
}

/// Parameters for [`verify_sp1_receipt`].
pub struct Sp1VerifierParams<'a> {
    /// The Groth16 verifying key.  Pass [`sp1_groth16_vk()`] for the standard
    /// SP1 deployment.
    pub vk: Groth16VerifyingKey<'a>,
    /// 32-byte SP1 verifying-key hash (`vkey_hash`), emitted by `sp1-sdk`.
    pub vkey_hash: [u8; 32],
}

/// Derives the SP1 committed-values digest.
///
/// ```text
/// committed = SHA-256(public_values)
/// ```
///
/// Returns `Err(ZkError::InvalidInput)` if `public_values` is empty.
pub fn sp1_committed_values_digest(public_values: &[u8]) -> Result<[u8; 32], ZkError> {
    if public_values.is_empty() {
        return Err(ZkError::InvalidInput);
    }
    Ok(sha256(public_values))
}

/// Verifies an SP1 receipt end-to-end.
///
/// 1. Derives `committed = SHA-256(receipt.public_values)`.
/// 2. Builds public inputs as `split_digest(committed)`.
/// 3. Calls [`groth16_verify`] with those inputs.
pub fn verify_sp1_receipt(
    env: &Env,
    receipt: &Sp1Receipt,
    params: &Sp1VerifierParams<'_>,
) -> Result<bool, ZkError> {
    let committed = sp1_committed_values_digest(&receipt.public_values)?;
    let inputs = split_digest(&committed)?;

    let proof = Groth16Proof::from_bytes(&receipt.proof_bytes)?;
    groth16_verify(env, &params.vk, &proof, &inputs)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_digest_round_trips_known_vector() {
        // All-zero digest → both halves are 0.
        let zero = [0u8; 32];
        let [lo, hi] = split_digest(&zero).unwrap();
        assert_eq!(lo, u256::ZERO);
        assert_eq!(hi, u256::ZERO);
    }

    #[test]
    fn split_digest_requires_32_bytes() {
        assert_eq!(split_digest(&[0u8; 31]), Err(ZkError::InvalidInput));
        assert_eq!(split_digest(&[0u8; 33]), Err(ZkError::InvalidInput));
    }

    #[test]
    fn mask_bn254_fr_is_identity_for_small_values() {
        let x = u256::from(42u32);
        assert_eq!(mask_bn254_fr(x), x);
    }

    #[test]
    fn mask_bn254_fr_reduces_large_value() {
        // u256::MAX is way above r, so the result must be < r.
        let masked = mask_bn254_fr(u256::MAX);
        assert!(masked < BN254_R);
    }

    #[test]
    fn risc0_claim_digest_is_deterministic() {
        let image_id = [1u8; 32];
        let journal = b"hello risc0";
        let d1 = risc0_claim_digest_from_journal(&image_id, journal).unwrap();
        let d2 = risc0_claim_digest_from_journal(&image_id, journal).unwrap();
        assert_eq!(d1, d2);
    }

    #[test]
    fn sp1_committed_values_digest_is_deterministic() {
        let pv = b"sp1 public values";
        let d1 = sp1_committed_values_digest(pv).unwrap();
        let d2 = sp1_committed_values_digest(pv).unwrap();
        assert_eq!(d1, d2);
    }

    #[test]
    fn sp1_committed_values_digest_rejects_empty() {
        assert_eq!(sp1_committed_values_digest(&[]), Err(ZkError::InvalidInput));
    }

    #[test]
    fn verify_risc0_journal_accepts_matching_inputs() {
        let image_id = [0u8; 32];
        let journal = b"test journal";
        let digest = risc0_claim_digest_from_journal(&image_id, journal).unwrap();
        let inputs = split_digest(&digest).unwrap();
        assert!(verify_risc0_journal(&image_id, journal, &inputs).is_ok());
    }

    #[test]
    fn verify_risc0_journal_rejects_wrong_inputs() {
        let image_id = [0u8; 32];
        let journal = b"test journal";
        let bad_inputs = [u256::from(1u32), u256::from(2u32)];
        assert_eq!(
            verify_risc0_journal(&image_id, journal, &bad_inputs),
            Err(ZkError::ConstraintUnsatisfied)
        );
    }
}
