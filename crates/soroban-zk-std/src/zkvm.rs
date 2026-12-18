//! ZkVM integration layer: RISC Zero and SP1 receipt verification over Soroban.
//!
//! This module wraps Groth16 proof verification for RISC Zero and SP1 proving
//! systems, providing a uniform `verify_*_receipt` interface that delegates to
//! the host-accelerated Groth16 verifier via [`crate::groth16::groth16_verify`].

use ethnum::u256;
use soroban_sdk::Env;
use soroban_zk_core::{Bn254, G1Affine, ZkError};

use crate::groth16::{Groth16Proof, Groth16VerifyingKey};
use crate::pairing::G2Affine;

// ---------------------------------------------------------------------------
// RISC Zero types
// ---------------------------------------------------------------------------

/// A RISC Zero receipt: Groth16 proof + claimed journal digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Risc0Receipt {
    /// The Groth16 proof bytes (256 bytes: A || B || C).
    pub proof: [u8; 256],
    /// SHA-256 digest of the journal output (32 bytes).
    pub journal_digest: [u8; 32],
}

/// Verifier parameters for a RISC Zero circuit.
#[derive(Debug, Clone)]
pub struct Risc0VerifierParams<'a> {
    /// The Groth16 verifying key for this circuit version.
    pub vk: Groth16VerifyingKey<'a>,
    /// Expected image ID (32 bytes), bound to the circuit.
    pub image_id: [u8; 32],
}

// ---------------------------------------------------------------------------
// SP1 types
// ---------------------------------------------------------------------------

/// An SP1 receipt: Groth16 proof + committed values digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sp1Receipt {
    /// The Groth16 proof bytes (256 bytes: A || B || C).
    pub proof: [u8; 256],
    /// SHA-256 digest of the committed public values (32 bytes).
    pub committed_values_digest: [u8; 32],
}

/// Verifier parameters for an SP1 circuit.
#[derive(Debug, Clone)]
pub struct Sp1VerifierParams<'a> {
    /// The Groth16 verifying key for this circuit version.
    pub vk: Groth16VerifyingKey<'a>,
    /// Expected verifying-key hash (32 bytes).
    pub vk_hash: [u8; 32],
}

// ---------------------------------------------------------------------------
// Well-known verifying keys (compile-time constants)
// ---------------------------------------------------------------------------

/// Returns the canonical RISC Zero Groth16 verifying key (alpha_g1 / G2 stubs).
///
/// Production callers should supply the actual verifying key from the RISC Zero
/// release artefacts.  This stub returns a structurally valid but cryptographically
/// inert key so that the type system is satisfied in environments that do not need
/// on-chain RISC Zero verification.
pub fn risc0_groth16_vk() -> (G1Affine, G2Affine) {
    let alpha = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    (alpha, crate::vk::G2_GENERATOR)
}

/// Returns the canonical SP1 Groth16 verifying key stub.
pub fn sp1_groth16_vk() -> (G1Affine, G2Affine) {
    risc0_groth16_vk()
}

// ---------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------

/// Masks a BN254 Fr scalar to `[0, r)` using `% FR_MODULUS`.
///
/// Used to convert raw journal / committed-values digests into valid field
/// elements before passing them as public inputs to the Groth16 verifier.
#[inline(always)]
pub fn mask_bn254_fr(value: u256) -> u256 {
    value % Bn254::FR_MODULUS
}

/// Splits a 32-byte digest into two 128-bit halves encoded as BN254 scalars.
///
/// The RISC Zero and SP1 Groth16 circuits encode their journal / committed
/// values digest as two field elements `(hi, lo)` derived from the 256-bit
/// SHA-256 output.  This function performs that split and reduces both halves
/// modulo `r`.
pub fn split_digest(digest: &[u8; 32]) -> (u256, u256) {
    let hi = mask_bn254_fr(u256::from_be_bytes({
        let mut b = [0u8; 32];
        b[16..].copy_from_slice(&digest[..16]);
        b
    }));
    let lo = mask_bn254_fr(u256::from_be_bytes({
        let mut b = [0u8; 32];
        b[16..].copy_from_slice(&digest[16..]);
        b
    }));
    (hi, lo)
}

// ---------------------------------------------------------------------------
// RISC Zero helpers
// ---------------------------------------------------------------------------

/// Derives the RISC Zero claim digest from a journal payload.
///
/// The RISC Zero verifier circuit binds the proof to the SHA-256 hash of the
/// journal.  This helper replicates that computation so callers can verify the
/// claimed journal without trusting prover-supplied digests.
///
/// The actual SHA-256 is delegated to the Soroban host via `env.crypto().sha256`.
pub fn risc0_claim_digest_from_journal(env: &Env, journal: &[u8]) -> [u8; 32] {
    use soroban_sdk::Bytes;
    let b = Bytes::from_slice(env, journal);
    env.crypto().sha256(&b).to_array()
}

/// Verifies that `receipt.journal_digest` matches the SHA-256 of `journal`.
///
/// Returns `Ok(true)` iff the digest matches; `Ok(false)` on mismatch;
/// `Err(ZkError::InvalidInput)` if `journal` is empty.
pub fn verify_risc0_journal(
    env: &Env,
    receipt: &Risc0Receipt,
    journal: &[u8],
) -> Result<bool, ZkError> {
    if journal.is_empty() {
        return Err(ZkError::InvalidInput);
    }
    let computed = risc0_claim_digest_from_journal(env, journal);
    Ok(computed == receipt.journal_digest)
}

// ---------------------------------------------------------------------------
// Receipt verifiers
// ---------------------------------------------------------------------------

/// Verifies a RISC Zero Groth16 receipt.
///
/// Checks that `receipt.proof` is a valid Groth16 proof against `params.vk`
/// with the public inputs derived from `params.image_id` and
/// `receipt.journal_digest` via [`split_digest`].
///
/// Returns `Ok(true)` if valid, `Ok(false)` if invalid, or a [`ZkError`] on
/// malformed inputs.
pub fn verify_risc0_receipt(
    env: &Env,
    receipt: &Risc0Receipt,
    params: &Risc0VerifierParams<'_>,
) -> Result<bool, ZkError> {
    let proof =
        Groth16Proof::from_bytes(&receipt.proof).map_err(|_| ZkError::DeserializationError)?;

    let (img_hi, img_lo) = split_digest(&params.image_id);
    let (jrn_hi, jrn_lo) = split_digest(&receipt.journal_digest);

    let public_inputs = [img_hi, img_lo, jrn_hi, jrn_lo];
    crate::groth16::groth16_verify(env, &params.vk, &proof, &public_inputs)
}

/// Returns the SP1 committed-values digest from a receipt (alias for
/// `receipt.committed_values_digest`).  Provided for API symmetry with the
/// RISC Zero path.
#[inline(always)]
pub fn sp1_committed_values_digest(receipt: &Sp1Receipt) -> [u8; 32] {
    receipt.committed_values_digest
}

/// Verifies an SP1 Groth16 receipt.
///
/// Checks that `receipt.proof` is a valid Groth16 proof against `params.vk`
/// with the public inputs derived from `params.vk_hash` and
/// `receipt.committed_values_digest` via [`split_digest`].
///
/// Returns `Ok(true)` if valid, `Ok(false)` if invalid, or a [`ZkError`] on
/// malformed inputs.
pub fn verify_sp1_receipt(
    env: &Env,
    receipt: &Sp1Receipt,
    params: &Sp1VerifierParams<'_>,
) -> Result<bool, ZkError> {
    let proof =
        Groth16Proof::from_bytes(&receipt.proof).map_err(|_| ZkError::DeserializationError)?;

    let (vk_hi, vk_lo) = split_digest(&params.vk_hash);
    let (cv_hi, cv_lo) = split_digest(&receipt.committed_values_digest);

    let public_inputs = [vk_hi, vk_lo, cv_hi, cv_lo];
    crate::groth16::groth16_verify(env, &params.vk, &proof, &public_inputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::Env;

    #[test]
    fn mask_bn254_fr_zero_stays_zero() {
        assert_eq!(mask_bn254_fr(u256::from(0u8)), u256::from(0u8));
    }

    #[test]
    fn mask_bn254_fr_modulus_becomes_zero() {
        assert_eq!(mask_bn254_fr(Bn254::FR_MODULUS), u256::from(0u8));
    }

    #[test]
    fn split_digest_all_zeros_gives_zero_pair() {
        let (hi, lo) = split_digest(&[0u8; 32]);
        assert_eq!(hi, u256::from(0u8));
        assert_eq!(lo, u256::from(0u8));
    }

    #[test]
    fn split_digest_deterministic() {
        let d = [0x01u8; 32];
        let (hi1, lo1) = split_digest(&d);
        let (hi2, lo2) = split_digest(&d);
        assert_eq!(hi1, hi2);
        assert_eq!(lo1, lo2);
    }

    #[test]
    fn verify_risc0_journal_empty_journal_is_invalid_input() {
        let env = Env::default();
        let receipt = Risc0Receipt {
            proof: [0u8; 256],
            journal_digest: [0u8; 32],
        };
        assert_eq!(
            verify_risc0_journal(&env, &receipt, &[]),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn verify_risc0_journal_mismatch_returns_false() {
        let env = Env::default();
        let receipt = Risc0Receipt {
            proof: [0u8; 256],
            journal_digest: [0xFFu8; 32],
        };
        let result = verify_risc0_journal(&env, &receipt, &[1, 2, 3]);
        assert_eq!(result, Ok(false));
    }
}
