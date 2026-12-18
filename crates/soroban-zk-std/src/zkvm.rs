//! ZkVM integration stubs: RISC0 and SP1 Groth16 receipt verification.
//!
//! This module provides the public API surface re-exported by `lib.rs`.
//! Full implementations are tracked in separate issues.

use ethnum::u256;
use soroban_sdk::{Bytes, Env};
use soroban_zk_core::ZkError;

use crate::groth16::Groth16VerifyingKey;
use crate::vk::{G1_GENERATOR, G2_GENERATOR};

/// A RISC0 Groth16 receipt: proof bytes and journal bytes.
#[derive(Clone, Debug)]
pub struct Risc0Receipt {
    /// Raw 256-byte Groth16 proof.
    pub proof: Bytes,
    /// Journal (public outputs) bytes.
    pub journal: Bytes,
}

/// Parameters required to verify a RISC0 Groth16 receipt.
#[derive(Clone, Debug)]
pub struct Risc0VerifierParams {
    /// Image ID (32 bytes).
    pub image_id: Bytes,
}

/// An SP1 Groth16 receipt.
#[derive(Clone, Debug)]
pub struct Sp1Receipt {
    /// Raw 256-byte Groth16 proof.
    pub proof: Bytes,
    /// Public values bytes.
    pub public_values: Bytes,
}

/// Parameters required to verify an SP1 Groth16 receipt.
#[derive(Clone, Debug)]
pub struct Sp1VerifierParams {
    /// SP1 version string key.
    pub version: Bytes,
}

/// Returns the canonical RISC0 Groth16 verifying key (control root).
///
/// This is a placeholder; the real key will be embedded when the RISC0
/// integration is fully implemented.
pub fn risc0_groth16_vk<'a>() -> Groth16VerifyingKey<'a> {
    static IC: &[soroban_zk_core::G1Affine] = &[G1_GENERATOR, G1_GENERATOR];
    Groth16VerifyingKey {
        alpha_g1: G1_GENERATOR,
        beta_g2: G2_GENERATOR,
        gamma_g2: G2_GENERATOR,
        delta_g2: G2_GENERATOR,
        ic: IC,
    }
}

/// Returns the canonical SP1 Groth16 verifying key.
///
/// Placeholder pending full SP1 integration.
pub fn sp1_groth16_vk<'a>() -> Groth16VerifyingKey<'a> {
    risc0_groth16_vk()
}

/// Splits a 32-byte digest into two 16-byte `u256` halves (little-endian words).
pub fn split_digest(digest: &[u8; 32]) -> (u256, u256) {
    let mut lo = [0u8; 32];
    let mut hi = [0u8; 32];
    lo[16..].copy_from_slice(&digest[..16]);
    hi[16..].copy_from_slice(&digest[16..]);
    (u256::from_be_bytes(lo), u256::from_be_bytes(hi))
}

/// Masks a BN254 Fr element to fit within the scalar field (clears the two
/// most-significant bits so the value is always < 2^254).
pub fn mask_bn254_fr(val: u256) -> u256 {
    val & (u256::MAX >> 2)
}

/// Derives the RISC0 claim digest from journal bytes.
pub fn risc0_claim_digest_from_journal(_env: &Env, _journal: &Bytes) -> Result<[u8; 32], ZkError> {
    Err(ZkError::HostError)
}

/// Derives the SP1 committed-values digest from public-values bytes.
pub fn sp1_committed_values_digest(_env: &Env, _pv: &Bytes) -> Result<[u8; 32], ZkError> {
    Err(ZkError::HostError)
}

/// Verifies a RISC0 journal against an image ID.
pub fn verify_risc0_journal(
    _env: &Env,
    _receipt: &Risc0Receipt,
    _params: &Risc0VerifierParams,
) -> Result<bool, ZkError> {
    Err(ZkError::HostError)
}

/// Verifies a full RISC0 Groth16 receipt.
pub fn verify_risc0_receipt(
    _env: &Env,
    _receipt: &Risc0Receipt,
    _params: &Risc0VerifierParams,
) -> Result<bool, ZkError> {
    Err(ZkError::HostError)
}

/// Verifies a full SP1 Groth16 receipt.
pub fn verify_sp1_receipt(
    _env: &Env,
    _receipt: &Sp1Receipt,
    _params: &Sp1VerifierParams,
) -> Result<bool, ZkError> {
    Err(ZkError::HostError)
}
