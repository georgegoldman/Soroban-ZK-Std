//! Core Groth16 zero-knowledge proof verifier over the BN254 curve.
//!
//! This module provides [`Groth16Verifier`], a lightweight host-side wrapper
//! around [`ark_groth16`] for verifying BN254 Groth16 proofs against a
//! [`VerifyingKey`] and a slice of [`Fr`] public inputs.
//!
//! # On-Chain Soroban Wrapper
//!
//! For on-chain Soroban smart-contract verification using Soroban host
//! functions (CAP-0074 BN254 pairing checks, `no_std`, and `soroban_sdk`
//! types), use the `soroban-zk-std` wrapper in
//! `soroban_zk_std::groth16` (`crates/soroban-zk-std/src/groth16.rs`), which
//! exposes `Groth16Proof`, `Groth16VerifyingKey`, `groth16_verify`,
//! `groth16_verify_detailed`, and `groth16_verify_batch`.

use ark_bn254::{Bn254, Fr};
use ark_groth16::prepare_verifying_key;

pub use ark_groth16::{Proof, VerifyingKey};

/// BN254 Groth16 proof verifier backed by [`ark_groth16`].
///
/// Holds a [`VerifyingKey<Bn254>`] and verifies [`Proof<Bn254>`] instances
/// against public inputs in the BN254 scalar field [`Fr`].
///
/// For on-chain Soroban contract verification, see the `soroban-zk-std`
/// wrapper in `soroban_zk_std::groth16` (`crates/soroban-zk-std/src/groth16.rs`).
///
/// # Examples
///
/// Constructing a verifier with a tiny fixture verifying key and proof:
///
/// ```rust
/// use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
/// use ark_ec::AffineRepr;
/// use soroban_zk_core::groth16::{Groth16Verifier, Proof, VerifyingKey};
///
/// // Tiny fixture verifying key for a circuit with 1 public input
/// // (gamma_abc_g1 has length public_inputs.len() + 1 = 2).
/// let g1 = G1Affine::generator();
/// let g2 = G2Affine::generator();
/// let vk = VerifyingKey::<Bn254> {
///     alpha_g1: g1,
///     beta_g2: g2,
///     gamma_g2: g2,
///     delta_g2: g2,
///     gamma_abc_g1: vec![g1, g1],
/// };
///
/// // Tiny fixture proof over BN254.
/// let proof = Proof::<Bn254> {
///     a: g1,
///     b: g2,
///     c: g1,
/// };
///
/// let verifier = Groth16Verifier::new(vk);
/// let public_inputs = [Fr::from(1u64)];
///
/// // The dummy fixture points do not satisfy the Groth16 pairing equation,
/// // so verification completes without error and returns `Ok(false)`.
/// let is_valid = verifier
///     .verify(&proof, &public_inputs)
///     .expect("verification with well-formed fixture inputs should not error");
/// assert!(!is_valid);
/// ```
pub struct Groth16Verifier {
    vk: VerifyingKey<Bn254>,
}

impl Groth16Verifier {
    /// Creates a new [`Groth16Verifier`] from a BN254 [`VerifyingKey`].
    ///
    /// # Arguments
    ///
    /// * `vk` - The Groth16 verifying key generated during the circuit's
    ///   trusted setup. Its `gamma_abc_g1` vector must contain `N + 1` G1
    ///   points for a circuit with `N` public inputs.
    ///
    /// # Returns
    ///
    /// A [`Groth16Verifier`] configured to verify proofs against `vk`.
    pub fn new(vk: VerifyingKey<Bn254>) -> Self {
        Self { vk }
    }

    /// Verifies a BN254 Groth16 [`Proof`] against `public_inputs`.
    ///
    /// Prepares the stored [`VerifyingKey`] via [`prepare_verifying_key`] and
    /// checks the Groth16 pairing equation using [`ark_groth16::verify_proof`].
    ///
    /// # Arguments
    ///
    /// * `proof` - The Groth16 proof `(a, b, c)` over BN254 to verify.
    /// * `public_inputs` - Slice of BN254 scalar field elements ([`Fr`])
    ///   representing the circuit's public inputs. Its length must satisfy
    ///   `public_inputs.len() + 1 == vk.gamma_abc_g1.len()`.
    ///
    /// # Returns
    ///
    /// * `Ok(true)` - The proof is valid for the verifying key and public inputs.
    /// * `Ok(false)` - The proof is well-formed but fails the pairing check.
    ///
    /// # Errors
    ///
    /// Returns [`ark_groth16::VerificationError`] if verification cannot be
    /// performed due to malformed inputs or verifying key mismatches—for
    /// example, when `public_inputs.len() + 1 != vk.gamma_abc_g1.len()`
    /// (malformed verifying key / public-input count mismatch).
    ///
    /// # See Also
    ///
    /// * `soroban_zk_std::groth16::groth16_verify` — On-chain Soroban wrapper
    ///   using CAP-0074 host pairing checks (`crates/soroban-zk-std/src/groth16.rs`).
    pub fn verify(
        &self,
        proof: &Proof<Bn254>,
        public_inputs: &[Fr],
    ) -> Result<bool, ark_groth16::VerificationError> {
        let pvk = prepare_verifying_key(&self.vk);
        ark_groth16::verify_proof(&pvk, proof, public_inputs)
    }
}
