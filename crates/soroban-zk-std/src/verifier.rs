//! Runtime support for the `#[zk_verifier]` attribute macro (Issue #567).
//!
//! The macro generates thin contract entry points that delegate here, so the
//! verification / event / anti-replay logic lives in one audited place instead
//! of being re-expanded into every contract. The verifying key is a
//! compile-time constant (see `include_snarkjs_vk!`), so unlike
//! [`crate::ZkContract::verify_proof`] there is no storage read for the key.
//!
//! Every path returns `Result<_, ZkContractError>`; nothing here panics.
//!
//! Event emission follows `EVENTS.md`: one [`ZkVerificationEvent`] is
//! published per call, either on success or at the first failing stage.

use alloc::vec::Vec as AllocVec;
use ethnum::u256;
use soroban_sdk::{Bytes, BytesN, Env, Vec, U256};
use soroban_zk_core::{Bn254, ZkError};

use crate::events::{
    publish_verification_event, ZkFailureContext, ZkVerificationEvent, ZkVerificationStage,
};
use crate::groth16::{groth16_verify, Groth16Proof, Groth16VerifyingKey};
use crate::nullifier::{inputs_to_bytes, NullifierSet, NullifierStore};
use crate::ZkContractError;

const PROOF_SYSTEM: &str = "groth16";
const PROOF_LEN: u32 = 256;

/// Verifies a 256-byte Groth16 proof (`A || B || C`) against a static
/// [`Groth16VerifyingKey`], publishing a structured [`ZkVerificationEvent`].
///
/// # Parameters
///
/// * `env` – Soroban contract execution environment.
/// * `vk` – Groth16 verifying key (typically embedded at compile time via
///   `include_snarkjs_vk!`).
/// * `proof` – 256-byte big-endian encoded proof (`A || B || C`, with `A` and
///   `C` in G1 and `B` in G2).
/// * `public_inputs` – public inputs as Soroban [`U256`] values; must have
///   length `vk.ic.len() - 1` and each value must be strictly less than the
///   BN254 scalar field modulus `r`.
/// * `anti_replay` – when `true`, enables nullifier-based replay protection
///   via [`crate::nullifier`].
///
/// # Replay Protection
///
/// When `anti_replay` is `true`, this function checks and updates the
/// persistent nullifier registry in [`crate::nullifier::NullifierStore`]
/// (see [`crate::nullifier`]):
///
/// 1. Before running the pairing check, it rejects already-spent
///    `(proof, public_inputs)` pairs with [`ZkContractError::ReplayDetected`].
/// 2. After a successful pairing check (`Ok(true)`), it records the SHA-256
///    nullifier in `StorageType::Persistent` so subsequent submissions are
///    rejected and [`is_proof_spent`] returns `true`.
/// 3. Failed verifications (`Ok(false)` or `Err(_)`) do **not** record a
///    nullifier.
///
/// # Returns
///
/// * `Ok(true)` – the proof verified (and, when `anti_replay` is `true`, its
///   nullifier was recorded).
/// * `Ok(false)` – well-formed proof whose pairing check failed.
///
/// # Errors
///
/// * [`ZkContractError::ReplayDetected`] – `anti_replay` is `true` and this
///   `(proof, public_inputs)` pair was already accepted.
/// * [`ZkContractError::DeserializationError`] – `proof` does not encode valid
///   BN254 curve/subgroup points.
/// * [`ZkContractError::InvalidInput`] – `vk.ic` is empty or
///   `public_inputs.len() != vk.ic.len() - 1`.
/// * [`ZkContractError::InvalidFieldElement`] – a public input is greater than
///   or equal to the BN254 scalar field modulus.
/// * [`ZkContractError::HostError`] – the underlying pairing host call failed.
/// * [`ZkContractError::StorageError`] – persisting the nullifier failed.
///
/// # Examples
///
/// ```
/// use soroban_sdk::{contract, contractimpl, vec, BytesN, Env, Vec, U256};
/// use soroban_zk_std::groth16::Groth16VerifyingKey;
/// use soroban_zk_std::verifier::verify_groth16;
/// use soroban_zk_std::vk::{G1_GENERATOR, G2_GENERATOR};
/// use soroban_zk_std::ZkContractError;
///
/// const VK: Groth16VerifyingKey<'static> = Groth16VerifyingKey {
///     alpha_g1: G1_GENERATOR,
///     beta_g2: G2_GENERATOR,
///     gamma_g2: G2_GENERATOR,
///     delta_g2: G2_GENERATOR,
///     ic: &[G1_GENERATOR, G1_GENERATOR],
/// };
///
/// #[contract]
/// pub struct MinimalVerifier;
///
/// #[contractimpl]
/// impl MinimalVerifier {
///     pub fn verify(
///         env: Env,
///         proof: BytesN<256>,
///         public_inputs: Vec<U256>,
///     ) -> Result<bool, ZkContractError> {
///         verify_groth16(&env, &VK, &proof, &public_inputs, true)
///     }
/// }
///
/// let env = Env::default();
/// let id = env.register(MinimalVerifier, ());
/// let client = MinimalVerifierClient::new(&env, &id);
///
/// // An invalid proof buffer is rejected cleanly without panicking.
/// let proof = BytesN::from_array(&env, &[0xffu8; 256]);
/// let inputs = vec![&env, U256::from_u128(&env, 1)];
/// assert_eq!(
///     client.try_verify(&proof, &inputs),
///     Err(Ok(ZkContractError::DeserializationError))
/// );
/// ```
pub fn verify_groth16(
    env: &Env,
    vk: &Groth16VerifyingKey<'_>,
    proof: &BytesN<256>,
    public_inputs: &Vec<U256>,
    anti_replay: bool,
) -> Result<bool, ZkContractError> {
    let inputs_count = public_inputs.len();
    let fail = |error: ZkContractError,
                stage: ZkVerificationStage,
                ctx: Option<ZkFailureContext>|
     -> ZkContractError {
        let event = ZkVerificationEvent::failure(
            env,
            PROOF_SYSTEM,
            inputs_count,
            PROOF_LEN,
            anti_replay,
            &error,
            stage,
            ctx,
        );
        publish_verification_event(env, event);
        error
    };

    // ── 1. Anti-replay fast path: reject before the expensive pairing ──
    let proof_bytes: Bytes = proof.clone().into();
    let inputs_bytes = if anti_replay {
        let buf = inputs_to_bytes(env, public_inputs);
        if NullifierStore::new(env).is_spent(env, &proof_bytes, &buf) {
            return Err(fail(
                ZkContractError::ReplayDetected,
                ZkVerificationStage::AntiReplayCheck,
                Some(ZkFailureContext::with_info(env, "Proof already verified")),
            ));
        }
        Some(buf)
    } else {
        None
    };

    // ── 2. Proof deserialization (on-curve + subgroup checks) ──
    let proof_arr = proof.to_array();
    let decoded = Groth16Proof::from_bytes(&proof_arr).map_err(|e| {
        fail(
            ZkContractError::from(e),
            ZkVerificationStage::ProofDeserialization,
            Some(ZkFailureContext::with_info(
                env,
                "Invalid proof encoding or curve points",
            )),
        )
    })?;

    // ── 3. Public input validation ──
    if vk.ic.is_empty() || inputs_count as usize != vk.ic.len() - 1 {
        return Err(fail(
            ZkContractError::InvalidInput,
            ZkVerificationStage::PublicInputsValidation,
            Some(ZkFailureContext::with_info(
                env,
                "Public input count does not match the verifying key",
            )),
        ));
    }
    let mut inputs: AllocVec<u256> = AllocVec::with_capacity(inputs_count as usize);
    for (index, input) in public_inputs.iter().enumerate() {
        let mut buf = [0u8; 32];
        input.to_be_bytes().copy_into_slice(&mut buf);
        let value = u256::from_be_bytes(buf);
        if !Bn254::is_valid_scalar(value) {
            return Err(fail(
                ZkContractError::InvalidFieldElement,
                ZkVerificationStage::PublicInputsValidation,
                Some(ZkFailureContext::invalid_input(index as u32)),
            ));
        }
        inputs.push(value);
    }

    // ── 4. Pairing check ──
    let verified = groth16_verify(env, vk, &decoded, &inputs).map_err(|e: ZkError| {
        fail(
            ZkContractError::from(e),
            ZkVerificationStage::PairingCheck,
            Some(ZkFailureContext::with_info(env, "Pairing check errored")),
        )
    })?;

    if !verified {
        let event = ZkVerificationEvent::pairing_failure(
            env,
            PROOF_SYSTEM,
            inputs_count,
            PROOF_LEN,
            anti_replay,
        );
        publish_verification_event(env, event);
        return Ok(false);
    }

    // ── 5. Nullifier recording ──
    if let Some(buf) = inputs_bytes {
        if let Err(error) = NullifierStore::new(env).mark_spent(env, &proof_bytes, &buf) {
            return Err(fail(
                error,
                ZkVerificationStage::NullifierRecording,
                Some(ZkFailureContext::with_info(env, "Storage write failed")),
            ));
        }
    }

    let event =
        ZkVerificationEvent::success(env, PROOF_SYSTEM, inputs_count, PROOF_LEN, anti_replay);
    publish_verification_event(env, event);
    Ok(true)
}

/// Returns `true` if `(proof, public_inputs)` has already been accepted and
/// recorded by [`verify_groth16`] with `anti_replay = true` (or directly via
/// [`crate::nullifier::NullifierStore::mark_spent`]).
///
/// This is a read-only check against the persistent nullifier registry in
/// [`crate::nullifier`]; it does not modify storage or emit events.
///
/// # Parameters
///
/// * `env` – Soroban contract execution environment.
/// * `proof` – 256-byte Groth16 proof.
/// * `public_inputs` – public inputs paired with `proof`.
///
/// # Examples
///
/// ```
/// use soroban_sdk::{contract, contractimpl, vec, BytesN, Env, Vec, U256};
/// use soroban_zk_std::verifier::is_proof_spent;
///
/// #[contract]
/// pub struct NullifierQuery;
///
/// #[contractimpl]
/// impl NullifierQuery {
///     pub fn spent(env: Env, proof: BytesN<256>, public_inputs: Vec<U256>) -> bool {
///         is_proof_spent(&env, &proof, &public_inputs)
///     }
/// }
///
/// let env = Env::default();
/// let id = env.register(NullifierQuery, ());
/// let client = NullifierQueryClient::new(&env, &id);
///
/// let proof = BytesN::from_array(&env, &[0u8; 256]);
/// let inputs = vec![&env, U256::from_u128(&env, 1)];
/// assert!(!client.spent(&proof, &inputs));
/// ```
pub fn is_proof_spent(env: &Env, proof: &BytesN<256>, public_inputs: &Vec<U256>) -> bool {
    let proof_bytes: Bytes = proof.clone().into();
    let buf = inputs_to_bytes(env, public_inputs);
    NullifierStore::new(env).is_spent(env, &proof_bytes, &buf)
}
