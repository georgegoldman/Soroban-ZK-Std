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

/// Verifies a 256-byte Groth16 proof (`A || B || C`) against a constant
/// verifying key, publishing a structured [`ZkVerificationEvent`].
///
/// * `Ok(true)` – the proof verified (and, with `anti_replay`, its nullifier
///   was recorded).
/// * `Ok(false)` – well-formed proof whose pairing check failed.
/// * `Err(_)` – replayed proof, malformed proof, invalid public input,
///   wrong number of inputs, host or storage failure.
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

/// Returns `true` if `proof` + `public_inputs` were already accepted by a
/// verifier with `anti_replay = true`.
pub fn is_proof_spent(env: &Env, proof: &BytesN<256>, public_inputs: &Vec<U256>) -> bool {
    let proof_bytes: Bytes = proof.clone().into();
    let buf = inputs_to_bytes(env, public_inputs);
    NullifierStore::new(env).is_spent(env, &proof_bytes, &buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::G2Affine;
    use soroban_sdk::{contract, Env};
    use soroban_zk_core::G1Affine;

    #[contract]
    struct DummyVerifierContract;

    fn setup() -> (Env, soroban_sdk::Address) {
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        let id = env.register(DummyVerifierContract, ());
        (env, id)
    }

    fn g1_generator() -> G1Affine {
        G1Affine {
            x: u256::from(1u8),
            y: u256::from(2u8),
        }
    }

    fn valid_proof_bytes(env: &Env) -> BytesN<256> {
        let proof = Groth16Proof {
            a: g1_generator(),
            b: G2Affine::generator(),
            c: g1_generator(),
        };
        BytesN::from_array(env, &proof.to_bytes())
    }

    fn make_vk(ic: &[G1Affine]) -> Groth16VerifyingKey<'_> {
        Groth16VerifyingKey {
            alpha_g1: g1_generator(),
            beta_g2: G2Affine::generator(),
            gamma_g2: G2Affine::generator(),
            delta_g2: G2Affine::generator(),
            ic,
        }
    }

    #[test]
    fn verify_groth16_rejects_wrong_public_input_count_without_writing_state() {
        let (env, id) = setup();
        // IC length 3 => VK expects exactly 2 public inputs (ic.len() - 1).
        let ic = [g1_generator(), g1_generator(), g1_generator()];
        let vk = make_vk(&ic);
        let proof = valid_proof_bytes(&env);

        let mut too_few: Vec<U256> = Vec::new(&env);
        too_few.push_back(U256::from_u32(&env, 1));

        let mut too_many: Vec<U256> = Vec::new(&env);
        too_many.push_back(U256::from_u32(&env, 1));
        too_many.push_back(U256::from_u32(&env, 2));
        too_many.push_back(U256::from_u32(&env, 3));

        env.as_contract(&id, || {
            for inputs in [&too_few, &too_many] {
                let err = verify_groth16(&env, &vk, &proof, inputs, true).unwrap_err();
                assert_eq!(err, ZkContractError::InvalidInput);
                assert_eq!(err, ZkContractError::from(ZkError::InvalidInput));

                // No nullifier or persistent state should be written on failure.
                assert!(!is_proof_spent(&env, &proof, inputs));
                let proof_bytes: Bytes = proof.clone().into();
                let inputs_bytes = inputs_to_bytes(&env, inputs);
                assert!(!NullifierStore::new(&env).is_spent(&env, &proof_bytes, &inputs_bytes));
            }
        });
    }
}
