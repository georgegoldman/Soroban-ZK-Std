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
    use crate::ZkContract;
    use ark_bn254::{Bn254 as ArkBn254, Fr as ArkFr};
    use ark_ff::{BigInteger, PrimeField};
    use ark_groth16::Groth16;
    use ark_relations::gr1cs::{
        ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError,
    };
    use ark_snark::SNARK;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use soroban_zk_core::G1Affine;

    #[derive(Clone)]
    struct SquareCircuit {
        x: Option<ArkFr>,
        public_square: Option<ArkFr>,
    }

    impl ConstraintSynthesizer<ArkFr> for SquareCircuit {
        fn generate_constraints(
            self,
            cs: ConstraintSystemRef<ArkFr>,
        ) -> Result<(), SynthesisError> {
            let x = cs.new_witness_variable(|| self.x.ok_or(SynthesisError::AssignmentMissing))?;
            let square = cs.new_input_variable(|| {
                self.public_square.ok_or(SynthesisError::AssignmentMissing)
            })?;

            cs.enforce_r1cs_constraint(
                || LinearCombination::from(x),
                || LinearCombination::from(x),
                || LinearCombination::from(square),
            )
        }
    }

    fn fq_to_u256(value: ark_bn254::Fq) -> u256 {
        let bytes = value.into_bigint().to_bytes_be();
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(&bytes);
        u256::from_be_bytes(out)
    }

    fn ark_g1_to_local(point: ark_bn254::G1Affine) -> G1Affine {
        G1Affine {
            x: fq_to_u256(point.x),
            y: fq_to_u256(point.y),
        }
    }

    fn ark_g2_to_local(point: ark_bn254::G2Affine) -> G2Affine {
        G2Affine {
            x: (fq_to_u256(point.x.c0), fq_to_u256(point.x.c1)),
            y: (fq_to_u256(point.y.c0), fq_to_u256(point.y.c1)),
        }
    }

    struct VerifierFixture {
        alpha_g1: G1Affine,
        beta_g2: G2Affine,
        gamma_g2: G2Affine,
        delta_g2: G2Affine,
        ic: [G1Affine; 2],
        proof_bytes: [u8; 256],
        public_square: u64,
    }

    impl VerifierFixture {
        fn new(seed: u64, x: u64) -> Self {
            let mut rng = StdRng::seed_from_u64(seed);
            let (pk, vk) = Groth16::<ArkBn254>::circuit_specific_setup(
                SquareCircuit {
                    x: None,
                    public_square: None,
                },
                &mut rng,
            )
            .expect("setup should succeed");

            let square_u64 = x * x;
            let public_square = ArkFr::from(square_u64);
            let proof = Groth16::<ArkBn254>::prove(
                &pk,
                SquareCircuit {
                    x: Some(ArkFr::from(x)),
                    public_square: Some(public_square),
                },
                &mut rng,
            )
            .expect("proof generation should succeed");

            let local_proof = Groth16Proof {
                a: ark_g1_to_local(proof.a),
                b: ark_g2_to_local(proof.b),
                c: ark_g1_to_local(proof.c),
            };

            Self {
                alpha_g1: ark_g1_to_local(vk.alpha_g1),
                beta_g2: ark_g2_to_local(vk.beta_g2),
                gamma_g2: ark_g2_to_local(vk.gamma_g2),
                delta_g2: ark_g2_to_local(vk.delta_g2),
                ic: [
                    ark_g1_to_local(vk.gamma_abc_g1[0]),
                    ark_g1_to_local(vk.gamma_abc_g1[1]),
                ],
                proof_bytes: local_proof.to_bytes(),
                public_square: square_u64,
            }
        }

        fn vk(&self) -> Groth16VerifyingKey<'_> {
            Groth16VerifyingKey {
                alpha_g1: self.alpha_g1,
                beta_g2: self.beta_g2,
                gamma_g2: self.gamma_g2,
                delta_g2: self.delta_g2,
                ic: &self.ic,
            }
        }
    }

    fn setup_env() -> (Env, soroban_sdk::Address) {
        let env = Env::default();
        env.cost_estimate().budget().reset_unlimited();
        let contract_id = env.register(ZkContract, ());
        (env, contract_id)
    }

    #[test]
    fn is_proof_spent_flips_only_after_successful_verification() {
        let fixture = VerifierFixture::new(42, 3);
        let (env, contract_id) = setup_env();

        env.as_contract(&contract_id, || {
            let vk = fixture.vk();
            let proof = BytesN::from_array(&env, &fixture.proof_bytes);
            let valid_inputs = Vec::from_array(&env, [U256::from_u32(&env, fixture.public_square as u32)]);
            let wrong_inputs = Vec::from_array(&env, [U256::from_u32(&env, (fixture.public_square + 1) as u32)]);

            // 1. False before any verification.
            assert!(!is_proof_spent(&env, &proof, &valid_inputs));
            assert!(!is_proof_spent(&env, &proof, &wrong_inputs));

            // 2. Stays false after a failed pairing check (Ok(false)).
            assert_eq!(
                verify_groth16(&env, &vk, &proof, &wrong_inputs, true),
                Ok(false)
            );
            assert!(!is_proof_spent(&env, &proof, &wrong_inputs));
            assert!(!is_proof_spent(&env, &proof, &valid_inputs));

            // 3. Stays false after a verification error (e.g., malformed proof bytes).
            let malformed_proof = BytesN::from_array(&env, &[0u8; 256]);
            assert!(verify_groth16(&env, &vk, &malformed_proof, &valid_inputs, true).is_err());
            assert!(!is_proof_spent(&env, &malformed_proof, &valid_inputs));

            // 4. Flips to true after a valid verify_groth16 call with anti_replay = true.
            assert_eq!(
                verify_groth16(&env, &vk, &proof, &valid_inputs, true),
                Ok(true)
            );
            assert!(is_proof_spent(&env, &proof, &valid_inputs));

            // 5. Subsequent replay is rejected and spent state remains true.
            assert_eq!(
                verify_groth16(&env, &vk, &proof, &valid_inputs, true),
                Err(ZkContractError::ReplayDetected)
            );
            assert!(is_proof_spent(&env, &proof, &valid_inputs));
        });
    }
}
