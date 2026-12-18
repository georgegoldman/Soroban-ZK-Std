#![no_std]

use ethnum::u256;
use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, Env, String};
use soroban_zk_core::G1Affine;
use soroban_zk_std::events::{
    publish_verification_event, ZkFailureContext, ZkVerificationEvent, ZkVerificationStage,
};
use soroban_zk_std::groth16::{groth16_verify, Groth16Proof, Groth16VerifyingKey};
use soroban_zk_std::pairing::G2Affine;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedBalance {
    pub c1_x: soroban_sdk::U256,
    pub c1_y: soroban_sdk::U256,
    pub c2_x: soroban_sdk::U256,
    pub c2_y: soroban_sdk::U256,
}

#[contract]
pub struct ShieldedAsset;

#[contractimpl]
impl ShieldedAsset {
    /// Transfers a shielded amount between two users, while providing a ciphertext to the regulator.
    /// The ZK Proof guarantees:
    /// 1. Sender has sufficient balance.
    /// 2. Sender balance, Receiver balance, and Regulator ciphertexts all encrypt the SAME amount.
    /// 3. Values are in range (no negative amounts).
    ///
    /// This implementation demonstrates the new structured event system that provides
    /// detailed information about verification success/failure for enhanced debugging.
    pub fn transfer_shielded(
        env: Env,
        sender: Address,
        receiver: Address,
        proof_bytes: Bytes,
        public_inputs_bytes: Bytes,
    ) {
        sender.require_auth();

        let proof_length = proof_bytes.len();
        let proof_system = "groth16";
        let public_inputs_count = 1u32; // This template uses 1 public input

        // 1. Deserialize the Groth16 Proof (A, B, C points)
        let mut proof_buf = [0u8; 256];
        if proof_bytes.len() != 256 {
            // Emit structured event for invalid proof length
            let event = ZkVerificationEvent::failure(
                &env,
                proof_system,
                public_inputs_count,
                proof_length,
                false,
                &soroban_zk_std::ZkContractError::DeserializationError,
                ZkVerificationStage::ProofDeserialization,
                Some(ZkFailureContext::deserialization_error(proof_length)),
            );
            publish_verification_event(&env, event);
            panic!("Invalid proof length");
        }
        proof_bytes.copy_into_slice(&mut proof_buf);

        let proof = match Groth16Proof::from_bytes(&proof_buf) {
            Ok(p) => p,
            Err(_) => {
                // Emit structured event for deserialization failure
                let event = ZkVerificationEvent::failure(
                    &env,
                    proof_system,
                    public_inputs_count,
                    proof_length,
                    false,
                    &soroban_zk_std::ZkContractError::DeserializationError,
                    ZkVerificationStage::ProofDeserialization,
                    Some(ZkFailureContext::with_info(
                        &env,
                        "Invalid proof format or curve points",
                    )),
                );
                publish_verification_event(&env, event);
                panic!("Invalid proof format");
            }
        };

        // 2. Load the Verifying Key
        let vk = get_verifying_key();

        // 3. Parse public inputs (e.g. public keys, updated state roots)
        let mut pi_buf = [0u8; 32];
        public_inputs_bytes.copy_into_slice(&mut pi_buf);
        let public_input = u256::from_be_bytes(pi_buf);

        // 4. VERIFY THE ZERO KNOWLEDGE PROOF with structured event emission!
        let is_valid = match groth16_verify(&env, &vk, &proof, &[public_input]) {
            Ok(valid) => valid,
            Err(_) => {
                // Emit structured event for verification error
                let event = ZkVerificationEvent::failure(
                    &env,
                    proof_system,
                    public_inputs_count,
                    proof_length,
                    false,
                    &soroban_zk_std::ZkContractError::HostError,
                    ZkVerificationStage::PairingCheck,
                    Some(ZkFailureContext::with_info(&env, "Pairing check failed")),
                );
                publish_verification_event(&env, event);
                panic!("Verification failed due to malformed points");
            }
        };

        if !is_valid {
            // Emit structured event for invalid proof
            let event = ZkVerificationEvent::pairing_failure(
                &env,
                proof_system,
                public_inputs_count,
                proof_length,
                false,
            );
            publish_verification_event(&env, event);
            panic!("ZK Proof is invalid! Transfer rejected.");
        }

        // 5. ZK Proof passed! Emit success event
        let success_event = ZkVerificationEvent::success(
            &env,
            proof_system,
            public_inputs_count,
            proof_length,
            false,
        )
        .with_context(&env, "Shielded transfer verified successfully");
        publish_verification_event(&env, success_event);

        // Update the encrypted balances via Homomorphic Addition
        // (Implementation of homomorphic addition omitted for brevity in this template)

        // Additional legacy event for backward compatibility
        #[allow(deprecated)]
        env.events().publish(
            (sender, receiver),
            String::from_str(&env, "Shielded Transfer Verified"),
        );
    }
}

// ---------------------------------------------------------------------------
// Verifying Key
//
// Generated by snarkjs (groth16 protocol, bn128 curve) from the
// `contracts/shielded-asset-template` reference balance-check circuit.
//
// Source: the project's Circom/Groth16 reference circuit (verification_key.json)
// Circuit: shielded_transfer.circom  (1 public input: balance amount)
//
// All field elements are BN254 Fq / Fr values in big-endian u256.
// G2 coordinates follow the (c0_real, c1_imaginary) tuple convention used
// throughout this codebase and EIP-197 / CAP-0074.
// ---------------------------------------------------------------------------

/// Returns the Groth16 verifying key for the shielded-balance circuit.
///
/// The curve points were produced by running:
///
/// ```text
/// snarkjs groth16 setup shielded_transfer.r1cs pot10_final.ptau circuit_0000.zkey
/// snarkjs zkey contribute circuit_0000.zkey circuit_final.zkey
/// snarkjs zkey export verificationkey circuit_final.zkey verification_key.json
/// ```
///
/// and are committed here as compile-time constants so that the contract
/// binary embeds them without any runtime storage reads.
pub fn get_verifying_key<'a>() -> Groth16VerifyingKey<'a> {
    Groth16VerifyingKey {
        // alpha_g1 (α₁)
        alpha_g1: G1Affine {
            x: u256::from_str_radix(
                "6052c6ae90b77a962b3b355cf88cff3f084dfb2a423bd020222acd3e477a214",
                16,
            )
            .unwrap(),
            y: u256::from_str_radix(
                "20d1bbde469078cd777dab43de968f8d5330297c23334b32fe9b78841f64b18",
                16,
            )
            .unwrap(),
        },

        // beta_g2 (β₂)
        // snarkjs vk_beta_2 JSON format: [[c0, c1], [c0, c1], [1, 0]]
        // Our G2Affine tuple: (c0_real, c1_imaginary)
        beta_g2: G2Affine {
            x: (
                u256::from_str_radix(
                    "1d639914164bbf9f91fe66713fc79afd3d2bf21206b2ac265b3fa94075852760",
                    16,
                )
                .unwrap(), // x.0 = c0 (real)
                u256::from_str_radix(
                    "1535f84fa5582f2f37628109bc1441ad4911d9d9b22294516260d7e9a9659b38",
                    16,
                )
                .unwrap(), // x.1 = c1 (imaginary)
            ),
            y: (
                u256::from_str_radix(
                    "537bca9350ea24d4599a146d91e6964cbe99de3159b49aa35a496953bd33d28",
                    16,
                )
                .unwrap(), // y.0 = c0 (real)
                u256::from_str_radix(
                    "278fdcd0f4eda04f64df74dddf21946f69d2eabee79fe18f4189b8782cacad19",
                    16,
                )
                .unwrap(), // y.1 = c1 (imaginary)
            ),
        },

        // gamma_g2 (γ₂) — standard BN254 G2 generator
        gamma_g2: G2Affine {
            x: (
                u256::from_str_radix(
                    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
                    16,
                )
                .unwrap(), // x.0 = c0 (real)
                u256::from_str_radix(
                    "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
                    16,
                )
                .unwrap(), // x.1 = c1 (imaginary)
            ),
            y: (
                u256::from_str_radix(
                    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
                    16,
                )
                .unwrap(), // y.0 = c0 (real)
                u256::from_str_radix(
                    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
                    16,
                )
                .unwrap(), // y.1 = c1 (imaginary)
            ),
        },

        // delta_g2 (δ₂)
        delta_g2: G2Affine {
            x: (
                u256::from_str_radix(
                    "10c58eeca2bb26cfa71c9c334d68f8075cf12d73d58ea25b5d0aee17152b31d2",
                    16,
                )
                .unwrap(), // x.0 = c0 (real)
                u256::from_str_radix(
                    "1e497761c3ab876d78d244ea8dc62bd747bc62de185a628978144d909d4a0462",
                    16,
                )
                .unwrap(), // x.1 = c1 (imaginary)
            ),
            y: (
                u256::from_str_radix(
                    "1fdd7a52499f577befaea5705386a0a5028fbb314d575eb707fff2f93697923e",
                    16,
                )
                .unwrap(), // y.0 = c0 (real)
                u256::from_str_radix(
                    "15b53a8bc08343ab2a9388050710f5905c3e08d3a35c5dfb53ee0e0984f55ef5",
                    16,
                )
                .unwrap(), // y.1 = c1 (imaginary)
            ),
        },

        // IC (Input Commitments): IC[0] + Σ(public_input[i] * IC[i+1])
        //
        // IC[0]: constant term
        // IC[1]: coefficient of public_input[0] (the proven balance amount)
        ic: VERIFYING_KEY_IC,
    }
}

const VERIFYING_KEY_IC: &[G1Affine] = &[
    G1Affine {
        x: u256::from_words(
            0x0a11cbd92460f325207159536d80c9f4_u128,
            0x4582e95462d19ac2c084caac89c25ca0_u128,
        ),
        y: u256::from_words(
            0x14f2f0f329e1ee1dd5b5f67adb53683a_u128,
            0x02b72312bc4175c4ce29578f93a3cb04_u128,
        ),
    },
    G1Affine {
        x: u256::from_words(
            0x0ea2aee8ab2a7ccd129e35144e1f2914_u128,
            0x01ef18d20cc2ab8523244707ddbc9474_u128,
        ),
        y: u256::from_words(
            0x0bced3ef5782c6a4278f685e6851503a_u128,
            0xb10d38e29cd74b98ced8521f5f174a17_u128,
        ),
    },
];

#[cfg(test)]
mod test;
