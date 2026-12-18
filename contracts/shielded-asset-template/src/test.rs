#![cfg(test)]

extern crate std;

use super::*;
use soroban_sdk::testutils::{Address as _, AuthorizedFunction, AuthorizedInvocation, Events as _};
use soroban_sdk::{Address, Bytes, Env, IntoVal, Symbol, U256};

// ---------------------------------------------------------------------------
// Helper: encode a Groth16 proof into the 256-byte wire format expected by
// `ShieldedAsset::transfer_shielded`.
//
// Layout (all values big-endian):
//   [  0.. 64] pi_A : G1 point (x || y, 32 bytes each)
//   [ 64..192] pi_B : G2 point (x_c1 || x_c0 || y_c1 || y_c0, 32 bytes each)
//   [192..256] pi_C : G1 point (x || y, 32 bytes each)
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn encode_proof_bytes(
    pi_a_x: u256,
    pi_a_y: u256,
    // G2 in snarkjs order: [[c1, c0], [c1, c0]]
    pi_b_x_c1: u256,
    pi_b_x_c0: u256,
    pi_b_y_c1: u256,
    pi_b_y_c0: u256,
    pi_c_x: u256,
    pi_c_y: u256,
) -> [u8; 256] {
    let mut buf = [0u8; 256];
    // pi_A — G1
    buf[0..32].copy_from_slice(&pi_a_x.to_be_bytes());
    buf[32..64].copy_from_slice(&pi_a_y.to_be_bytes());
    // pi_B — G2: EIP-197 order is c1 first, c0 second (imaginary then real)
    buf[64..96].copy_from_slice(&pi_b_x_c1.to_be_bytes());
    buf[96..128].copy_from_slice(&pi_b_x_c0.to_be_bytes());
    buf[128..160].copy_from_slice(&pi_b_y_c1.to_be_bytes());
    buf[160..192].copy_from_slice(&pi_b_y_c0.to_be_bytes());
    // pi_C — G1
    buf[192..224].copy_from_slice(&pi_c_x.to_be_bytes());
    buf[224..256].copy_from_slice(&pi_c_y.to_be_bytes());
    buf
}

// ---------------------------------------------------------------------------
// Proof produced by snarkjs for the shielded_transfer circuit with
// public input = 10_000_000 (0x989680).
//
// Source: proof.json + public.json produced by the same reference circuit
// ---------------------------------------------------------------------------
fn real_proof_bytes() -> [u8; 256] {
    encode_proof_bytes(
        // pi_A
        u256::from_str_radix(
            "2f77eb63c271e2cca4a295df9916b421e9fb41b3c694c102eadfa4e44ff79b58",
            16,
        )
        .unwrap(),
        u256::from_str_radix(
            "0fbe11e02a69703eae736e1a9fa648d373de8037b3641401f3f51ceab1917639",
            16,
        )
        .unwrap(),
        // pi_B (EIP-197 wire order: c1 first, c0 second for x and y)
        u256::from_str_radix(
            "2e87f692862f70c356b46ecde7c62919786b86ab7bc980c4e99307fac25a1fe0",
            16,
        )
        .unwrap(),
        u256::from_str_radix(
            "0681078624b043fd7ccf9ebcbba8887a1a7a7f55bee75f8febb3549374261cf9",
            16,
        )
        .unwrap(),
        u256::from_str_radix(
            "197af1d086d2551b4fced7d0ac49b68fbb8ce4adebf4c905789e5fc1169e53e7",
            16,
        )
        .unwrap(),
        u256::from_str_radix(
            "1f93fdab2366e92b799573ab11e503c1809063b6db9792458c330e92abd79093",
            16,
        )
        .unwrap(),
        // pi_C
        u256::from_str_radix(
            "190fb0afd05020cd12f3299e660292615298e43a846cc7a3afacdc4db6a33c7e",
            16,
        )
        .unwrap(),
        u256::from_str_radix(
            "0d03086b1cad72d3e905abd8923124b130a2aeb0a0fb8b84e7869a66f1bff111",
            16,
        )
        .unwrap(),
    )
}

/// Encode a single 256-bit public input as a 32-byte big-endian slice.
fn encode_public_input(value: u256) -> [u8; 32] {
    value.to_be_bytes()
}

/// Build a deterministic `EncryptedBalance` fixture for storage assertions.
fn sample_encrypted_balance(env: &Env, seed: u128) -> EncryptedBalance {
    EncryptedBalance {
        c1_x: U256::from_u128(env, seed),
        c1_y: U256::from_u128(env, seed + 1),
        c2_x: U256::from_u128(env, seed + 2),
        c2_y: U256::from_u128(env, seed + 3),
    }
}

// ---------------------------------------------------------------------------
// Initialisation & Embedded Verifying Key tests
// ---------------------------------------------------------------------------

#[test]
fn test_contract_registration_and_initialisation() {
    let env = Env::default();
    let contract_id = env.register(ShieldedAsset, ());
    let _client = ShieldedAssetClient::new(&env, &contract_id);

    // No events or balances exist immediately after registration.
    assert_eq!(env.events().all().len(), 0);
    let sender = Address::generate(&env);
    let stored: Option<EncryptedBalance> =
        env.as_contract(&contract_id, || env.storage().persistent().get(&sender));
    assert!(stored.is_none());
}

#[test]
fn test_verifying_key_is_not_zero() {
    let vk = get_verifying_key();

    assert_ne!(
        vk.alpha_g1.x,
        u256::from(0u8),
        "alpha_g1.x must not be the placeholder zero"
    );
    assert_ne!(
        vk.alpha_g1.y,
        u256::from(0u8),
        "alpha_g1.y must not be the placeholder zero"
    );

    assert_ne!(
        vk.gamma_g2.x.0,
        u256::from(0u8),
        "gamma_g2.x.0 must not be zero"
    );

    assert_eq!(
        vk.ic.len(),
        2,
        "IC must have exactly 2 elements for 1 public input"
    );
    assert_ne!(vk.ic[0].x, u256::from(0u8), "IC[0].x must not be zero");
    assert_ne!(vk.ic[1].x, u256::from(0u8), "IC[1].x must not be zero");
}

#[test]
fn test_gamma_g2_matches_bn254_generator() {
    let vk = get_verifying_key();
    let gen = G2Affine::generator();

    assert_eq!(
        vk.gamma_g2, gen,
        "gamma_g2 should be the standard BN254 G2 generator"
    );
}

// ---------------------------------------------------------------------------
// Groth16 verification unit tests with the embedded VK
// ---------------------------------------------------------------------------

#[test]
fn test_groth16_verify_valid_proof_accepts() {
    let env = Env::default();

    let vk = get_verifying_key();
    let proof_raw = real_proof_bytes();

    let proof = Groth16Proof::from_bytes(&proof_raw)
        .expect("Real proof bytes must deserialize without error");

    // public input: 10_000_000
    let public_input = u256::from(10_000_000u64);

    let result = groth16_verify(&env, &vk, &proof, &[public_input])
        .expect("groth16_verify must not return an Err for a valid proof");

    assert!(
        result,
        "A valid Groth16 proof with the correct public input must verify as true"
    );
}

#[test]
fn test_groth16_verify_wrong_public_input_rejects() {
    let env = Env::default();

    let vk = get_verifying_key();
    let proof_raw = real_proof_bytes();
    let proof = Groth16Proof::from_bytes(&proof_raw).unwrap();

    // Supply a public input that differs from the one used during proving
    let wrong_input = u256::from(9_999_999u64);

    let result = groth16_verify(&env, &vk, &proof, &[wrong_input])
        .expect("groth16_verify must not panic for a structurally valid proof");

    assert!(
        !result,
        "A valid proof with the WRONG public input must verify as false"
    );
}

// ---------------------------------------------------------------------------
// Auth path tests (`sender.require_auth()`)
// ---------------------------------------------------------------------------

#[test]
#[should_panic]
fn test_transfer_shielded_requires_sender_auth() {
    let env = Env::default();
    // Deliberately do NOT call `env.mock_all_auths()` — sender auth is missing.
    let contract_id = env.register(ShieldedAsset, ());
    let client = ShieldedAssetClient::new(&env, &contract_id);

    let sender = Address::generate(&env);
    let receiver = Address::generate(&env);

    let proof_raw = real_proof_bytes();
    let proof_bytes = Bytes::from_slice(&env, &proof_raw);
    let pi_raw = encode_public_input(u256::from(10_000_000u64));
    let public_inputs_bytes = Bytes::from_slice(&env, &pi_raw);

    client.transfer_shielded(&sender, &receiver, &proof_bytes, &public_inputs_bytes);
}

#[test]
fn test_transfer_shielded_records_sender_auth_invocation() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(ShieldedAsset, ());
    let client = ShieldedAssetClient::new(&env, &contract_id);

    let sender = Address::generate(&env);
    let receiver = Address::generate(&env);

    let proof_raw = real_proof_bytes();
    let proof_bytes = Bytes::from_slice(&env, &proof_raw);
    let pi_raw = encode_public_input(u256::from(10_000_000u64));
    let public_inputs_bytes = Bytes::from_slice(&env, &pi_raw);

    client.transfer_shielded(&sender, &receiver, &proof_bytes, &public_inputs_bytes);

    assert_eq!(
        env.auths(),
        [(
            sender.clone(),
            AuthorizedInvocation {
                function: AuthorizedFunction::Contract((
                    contract_id.clone(),
                    Symbol::new(&env, "transfer_shielded"),
                    (
                        sender.clone(),
                        receiver.clone(),
                        proof_bytes.clone(),
                        public_inputs_bytes.clone(),
                    )
                        .into_val(&env),
                )),
                sub_invocations: std::vec![],
            },
        )]
    );
}

// ---------------------------------------------------------------------------
// Happy path with the embedded VK
// ---------------------------------------------------------------------------

#[test]
fn test_transfer_shielded_valid_proof_succeeds() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(ShieldedAsset, ());
    let client = ShieldedAssetClient::new(&env, &contract_id);

    let sender = Address::generate(&env);
    let receiver = Address::generate(&env);

    let proof_raw = real_proof_bytes();
    let proof_bytes = Bytes::from_slice(&env, &proof_raw);

    let pi_raw = encode_public_input(u256::from(10_000_000u64));
    let public_inputs_bytes = Bytes::from_slice(&env, &pi_raw);

    // Must not panic
    client.transfer_shielded(&sender, &receiver, &proof_bytes, &public_inputs_bytes);

    // Both the structured ZkVerificationEvent and the legacy event are emitted.
    assert!(
        env.events().all().len() >= 2,
        "Expected structured and legacy verification events on happy path"
    );
}

// ---------------------------------------------------------------------------
// Negative paths: failed proofs must reject and leave balances unchanged
// ---------------------------------------------------------------------------

#[test]
fn test_failed_proof_leaves_balances_unchanged() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(ShieldedAsset, ());
    let client = ShieldedAssetClient::new(&env, &contract_id);

    let sender = Address::generate(&env);
    let receiver = Address::generate(&env);

    let initial_sender_balance = sample_encrypted_balance(&env, 100);
    let initial_receiver_balance = sample_encrypted_balance(&env, 200);

    // Seed initial encrypted balances in contract storage.
    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .set(&sender, &initial_sender_balance);
        env.storage()
            .persistent()
            .set(&receiver, &initial_receiver_balance);
    });

    // Submit the real proof paired with the WRONG public input so pairing verification fails.
    let proof_raw = real_proof_bytes();
    let proof_bytes = Bytes::from_slice(&env, &proof_raw);
    let wrong_pi_raw = encode_public_input(u256::from(9_999_999u64));
    let public_inputs_bytes = Bytes::from_slice(&env, &wrong_pi_raw);

    let res = client.try_transfer_shielded(&sender, &receiver, &proof_bytes, &public_inputs_bytes);
    assert!(
        res.is_err(),
        "transfer_shielded must fail when the proof does not match the public input"
    );

    // Verify balances in storage are completely unchanged after the failed transfer.
    let (after_sender_balance, after_receiver_balance): (
        Option<EncryptedBalance>,
        Option<EncryptedBalance>,
    ) = env.as_contract(&contract_id, || {
        (
            env.storage().persistent().get(&sender),
            env.storage().persistent().get(&receiver),
        )
    });

    assert_eq!(after_sender_balance, Some(initial_sender_balance));
    assert_eq!(after_receiver_balance, Some(initial_receiver_balance));
}

#[test]
#[should_panic(expected = "ZK Proof is invalid! Transfer rejected.")]
fn test_transfer_shielded_invalid_proof_panics() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(ShieldedAsset, ());

    let sender = Address::generate(&env);
    let receiver = Address::generate(&env);

    let proof_raw = real_proof_bytes();
    let proof_bytes = Bytes::from_slice(&env, &proof_raw);
    let wrong_pi_raw = encode_public_input(u256::from(9_999_999u64));
    let public_inputs_bytes = Bytes::from_slice(&env, &wrong_pi_raw);

    env.as_contract(&contract_id, || {
        ShieldedAsset::transfer_shielded(
            env.clone(),
            sender,
            receiver,
            proof_bytes,
            public_inputs_bytes,
        );
    });
}

#[test]
#[should_panic(expected = "Invalid proof length")]
fn test_transfer_shielded_wrong_length_panics() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(ShieldedAsset, ());

    let sender = Address::generate(&env);
    let receiver = Address::generate(&env);

    // Only 64 bytes — too short
    let proof_bytes = Bytes::from_slice(&env, &[0u8; 64]);
    let pi_raw = encode_public_input(u256::from(10_000_000u64));
    let public_inputs_bytes = Bytes::from_slice(&env, &pi_raw);

    env.as_contract(&contract_id, || {
        ShieldedAsset::transfer_shielded(
            env.clone(),
            sender,
            receiver,
            proof_bytes,
            public_inputs_bytes,
        );
    });
}
