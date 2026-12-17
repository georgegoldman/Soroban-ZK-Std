//! Production ABI regression tests (Issue #644).
//!
//! These tests pin the interfaces downstream Soroban contracts, off-chain
//! SDKs and Horizon/RPC indexers depend on:
//!
//! * the numeric codes of [`ZkContractError`] (encoded on the wire as
//!   `ScVal::Error(ScError::Contract(code))`),
//! * the `From<ZkError>` conversion into [`ZkContractError`],
//! * the topic tuple and payload schema of [`ZkVerificationEvent`] for the
//!   success, failure and pairing-failure variants, compared as XDR bytes
//!   against independently constructed expected values, and
//! * the events emitted by the real `ZkContract::verify_proof` entry point
//!   on its happy path and main failure branches.
//!
//! A silent reordering of enum variants, a renamed event field or a changed
//! topic must fail CI here instead of breaking production integrators.
//!
//! Note on failure-branch events: the Soroban test host returns no events
//! for a failed contract invocation (`env.events().all()` is empty after an
//! `Err` return, mirroring ledger rollback). The client-level tests assert
//! that behaviour plus the exact returned error, and the emitted failure
//! event itself is asserted by calling `verify_proof` directly inside
//! `env.as_contract`, where the published event remains observable.

use ethnum::u256;
use soroban_sdk::{
    testutils::Events as _, xdr::ToXdr, Address, Bytes, Env, IntoVal, Map, String, Symbol, Val,
    Vec, U256,
};
use soroban_zk_core::{G1Affine, ZkError};
use soroban_zk_std::{
    events::VERIFICATION_EVENT_SCHEMA_VERSION,
    pairing::G2Affine,
    vk::{self, OwnedVerifyingKey, G1_GENERATOR, G2_GENERATOR},
    ZkContract, ZkContractClient, ZkContractError, ZkFailureContext, ZkVerificationEvent,
    ZkVerificationStage,
};

// ── ZkContractError numeric codes ────────────────────────────────────────────

/// Every `ZkContractError` variant with its production numeric code. The
/// exhaustive match in `pinned_code` makes adding a variant a compile error
/// here until its code is pinned.
const ALL_CONTRACT_ERRORS: [(ZkContractError, u32); 8] = [
    (ZkContractError::InvalidFieldElement, 1),
    (ZkContractError::InvalidInput, 2),
    (ZkContractError::DeserializationError, 3),
    (ZkContractError::HostError, 4),
    (ZkContractError::StorageError, 5),
    (ZkContractError::ConstraintUnsatisfied, 6),
    (ZkContractError::ReplayDetected, 7),
    (ZkContractError::VerificationFailed, 8),
];

fn pinned_code(error: ZkContractError) -> u32 {
    match error {
        ZkContractError::InvalidFieldElement => 1,
        ZkContractError::InvalidInput => 2,
        ZkContractError::DeserializationError => 3,
        ZkContractError::HostError => 4,
        ZkContractError::StorageError => 5,
        ZkContractError::ConstraintUnsatisfied => 6,
        ZkContractError::ReplayDetected => 7,
        ZkContractError::VerificationFailed => 8,
    }
}

#[test]
fn contract_error_numeric_codes_are_pinned() {
    for (variant, code) in ALL_CONTRACT_ERRORS {
        assert_eq!(variant as u32, code, "numeric code drifted for {variant:?}");
        assert_eq!(pinned_code(variant), code);
    }

    // No gaps and no duplicates: the codes are exactly 1..=8.
    let mut codes = [0u32; 8];
    for (i, (_, code)) in ALL_CONTRACT_ERRORS.iter().enumerate() {
        codes[i] = *code;
    }
    codes.sort_unstable();
    assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn contract_error_round_trips_through_sdk_error() {
    let env = Env::default();
    for (variant, code) in ALL_CONTRACT_ERRORS {
        let error = soroban_sdk::Error::from(variant);
        assert_eq!(
            ZkContractError::try_from(error).unwrap(),
            variant,
            "round-trip through soroban_sdk::Error drifted for {variant:?}"
        );

        // Golden XDR: ScVal::Error (discriminant 2) wrapping
        // ScError::Contract (discriminant 0) carrying the numeric code.
        let mut golden = [0u8; 12];
        golden[3] = 2;
        golden[8..12].copy_from_slice(&code.to_be_bytes());
        assert_eq!(
            error.to_xdr(&env),
            Bytes::from_array(&env, &golden),
            "error XDR drifted for {variant:?}"
        );
    }
}

// ── From<ZkError> conversion ─────────────────────────────────────────────────

#[test]
fn zk_error_to_contract_error_mapping_is_pinned() {
    // Exhaustive match: a new ZkError variant fails compilation here until
    // its contract-facing mapping is pinned.
    fn expected(error: ZkError) -> ZkContractError {
        match error {
            ZkError::InvalidFieldElement => ZkContractError::InvalidFieldElement,
            ZkError::InvalidInput => ZkContractError::InvalidInput,
            ZkError::DeserializationError => ZkContractError::DeserializationError,
            ZkError::HostError => ZkContractError::HostError,
            ZkError::StorageError => ZkContractError::StorageError,
            ZkError::ConstraintUnsatisfied => ZkContractError::ConstraintUnsatisfied,
            // STARK / FRI failures report as constraint failures.
            ZkError::BoundaryConstraintFailed => ZkContractError::ConstraintUnsatisfied,
            ZkError::TransitionConstraintFailed => ZkContractError::ConstraintUnsatisfied,
            ZkError::MerkleVerificationFailed => ZkContractError::ConstraintUnsatisfied,
            ZkError::FriVerificationFailed => ZkContractError::ConstraintUnsatisfied,
        }
    }

    let all_core_errors = [
        ZkError::InvalidFieldElement,
        ZkError::InvalidInput,
        ZkError::DeserializationError,
        ZkError::HostError,
        ZkError::StorageError,
        ZkError::ConstraintUnsatisfied,
        ZkError::BoundaryConstraintFailed,
        ZkError::TransitionConstraintFailed,
        ZkError::MerkleVerificationFailed,
        ZkError::FriVerificationFailed,
    ];
    for core_error in all_core_errors {
        assert_eq!(
            ZkContractError::from(core_error),
            expected(core_error),
            "From<ZkError> mapping drifted for {core_error:?}"
        );
    }
}

// ── ZkVerificationStage encodings ────────────────────────────────────────────

#[test]
fn verification_stage_encodings_are_pinned() {
    let env = Env::default();
    let stages = [
        (ZkVerificationStage::AntiReplayCheck, "AntiReplayCheck"),
        (ZkVerificationStage::VerifyingKeyLoad, "VerifyingKeyLoad"),
        (
            ZkVerificationStage::ProofDeserialization,
            "ProofDeserialization",
        ),
        (
            ZkVerificationStage::PublicInputsValidation,
            "PublicInputsValidation",
        ),
        (ZkVerificationStage::CurveValidation, "CurveValidation"),
        (ZkVerificationStage::PairingCheck, "PairingCheck"),
        (
            ZkVerificationStage::NullifierRecording,
            "NullifierRecording",
        ),
        (ZkVerificationStage::Unknown, "Unknown"),
    ];
    for (stage, tag) in stages {
        // contracttype unit variants encode as a one-element vec holding the
        // variant name as a symbol.
        let expected = soroban_sdk::vec![&env, Symbol::new(&env, tag).into_val(&env)];
        assert_eq!(
            stage.into_val(&env),
            expected.into_val(&env),
            "stage encoding drifted for {tag}"
        );
        assert_eq!(
            stage.to_xdr(&env),
            expected.to_xdr(&env),
            "stage XDR drifted for {tag}"
        );

        // The tag string written into the event payload's `stage` field.
        let event = ZkVerificationEvent::failure(
            &env,
            "groth16",
            1,
            256,
            false,
            &ZkContractError::InvalidInput,
            stage,
            None,
        );
        assert_eq!(event.stage, String::from_str(&env, tag));
    }
}

// ── ZkVerificationEvent payload schema ───────────────────────────────────────
//
// Expected payloads are built independently as host maps with symbol keys,
// mirroring the `#[contracttype]` struct encoding, so a renamed, retyped,
// added or removed field changes the XDR and fails the comparison.

fn opt_u32(env: &Env, value: Option<u32>) -> Val {
    match value {
        Some(value) => value.into_val(env),
        None => ().into_val(env),
    }
}

fn opt_string(env: &Env, value: Option<&str>) -> Val {
    match value {
        Some(value) => String::from_str(env, value).into_val(env),
        None => ().into_val(env),
    }
}

fn payload_map(env: &Env, fields: std::vec::Vec<(&str, Val)>) -> Map<Symbol, Val> {
    let mut map = Map::new(env);
    for (name, value) in fields {
        let _ = map.set(Symbol::new(env, name), value);
    }
    map
}

/// Expected payload of a success event. `cycle_cost` for groth16 is
/// 1_200_000 + 4 * 6_000_000 + 400_000 per public input.
fn expected_success_payload(
    env: &Env,
    public_input_count: u32,
    proof_byte_length: u32,
    anti_replay_enabled: bool,
    cycle_cost: u64,
) -> Map<Symbol, Val> {
    payload_map(
        env,
        vec![
            ("success", true.into_val(env)),
            (
                "protocol_tag",
                String::from_str(env, "groth16").into_val(env),
            ),
            ("public_input_count", public_input_count.into_val(env)),
            ("proof_byte_length", proof_byte_length.into_val(env)),
            ("anti_replay_enabled", anti_replay_enabled.into_val(env)),
            ("anti_replay_hit", false.into_val(env)),
            ("schema_version", 1u32.into_val(env)),
            ("stage", String::from_str(env, "None").into_val(env)),
            ("error_code", opt_u32(env, None)),
            ("cycle_cost", cycle_cost.into_val(env)),
            ("pairing_count", 4u32.into_val(env)),
            ("failure_error_type", opt_string(env, None)),
            ("failure_description", opt_string(env, None)),
            ("invalid_input_index", opt_u32(env, None)),
            ("byte_offset", opt_u32(env, None)),
            ("invalid_point", opt_string(env, None)),
            ("invalid_pair_index", opt_u32(env, None)),
            ("failure_context", opt_string(env, None)),
            ("context", opt_string(env, None)),
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn expected_failure_payload(
    env: &Env,
    public_input_count: u32,
    proof_byte_length: u32,
    anti_replay_enabled: bool,
    anti_replay_hit: bool,
    stage: &str,
    error_code: u32,
    error_type: &str,
    description: &str,
    invalid_input_index: Option<u32>,
    byte_offset: Option<u32>,
    invalid_point: Option<&str>,
    invalid_pair_index: Option<u32>,
    failure_context: Option<&str>,
    cycle_cost: u64,
) -> Map<Symbol, Val> {
    payload_map(
        env,
        vec![
            ("success", false.into_val(env)),
            (
                "protocol_tag",
                String::from_str(env, "groth16").into_val(env),
            ),
            ("public_input_count", public_input_count.into_val(env)),
            ("proof_byte_length", proof_byte_length.into_val(env)),
            ("anti_replay_enabled", anti_replay_enabled.into_val(env)),
            ("anti_replay_hit", anti_replay_hit.into_val(env)),
            ("schema_version", 1u32.into_val(env)),
            ("stage", String::from_str(env, stage).into_val(env)),
            ("error_code", opt_u32(env, Some(error_code))),
            ("cycle_cost", cycle_cost.into_val(env)),
            ("pairing_count", 4u32.into_val(env)),
            ("failure_error_type", opt_string(env, Some(error_type))),
            ("failure_description", opt_string(env, Some(description))),
            ("invalid_input_index", opt_u32(env, invalid_input_index)),
            ("byte_offset", opt_u32(env, byte_offset)),
            ("invalid_point", opt_string(env, invalid_point)),
            ("invalid_pair_index", opt_u32(env, invalid_pair_index)),
            ("failure_context", opt_string(env, failure_context)),
            ("context", opt_string(env, None)),
        ],
    )
}

fn assert_payload_schema(env: &Env, event: &ZkVerificationEvent, expected: Map<Symbol, Val>) {
    assert_eq!(
        event.to_xdr(env),
        expected.to_xdr(env),
        "event payload XDR drifted from the pinned schema"
    );
    assert_eq!(event.into_val(env), expected.into_val(env));
}

#[test]
fn event_schema_version_is_pinned() {
    assert_eq!(VERIFICATION_EVENT_SCHEMA_VERSION, 1);
}

#[test]
fn success_event_payload_schema_is_pinned() {
    let env = Env::default();
    let event = ZkVerificationEvent::success(&env, "groth16", 1, 256, false);
    assert_payload_schema(
        &env,
        &event,
        expected_success_payload(&env, 1, 256, false, 25_600_000),
    );

    let event = ZkVerificationEvent::success(&env, "groth16", 2, 256, true);
    assert_payload_schema(
        &env,
        &event,
        expected_success_payload(&env, 2, 256, true, 26_000_000),
    );
}

#[test]
fn failure_event_payload_schema_is_pinned_for_every_error() {
    let env = Env::default();
    // (error, code, error_type tag, description) as written into the payload.
    let cases = [
        (
            ZkContractError::InvalidFieldElement,
            1,
            "InvalidFieldElement",
            "One or more public inputs exceed the BN254 scalar field modulus",
        ),
        (
            ZkContractError::InvalidInput,
            2,
            "InvalidInput",
            "Invalid input parameters (wrong lengths, empty data, etc.)",
        ),
        (
            ZkContractError::DeserializationError,
            3,
            "DeserializationError",
            "Proof or point data could not be deserialized into valid structures",
        ),
        (
            ZkContractError::HostError,
            4,
            "HostError",
            "Soroban host function call failed or trapped",
        ),
        (
            ZkContractError::StorageError,
            5,
            "StorageError",
            "Ledger storage operation failed",
        ),
        (
            ZkContractError::ConstraintUnsatisfied,
            6,
            "ConstraintUnsatisfied",
            "Zero-knowledge constraint or gadget invariant was violated",
        ),
        (
            ZkContractError::ReplayDetected,
            7,
            "ReplayDetected",
            "Proof has already been verified (anti-replay protection triggered)",
        ),
        (
            ZkContractError::VerificationFailed,
            8,
            "VerificationFailed",
            "The proof does not satisfy the verification equation",
        ),
    ];
    for (error, code, error_type, description) in cases {
        let event = ZkVerificationEvent::failure(
            &env,
            "groth16",
            1,
            256,
            true,
            &error,
            ZkVerificationStage::VerifyingKeyLoad,
            None,
        );
        assert_payload_schema(
            &env,
            &event,
            expected_failure_payload(
                &env,
                1,
                256,
                true,
                error == ZkContractError::ReplayDetected,
                "VerifyingKeyLoad",
                code,
                error_type,
                description,
                None,
                None,
                None,
                None,
                None,
                25_600_000,
            ),
        );
    }
}

#[test]
fn pairing_failure_event_payload_schema_is_pinned() {
    let env = Env::default();
    let event = ZkVerificationEvent::pairing_failure(&env, "groth16", 1, 256, false);
    assert_payload_schema(
        &env,
        &event,
        expected_failure_payload(
            &env,
            1,
            256,
            false,
            false,
            "PairingCheck",
            8,
            "PairingCheckFailed",
            "The multi-pairing equation did not equal identity (proof is invalid)",
            None,
            None,
            None,
            None,
            Some("e(A,B) * e(-alpha,beta) * e(-acc,gamma) * e(-C,delta) != 1"),
            25_600_000,
        ),
    );
}

#[test]
fn failure_context_fields_are_pinned() {
    let env = Env::default();
    let context = ZkFailureContext {
        invalid_input_index: Some(3),
        byte_offset: Some(64),
        invalid_point: Some(String::from_str(&env, "B")),
        invalid_pair_index: Some(2),
        context_info: Some(String::from_str(&env, "extra context")),
    };
    let event = ZkVerificationEvent::failure(
        &env,
        "groth16",
        4,
        256,
        false,
        &ZkContractError::InvalidFieldElement,
        ZkVerificationStage::PublicInputsValidation,
        Some(context),
    );
    assert_payload_schema(
        &env,
        &event,
        expected_failure_payload(
            &env,
            4,
            256,
            false,
            false,
            "PublicInputsValidation",
            1,
            "InvalidFieldElement",
            "One or more public inputs exceed the BN254 scalar field modulus",
            Some(3),
            Some(64),
            Some("B"),
            Some(2),
            Some("extra context"),
            // 1_200_000 + 4 * 6_000_000 + 4 * 400_000
            26_800_000,
        ),
    );
}

// ── Real entry point paths ───────────────────────────────────────────────────
//
// The SNARKJS fixture below is the same one used by
// `tests/storage_ttl_and_rollback.rs`: a real verification key and proof for
// the shielded-transfer circuit with one public input.

fn u256_hex(hex: &str) -> u256 {
    u256::from_str_radix(hex, 16).unwrap()
}

fn write_be(buf: &mut [u8], offset: usize, value: u256) {
    buf[offset..offset + 32].copy_from_slice(&value.to_be_bytes());
}

fn g1(x: &str, y: &str) -> G1Affine {
    G1Affine {
        x: u256_hex(x),
        y: u256_hex(y),
    }
}

fn real_vk() -> OwnedVerifyingKey {
    OwnedVerifyingKey {
        alpha_g1: g1(
            "6052c6ae90b77a962b3b355cf88cff3f084dfb2a423bd020222acd3e477a214",
            "20d1bbde469078cd777dab43de968f8d5330297c23334b32fe9b78841f64b18",
        ),
        beta_g2: G2Affine {
            x: (
                u256_hex("1d639914164bbf9f91fe66713fc79afd3d2bf21206b2ac265b3fa94075852760"),
                u256_hex("1535f84fa5582f2f37628109bc1441ad4911d9d9b22294516260d7e9a9659b38"),
            ),
            y: (
                u256_hex("537bca9350ea24d4599a146d91e6964cbe99de3159b49aa35a496953bd33d28"),
                u256_hex("278fdcd0f4eda04f64df74dddf21946f69d2eabee79fe18f4189b8782cacad19"),
            ),
        },
        gamma_g2: G2Affine {
            x: (
                u256_hex("1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"),
                u256_hex("198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"),
            ),
            y: (
                u256_hex("12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"),
                u256_hex("090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"),
            ),
        },
        delta_g2: G2Affine {
            x: (
                u256_hex("10c58eeca2bb26cfa71c9c334d68f8075cf12d73d58ea25b5d0aee17152b31d2"),
                u256_hex("1e497761c3ab876d78d244ea8dc62bd747bc62de185a628978144d909d4a0462"),
            ),
            y: (
                u256_hex("1fdd7a52499f577befaea5705386a0a5028fbb314d575eb707fff2f93697923e"),
                u256_hex("15b53a8bc08343ab2a9388050710f5905c3e08d3a35c5dfb53ee0e0984f55ef5"),
            ),
        },
        ic: vec![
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
        ],
    }
}

/// The real proof for `real_vk()` with public input `10_000_000`.
fn real_proof(env: &Env) -> Bytes {
    let mut buf = [0u8; 256];
    // π_A
    write_be(
        &mut buf,
        0,
        u256_hex("2f77eb63c271e2cca4a295df9916b421e9fb41b3c694c102eadfa4e44ff79b58"),
    );
    write_be(
        &mut buf,
        32,
        u256_hex("0fbe11e02a69703eae736e1a9fa648d373de8037b3641401f3f51ceab1917639"),
    );
    // π_B (EIP-197 / CAP-0074 order: c1 before c0)
    write_be(
        &mut buf,
        64,
        u256_hex("2e87f692862f70c356b46ecde7c62919786b86ab7bc980c4e99307fac25a1fe0"),
    );
    write_be(
        &mut buf,
        96,
        u256_hex("0681078624b043fd7ccf9ebcbba8887a1a7a7f55bee75f8febb3549374261cf9"),
    );
    write_be(
        &mut buf,
        128,
        u256_hex("197af1d086d2551b4fced7d0ac49b68fbb8ce4adebf4c905789e5fc1169e53e7"),
    );
    write_be(
        &mut buf,
        160,
        u256_hex("1f93fdab2366e92b799573ab11e503c1809063b6db9792458c330e92abd79093"),
    );
    // π_C
    write_be(
        &mut buf,
        192,
        u256_hex("190fb0afd05020cd12f3299e660292615298e43a846cc7a3afacdc4db6a33c7e"),
    );
    write_be(
        &mut buf,
        224,
        u256_hex("0d03086b1cad72d3e905abd8923124b130a2aeb0a0fb8b84e7869a66f1bff111"),
    );
    Bytes::from_array(env, &buf)
}

const REAL_PUBLIC_INPUT: u64 = 10_000_000;

fn public_inputs(env: &Env, value: u64) -> Vec<U256> {
    soroban_sdk::vec![env, U256::from_u128(env, value as u128)]
}

fn test_env() -> Env {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    env
}

fn store_vk(env: &Env, contract: &Address, vk: &OwnedVerifyingKey) {
    env.as_contract(contract, || {
        vk::save_vk(env, &vk.as_vk()).expect("save_vk must succeed");
    });
}

/// A contract with the real fixture VK stored.
fn env_with_real_vk() -> (Env, Address) {
    let env = test_env();
    let id = env.register(ZkContract, ());
    store_vk(&env, &id, &real_vk());
    (env, id)
}

/// A contract with a minimal generator VK stored, enough for the
/// deserialization and public-input validation branches.
fn env_with_minimal_vk() -> (Env, Address) {
    let env = test_env();
    let id = env.register(ZkContract, ());
    let vk = OwnedVerifyingKey {
        alpha_g1: G1_GENERATOR,
        beta_g2: G2_GENERATOR,
        gamma_g2: G2_GENERATOR,
        delta_g2: G2_GENERATOR,
        ic: vec![G1_GENERATOR, G1_GENERATOR],
    };
    store_vk(&env, &id, &vk);
    (env, id)
}

/// A well-formed 256-byte proof made of generator points: a = G1, b = G2,
/// c = G1.
fn generator_proof(env: &Env) -> Bytes {
    let mut buf = [0u8; 256];
    buf[0..32].copy_from_slice(&G1_GENERATOR.x.to_be_bytes());
    buf[32..64].copy_from_slice(&G1_GENERATOR.y.to_be_bytes());
    buf[64..192].copy_from_slice(&G2_GENERATOR.to_bytes());
    buf[192..224].copy_from_slice(&G1_GENERATOR.x.to_be_bytes());
    buf[224..256].copy_from_slice(&G1_GENERATOR.y.to_be_bytes());
    Bytes::from_array(env, &buf)
}

/// Calls `verify_proof` directly inside the contract context. Unlike a
/// client invocation, a direct call does not roll back published events when
/// it returns `Err`, so failure-branch events stay observable.
fn call_verify_proof_direct(
    env: &Env,
    contract: &Address,
    proof: &Bytes,
    inputs: &Vec<U256>,
    anti_replay: bool,
) -> Result<bool, ZkContractError> {
    env.as_contract(contract, || {
        ZkContract::verify_proof(env.clone(), proof.clone(), inputs.clone(), anti_replay)
    })
}

fn expected_topics(env: &Env, success: bool) -> Vec<Val> {
    soroban_sdk::vec![
        env,
        String::from_str(env, "zk_verification").into_val(env),
        String::from_str(env, "groth16").into_val(env),
        success.into_val(env),
    ]
}

/// Asserts the most recently published event has the pinned topics and
/// payload, comparing both the host values and their XDR bytes.
fn assert_last_event(
    env: &Env,
    contract: &Address,
    success: bool,
    expected_payload: Map<Symbol, Val>,
) {
    let events = env.events().all();
    assert!(!events.is_empty(), "expected at least one emitted event");
    let (id, topics, data) = events.get(events.len() - 1).unwrap();
    assert_eq!(id, contract.clone());

    let topics_expected = expected_topics(env, success);
    assert_eq!(topics, topics_expected, "event topics drifted");
    assert_eq!(
        topics.to_xdr(env),
        topics_expected.to_xdr(env),
        "event topics XDR drifted"
    );
    assert_eq!(
        data.to_xdr(env),
        expected_payload.to_xdr(env),
        "event payload XDR drifted"
    );
    assert_eq!(data, expected_payload.into_val(env));
}

#[test]
fn verify_proof_success_emits_pinned_event() {
    let (env, id) = env_with_real_vk();
    let client = ZkContractClient::new(&env, &id);
    let proof = real_proof(&env);
    let inputs = public_inputs(&env, REAL_PUBLIC_INPUT);

    let result = client.try_verify_proof(&proof, &inputs, &false);
    assert!(matches!(result, Ok(Ok(true))), "real proof must verify");

    assert_last_event(
        &env,
        &id,
        true,
        expected_success_payload(&env, 1, 256, false, 25_600_000),
    );
}

#[test]
fn verify_proof_pairing_failure_emits_pinned_event() {
    let (env, id) = env_with_real_vk();
    let client = ZkContractClient::new(&env, &id);
    let proof = real_proof(&env);
    // Well-formed but wrong public input: the pairing equation fails and the
    // entry point returns Ok(false) with a pairing-failure event.
    let inputs = public_inputs(&env, REAL_PUBLIC_INPUT + 1);

    let result = client.try_verify_proof(&proof, &inputs, &false);
    assert!(
        matches!(result, Ok(Ok(false))),
        "wrong input must not verify"
    );

    assert_last_event(
        &env,
        &id,
        false,
        expected_failure_payload(
            &env,
            1,
            256,
            false,
            false,
            "PairingCheck",
            8,
            "PairingCheckFailed",
            "The multi-pairing equation did not equal identity (proof is invalid)",
            None,
            None,
            None,
            None,
            Some("e(A,B) * e(-alpha,beta) * e(-acc,gamma) * e(-C,delta) != 1"),
            25_600_000,
        ),
    );
}

#[test]
fn verify_proof_without_vk_fails_with_storage_error() {
    // Client invocation: exact error, and no events survive the failed call.
    let env = test_env();
    let id = env.register(ZkContract, ());
    let client = ZkContractClient::new(&env, &id);
    let proof = Bytes::from_array(&env, &[0u8; 256]);
    let inputs = public_inputs(&env, REAL_PUBLIC_INPUT);

    let result = client.try_verify_proof(&proof, &inputs, &false);
    assert_eq!(result, Err(Ok(ZkContractError::StorageError)));
    assert!(
        env.events().all().is_empty(),
        "failed invocation must not leave events"
    );

    // Direct call: the emitted failure event itself is pinned.
    let env = test_env();
    let id = env.register(ZkContract, ());
    let proof = Bytes::from_array(&env, &[0u8; 256]);
    let inputs = public_inputs(&env, REAL_PUBLIC_INPUT);
    let result = call_verify_proof_direct(&env, &id, &proof, &inputs, false);
    assert_eq!(result, Err(ZkContractError::StorageError));
    assert_last_event(
        &env,
        &id,
        false,
        expected_failure_payload(
            &env,
            1,
            256,
            false,
            false,
            "VerifyingKeyLoad",
            5,
            "StorageError",
            "Ledger storage operation failed",
            None,
            None,
            None,
            None,
            Some("VK not found in storage"),
            25_600_000,
        ),
    );
}

#[test]
fn verify_proof_rejects_malformed_proof() {
    // Wrong length: a Groth16 proof is exactly 256 bytes.
    let (env, id) = env_with_minimal_vk();
    let client = ZkContractClient::new(&env, &id);
    let bad_proof = Bytes::from_array(&env, &[0xFFu8; 128]);
    let inputs = public_inputs(&env, 1);

    let result = client.try_verify_proof(&bad_proof, &inputs, &false);
    assert_eq!(result, Err(Ok(ZkContractError::DeserializationError)));
    assert!(env.events().all().is_empty());

    let (env, id) = env_with_minimal_vk();
    let bad_proof = Bytes::from_array(&env, &[0xFFu8; 128]);
    let inputs = public_inputs(&env, 1);
    let result = call_verify_proof_direct(&env, &id, &bad_proof, &inputs, false);
    assert_eq!(result, Err(ZkContractError::DeserializationError));
    assert_last_event(
        &env,
        &id,
        false,
        expected_failure_payload(
            &env,
            1,
            128,
            false,
            false,
            "ProofDeserialization",
            3,
            "DeserializationError",
            "Proof or point data could not be deserialized into valid structures",
            None,
            None,
            None,
            None,
            Some("Invalid proof encoding or curve points"),
            25_600_000,
        ),
    );
}

#[test]
fn verify_proof_rejects_non_scalar_public_input() {
    // u256::MAX is far above the BN254 scalar modulus.
    let (env, id) = env_with_minimal_vk();
    let client = ZkContractClient::new(&env, &id);
    let proof = generator_proof(&env);
    let too_big = U256::from_be_bytes(&env, &Bytes::from_array(&env, &[0xFFu8; 32]));
    let inputs = soroban_sdk::vec![&env, too_big];

    let result = client.try_verify_proof(&proof, &inputs, &false);
    assert_eq!(result, Err(Ok(ZkContractError::InvalidFieldElement)));
    assert!(env.events().all().is_empty());

    let (env, id) = env_with_minimal_vk();
    let proof = generator_proof(&env);
    let too_big = U256::from_be_bytes(&env, &Bytes::from_array(&env, &[0xFFu8; 32]));
    let inputs = soroban_sdk::vec![&env, too_big];
    let result = call_verify_proof_direct(&env, &id, &proof, &inputs, false);
    assert_eq!(result, Err(ZkContractError::InvalidFieldElement));
    assert_last_event(
        &env,
        &id,
        false,
        expected_failure_payload(
            &env,
            1,
            256,
            false,
            false,
            "PublicInputsValidation",
            1,
            "InvalidFieldElement",
            "One or more public inputs exceed the BN254 scalar field modulus",
            Some(0),
            None,
            None,
            None,
            None,
            25_600_000,
        ),
    );
}

#[test]
fn verify_proof_replay_is_rejected() {
    // Client invocation: first submission verifies, the identical second
    // submission is rejected as a replay and leaves no events.
    let (env, id) = env_with_real_vk();
    let client = ZkContractClient::new(&env, &id);
    let proof = real_proof(&env);
    let inputs = public_inputs(&env, REAL_PUBLIC_INPUT);

    let result = client.try_verify_proof(&proof, &inputs, &true);
    assert!(
        matches!(result, Ok(Ok(true))),
        "first submission must verify"
    );
    assert_last_event(
        &env,
        &id,
        true,
        expected_success_payload(&env, 1, 256, true, 25_600_000),
    );

    let result = client.try_verify_proof(&proof, &inputs, &true);
    assert_eq!(result, Err(Ok(ZkContractError::ReplayDetected)));
    assert!(
        env.events().all().is_empty(),
        "failed invocation must not leave events"
    );

    // Direct calls: the emitted replay failure event itself is pinned.
    let (env, id) = env_with_real_vk();
    let proof = real_proof(&env);
    let inputs = public_inputs(&env, REAL_PUBLIC_INPUT);

    let result = call_verify_proof_direct(&env, &id, &proof, &inputs, true);
    assert_eq!(result, Ok(true));
    let result = call_verify_proof_direct(&env, &id, &proof, &inputs, true);
    assert_eq!(result, Err(ZkContractError::ReplayDetected));
    assert_last_event(
        &env,
        &id,
        false,
        expected_failure_payload(
            &env,
            1,
            256,
            true,
            true,
            "AntiReplayCheck",
            7,
            "ReplayDetected",
            "Proof has already been verified (anti-replay protection triggered)",
            None,
            None,
            None,
            None,
            Some("Proof already verified"),
            25_600_000,
        ),
    );
}
