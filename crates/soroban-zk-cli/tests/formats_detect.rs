//! Tests for `soroban_zk_cli::formats::detect`.

use serde_json::{json, Value};
use soroban_zk_cli::formats::{detect, Kind};

fn load_fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {path}: {e}"));
    serde_json::from_str(&content).unwrap_or_else(|e| panic!("failed to parse fixture {path}: {e}"))
}

#[test]
fn detect_classifies_existing_fixtures() {
    assert_eq!(
        detect(&load_fixture("verification_key.json")),
        Ok(Kind::SnarkjsVk)
    );
    assert_eq!(detect(&load_fixture("gnark_vk.json")), Ok(Kind::GnarkVk));
    assert_eq!(detect(&load_fixture("proof.json")), Ok(Kind::SnarkjsProof));
    assert_eq!(detect(&load_fixture("public.json")), Ok(Kind::PublicInputs));
}

#[test]
fn detect_rejects_unknown_json_fixture() {
    let err = detect(&load_fixture("unknown.json")).expect_err("unknown JSON should be rejected");
    assert!(
        err.contains("unrecognised file"),
        "unexpected error message: {err}"
    );
}

#[test]
fn detect_rejects_empty_object() {
    let err = detect(&json!({})).expect_err("empty JSON object should be rejected");
    assert!(
        err.contains("unrecognised file"),
        "unexpected error message: {err}"
    );
}

#[test]
fn detect_rejects_unsupported_curve_and_protocol() {
    let bls_err = detect(&json!({ "curve": "bls12-381", "vk_alpha_1": [] }))
        .expect_err("BLS12-381 curve should be rejected");
    assert!(
        bls_err.contains("is not supported: only BN254"),
        "unexpected error message: {bls_err}"
    );

    let proto_err = detect(&json!({ "protocol": "plonk", "vk_alpha_1": [] }))
        .expect_err("non-groth16 protocol should be rejected");
    assert!(
        proto_err.contains("is not supported: only `groth16` is supported"),
        "unexpected error message: {proto_err}"
    );
}
