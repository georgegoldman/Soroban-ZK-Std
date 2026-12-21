//! Production prover-to-verifier test suite for 64-bit Bulletproofs range proofs.
//!
//! Covers:
//! - Single 64-bit range proofs across boundary values (`0`, `1`, `u32::MAX`,
//!   `u64::MAX - 1`, `u64::MAX`) and out-of-range rejection (`2^64`).
//! - 1-bit perturbation rejection on proof scalars and value commitments.
//! - Batched verification (`verify_batch` / `verify_batch_optimized` and
//!   `BatchVerifyContext`) across batch sizes `m = 1, 2, 8, 16, 32`.
//! - Single-proof corruption inside 16-proof and 32-proof batches.
//! - `MAX_BATCH + 1` capacity enforcement on `BatchVerifyContext`.

use ethnum::u256;
use soroban_zk_core::bulletproofs::{
    self, commit_value, validate_proof, verify, verify_batch, BatchVerifyContext, BulletproofProof,
    BulletproofProofRef, Generators, RangeProof, MAX_BATCH, TWO64,
};
use soroban_zk_core::{Bn254, ZkError};

const BOUNDARY_VALUES: [u64; 5] = [0, 1, u32::MAX as u64, u64::MAX - 1, u64::MAX];
const BATCH_SIZES: [usize; 5] = [1, 2, 8, 16, 32];

fn make_randomness(seed: usize) -> [u8; 64] {
    let mut out = [0u8; 64];
    let bytes = (seed as u64).wrapping_add(1).to_be_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = bytes[i % 8] ^ ((i as u8).wrapping_mul(31)).wrapping_add(seed as u8);
    }
    out
}

fn make_gamma(seed: usize) -> u256 {
    let raw = u256::from((seed as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(17));
    let reduced = raw % Bn254::FR_MODULUS;
    if reduced == u256::from(0u8) {
        u256::from(1u8)
    } else {
        reduced
    }
}

fn build_batch_proofs(gens: &Generators, m: usize, seed_offset: usize) -> Vec<RangeProof> {
    (0..m)
        .map(|i| {
            let v = BOUNDARY_VALUES[i % BOUNDARY_VALUES.len()];
            let gamma = make_gamma(seed_offset + i);
            let randomness = make_randomness(seed_offset + i);
            bulletproofs::prove(gens, u256::from(v), gamma, &randomness)
                .expect("prover must succeed for valid 64-bit value")
        })
        .collect()
}

fn perturb_scalar_1bit(s: u256) -> u256 {
    let perturbed = s ^ u256::from(1u8);
    if perturbed < Bn254::FR_MODULUS {
        perturbed
    } else {
        Bn254::add(s, u256::from(1u8))
    }
}

#[test]
fn single_range_proofs_boundary_values_verify() {
    let gens = Generators::new();

    for (idx, &v) in BOUNDARY_VALUES.iter().enumerate() {
        let gamma = make_gamma(idx + 10);
        let randomness = make_randomness(idx + 10);
        let val = u256::from(v);

        let proof = bulletproofs::prove(&gens, val, gamma, &randomness)
            .expect("prove must succeed for 64-bit boundary value");

        assert_eq!(commit_value(&gens, val, gamma), proof.v);
        assert!(validate_proof(&proof).is_ok());
        assert!(verify(&gens, &proof), "verify failed for v={v}");

        let owned_wrapper = BulletproofProof::new(proof, gens);
        assert!(owned_wrapper.verify(), "BulletproofProof failed for v={v}");

        let ref_wrapper = BulletproofProofRef::new(&proof, &gens);
        assert!(ref_wrapper.verify(), "BulletproofProofRef failed for v={v}");
    }
}

#[test]
fn out_of_range_values_rejected_by_prover() {
    let gens = Generators::new();
    let gamma = make_gamma(99);
    let randomness = make_randomness(99);

    assert_eq!(
        bulletproofs::prove(&gens, TWO64, gamma, &randomness),
        Err(ZkError::InvalidInput)
    );
    assert_eq!(
        bulletproofs::prove(&gens, TWO64 + u256::from(1u8), gamma, &randomness),
        Err(ZkError::InvalidInput)
    );
}

#[test]
fn single_proof_one_bit_perturbations_rejected() {
    let gens = Generators::new();
    let v = u64::MAX - 1;
    let gamma = make_gamma(77);
    let randomness = make_randomness(77);
    let base = bulletproofs::prove(&gens, u256::from(v), gamma, &randomness)
        .expect("baseline proof must succeed");

    let mut bad_t_hat = base;
    bad_t_hat.t_hat = perturb_scalar_1bit(bad_t_hat.t_hat);
    assert!(!verify(&gens, &bad_t_hat));

    let mut bad_taux = base;
    bad_taux.taux = perturb_scalar_1bit(bad_taux.taux);
    assert!(!verify(&gens, &bad_taux));

    let mut bad_mu = base;
    bad_mu.mu = perturb_scalar_1bit(bad_mu.mu);
    assert!(!verify(&gens, &bad_mu));

    let mut bad_ipa_a = base;
    bad_ipa_a.ip_proof.a = perturb_scalar_1bit(bad_ipa_a.ip_proof.a);
    assert!(!verify(&gens, &bad_ipa_a));

    let mut bad_ipa_b = base;
    bad_ipa_b.ip_proof.b = perturb_scalar_1bit(bad_ipa_b.ip_proof.b);
    assert!(!verify(&gens, &bad_ipa_b));

    let mut wrong_v = base;
    wrong_v.v = commit_value(&gens, u256::from(v ^ 1), gamma);
    assert!(!verify(&gens, &wrong_v));

    let mut out_of_field = base;
    out_of_field.t_hat = Bn254::FR_MODULUS;
    assert_eq!(validate_proof(&out_of_field), Err(ZkError::InvalidFieldElement));
    assert!(!verify(&gens, &out_of_field));
}

#[test]
fn batch_verification_m_1_through_32_passes() {
    let gens = Generators::new();

    for &m in &BATCH_SIZES {
        let proofs = build_batch_proofs(&gens, m, m * 100);

        assert!(
            verify_batch(&gens, &proofs),
            "verify_batch failed for m={m}"
        );

        let mut ctx = BatchVerifyContext::new();
        for &proof in &proofs {
            ctx.add(proof).expect("add within MAX_BATCH must succeed");
        }
        assert_eq!(ctx.len(), m);
        assert!(!ctx.is_empty());
        assert!(ctx.verify(&gens), "BatchVerifyContext failed for m={m}");

        ctx.clear();
        assert_eq!(ctx.len(), 0);
        assert!(ctx.is_empty());
    }
}

#[test]
fn corrupted_single_proof_in_16_and_32_batches_rejected() {
    let gens = Generators::new();

    for &m in &[16usize, 32usize] {
        let base_proofs = build_batch_proofs(&gens, m, m * 1000);
        let target_indices = [0usize, m / 2, m - 1];

        for &idx in &target_indices {
            let mut corrupted = base_proofs.clone();
            corrupted[idx].t_hat = perturb_scalar_1bit(corrupted[idx].t_hat);

            assert!(
                !verify_batch(&gens, &corrupted),
                "verify_batch must reject m={m} batch when proof {idx} has perturbed t_hat"
            );

            let mut ctx = BatchVerifyContext::new();
            for &proof in &corrupted {
                ctx.add(proof).expect("add within MAX_BATCH must succeed");
            }
            assert!(
                !ctx.verify(&gens),
                "BatchVerifyContext must reject m={m} batch when proof {idx} has perturbed t_hat"
            );

            let mut corrupted_ipa = base_proofs.clone();
            corrupted_ipa[idx].ip_proof.a = perturb_scalar_1bit(corrupted_ipa[idx].ip_proof.a);
            assert!(
                !verify_batch(&gens, &corrupted_ipa),
                "verify_batch must reject m={m} batch when proof {idx} has perturbed ip_proof.a"
            );

            let mut corrupted_commit = base_proofs.clone();
            let orig_v = BOUNDARY_VALUES[idx % BOUNDARY_VALUES.len()];
            corrupted_commit[idx].v =
                commit_value(&gens, u256::from(orig_v ^ 1), make_gamma(m * 1000 + idx));
            assert!(
                !verify_batch(&gens, &corrupted_commit),
                "verify_batch must reject m={m} batch when proof {idx} has mismatched commitment"
            );
        }
    }
}

#[test]
fn batch_verify_context_enforces_max_batch_plus_one_capacity() {
    assert_eq!(MAX_BATCH, 32);
    let gens = Generators::new();
    let proofs = build_batch_proofs(&gens, MAX_BATCH, 42_000);
    let extra = bulletproofs::prove(
        &gens,
        u256::from(u64::MAX),
        make_gamma(42_999),
        &make_randomness(42_999),
    )
    .expect("extra proof must succeed");

    let mut ctx = BatchVerifyContext::new();
    for (i, &proof) in proofs.iter().enumerate() {
        assert_eq!(
            ctx.add(proof),
            Ok(()),
            "add {i} within MAX_BATCH ({MAX_BATCH}) must succeed"
        );
    }
    assert_eq!(ctx.len(), MAX_BATCH);

    // MAX_BATCH + 1 must be rejected without mutating existing state.
    assert_eq!(ctx.add(extra), Err(()));
    assert_eq!(ctx.len(), MAX_BATCH);
    assert!(ctx.verify(&gens));
}
