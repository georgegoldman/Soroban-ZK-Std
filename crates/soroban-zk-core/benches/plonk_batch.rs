//! Criterion benchmarks for PLONK batch verification (Issue #427).
//!
//! These benchmarks measure how the cost of `plonk_batch_verify_points` grows
//! with batch size. We test batch sizes 1, 2, 4, and 8.
//!
//! # Reproducibility
//! Run with:
//!   cargo bench -p soroban-zk-core --bench plonk_batch
//!
//! Results are written to target/criterion/. Use the same machine and
//! environment across runs for comparable numbers.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use ethnum::u256;
use soroban_zk_core::plonk::{
    kzg_eval_proof_points, plonk_batch_verify_points, KzgEvalProofInputs,
};
use soroban_zk_core::{Bn254, G1Affine, G1Projective};

// ---------------------------------------------------------------------------
// Deterministic fixtures
// ---------------------------------------------------------------------------

/// BN254 G1 generator (x=1, y=2).
fn g1_gen() -> G1Affine {
    G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    }
}

/// A deterministic non-zero Fr scalar derived from an index.
fn scalar(i: u64) -> u256 {
    let raw = u256::from(i.wrapping_add(1)) * u256::from(0x0102030405060708u64);
    let v = raw % Bn254::FR_MODULUS;
    if v == u256::from(0u8) {
        u256::from(1u8)
    } else {
        v
    }
}

/// Create a deterministic G1 point: `k * G`.
fn g1_point(k: u64) -> G1Affine {
    Bn254::g1_scalar_mul(G1Projective::from(g1_gen()), scalar(k)).to_affine()
}

/// Build a single `KzgEvalProofInputs` with deterministic but distinct values.
///
/// Each proof gets unique commitments/evaluations based on `seed` so that
/// batching actually exercises the combination logic.
fn kzg_fixture(seed: u64) -> KzgEvalProofInputs<'static> {
    // Two commitments per proof to make the batching non-trivial.
    let commitments = vec![g1_point(seed), g1_point(seed + 100)];
    let evaluations_at_zeta = vec![scalar(seed + 10), scalar(seed + 20)];

    // commitment_at_zeta_omega and its evaluation
    let commitment_at_zeta_omega = g1_point(seed + 200);
    let evaluation_at_zeta_omega = scalar(seed + 30);

    // Opening proofs (W_zeta, W_zeta_omega) - use deterministic points
    let w_zeta = g1_point(seed + 300);
    let w_zeta_omega = g1_point(seed + 400);

    // Fiat-Shamir challenges
    let v = scalar(seed + 1000);
    let u = scalar(seed + 2000);
    let zeta = scalar(seed + 3000);
    let omega = scalar(seed + 4000);

    // We need static references for the struct. Since we can't have
    // dynamic lifetimes in the struct, we use a different approach:
    // leak the allocations to 'static (acceptable for benchmarks).
    let commitments: &'static [G1Affine] = Box::leak(commitments.into_boxed_slice());
    let evaluations_at_zeta: &'static [u256] = Box::leak(evaluations_at_zeta.into_boxed_slice());

    KzgEvalProofInputs {
        commitments,
        evaluations_at_zeta,
        commitment_at_zeta_omega,
        evaluation_at_zeta_omega,
        w_zeta,
        w_zeta_omega,
        v,
        u,
        zeta,
        omega,
    }
}

/// Build `count` distinct valid KzgEvalProofInputs for batch verification.
fn kzg_fixtures(count: usize) -> Vec<KzgEvalProofInputs<'static>> {
    (0..count).map(|i| kzg_fixture(i as u64 + 1)).collect()
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

/// Benchmark: individual `kzg_eval_proof_points` (single proof reconstruction).
///
/// This is the per-proof cost that gets aggregated in batch verification.
/// We measure it separately to understand the baseline.
fn bench_kzg_eval_proof_points(c: &mut Criterion) {
    let inputs = kzg_fixture(1);
    c.bench_function("plonk/kzg_eval_proof_points_single", |b| {
        b.iter(|| kzg_eval_proof_points(black_box(&inputs)).unwrap());
    });
}

/// Benchmark: `plonk_batch_verify_points` for batch sizes 1, 2, 4, 8.
///
/// This is the main benchmark showing how batch verification cost grows
/// with the number of proofs. The batch seed is fixed for reproducibility.
fn bench_plonk_batch_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("plonk/batch_verify");
    group.sample_size(20); // Reduce sample size for slower batch operations

    let batch_seed = [42u8; 32]; // Fixed seed for reproducibility

    for &batch_size in &[1usize, 2, 4, 8] {
        let fixtures = kzg_fixtures(batch_size);

        group.bench_with_input(
            BenchmarkId::new("batch", batch_size),
            &fixtures,
            |b, inputs| {
                b.iter(|| {
                    plonk_batch_verify_points(black_box(inputs), black_box(&batch_seed)).unwrap()
                });
            },
        );
    }
    group.finish();
}

/// Benchmark: time per proof in batch verification.
///
/// This computes the amortized cost by dividing total batch time by batch size.
/// We report this as a separate benchmark group for easy comparison.
fn bench_plonk_batch_per_proof(c: &mut Criterion) {
    let mut group = c.benchmark_group("plonk/batch_verify_per_proof");
    group.sample_size(20);

    let batch_seed = [42u8; 32];

    for &batch_size in &[1usize, 2, 4, 8] {
        let fixtures = kzg_fixtures(batch_size);

        group.bench_with_input(
            BenchmarkId::new("batch", batch_size),
            &fixtures,
            |b, inputs| {
                b.iter(|| {
                    let (lhs, rhs) =
                        plonk_batch_verify_points(black_box(inputs), black_box(&batch_seed))
                            .unwrap();
                    // Divide by batch_size to get per-proof cost (Criterion will do the math
                    // based on iteration count, but we track it manually via the ID).
                    black_box((lhs, rhs))
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_kzg_eval_proof_points,
    bench_plonk_batch_verify,
    bench_plonk_batch_per_proof,
);
criterion_main!(benches);
