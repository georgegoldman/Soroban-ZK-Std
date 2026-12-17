//! Criterion benchmarks for `soroban_zk_core::ipa_generators`.
//!
//! Measures the wall-clock cost of:
//! 1. On-the-fly generator vector derivation (`derive_generators`) for sizes
//!    `N = 4, 8, 16` (to evaluate whether precomputed constants are worthwhile
//!    on-chain).
//! 2. Single-round IPA generator folding (`fold_generators`) for `N = 4, 8, 16`.
//! 3. Full multi-round IPA generator folding (`fold_generators_rounds`) for
//!    `N = 4, 8, 16`.
//! 4. Generator commitment MSM (`commit_generators`) for `N = 4, 8, 16`.
//!
//! # Reproducibility
//! Run with:
//!   cargo bench -p soroban-zk-core --bench ipa_generators

use std::time::Duration;

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use ethnum::u256;
use soroban_zk_core::ipa_generators::{
    commit_generators, fold_generators, fold_generators_rounds, GeneratorVec,
};
use soroban_zk_core::G1Affine;

// ---------------------------------------------------------------------------
// Deterministic fixtures
// ---------------------------------------------------------------------------

/// BN254 G1 base generator (x = 1, y = 2).
const G1_GEN: G1Affine = G1Affine {
    x: u256::from_words(0, 1),
    y: u256::from_words(0, 2),
};

/// Derive a `GeneratorVec<N>` on-the-fly by computing `(offset + i + 1) * G`.
///
/// Mirrors the cost of constructing generator vectors at runtime when
/// precomputed constants are not embedded in the contract.
fn derive_generators<const N: usize>(offset: u64) -> GeneratorVec<N> {
    let mut pts = [G1Affine {
        x: u256::from_words(0, 0),
        y: u256::from_words(0, 0),
    }; N];
    for (i, slot) in pts.iter_mut().enumerate() {
        *slot = G1_GEN.scalar_mul(u256::from(offset + i as u64 + 1));
    }
    GeneratorVec::new(pts)
}

/// Deterministic non-zero challenge scalars well below `FR_MODULUS`.
fn make_challenges<const K: usize>() -> [u256; K] {
    let mut out = [u256::from(1u8); K];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u256::from_words(0x1234_5678_9abc_def0_u128 + i as u128, (i as u128) + 7);
    }
    out
}

/// Deterministic commitment scalars well below `FR_MODULUS`.
fn make_scalars<const N: usize>() -> [u256; N] {
    let mut out = [u256::from(1u8); N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u256::from_words(0x0fed_cba9_8765_4321_u128 + i as u128, (i as u128) + 3);
    }
    out
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

/// Benchmark on-the-fly generator derivation for N = 4, 8, 16.
fn bench_derive_generators(c: &mut Criterion) {
    let mut group = c.benchmark_group("ipa_generators/derive");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(5));

    group.bench_with_input(BenchmarkId::from_parameter(4), &4usize, |b, _| {
        b.iter(|| derive_generators::<4>(black_box(0)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(8), &8usize, |b, _| {
        b.iter(|| derive_generators::<8>(black_box(0)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(16), &16usize, |b, _| {
        b.iter(|| derive_generators::<16>(black_box(0)));
    });

    group.finish();
}

/// Benchmark single-round generator folding (`fold_generators`) for N = 4, 8, 16.
fn bench_fold_single_round(c: &mut Criterion) {
    let g4 = derive_generators::<4>(0);
    let h4 = derive_generators::<4>(100);
    let g8 = derive_generators::<8>(0);
    let h8 = derive_generators::<8>(100);
    let g16 = derive_generators::<16>(0);
    let h16 = derive_generators::<16>(100);
    let x = u256::from_words(0x1234_5678_9abc_def0_u128, 7u128);

    let mut group = c.benchmark_group("ipa_generators/fold_single_round");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(5));

    group.bench_with_input(BenchmarkId::from_parameter(4), &4usize, |b, _| {
        b.iter(|| fold_generators::<4, 2>(black_box(&g4), black_box(&h4), black_box(x)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(8), &8usize, |b, _| {
        b.iter(|| fold_generators::<8, 4>(black_box(&g8), black_box(&h8), black_box(x)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(16), &16usize, |b, _| {
        b.iter(|| fold_generators::<16, 8>(black_box(&g16), black_box(&h16), black_box(x)));
    });

    group.finish();
}

/// Benchmark full multi-round generator folding (`fold_generators_rounds`) for N = 4, 8, 16.
fn bench_fold_all_rounds(c: &mut Criterion) {
    let g4 = derive_generators::<4>(0);
    let h4 = derive_generators::<4>(100);
    let c4 = make_challenges::<2>();

    let g8 = derive_generators::<8>(0);
    let h8 = derive_generators::<8>(100);
    let c8 = make_challenges::<3>();

    let g16 = derive_generators::<16>(0);
    let h16 = derive_generators::<16>(100);
    let c16 = make_challenges::<4>();

    let mut group = c.benchmark_group("ipa_generators/fold_all_rounds");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(5));

    group.bench_with_input(BenchmarkId::from_parameter(4), &4usize, |b, _| {
        b.iter(|| fold_generators_rounds(black_box(&g4), black_box(&h4), black_box(&c4)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(8), &8usize, |b, _| {
        b.iter(|| fold_generators_rounds(black_box(&g8), black_box(&h8), black_box(&c8)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(16), &16usize, |b, _| {
        b.iter(|| fold_generators_rounds(black_box(&g16), black_box(&h16), black_box(&c16)));
    });

    group.finish();
}

/// Benchmark generator commitment MSM (`commit_generators`) for N = 4, 8, 16.
fn bench_commit_generators(c: &mut Criterion) {
    let g4 = derive_generators::<4>(0);
    let s4 = make_scalars::<4>();

    let g8 = derive_generators::<8>(0);
    let s8 = make_scalars::<8>();

    let g16 = derive_generators::<16>(0);
    let s16 = make_scalars::<16>();

    let mut group = c.benchmark_group("ipa_generators/commit");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(5));

    group.bench_with_input(BenchmarkId::from_parameter(4), &4usize, |b, _| {
        b.iter(|| commit_generators(black_box(&g4), black_box(&s4)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(8), &8usize, |b, _| {
        b.iter(|| commit_generators(black_box(&g8), black_box(&s8)));
    });
    group.bench_with_input(BenchmarkId::from_parameter(16), &16usize, |b, _| {
        b.iter(|| commit_generators(black_box(&g16), black_box(&s16)));
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_derive_generators,
    bench_fold_single_round,
    bench_fold_all_rounds,
    bench_commit_generators
);
criterion_main!(benches);
