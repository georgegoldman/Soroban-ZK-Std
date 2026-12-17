//! Criterion benchmarks for dense polynomial evaluation and multiplication.
//!
//! Run with:
//!   cargo bench -p soroban-zk-core --bench polynomial_ops

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use ethnum::u256;
use soroban_zk_core::DensePolynomial;

fn polynomial<const MAX_COEFFS: usize>(len: usize) -> DensePolynomial<MAX_COEFFS> {
    let coefficients: Vec<u256> = (0..len)
        .map(|index| u256::from((index as u64) + 1))
        .collect();

    DensePolynomial::from_coefficients_slice(&coefficients).expect("benchmark input fits capacity")
}

fn bench_evaluate(c: &mut Criterion) {
    let mut group = c.benchmark_group("DensePolynomial/evaluate");
    let x = u256::from(123_456u64);

    for len in [8, 64, 256] {
        let polynomial = polynomial::<256>(len);
        group.bench_with_input(
            BenchmarkId::from_parameter(len),
            &polynomial,
            |b, polynomial| {
                b.iter(|| black_box(polynomial.evaluate(black_box(x))));
            },
        );
    }

    group.finish();
}

fn bench_try_mul(c: &mut Criterion) {
    let mut group = c.benchmark_group("DensePolynomial/try_mul");

    for len in [8, 64, 256] {
        let left = polynomial::<512>(len);
        let right = polynomial::<512>(len);
        group.bench_with_input(BenchmarkId::from_parameter(len), &left, |b, left| {
            b.iter(|| black_box(left.try_mul(black_box(&right))));
        });
    }

    group.finish();
}

criterion_group!(benches, bench_evaluate, bench_try_mul);
criterion_main!(benches);
