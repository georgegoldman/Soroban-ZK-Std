//! Criterion benchmarks for allocation-free Radix-2 NTT/INTT, coset NTT,
//! NTT-backed polynomial multiplication, and Ruffini synthetic division over BN254 Fr.
//!
//! Run with:
//!   cargo bench -p soroban-zk-core --bench ntt_ops

use criterion::{black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion};
use ethnum::u256;
use soroban_zk_core::{
    coset_ntt_in_place, intt_in_place, ntt_in_place, poly_mul_ntt_in_place,
    primitive_root_of_unity, ruffini_divide_by_linear, Bn254,
};

fn deterministic_coeffs(n: usize, seed: u64) -> Vec<u256> {
    let mut state = seed;
    (0..n)
        .map(|_| {
            // Simple LCG for deterministic field elements well below FR_MODULUS.
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let hi = state;
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let lo = state;
            u256::from_words(u128::from(hi), u128::from(lo)) % Bn254::FR_MODULUS
        })
        .collect()
}

fn bench_ntt_forward_and_inverse(c: &mut Criterion) {
    let mut group = c.benchmark_group("ntt");
    for &n in &[256usize, 1024usize] {
        let omega = primitive_root_of_unity(n).expect("valid root of unity");
        let input = deterministic_coeffs(n, 0x1234_5678);

        group.bench_with_input(BenchmarkId::new("NttForward", n), &n, |b, _| {
            b.iter_batched(
                || input.clone(),
                |mut buf| {
                    ntt_in_place(black_box(&mut buf), black_box(omega))
                        .expect("ntt_in_place should succeed");
                    buf
                },
                BatchSize::SmallInput,
            );
        });

        let mut evals = input.clone();
        ntt_in_place(&mut evals, omega).expect("forward NTT setup");

        group.bench_with_input(BenchmarkId::new("NttInverse", n), &n, |b, _| {
            b.iter_batched(
                || evals.clone(),
                |mut buf| {
                    intt_in_place(black_box(&mut buf), black_box(omega))
                        .expect("intt_in_place should succeed");
                    buf
                },
                BatchSize::SmallInput,
            );
        });

        let coset_shift = u256::from(5u8);
        group.bench_with_input(BenchmarkId::new("CosetNtt", n), &n, |b, _| {
            b.iter_batched(
                || input.clone(),
                |mut buf| {
                    coset_ntt_in_place(
                        black_box(&mut buf),
                        black_box(omega),
                        black_box(coset_shift),
                    )
                    .expect("coset_ntt_in_place should succeed");
                    buf
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

fn bench_poly_mul_and_ruffini(c: &mut Criterion) {
    let mut group = c.benchmark_group("polynomial");
    for &n in &[256usize, 1024usize] {
        let omega = primitive_root_of_unity(n).expect("valid root of unity");
        let half = n / 2;
        let mut a_base = deterministic_coeffs(half, 0xaaaa_bbbb);
        a_base.resize(n, u256::from(0u8));
        let mut b_base = deterministic_coeffs(half, 0xcccc_dddd);
        b_base.resize(n, u256::from(0u8));

        group.bench_with_input(BenchmarkId::new("PolyMulNtt", n), &n, |b, _| {
            b.iter_batched(
                || (a_base.clone(), b_base.clone()),
                |(mut a, mut b_buf)| {
                    poly_mul_ntt_in_place(
                        black_box(&mut a),
                        black_box(&mut b_buf),
                        black_box(omega),
                    )
                    .expect("poly_mul_ntt_in_place should succeed");
                    a
                },
                BatchSize::SmallInput,
            );
        });

        let poly = deterministic_coeffs(n, 0xdead_beef);
        let z = u256::from(42u8);
        let mut quotient = vec![u256::from(0u8); n];

        group.bench_with_input(BenchmarkId::new("RuffiniDiv", n), &n, |b, _| {
            b.iter(|| {
                ruffini_divide_by_linear(black_box(&poly), black_box(z), black_box(&mut quotient))
                    .expect("ruffini_divide_by_linear should succeed")
            });
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_ntt_forward_and_inverse,
    bench_poly_mul_and_ruffini
);
criterion_main!(benches);
