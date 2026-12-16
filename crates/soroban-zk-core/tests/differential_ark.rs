//! Phase 2 — Differential testing against a trusted reference implementation.
//!
//! Every arithmetic result is computed independently with `arkworks` (ark-bn254
//! 0.6, the de-facto reference BN254 implementation) and asserted to be
//! *bit-for-bit identical* to `soroban-zk-core`. Inputs are pseudo-random
//! (proptest) so the comparison is exercised across the whole field, not just
//! hand-picked samples.
//!
//! On any mismatch proptest prints the PRNG seed and the minimal failing input,
//! so a discrepancy can be reproduced and frozen as a permanent regression test.

use ark_bn254::{Fq as ArkFq, Fr as ArkFr, G1Projective as ArkG1, G2Projective as ArkG2};
use ark_ec::{CurveGroup, PrimeGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use ethnum::u256;
use proptest::prelude::*;
use soroban_zk_core::{Bn254, G1Affine, G1Projective, G2Projective};

// ----------------------------------------------------------------------------
// Conversion helpers between our `u256` representation and arkworks.
// ----------------------------------------------------------------------------

fn u256_to_ark_fr(x: u256) -> ArkFr {
    ArkFr::from_be_bytes_mod_order(&x.to_be_bytes())
}

fn u256_to_ark_fq(x: u256) -> ArkFq {
    ArkFq::from_be_bytes_mod_order(&x.to_be_bytes())
}

/// Convert an arkworks canonical `Fp` (big-endian, 32 bytes for BN254) to our `u256`.
fn ark_fp_to_u256<B: PrimeField>(x: B) -> u256 {
    let bytes = x.into_bigint().to_bytes_be();
    let arr: [u8; 32] = bytes.try_into().expect("BN254 field elements are 32 bytes");
    u256::from_be_bytes(arr)
}

fn ark_fr_to_u256(x: ArkFr) -> u256 {
    ark_fp_to_u256(x)
}

fn ark_fq_to_u256(x: ArkFq) -> u256 {
    ark_fp_to_u256(x)
}

/// The canonical BN254 G2 generator, matching `soroban_zk_std::vk::G2_GENERATOR`.
fn g2_generator() -> ((u256, u256), (u256, u256)) {
    let x0 = u256::from_be_bytes([
        24, 0, 222, 239, 18, 31, 30, 118, 66, 106, 0, 102, 94, 92, 68, 121, 103, 67, 34, 212, 247,
        94, 218, 221, 70, 222, 189, 92, 217, 146, 246, 237,
    ]);
    let x1 = u256::from_be_bytes([
        25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37, 241, 170, 73, 51,
        53, 169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194,
    ]);
    let y0 = u256::from_be_bytes([
        18, 200, 94, 165, 219, 140, 109, 235, 74, 171, 113, 128, 141, 203, 64, 143, 227, 209, 231,
        105, 12, 67, 211, 123, 76, 230, 204, 1, 102, 250, 125, 170,
    ]);
    let y1 = u256::from_be_bytes([
        9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149, 188, 75, 49, 51,
        112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91,
    ]);
    ((x0, x1), (y0, y1))
}

/// Full Fq² multiplicative inverse of `(a, b)` = `a + b·u`, where `u² = -1`.
/// The norm is `a² + b²`, so `(a + b·u)⁻¹ = (a, -b) / (a² + b²)`.
fn fq2_inverse(z: (u256, u256)) -> (u256, u256) {
    if z == (u256::from(0u8), u256::from(0u8)) {
        return (u256::from(0u8), u256::from(0u8));
    }
    let norm = Bn254::add_fq(Bn254::mul_fq(z.0, z.0), Bn254::mul_fq(z.1, z.1));
    let norm_inv = Bn254::invert_fq(norm);
    (
        Bn254::mul_fq(z.0, norm_inv),
        Bn254::sub_fq(u256::from(0u8), Bn254::mul_fq(z.1, norm_inv)),
    )
}

/// Convert our G2 projective point to affine coords. `z` is a *general* Fq²
/// element (it gains a non-zero imaginary part after the first doubling, since
/// `Z₃ = 2·Y·Z`), so a full Fq² inversion is required.
fn g2_to_affine(p: G2Projective) -> ((u256, u256), (u256, u256)) {
    if p.z == (u256::from(0u8), u256::from(0u8)) {
        return (
            (u256::from(0u8), u256::from(0u8)),
            (u256::from(0u8), u256::from(0u8)),
        );
    }
    let z_inv = fq2_inverse(p.z);
    let z_inv_sq = Bn254::fq2_sq(z_inv);
    let z_inv_cb = Bn254::fq2_mul(z_inv_sq, z_inv);
    (Bn254::fq2_mul(p.x, z_inv_sq), Bn254::fq2_mul(p.y, z_inv_cb))
}

/// Convert our G1 projective point to affine coords.
fn g1_to_affine(p: G1Projective) -> G1Affine {
    p.to_affine()
}

/// Generate a random G1 point using arkworks, convert to our representation.
fn random_g1_point(rng: &mut StdRng) -> G1Projective {
    let ark_point = ArkG1::rand(rng);
    let aff = ark_point.into_affine();
    G1Projective {
        x: ark_fq_to_u256(aff.x),
        y: ark_fq_to_u256(aff.y),
        z: u256::from(1u8),
    }
}

/// Generate a random scalar in [0, r) using arkworks, convert to our u256.
fn random_scalar(rng: &mut StdRng) -> u256 {
    let ark_scalar = ArkFr::rand(rng);
    ark_fr_to_u256(ark_scalar)
}

// ----------------------------------------------------------------------------
// Scalar field (Fr / r) differential tests.
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn diff_fr_add(a_bytes in any::<[u8; 32]>(), b_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FR_MODULUS;
        let b = u256::from_be_bytes(b_bytes) % Bn254::FR_MODULUS;
        let our = Bn254::add(a, b);
        let ark_r = u256_to_ark_fr(a) + u256_to_ark_fr(b);
        prop_assert_eq!(our, ark_fr_to_u256(ark_r));
    }

    #[test]
    fn diff_fr_sub(a_bytes in any::<[u8; 32]>(), b_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FR_MODULUS;
        let b = u256::from_be_bytes(b_bytes) % Bn254::FR_MODULUS;
        let our = Bn254::sub(a, b);
        let ark_r = u256_to_ark_fr(a) - u256_to_ark_fr(b);
        prop_assert_eq!(our, ark_fr_to_u256(ark_r));
    }

    #[test]
    fn diff_fr_mul(a_bytes in any::<[u8; 32]>(), b_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FR_MODULUS;
        let b = u256::from_be_bytes(b_bytes) % Bn254::FR_MODULUS;
        let our = Bn254::mul(a, b);
        let ark_r = u256_to_ark_fr(a) * u256_to_ark_fr(b);
        prop_assert_eq!(our, ark_fr_to_u256(ark_r));
    }

    #[test]
    fn diff_fr_inv(a_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FR_MODULUS;
        prop_assume!(a != u256::from(0u8));
        let our = Bn254::invert(a);
        let ark_r = u256_to_ark_fr(a).inverse().unwrap();
        prop_assert_eq!(our, ark_fr_to_u256(ark_r));
    }
}

// ----------------------------------------------------------------------------
// Base field (Fq / q) differential tests.
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn diff_fq_add(a_bytes in any::<[u8; 32]>(), b_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FQ_MODULUS;
        let b = u256::from_be_bytes(b_bytes) % Bn254::FQ_MODULUS;
        let our = Bn254::add_fq(a, b);
        let ark_r = u256_to_ark_fq(a) + u256_to_ark_fq(b);
        prop_assert_eq!(our, ark_fq_to_u256(ark_r));
    }

    #[test]
    fn diff_fq_sub(a_bytes in any::<[u8; 32]>(), b_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FQ_MODULUS;
        let b = u256::from_be_bytes(b_bytes) % Bn254::FQ_MODULUS;
        let our = Bn254::sub_fq(a, b);
        let ark_r = u256_to_ark_fq(a) - u256_to_ark_fq(b);
        prop_assert_eq!(our, ark_fq_to_u256(ark_r));
    }

    #[test]
    fn diff_fq_mul(a_bytes in any::<[u8; 32]>(), b_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FQ_MODULUS;
        let b = u256::from_be_bytes(b_bytes) % Bn254::FQ_MODULUS;
        let our = Bn254::mul_fq(a, b);
        let ark_r = u256_to_ark_fq(a) * u256_to_ark_fq(b);
        prop_assert_eq!(our, ark_fq_to_u256(ark_r));
    }

    #[test]
    fn diff_fq_inv(a_bytes in any::<[u8; 32]>()) {
        let a = u256::from_be_bytes(a_bytes) % Bn254::FQ_MODULUS;
        prop_assume!(a != u256::from(0u8));
        let our = Bn254::invert_fq(a);
        let ark_r = u256_to_ark_fq(a).inverse().unwrap();
        prop_assert_eq!(our, ark_fq_to_u256(ark_r));
    }
}

// ----------------------------------------------------------------------------
// Elliptic-curve scalar multiplication differential tests (G1 and G2).
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn diff_g1_scalar_mul(s_bytes in any::<[u8; 32]>()) {
        let s = u256::from_be_bytes(s_bytes) % Bn254::FR_MODULUS;
        let base = G1Affine {
            x: u256::from(1u8),
            y: u256::from(2u8),
        };
        let our = base.scalar_mul(s);
        let ark_res = ArkG1::generator() * u256_to_ark_fr(s);
        let ark_aff = ark_res.into_affine();
        prop_assert_eq!(our.x, ark_fq_to_u256(ark_aff.x));
        prop_assert_eq!(our.y, ark_fq_to_u256(ark_aff.y));
    }

    #[test]
    fn diff_g2_scalar_mul(s_bytes in any::<[u8; 32]>()) {
        let s = u256::from_be_bytes(s_bytes) % Bn254::FR_MODULUS;
        let ((x0, x1), (y0, y1)) = g2_generator();
        let our = Bn254::g2_scalar_mul(
            G2Projective {
                x: (x0, x1),
                y: (y0, y1),
                z: (u256::from(1u8), u256::from(0u8)),
            },
            s,
        );
        let (our_x, our_y) = g2_to_affine(our);

        let ark_res = ArkG2::generator() * u256_to_ark_fr(s);
        let ark_aff = ark_res.into_affine();
        let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
        let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

        prop_assert_eq!(our_x, ark_x);
        prop_assert_eq!(our_y, ark_y);
    }
}

// ----------------------------------------------------------------------------
// G1 curve layer differential tests: random points + random scalars,
// point addition, doubling, negation, and special scalars (0, 1, r-1).
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Random G1 point × random scalar (full curve layer coverage).
    #[test]
    fn diff_g1_random_point_scalar_mul(
        seed in any::<u64>(),
        s_bytes in any::<[u8; 32]>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g1_point(&mut rng);
        let s = u256::from_be_bytes(s_bytes) % Bn254::FR_MODULUS;

        let our = Bn254::g1_scalar_mul(point, s);
        let our_aff = g1_to_affine(our);

        // Reconstruct the same arkworks point from the coordinates we generated
        let ark_point = ArkG1::new_unchecked(u256_to_ark_fq(point.x), u256_to_ark_fq(point.y));
        let ark_res = ark_point * u256_to_ark_fr(s);
        let ark_aff = ark_res.into_affine();

        prop_assert_eq!(our_aff.x, ark_fq_to_u256(ark_aff.x));
        prop_assert_eq!(our_aff.y, ark_fq_to_u256(ark_aff.y));
    }

    /// G1 point addition: random point + random point.
    #[test]
    fn diff_g1_point_add(
        seed1 in any::<u64>(),
        seed2 in any::<u64>(),
    ) {
        let mut rng1 = StdRng::seed_from_u64(seed1);
        let mut rng2 = StdRng::seed_from_u64(seed2);
        let p1 = random_g1_point(&mut rng1);
        let p2 = random_g1_point(&mut rng2);

        let our = p1.add(&p2);
        let our_aff = g1_to_affine(our);

        let ark_p1 = ArkG1::new_unchecked(u256_to_ark_fq(p1.x), u256_to_ark_fq(p1.y));
        let ark_p2 = ArkG1::new_unchecked(u256_to_ark_fq(p2.x), u256_to_ark_fq(p2.y));
        let ark_res = ark_p1 + ark_p2;
        let ark_aff = ark_res.into_affine();

        prop_assert_eq!(our_aff.x, ark_fq_to_u256(ark_aff.x));
        prop_assert_eq!(our_aff.y, ark_fq_to_u256(ark_aff.y));
    }

    /// G1 point doubling: 2 * random point.
    #[test]
    fn diff_g1_point_double(
        seed in any::<u64>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g1_point(&mut rng);

        let our = point.double();
        let our_aff = g1_to_affine(our);

        let ark_point = ArkG1::new_unchecked(u256_to_ark_fq(point.x), u256_to_ark_fq(point.y));
        let ark_res = ark_point.double();
        let ark_aff = ark_res.into_affine();

        prop_assert_eq!(our_aff.x, ark_fq_to_u256(ark_aff.x));
        prop_assert_eq!(our_aff.y, ark_fq_to_u256(ark_aff.y));
    }

    /// G1 point negation: -random_point.
    #[test]
    fn diff_g1_point_neg(
        seed in any::<u64>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g1_point(&mut rng);

        // Our negation: (x, -y) in affine, which is (x, q-y) for non-identity
        let our_aff = g1_to_affine(point);
        let our_neg = if our_aff.x == u256::from(0u8) && our_aff.y == u256::from(0u8) {
            G1Affine { x: u256::from(0u8), y: u256::from(0u8) }
        } else {
            G1Affine {
                x: our_aff.x,
                y: Bn254::sub_fq(u256::from(0u8), our_aff.y),
            }
        };

        let ark_point = ArkG1::new_unchecked(u256_to_ark_fq(point.x), u256_to_ark_fq(point.y));
        let ark_neg = -ark_point;
        let ark_aff = ark_neg.into_affine();

        prop_assert_eq!(our_neg.x, ark_fq_to_u256(ark_aff.x));
        prop_assert_eq!(our_neg.y, ark_fq_to_u256(ark_aff.y));
    }
}

// ----------------------------------------------------------------------------
// Special scalar values for G1: 0, 1, r-1.
// ----------------------------------------------------------------------------

#[test]
fn diff_g1_scalar_zero() {
    let base = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    let our = base.scalar_mul(u256::from(0u8));
    let ark_res = ArkG1::generator() * ArkFr::from(0u64);
    let ark_aff = ark_res.into_affine();

    // Scalar 0 should give point at infinity (0, 0)
    assert_eq!(our.x, u256::from(0u8));
    assert_eq!(our.y, u256::from(0u8));
    assert_eq!(ark_fq_to_u256(ark_aff.x), u256::from(0u8));
    assert_eq!(ark_fq_to_u256(ark_aff.y), u256::from(0u8));
}

#[test]
fn diff_g1_scalar_one() {
    let base = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    let our = base.scalar_mul(u256::from(1u8));
    let ark_res = ArkG1::generator() * ArkFr::from(1u64);
    let ark_aff = ark_res.into_affine();

    assert_eq!(our.x, ark_fq_to_u256(ark_aff.x));
    assert_eq!(our.y, ark_fq_to_u256(ark_aff.y));
    // Should equal the generator point (1, 2)
    assert_eq!(our.x, u256::from(1u8));
    assert_eq!(our.y, u256::from(2u8));
}

#[test]
fn diff_g1_scalar_r_minus_1() {
    let base = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    let r_minus_1 = Bn254::FR_MODULUS - u256::from(1u8);
    let our = base.scalar_mul(r_minus_1);
    // r-1 ≡ -1 (mod r), so [r-1]G = -G
    let ark_neg_g = -ArkG1::generator();
    let ark_aff = ark_neg_g.into_affine();

    assert_eq!(our.x, ark_fq_to_u256(ark_aff.x));
    assert_eq!(our.y, ark_fq_to_u256(ark_aff.y));
    // -G has coordinates (1, -2) = (1, q-2)
    assert_eq!(our.x, u256::from(1u8));
    assert_eq!(our.y, Bn254::sub_fq(u256::from(0u8), u256::from(2u8)));
}

// ----------------------------------------------------------------------------
// G1 special scalars with random points.
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn diff_g1_random_point_scalar_zero(seed in any::<u64>()) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g1_point(&mut rng);
        let our = Bn254::g1_scalar_mul(point, u256::from(0u8));
        let our_aff = g1_to_affine(our);

        // Must be point at infinity
        prop_assert_eq!(our_aff.x, u256::from(0u8));
        prop_assert_eq!(our_aff.y, u256::from(0u8));
    }

    #[test]
    fn diff_g1_random_point_scalar_one(seed in any::<u64>()) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g1_point(&mut rng);
        let our = Bn254::g1_scalar_mul(point, u256::from(1u8));
        let our_aff = g1_to_affine(our);

        // Must equal the original point
        let orig_aff = g1_to_affine(point);
        prop_assert_eq!(our_aff.x, orig_aff.x);
        prop_assert_eq!(our_aff.y, orig_aff.y);
    }

    #[test]
    fn diff_g1_random_point_scalar_r_minus_1(seed in any::<u64>()) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g1_point(&mut rng);
        let r_minus_1 = Bn254::FR_MODULUS - u256::from(1u8);
        let our = Bn254::g1_scalar_mul(point, r_minus_1);
        let our_aff = g1_to_affine(our);

        // [r-1]P = -P
        let orig_aff = g1_to_affine(point);
        let expected_neg = if orig_aff.x == u256::from(0u8) && orig_aff.y == u256::from(0u8) {
            G1Affine { x: u256::from(0u8), y: u256::from(0u8) }
        } else {
            G1Affine {
                x: orig_aff.x,
                y: Bn254::sub_fq(u256::from(0u8), orig_aff.y),
            }
        };

        prop_assert_eq!(our_aff.x, expected_neg.x);
        prop_assert_eq!(our_aff.y, expected_neg.y);
    }
}

// ----------------------------------------------------------------------------
// G2 curve layer differential tests: random points + random scalars,
// point addition, doubling, negation, and special scalars (0, 1, r-1).
// ----------------------------------------------------------------------------

/// Generate a random G2 point using arkworks, convert to our representation.
fn random_g2_point(rng: &mut StdRng) -> G2Projective {
    let ark_point = ArkG2::rand(rng);
    let aff = ark_point.into_affine();
    G2Projective {
        x: (ark_fq_to_u256(aff.x.c0), ark_fq_to_u256(aff.x.c1)),
        y: (ark_fq_to_u256(aff.y.c0), ark_fq_to_u256(aff.y.c1)),
        z: (u256::from(1u8), u256::from(0u8)),
    }
}

/// Convert our Fq2 representation (real, imag) to arkworks Fq2.
fn arkworks_fq2(z: (u256, u256)) -> ark_bn254::Fq2 {
    ark_bn254::Fq2::new(u256_to_ark_fq(z.0), u256_to_ark_fq(z.1))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Random G2 point × random scalar (full curve layer coverage).
    #[test]
    fn diff_g2_random_point_scalar_mul(
        seed in any::<u64>(),
        s_bytes in any::<[u8; 32]>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g2_point(&mut rng);
        let s = u256::from_be_bytes(s_bytes) % Bn254::FR_MODULUS;

        let our = Bn254::g2_scalar_mul(point, s);
        let (our_x, our_y) = g2_to_affine(our);

        // Reconstruct the same arkworks point from the coordinates we generated
        let ark_x = arkworks_fq2(point.x);
        let ark_y = arkworks_fq2(point.y);
        let ark_point = ArkG2::new_unchecked(ark_x, ark_y);
        let ark_res = ark_point * u256_to_ark_fr(s);
        let ark_aff = ark_res.into_affine();
        let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
        let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

        prop_assert_eq!(our_x, ark_x);
        prop_assert_eq!(our_y, ark_y);
    }

    /// G2 point addition: random point + random point.
    #[test]
    fn diff_g2_point_add(
        seed1 in any::<u64>(),
        seed2 in any::<u64>(),
    ) {
        let mut rng1 = StdRng::seed_from_u64(seed1);
        let mut rng2 = StdRng::seed_from_u64(seed2);
        let p1 = random_g2_point(&mut rng1);
        let p2 = random_g2_point(&mut rng2);

        let our = p1.add(&p2);
        let (our_x, our_y) = g2_to_affine(our);

        let ark_p1 = ArkG2::new_unchecked(arkworks_fq2(p1.x), arkworks_fq2(p1.y));
        let ark_p2 = ArkG2::new_unchecked(arkworks_fq2(p2.x), arkworks_fq2(p2.y));
        let ark_res = ark_p1 + ark_p2;
        let ark_aff = ark_res.into_affine();
        let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
        let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

        prop_assert_eq!(our_x, ark_x);
        prop_assert_eq!(our_y, ark_y);
    }

    /// G2 point doubling: 2 * random point.
    #[test]
    fn diff_g2_point_double(
        seed in any::<u64>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g2_point(&mut rng);

        let our = point.double();
        let (our_x, our_y) = g2_to_affine(our);

        let ark_point = ArkG2::new_unchecked(arkworks_fq2(point.x), arkworks_fq2(point.y));
        let ark_res = ark_point.double();
        let ark_aff = ark_res.into_affine();
        let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
        let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

        prop_assert_eq!(our_x, ark_x);
        prop_assert_eq!(our_y, ark_y);
    }

    /// G2 point negation: -random_point.
    #[test]
    fn diff_g2_point_neg(
        seed in any::<u64>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g2_point(&mut rng);

        let (x, y) = g2_to_affine(point);
        let our_neg = if x == (u256::from(0u8), u256::from(0u8)) && y == (u256::from(0u8), u256::from(0u8)) {
            ((u256::from(0u8), u256::from(0u8)), (u256::from(0u8), u256::from(0u8)))
        } else {
            (x, (Bn254::sub_fq(u256::from(0u8), y.0), Bn254::sub_fq(u256::from(0u8), y.1)))
        };

        let ark_point = ArkG2::new_unchecked(arkworks_fq2(point.x), arkworks_fq2(point.y));
        let ark_neg = -ark_point;
        let ark_aff = ark_neg.into_affine();
        let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
        let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

        prop_assert_eq!(our_neg.0, ark_x);
        prop_assert_eq!(our_neg.1, ark_y);
    }
}

// ----------------------------------------------------------------------------
// Special scalar values for G2: 0, 1, r-1.
// ----------------------------------------------------------------------------

#[test]
fn diff_g2_scalar_zero() {
    let ((x0, x1), (y0, y1)) = g2_generator();
    let our = Bn254::g2_scalar_mul(
        G2Projective {
            x: (x0, x1),
            y: (y0, y1),
            z: (u256::from(1u8), u256::from(0u8)),
        },
        u256::from(0u8),
    );
    let (our_x, our_y) = g2_to_affine(our);

    let ark_res = ArkG2::generator() * ArkFr::from(0u64);
    let ark_aff = ark_res.into_affine();
    let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
    let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

    assert_eq!(our_x, ark_x);
    assert_eq!(our_y, ark_y);
}

#[test]
fn diff_g2_scalar_one() {
    let ((x0, x1), (y0, y1)) = g2_generator();
    let our = Bn254::g2_scalar_mul(
        G2Projective {
            x: (x0, x1),
            y: (y0, y1),
            z: (u256::from(1u8), u256::from(0u8)),
        },
        u256::from(1u8),
    );
    let (our_x, our_y) = g2_to_affine(our);

    let ark_res = ArkG2::generator() * ArkFr::from(1u64);
    let ark_aff = ark_res.into_affine();
    let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
    let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

    assert_eq!(our_x, ark_x);
    assert_eq!(our_y, ark_y);
}

#[test]
fn diff_g2_scalar_r_minus_1() {
    let ((x0, x1), (y0, y1)) = g2_generator();
    let r_minus_1 = Bn254::FR_MODULUS - u256::from(1u8);
    let our = Bn254::g2_scalar_mul(
        G2Projective {
            x: (x0, x1),
            y: (y0, y1),
            z: (u256::from(1u8), u256::from(0u8)),
        },
        r_minus_1,
    );
    let (our_x, our_y) = g2_to_affine(our);

    // [r-1]G = -G
    let ark_neg_g = -ArkG2::generator();
    let ark_aff = ark_neg_g.into_affine();
    let ark_x = (ark_fq_to_u256(ark_aff.x.c0), ark_fq_to_u256(ark_aff.x.c1));
    let ark_y = (ark_fq_to_u256(ark_aff.y.c0), ark_fq_to_u256(ark_aff.y.c1));

    assert_eq!(our_x, ark_x);
    assert_eq!(our_y, ark_y);
}

// ----------------------------------------------------------------------------
// G2 special scalars with random points.
// ----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn diff_g2_random_point_scalar_zero(seed in any::<u64>()) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g2_point(&mut rng);
        let our = Bn254::g2_scalar_mul(point, u256::from(0u8));
        let (our_x, our_y) = g2_to_affine(our);

        // Must be point at infinity
        prop_assert_eq!(our_x, (u256::from(0u8), u256::from(0u8)));
        prop_assert_eq!(our_y, (u256::from(0u8), u256::from(0u8)));
    }

    #[test]
    fn diff_g2_random_point_scalar_one(seed in any::<u64>()) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g2_point(&mut rng);
        let our = Bn254::g2_scalar_mul(point, u256::from(1u8));
        let (our_x, our_y) = g2_to_affine(our);

        // Must equal the original point
        let (orig_x, orig_y) = g2_to_affine(point);
        prop_assert_eq!(our_x, orig_x);
        prop_assert_eq!(our_y, orig_y);
    }

    #[test]
    fn diff_g2_random_point_scalar_r_minus_1(seed in any::<u64>()) {
        let mut rng = StdRng::seed_from_u64(seed);
        let point = random_g2_point(&mut rng);
        let r_minus_1 = Bn254::FR_MODULUS - u256::from(1u8);
        let our = Bn254::g2_scalar_mul(point, r_minus_1);
        let (our_x, our_y) = g2_to_affine(our);

        // [r-1]P = -P
        let (orig_x, orig_y) = g2_to_affine(point);
        let expected_neg = if orig_x == (u256::from(0u8), u256::from(0u8)) && orig_y == (u256::from(0u8), u256::from(0u8)) {
            ((u256::from(0u8), u256::from(0u8)), (u256::from(0u8), u256::from(0u8)))
        } else {
            (orig_x, (Bn254::sub_fq(u256::from(0u8), orig_y.0), Bn254::sub_fq(u256::from(0u8), orig_y.1)))
        };

        prop_assert_eq!(our_x, expected_neg.0);
        prop_assert_eq!(our_y, expected_neg.1);
    }
}
