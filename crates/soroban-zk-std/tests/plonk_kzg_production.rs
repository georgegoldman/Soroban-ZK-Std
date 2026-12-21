//! Production prover-to-verifier test suite for PLONK-KZG (`verify_plonk_kzg`
//! and `verify_plonk_kzg_batch`).
//!
//! Constructs genuine algebraic KZG polynomial commitments (`[p(tau)]_1`) and
//! quotient witnesses (`[q(tau)]_1`) over a deterministic test trapdoor `tau`,
//! including a multi-gate 4-row PLONK arithmetic circuit over a 4th-root-of-unity
//! domain `H`, and verifies:
//! - `Ok(true)` on valid single and batched openings.
//! - `Ok(false)` on 1-bit perturbed evaluations, commitments, and opening proofs.
//! - Error propagation for malformed inputs, zero batch seeds, and invalid SRS.

use ark_bn254::{Fr as ArkFr, G2Affine as ArkG2};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, FftField, PrimeField};
use ethnum::u256;
use soroban_sdk::Env;
use soroban_zk_core::plonk::evaluate_arithmetic_gate;
use soroban_zk_core::{
    kzg_commit, Bn254, DensePolynomial, G1Affine, G1Projective, KzgEvalProofInputs, ZkError,
};
use soroban_zk_std::pairing::G2Affine;
use soroban_zk_std::plonk_kzg::{verify_plonk_kzg, verify_plonk_kzg_batch};

const MAX_COEFFS: usize = 16;
const TRAPDOOR_TAU: u64 = 0x1337_cafe_babe_dead;

fn zero() -> u256 {
    u256::from(0u8)
}

fn one() -> u256 {
    u256::from(1u8)
}

fn g1_gen() -> G1Affine {
    G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    }
}

fn g1_identity() -> G1Affine {
    G1Affine {
        x: zero(),
        y: zero(),
    }
}

fn fr_to_u256(value: ArkFr) -> u256 {
    let bytes = value.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    u256::from_be_bytes(out)
}

fn fq_to_u256(value: ark_bn254::Fq) -> u256 {
    let bytes = value.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    u256::from_be_bytes(out)
}

fn g2_to_local(point: ArkG2) -> G2Affine {
    G2Affine {
        x: (fq_to_u256(point.x.c0), fq_to_u256(point.x.c1)),
        y: (fq_to_u256(point.y.c0), fq_to_u256(point.y.c1)),
    }
}

fn build_srs(tau: u256) -> ([G1Affine; MAX_COEFFS], G2Affine) {
    let mut srs_g1 = [g1_identity(); MAX_COEFFS];
    let g1 = G1Projective::from(g1_gen());
    let mut tau_pow = one();
    for slot in &mut srs_g1 {
        *slot = Bn254::g1_scalar_mul(g1, tau_pow).to_affine();
        tau_pow = Bn254::mul(tau_pow, tau);
    }

    let tau_ark = ArkFr::from(TRAPDOOR_TAU);
    let srs_g2 = g2_to_local((ArkG2::generator() * tau_ark).into_affine());
    (srs_g1, srs_g2)
}

/// Computes `q(X) = (p(X) - p(zeta)) / (X - zeta)` via synthetic division.
fn kzg_quotient_poly(
    poly: &DensePolynomial<MAX_COEFFS>,
    zeta: u256,
) -> DensePolynomial<MAX_COEFFS> {
    if poly.len <= 1 {
        return DensePolynomial::zero();
    }

    let d = poly.len - 1;
    let mut q_coeffs = [zero(); MAX_COEFFS];
    q_coeffs[d - 1] = poly.coeffs[d];
    for i in (0..d - 1).rev() {
        q_coeffs[i] = Bn254::add(poly.coeffs[i + 1], Bn254::mul(zeta, q_coeffs[i + 1]));
    }

    let remainder = Bn254::add(poly.coeffs[0], Bn254::mul(zeta, q_coeffs[0]));
    assert_eq!(remainder, poly.evaluate(zeta), "synthetic division mismatch");

    DensePolynomial::from_coefficients_slice(&q_coeffs[..d]).expect("quotient fits MAX_COEFFS")
}

struct AlgebraicKzgOpening {
    commitments: Vec<G1Affine>,
    evaluations: Vec<u256>,
    w_zeta: G1Affine,
    w_zeta_omega: G1Affine,
    v: u256,
    u: u256,
    zeta: u256,
    omega: u256,
    evaluation_at_zeta_omega: u256,
}

impl AlgebraicKzgOpening {
    fn from_polynomials(
        polys: &[DensePolynomial<MAX_COEFFS>],
        srs_g1: &[G1Affine],
        v: u256,
        u: u256,
        zeta: u256,
        omega: u256,
    ) -> Self {
        assert!(!polys.is_empty());

        let mut commitments = Vec::with_capacity(polys.len());
        let mut evaluations = Vec::with_capacity(polys.len());
        let mut combined = DensePolynomial::<MAX_COEFFS>::zero();
        let mut v_pow = one();

        for poly in polys {
            let comm = kzg_commit(poly, srs_g1).expect("polynomial degree within SRS");
            commitments.push(comm);
            evaluations.push(poly.evaluate(zeta));
            combined = combined.add(&poly.scalar_mul(v_pow));
            v_pow = Bn254::mul(v_pow, v);
        }

        let quotient = kzg_quotient_poly(&combined, zeta);
        let w_zeta = kzg_commit(&quotient, srs_g1).expect("quotient degree within SRS");

        Self {
            commitments,
            evaluations,
            w_zeta,
            w_zeta_omega: g1_identity(),
            v,
            u,
            zeta,
            omega,
            evaluation_at_zeta_omega: zero(),
        }
    }

    fn inputs(&self) -> KzgEvalProofInputs<'_> {
        KzgEvalProofInputs {
            commitments: &self.commitments,
            evaluations_at_zeta: &self.evaluations,
            commitment_at_zeta_omega: g1_identity(),
            evaluation_at_zeta_omega: self.evaluation_at_zeta_omega,
            w_zeta: self.w_zeta,
            w_zeta_omega: self.w_zeta_omega,
            v: self.v,
            u: self.u,
            zeta: self.zeta,
            omega: self.omega,
        }
    }
}

fn perturb_1bit(val: u256) -> u256 {
    let flipped = val ^ one();
    if flipped < Bn254::FR_MODULUS {
        flipped
    } else {
        Bn254::add(val, one())
    }
}

fn make_poly(coeffs: &[u64]) -> DensePolynomial<MAX_COEFFS> {
    let field_coeffs: Vec<u256> = coeffs.iter().map(|&c| u256::from(c)).collect();
    DensePolynomial::from_coefficients_slice(&field_coeffs).expect("poly fits MAX_COEFFS")
}

/// Interpolates 4 evaluations `[y_0, y_1, y_2, y_3]` over `{1, omega, omega^2, omega^3}`
/// using `p_j = (1/4) * sum_{i=0..3} y_i * omega^{-i*j}`.
fn interpolate_domain_4(evals: [u256; 4], omega: u256) -> DensePolynomial<MAX_COEFFS> {
    let omega_inv = Bn254::invert(omega);
    let four_inv = Bn254::invert(u256::from(4u8));
    let mut coeffs = [zero(); 4];

    for (j, coeff_slot) in coeffs.iter_mut().enumerate() {
        let mut acc = zero();
        let mut w_inv_pow = one();
        let step = Bn254::pow(omega_inv, u256::from(j as u64));
        for &y_i in &evals {
            acc = Bn254::add(acc, Bn254::mul(y_i, w_inv_pow));
            w_inv_pow = Bn254::mul(w_inv_pow, step);
        }
        *coeff_slot = Bn254::mul(acc, four_inv);
    }

    let poly = DensePolynomial::from_coefficients_slice(&coeffs).expect("degree <= 3");
    let mut point = one();
    for &expected in &evals {
        assert_eq!(poly.evaluate(point), expected);
        point = Bn254::mul(point, omega);
    }
    poly
}

/// Divides `g(X)` by `Z_H(X) = X^4 - 1`, asserting exact divisibility.
fn divide_by_vanishing_4(g: &DensePolynomial<MAX_COEFFS>) -> DensePolynomial<MAX_COEFFS> {
    let mut rem = g.coeffs;
    let mut rem_len = g.len;
    let mut q = [zero(); MAX_COEFFS];

    while rem_len >= 5 {
        let deg = rem_len - 1;
        let lead = rem[deg];
        if lead != zero() {
            q[deg - 4] = Bn254::add(q[deg - 4], lead);
            rem[deg] = zero();
            rem[deg - 4] = Bn254::add(rem[deg - 4], lead);
        }
        while rem_len > 0 && rem[rem_len - 1] == zero() {
            rem_len -= 1;
        }
    }

    assert_eq!(rem_len, 0, "gate polynomial must vanish on domain H");
    DensePolynomial::from_coefficients_slice(&q).expect("quotient fits MAX_COEFFS")
}

#[test]
fn single_and_batched_openings_over_trapdoor_tau() {
    let env = Env::default();
    let tau = u256::from(TRAPDOOR_TAU);
    let (srs_g1, srs_g2) = build_srs(tau);
    assert_ne!(srs_g2, G2Affine::generator());

    for k in [1usize, 3, 5, 8] {
        let polys: Vec<DensePolynomial<MAX_COEFFS>> = (0..k)
            .map(|i| make_poly(&[3 + i as u64, 7 + 2 * i as u64, 11 + i as u64, 1 + i as u64]))
            .collect();

        let mut opening = AlgebraicKzgOpening::from_polynomials(
            &polys,
            &srs_g1,
            u256::from(19u8),
            u256::from(23u8),
            u256::from(29u8),
            u256::from(31u8),
        );

        assert_eq!(
            verify_plonk_kzg(&env, &opening.inputs(), srs_g2),
            Ok(true),
            "valid algebraic KZG opening must accept for k={k}"
        );

        // 1-bit perturbation on each evaluation at zeta must be rejected.
        for idx in 0..k {
            let original = opening.evaluations[idx];
            opening.evaluations[idx] = perturb_1bit(original);
            assert_eq!(
                verify_plonk_kzg(&env, &opening.inputs(), srs_g2),
                Ok(false),
                "1-bit perturbed evaluation[{idx}] must be rejected for k={k}"
            );
            opening.evaluations[idx] = original;
        }

        // 1-bit perturbation on evaluation_at_zeta_omega must be rejected.
        opening.evaluation_at_zeta_omega = perturb_1bit(opening.evaluation_at_zeta_omega);
        assert_eq!(
            verify_plonk_kzg(&env, &opening.inputs(), srs_g2),
            Ok(false)
        );
        opening.evaluation_at_zeta_omega = zero();

        // Perturbed quotient witness W_zeta must be rejected.
        opening.w_zeta = opening.w_zeta.add(&g1_gen());
        assert_eq!(
            verify_plonk_kzg(&env, &opening.inputs(), srs_g2),
            Ok(false)
        );
    }
}

#[test]
fn multi_gate_plonk_circuit_kzg_end_to_end() {
    let env = Env::default();
    let tau = u256::from(TRAPDOOR_TAU);
    let (srs_g1, srs_g2) = build_srs(tau);
    let omega = fr_to_u256(ArkFr::get_root_of_unity(4).expect("BN254 Fr supports 4th root"));
    let neg_one = Bn254::sub(zero(), one());

    // 4-gate arithmetic circuit:
    //   Gate 0 (add):      3 + 5 - 8 = 0
    //   Gate 1 (mul):      4 * 7 - 28 = 0
    //   Gate 2 (affine):   2 * 6 - 17 + 5 = 0
    //   Gate 3 (combined): 5 + 5 * 9 - 53 + 3 = 0
    let a_vals = [
        u256::from(3u8),
        u256::from(4u8),
        u256::from(6u8),
        u256::from(5u8),
    ];
    let b_vals = [
        u256::from(5u8),
        u256::from(7u8),
        u256::from(2u8),
        u256::from(9u8),
    ];
    let c_vals = [
        u256::from(8u8),
        u256::from(28u8),
        u256::from(17u8),
        u256::from(53u8),
    ];
    let ql_vals = [one(), zero(), u256::from(2u8), one()];
    let qr_vals = [one(), zero(), zero(), zero()];
    let qo_vals = [neg_one, neg_one, neg_one, neg_one];
    let qm_vals = [zero(), one(), zero(), one()];
    let qc_vals = [zero(), zero(), u256::from(5u8), u256::from(3u8)];

    for i in 0..4 {
        let residual = evaluate_arithmetic_gate(
            ql_vals[i], qr_vals[i], qo_vals[i], qm_vals[i], qc_vals[i], a_vals[i], b_vals[i],
            c_vals[i],
        );
        assert_eq!(residual, zero(), "gate {i} must be satisfied");
    }

    let a_poly = interpolate_domain_4(a_vals, omega);
    let b_poly = interpolate_domain_4(b_vals, omega);
    let c_poly = interpolate_domain_4(c_vals, omega);
    let ql_poly = interpolate_domain_4(ql_vals, omega);
    let qr_poly = interpolate_domain_4(qr_vals, omega);
    let qo_poly = interpolate_domain_4(qo_vals, omega);
    let qm_poly = interpolate_domain_4(qm_vals, omega);
    let qc_poly = interpolate_domain_4(qc_vals, omega);

    // G(X) = q_L*a + q_R*b + q_O*c + q_M*a*b + q_C
    let gate_poly = ql_poly
        .mul(&a_poly)
        .add(&qr_poly.mul(&b_poly))
        .add(&qo_poly.mul(&c_poly))
        .add(&qm_poly.mul(&a_poly).mul(&b_poly))
        .add(&qc_poly);
    let t_poly = divide_by_vanishing_4(&gate_poly);

    let zeta = u256::from(41u8);
    let zh_zeta = Bn254::sub(Bn254::pow(zeta, u256::from(4u8)), one());
    assert_eq!(
        Bn254::mul(t_poly.evaluate(zeta), zh_zeta),
        gate_poly.evaluate(zeta)
    );

    let polys = [
        a_poly, b_poly, c_poly, ql_poly, qr_poly, qo_poly, qm_poly, qc_poly, t_poly,
    ];
    let mut opening = AlgebraicKzgOpening::from_polynomials(
        &polys,
        &srs_g1,
        u256::from(13u8),
        u256::from(17u8),
        zeta,
        omega,
    );

    assert_eq!(verify_plonk_kzg(&env, &opening.inputs(), srs_g2), Ok(true));

    // Perturb quotient evaluation t(zeta) by 1 bit -> rejected.
    let t_idx = polys.len() - 1;
    opening.evaluations[t_idx] = perturb_1bit(opening.evaluations[t_idx]);
    assert_eq!(verify_plonk_kzg(&env, &opening.inputs(), srs_g2), Ok(false));
    opening.evaluations[t_idx] = perturb_1bit(opening.evaluations[t_idx]);

    // Perturb commitment[0] -> rejected.
    opening.commitments[0] = opening.commitments[0].add(&g1_gen());
    assert_eq!(verify_plonk_kzg(&env, &opening.inputs(), srs_g2), Ok(false));
}

#[test]
fn multi_proof_batch_verification_accepts_valid_and_rejects_1bit_corruption() {
    let env = Env::default();
    let tau = u256::from(TRAPDOOR_TAU);
    let (srs_g1, srs_g2) = build_srs(tau);
    let batch_seed = [0x5au8; 32];

    for m in [1usize, 2, 4, 8] {
        let mut openings: Vec<AlgebraicKzgOpening> = (0..m)
            .map(|j| {
                let p0 = make_poly(&[1 + j as u64, 5 + j as u64, 9 + j as u64, 2 + j as u64]);
                let p1 = make_poly(&[4 + j as u64, 8 + j as u64, 3 + j as u64]);
                let p2 = make_poly(&[10 + j as u64, 14 + j as u64, 1 + j as u64, 7 + j as u64]);
                AlgebraicKzgOpening::from_polynomials(
                    &[p0, p1, p2],
                    &srs_g1,
                    u256::from((11 + j * 3) as u64),
                    u256::from((17 + j * 5) as u64),
                    u256::from((23 + j * 7) as u64),
                    u256::from((31 + j * 2) as u64),
                )
            })
            .collect();

        let inputs: Vec<KzgEvalProofInputs<'_>> =
            openings.iter().map(AlgebraicKzgOpening::inputs).collect();
        assert_eq!(
            verify_plonk_kzg_batch(&env, &inputs, &batch_seed, srs_g2),
            Ok(true),
            "valid batch of size m={m} must accept"
        );

        for target in [0usize, m / 2, m - 1] {
            let orig = openings[target].evaluations[0];
            openings[target].evaluations[0] = perturb_1bit(orig);

            let bad_inputs: Vec<KzgEvalProofInputs<'_>> =
                openings.iter().map(AlgebraicKzgOpening::inputs).collect();
            assert_eq!(
                verify_plonk_kzg_batch(&env, &bad_inputs, &batch_seed, srs_g2),
                Ok(false),
                "batch m={m} must reject 1-bit perturbation in proof {target}"
            );

            openings[target].evaluations[0] = orig;
        }
    }
}

#[test]
fn batch_verifier_rejects_malformed_inputs_and_invalid_srs() {
    let env = Env::default();
    let tau = u256::from(TRAPDOOR_TAU);
    let (srs_g1, srs_g2) = build_srs(tau);

    assert_eq!(
        verify_plonk_kzg_batch(&env, &[], &[7u8; 32], srs_g2),
        Err(ZkError::InvalidInput)
    );

    let poly = make_poly(&[3, 5, 7, 11]);
    let mut opening = AlgebraicKzgOpening::from_polynomials(
        &[poly],
        &srs_g1,
        u256::from(7u8),
        u256::from(11u8),
        u256::from(13u8),
        u256::from(17u8),
    );

    assert_eq!(
        verify_plonk_kzg_batch(&env, &[opening.inputs()], &[0u8; 32], srs_g2),
        Err(ZkError::InvalidFieldElement)
    );

    let invalid_srs = G2Affine {
        x: (zero(), zero()),
        y: (zero(), zero()),
    };
    assert_eq!(
        verify_plonk_kzg_batch(&env, &[opening.inputs()], &[9u8; 32], invalid_srs),
        Err(ZkError::InvalidInput)
    );

    opening.evaluations[0] = Bn254::FR_MODULUS;
    assert_eq!(
        verify_plonk_kzg_batch(&env, &[opening.inputs()], &[9u8; 32], srs_g2),
        Err(ZkError::InvalidFieldElement)
    );
}
