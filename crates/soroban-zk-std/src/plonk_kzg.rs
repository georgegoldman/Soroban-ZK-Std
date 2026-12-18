//! PLONK KZG Evaluation Proof Verifier (Stellar Integration Layer).
//!
//! This module wires the pure-math [`kzg_eval_proof_points`] function from
//! `soroban-zk-core` to the Soroban `bn254_multi_pairing_check` host function
//! via the existing [`pairing_check`] abstraction.
//!
//! ## Protocol
//!
//! The final KZG check in PLONK verification reduces to a two-pair equation:
//!
//! ```text
//! e(W_ζ + u·W_{ζω},  [τ]₂)
//! · e(-(ζ·W_ζ + u·ζω·W_{ζω} + F - [E]₁),  G₂)
//! == 1
//! ```
//!
//! where:
//! - `[τ]₂` is the SRS G2 element (the trusted-setup key)
//! - `G₂` is the BN254 G2 generator
//! - `F` is the batched polynomial commitment (see [`KzgEvalProofInputs`])
//! - `[E]₁` is the batched evaluation encoded as a G1 point
//!
//! [`kzg_eval_proof_points`] handles all G1 arithmetic and returns the two
//! G1 points for the equation above.  This module pairs them against the
//! appropriate G2 points using the Soroban host's native pairing engine.
//!
//! ## Host Acceleration (CAP-0074)
//!
//! The G1 linear combinations for `F`, `[E]₁`, `lhs`, and `rhs` involve
//! multi-scalar multiplications over BN254 G1.  When running on-chain these
//! are delegated to the native `bn254().g1_msm` host precompile via
//! [`crate::host::g1_msm_host_or_software`], which is significantly cheaper
//! than the pure-software double-and-add path in `soroban-zk-core`.
//!
//! ## Security Notes
//!
//! - All input scalars are validated against the BN254 scalar field modulus
//!   before any curve operation (inside [`kzg_eval_proof_points`]).
//! - G1 points coming from the proof (`w_zeta`, `w_zeta_omega`, and the
//!   commitments) **must** be validated by the caller before constructing
//!   [`KzgEvalProofInputs`].  Use [`crate::host::g1_from_host_bytes`] or
//!   check [`soroban_zk_core::Bn254::is_valid_g1_subgroup`] directly.
//! - G2 points (`srs_g2`, generator) are validated inside [`pairing_check`].

use ethnum::u256;
use soroban_sdk::Env;
use soroban_zk_core::{Bn254, G1Affine, G1Projective, KzgEvalProofInputs, ZkError};

#[cfg(test)]
use soroban_zk_core::kzg_eval_proof_points;

use crate::host::g1_msm_host_or_software;
use crate::pairing::{pairing_check, validate_g2_coords, G2Affine};

#[inline(always)]
fn is_g1_identity(p: G1Affine) -> bool {
    p.x == u256::from(0u8) && p.y == u256::from(0u8)
}

/// Evaluates `e(lhs, srs_g2) · e(-rhs, G₂) == 1`, handling identity G1 terms
/// (`e(𝒪, Q) = 1`) cleanly after validating `srs_g2`.
fn check_kzg_pairing_equation(
    env: &Env,
    lhs: G1Affine,
    rhs: G1Affine,
    srs_g2: G2Affine,
) -> Result<bool, ZkError> {
    if !validate_g2_coords(&srs_g2) {
        return Err(ZkError::InvalidInput);
    }
    let g2_gen = G2Affine::generator();
    match (is_g1_identity(lhs), is_g1_identity(rhs)) {
        (true, true) => Ok(true),
        (false, true) => pairing_check(env, &[(lhs, srs_g2)]),
        (true, false) => pairing_check(env, &[(neg_g1(rhs), g2_gen)]),
        (false, false) => pairing_check(env, &[(lhs, srs_g2), (neg_g1(rhs), g2_gen)]),
    }
}

/// Negates a G1Affine point: `(x, y) -> (x, -y mod Fq)`.
///
/// Returns the identity unchanged.
#[inline(always)]
fn neg_g1(p: G1Affine) -> G1Affine {
    if p.x == u256::from(0u8) && p.y == u256::from(0u8) {
        p
    } else {
        G1Affine {
            x: p.x,
            y: Bn254::sub_fq(u256::from(0u8), p.y),
        }
    }
}

/// Computes the LHS and RHS G1 points for the batched KZG pairing check using
/// the native CAP-0074 `bn254().g1_msm` host precompile for the G1
/// multi-scalar multiplications.
///
/// This is the host-accelerated counterpart to
/// [`soroban_zk_core::kzg_eval_proof_points`].  Where the core function uses
/// pure-software double-and-add for every G1 scalar multiplication, this
/// version routes the multi-point operations (`F = Σ vⁱ·Cᵢ`, the
/// `[E]₁` encoding, `lhs`, and `rhs`) through
/// [`crate::host::g1_msm_host_or_software`], delegating to the native
/// precompile on-chain.
///
/// Returns `(lhs, rhs)` where:
///
/// ```text
/// lhs = W_zeta + u · W_{zeta*omega}
/// rhs = zeta · W_zeta + u·zeta·omega · W_{zeta*omega} + F − [E]₁
/// ```
///
/// # Errors
///
/// Same as [`kzg_eval_proof_points`]: [`ZkError::InvalidInput`] for length
/// mismatches or empty inputs; [`ZkError::InvalidFieldElement`] for
/// out-of-range scalars or evaluations.
fn kzg_eval_proof_points_host(
    env: &Env,
    inputs: &KzgEvalProofInputs<'_>,
) -> Result<(G1Affine, G1Affine), ZkError> {
    // ── Input validation (mirrors soroban_zk_core::kzg_eval_proof_points) ──
    let k = inputs.commitments.len();
    if k == 0 || k != inputs.evaluations_at_zeta.len() {
        return Err(ZkError::InvalidInput);
    }
    let scalars = [inputs.v, inputs.u, inputs.zeta, inputs.omega];
    for &s in &scalars {
        if s >= Bn254::FR_MODULUS {
            return Err(ZkError::InvalidFieldElement);
        }
    }
    for &e in inputs.evaluations_at_zeta {
        if e >= Bn254::FR_MODULUS {
            return Err(ZkError::InvalidFieldElement);
        }
    }
    if inputs.evaluation_at_zeta_omega >= Bn254::FR_MODULUS {
        return Err(ZkError::InvalidFieldElement);
    }

    // ── Derived challenge: zeta * omega ─────────────────────────────────────
    let zeta_omega = Bn254::mul(inputs.zeta, inputs.omega);

    // ── Batched commitment F = Σ vⁱ · Cᵢ  (host MSM) ──────────────────────
    //
    // Build the power-of-v scalars [v⁰, v¹, …, v^{k−1}] and dispatch to the
    // native precompile.  The scalar array lives on the stack for small k.
    const MAX_INLINE_K: usize = 64;
    let mut v_powers_buf = [u256::from_words(0, 0); MAX_INLINE_K];
    let use_host_f = k <= MAX_INLINE_K;

    let f: G1Affine = if use_host_f {
        let mut v_pow = u256::from(1u8);
        for (slot, _) in v_powers_buf
            .iter_mut()
            .take(k)
            .zip(inputs.commitments.iter())
        {
            *slot = v_pow;
            v_pow = Bn254::mul(v_pow, inputs.v);
        }
        g1_msm_host_or_software(env, inputs.commitments, &v_powers_buf[..k])?
    } else {
        // k > MAX_INLINE_K: fall back to pure-software accumulation.
        let mut acc = G1Projective::identity();
        let mut v_pow = u256::from(1u8);
        for (&c, _) in inputs
            .commitments
            .iter()
            .zip(inputs.evaluations_at_zeta.iter())
        {
            let term = Bn254::g1_scalar_mul(G1Projective::from(c), v_pow);
            acc = acc.add(&term);
            v_pow = Bn254::mul(v_pow, inputs.v);
        }
        acc.to_affine()
    };

    // ── Batched evaluation E (scalar only, no MSM needed) ───────────────────
    let mut e_scalar = u256::from(0u8);
    let mut v_pow = u256::from(1u8);
    for &eval in inputs.evaluations_at_zeta {
        e_scalar = Bn254::add(e_scalar, Bn254::mul(v_pow, eval));
        v_pow = Bn254::mul(v_pow, inputs.v);
    }
    let u_eval_omega = Bn254::mul(inputs.u, inputs.evaluation_at_zeta_omega);
    e_scalar = Bn254::add(e_scalar, u_eval_omega);

    // [E]₁ = e_scalar · G1_gen  (single scalar-mul via host)
    let g1_gen = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    let e_point = g1_msm_host_or_software(env, &[g1_gen], &[e_scalar])?;

    // ── LHS = W_ζ + u · W_{ζω}  (two-point MSM) ────────────────────────────
    let lhs = g1_msm_host_or_software(
        env,
        &[inputs.w_zeta, inputs.w_zeta_omega],
        &[u256::from(1u8), inputs.u],
    )?;

    // ── RHS = ζ·W_ζ + u·ζω·W_{ζω} + F − [E]₁ ──────────────────────────────
    //
    // 1. Compute [ζ·W_ζ + u·ζω·W_{ζω}] via a two-point host MSM.
    let u_zeta_omega = Bn254::mul(inputs.u, zeta_omega);
    let rhs_wsum = g1_msm_host_or_software(
        env,
        &[inputs.w_zeta, inputs.w_zeta_omega],
        &[inputs.zeta, u_zeta_omega],
    )?;

    // 2. Add F.
    let rhs_partial = G1Projective::from(rhs_wsum)
        .add(&G1Projective::from(f))
        .to_affine();

    // 3. Subtract [E]₁:  RHS = rhs_partial − e_point.
    let neg_e = neg_g1(e_point);
    let rhs = G1Projective::from(rhs_partial)
        .add(&G1Projective::from(neg_e))
        .to_affine();

    Ok((lhs, rhs))
}

/// Verifies the batched KZG evaluation proofs for PLONK at `ζ` and `ζω`.
///
/// This is the entry point for the "opening check" step of a PLONK verifier.
/// It performs the full two-pair pairing equation using the Soroban
/// `bn254_multi_pairing_check` host function (CAP-0075).
///
/// G1 multi-scalar multiplications for the commitment folding (`F`),
/// evaluation encoding (`[E]₁`), and proof combination (`lhs`, `rhs`) are
/// delegated to the native `bn254().g1_msm` host precompile (CAP-0074) via
/// [`crate::host::g1_msm_host_or_software`].
///
/// # Arguments
///
/// * `env` – Soroban execution environment (needed for the pairing host call).
/// * `inputs` – All evaluations, commitments, and opening proofs (see
///   [`KzgEvalProofInputs`]).
/// * `srs_g2` – The SRS G2 element `[τ]₂` from the trusted setup.  In
///   practice this is stored in the verifying key.
///
/// # Returns
///
/// * `Ok(true)` if the pairing equation holds (proof accepted).
/// * `Ok(false)` if the pairing equation fails (proof rejected).
/// * `Err(ZkError::InvalidInput)` / `Err(ZkError::InvalidFieldElement)` on
///   malformed inputs (propagated from the KZG point computation).
/// * `Err(ZkError::HostError)` if the host pairing call fails unexpectedly.
///
/// # Gas Guidance
///
/// This call performs exactly two pairings via `bn254_multi_pairing_check`.
/// G1 scalar-mul operations are routed through the native CAP-0074
/// `bn254().g1_msm` precompile, reducing instruction cost relative to the
/// pure-software path.
///
/// # Example
///
/// ```rust,ignore
/// use soroban_zk_std::plonk_kzg::verify_plonk_kzg;
/// use soroban_zk_core::KzgEvalProofInputs;
/// use soroban_zk_std::pairing::G2Affine;
///
/// let accepted = verify_plonk_kzg(&env, &inputs, srs_g2)?;
/// assert!(accepted, "proof verification failed");
/// ```
pub fn verify_plonk_kzg(
    env: &Env,
    inputs: &KzgEvalProofInputs<'_>,
    srs_g2: G2Affine,
) -> Result<bool, ZkError> {
    // 1. Compute the two G1 points using the host-accelerated MSM path.
    let (lhs, rhs) = kzg_eval_proof_points_host(env, inputs)?;

    // 2. Check:  e(lhs, srs_g2) · e(-rhs, G2_gen) == 1
    check_kzg_pairing_equation(env, lhs, rhs, srs_g2)
}

/// Verifies `M` PLONK proofs with a **single** pairing call (Issue #427).
///
/// Each entry of `inputs` is a full [`KzgEvalProofInputs`] for one proof (the
/// same bundle consumed by [`verify_plonk_kzg`]). Instead of running one
/// two-pair `bn254_multi_pairing_check` per proof (`2·M` pairings total), the
/// per-proof `(lhs_j, rhs_j)` points are combined with random batch scalars
/// `rho_j` derived from `batch_seed` and folded into a single two-pair check:
///
/// ```text
/// e( sum_j rho_j·lhs_j , [tau]_2 ) · e( -sum_j rho_j·rhs_j , G₂ ) == 1
/// ```
///
/// This collapses the dominant on-chain cost (pairings) from `2·M` to `2`, so
/// verifying a batch is far cheaper than verifying each proof independently.
/// The G1 arithmetic (per-proof lhs/rhs via host MSM, plus the final batch
/// accumulation) is delegated to [`kzg_eval_proof_points_host`] and
/// [`crate::host::g1_msm_host_or_software`].
///
/// # Arguments
///
/// * `env` – Soroban execution environment (needed for the pairing host call).
/// * `inputs` – One [`KzgEvalProofInputs`] bundle per proof. Must be
///   non-empty.
/// * `batch_seed` – 32-byte seed used to derive the batch scalars `rho_j`.
/// * `srs_g2` – The SRS G2 element `[tau]₂` from the trusted setup.
///
/// # Returns
///
/// * `Ok(true)` if the aggregated pairing holds (all proofs accepted).
/// * `Ok(false)` if it fails (at least one proof is invalid).
/// * `Err(...)` on malformed inputs (empty batch, out-of-range scalars, or a
///   per-proof bundle failing validation) or a host pairing failure.
///
/// # Security
///
/// `batch_seed` **must** be unpredictable to the prover and not controlled by
/// it — e.g. derived from a transcript that binds every proof in the batch, or
/// an on-chain randomness beacon. A fixed or prover-chosen seed lets a malicious
/// prover cheat the randomized combination and breaks soundness.
///
/// As with [`verify_plonk_kzg`], the G1 points inside each bundle
/// (`w_zeta`, `w_zeta_omega`, commitments) **must** be subgroup-validated by
/// the caller before constructing [`KzgEvalProofInputs`].
///
/// # Example
///
/// ```rust,ignore
/// use soroban_zk_std::plonk_kzg::verify_plonk_kzg_batch;
///
/// let accepted = verify_plonk_kzg_batch(&env, &inputs, &batch_seed, srs_g2)?;
/// assert!(accepted, "batch verification failed");
/// ```
pub fn verify_plonk_kzg_batch(
    env: &Env,
    inputs: &[KzgEvalProofInputs<'_>],
    batch_seed: &[u8; 32],
    srs_g2: G2Affine,
) -> Result<bool, ZkError> {
    // 1. Fold every proof into the two batched G1 points (single accumulator
    //    pass, no heap allocation) using the host-accelerated MSM path.
    let (lhs, rhs) = plonk_batch_verify_points_host(env, inputs, batch_seed)?;

    // 2. One two-pair check replaces the M individual checks:
    //        e(lhs, [tau]_2) · e(-rhs, G₂) == 1
    check_kzg_pairing_equation(env, lhs, rhs, srs_g2)
}

/// Host-accelerated variant of [`plonk_batch_verify_points`].
///
/// Derives per-proof batch scalars `rho_j` from `batch_seed` (power-tower
/// `rho_0 = seed mod r`, `rho_{j+1} = rho_j²`) and accumulates
///
/// ```text
/// lhs = Σ_j rho_j · lhs_j
/// rhs = Σ_j rho_j · rhs_j
/// ```
///
/// where each `(lhs_j, rhs_j)` is obtained via [`kzg_eval_proof_points_host`]
/// (which itself uses the CAP-0074 host MSM).  The final accumulation of
/// `rho_j · lhs_j` and `rho_j · rhs_j` is also routed through
/// [`g1_msm_host_or_software`].
fn plonk_batch_verify_points_host(
    env: &Env,
    inputs: &[KzgEvalProofInputs<'_>],
    batch_seed: &[u8; 32],
) -> Result<(G1Affine, G1Affine), ZkError> {
    let m = inputs.len();
    if m == 0 {
        return Err(ZkError::InvalidInput);
    }

    // rho_0 = batch_seed mod r (big-endian interpretation of the seed).
    let mut rho = u256::from_be_bytes(*batch_seed) % Bn254::FR_MODULUS;
    if rho == u256::from(0u8) {
        return Err(ZkError::InvalidFieldElement);
    }

    let mut lhs_acc = G1Projective::identity();
    let mut rhs_acc = G1Projective::identity();

    for (j, input) in inputs.iter().enumerate() {
        let (lhs_j, rhs_j) = kzg_eval_proof_points_host(env, input)?;
        // rho_j · lhs_j via host MSM (single-point, so this is a scalar-mul).
        let lhs_term = g1_msm_host_or_software(env, &[lhs_j], &[rho])?;
        lhs_acc = lhs_acc.add(&G1Projective::from(lhs_term));
        let rhs_term = g1_msm_host_or_software(env, &[rhs_j], &[rho])?;
        rhs_acc = rhs_acc.add(&G1Projective::from(rhs_term));

        // Advance to rho_{j+1} = rho_j^2 (skipped on the final iteration).
        if j + 1 < m {
            rho = Bn254::mul(rho, rho);
            if rho == u256::from(0u8) {
                return Err(ZkError::InvalidFieldElement);
            }
        }
    }

    Ok((lhs_acc.to_affine(), rhs_acc.to_affine()))
}

/// Parity check: verifies that [`kzg_eval_proof_points_host`] produces the
/// same G1 points as [`soroban_zk_core::kzg_eval_proof_points`] for a given
/// input bundle.
///
/// This is used in the test suite to assert that the host-accelerated path
/// is semantically equivalent to the pure-software reference implementation.
#[cfg(test)]
fn assert_host_parity(env: &Env, inputs: &KzgEvalProofInputs<'_>) {
    let ref_result = kzg_eval_proof_points(inputs);
    let host_result = kzg_eval_proof_points_host(env, inputs);
    match (&ref_result, &host_result) {
        (Ok((lhs_ref, rhs_ref)), Ok((lhs_host, rhs_host))) => {
            assert_eq!(
                lhs_ref, lhs_host,
                "host-accelerated lhs differs from reference"
            );
            assert_eq!(
                rhs_ref, rhs_host,
                "host-accelerated rhs differs from reference"
            );
        }
        (Err(e_ref), Err(e_host)) => {
            assert_eq!(
                e_ref, e_host,
                "error mismatch: ref={e_ref:?}, host={e_host:?}"
            );
        }
        _ => panic!("parity mismatch: ref={ref_result:?}, host={host_result:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethnum::u256;
    use soroban_sdk::Env;
    use soroban_zk_core::G1Affine;

    // ─── helpers ────────────────────────────────────────────────────────────

    fn g1_gen() -> G1Affine {
        G1Affine {
            x: u256::from(1u8),
            y: u256::from(2u8),
        }
    }

    fn g2_gen() -> G2Affine {
        G2Affine::generator()
    }

    // ─── unit tests ─────────────────────────────────────────────────────────

    /// Calling `verify_plonk_kzg` with well-formed inputs must not panic and
    /// must return a `bool` (true or false) rather than an error.
    ///
    /// Note: Because the fixture is *not* a valid proof, the pairing will
    /// return `false`.  We only assert the absence of errors here.
    #[test]
    fn verify_plonk_kzg_completes_without_error_for_valid_inputs() {
        let env = Env::default();
        let commitments = [g1_gen()];
        let evaluations = [u256::from(3u8)];

        let inputs = KzgEvalProofInputs {
            commitments: &commitments,
            evaluations_at_zeta: &evaluations,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(5u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: u256::from(13u8),
            omega: u256::from(17u8),
        };

        // A random G2 point used as the mock SRS element.
        let srs_g2 = g2_gen();

        // Must return Ok(bool) — not panic, not Err.
        match verify_plonk_kzg(&env, &inputs, srs_g2) {
            Ok(_accepted) => { /* pass — result is mathematically undefined for dummy data */ }
            Err(e) => panic!("unexpected error: {:?}", e),
        }
    }

    /// `verify_plonk_kzg` must propagate `ZkError::InvalidInput` when the
    /// commitment and evaluation slices have different lengths.
    #[test]
    fn verify_plonk_kzg_propagates_invalid_input_error() {
        let env = Env::default();
        let commitments = [g1_gen()];
        let evaluations = [u256::from(1u8), u256::from(2u8)]; // wrong length

        let inputs = KzgEvalProofInputs {
            commitments: &commitments,
            evaluations_at_zeta: &evaluations,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(5u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: u256::from(13u8),
            omega: u256::from(17u8),
        };

        assert_eq!(
            verify_plonk_kzg(&env, &inputs, g2_gen()),
            Err(ZkError::InvalidInput)
        );
    }

    /// `verify_plonk_kzg` must propagate `ZkError::InvalidFieldElement` when
    /// any challenge scalar is ≥ the BN254 scalar field modulus.
    #[test]
    fn verify_plonk_kzg_propagates_field_element_error() {
        let env = Env::default();
        let commitments = [g1_gen()];
        let evaluations = [u256::from(3u8)];

        let inputs = KzgEvalProofInputs {
            commitments: &commitments,
            evaluations_at_zeta: &evaluations,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(5u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: Bn254::FR_MODULUS, // out-of-range zeta
            omega: u256::from(17u8),
        };

        assert_eq!(
            verify_plonk_kzg(&env, &inputs, g2_gen()),
            Err(ZkError::InvalidFieldElement)
        );
    }

    /// Structural test: verify the full call chain reaches the pairing engine.
    /// With u = 0 and carefully chosen inputs, we confirm no panic/error occurs.
    /// See inline comments for the mathematical reasoning.
    #[test]
    fn verify_plonk_kzg_trivial_self_cancelling_proof() {
        let env = Env::default();

        // With u = 0: lhs = W_ζ
        // With zeta = 0: zeta*W_ζ = identity
        // F = C_0 = G1_gen, [E]_1 = eval_0 * G1_gen = 1 * G1_gen = G1_gen
        // → F - [E]_1 = G1_gen - G1_gen = identity
        // → rhs = identity
        //
        // Pairing check: e(G1_gen, srs_g2) · e(-identity, G2_gen) = e(G1_gen, srs_g2) ≠ 1
        // So the proof is NOT accepted — but no error should be returned.
        let commitments = [g1_gen()];
        let evaluations = [u256::from(1u8)];

        let inputs = KzgEvalProofInputs {
            commitments: &commitments,
            evaluations_at_zeta: &evaluations,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(0u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(1u8),
            u: u256::from(0u8),
            zeta: u256::from(0u8),
            omega: u256::from(1u8),
        };

        let result = verify_plonk_kzg(&env, &inputs, g2_gen());
        assert!(result.is_ok(), "expected Ok, got {:?}", result);
    }

    // ─── multi-proof batch tests (Issue #427) ───────────────────────────────

    /// Builds a well-formed [`KzgEvalProofInputs`] bundle for batch tests.
    fn batch_bundle() -> KzgEvalProofInputs<'static> {
        static C: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E: &[u256] = &[u256::from_words(0, 3)];
        KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(5u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: u256::from(13u8),
            omega: u256::from(17u8),
        }
    }

    /// An empty batch is a structural error, never a pairing call.
    #[test]
    fn verify_plonk_kzg_batch_rejects_empty_batch() {
        let env = Env::default();
        assert_eq!(
            verify_plonk_kzg_batch(&env, &[], &[7u8; 32], g2_gen()),
            Err(ZkError::InvalidInput)
        );
    }

    /// A batch of well-formed bundles must run the single aggregated pairing
    /// and return `Ok(bool)` (the dummy data is not a real proof, so we only
    /// assert the absence of errors).
    #[test]
    fn verify_plonk_kzg_batch_completes_without_error() {
        let env = Env::default();
        let inputs = [batch_bundle(), batch_bundle()];
        match verify_plonk_kzg_batch(&env, &inputs, &[9u8; 32], g2_gen()) {
            Ok(_) => { /* pass — result undefined for dummy data */ }
            Err(e) => panic!("unexpected error: {:?}", e),
        }
    }

    /// A zero `batch_seed` reduces the first batch scalar to zero and must be
    /// rejected before any pairing is attempted.
    #[test]
    fn verify_plonk_kzg_batch_rejects_zero_seed() {
        let env = Env::default();
        let inputs = [batch_bundle()];
        assert_eq!(
            verify_plonk_kzg_batch(&env, &inputs, &[0u8; 32], g2_gen()),
            Err(ZkError::InvalidFieldElement)
        );
    }

    // ─── host-accelerated parity tests (Issue #611) ─────────────────────────

    /// Returns a standard fixture bundle with small, in-range scalars.
    fn kzg_fixture() -> KzgEvalProofInputs<'static> {
        static C: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E: &[u256] = &[u256::from_words(0, 3)];
        KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(5u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: u256::from(13u8),
            omega: u256::from(17u8),
        }
    }

    /// The host-accelerated path must produce exactly the same G1 points as
    /// the pure-software reference [`kzg_eval_proof_points`].
    #[test]
    fn host_msm_parity_with_software_reference_single_commitment() {
        let env = Env::default();
        let inputs = kzg_fixture();
        assert_host_parity(&env, &inputs);
    }

    /// Parity holds for the multi-commitment case (k = 4).
    #[test]
    fn host_msm_parity_with_software_reference_four_commitments() {
        let env = Env::default();
        static C4: &[G1Affine] = &[
            G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
        ];
        static E4: &[u256] = &[
            u256::from_words(0, 3),
            u256::from_words(0, 5),
            u256::from_words(0, 7),
            u256::from_words(0, 11),
        ];
        let inputs = KzgEvalProofInputs {
            commitments: C4,
            evaluations_at_zeta: E4,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(2u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(3u8),
            u: u256::from(5u8),
            zeta: u256::from(7u8),
            omega: u256::from(11u8),
        };
        assert_host_parity(&env, &inputs);
    }

    // ─── g1_msm_host_or_software boundary value tests (Issue #611) ──────────

    /// An empty slice must return the G1 identity without error.
    #[test]
    fn g1_msm_empty_input_returns_identity() {
        let env = Env::default();
        let result = crate::host::g1_msm_host_or_software(&env, &[], &[]);
        assert!(result.is_ok());
        let p = result.unwrap();
        assert_eq!(p.x, u256::from(0u8));
        assert_eq!(p.y, u256::from(0u8));
    }

    /// All-zero scalars must short-circuit to the identity.
    #[test]
    fn g1_msm_all_zero_scalars_returns_identity() {
        let env = Env::default();
        let pts = [g1_gen(), g1_gen()];
        let scs = [u256::from(0u8), u256::from(0u8)];
        let result = crate::host::g1_msm_host_or_software(&env, &pts, &scs);
        assert!(result.is_ok());
        let p = result.unwrap();
        assert_eq!(p.x, u256::from(0u8));
        assert_eq!(p.y, u256::from(0u8));
    }

    /// An identity input point contributes nothing; the result equals the
    /// scalar multiplication of the remaining non-identity point.
    #[test]
    fn g1_msm_identity_point_is_filtered_out() {
        let env = Env::default();
        let identity = G1Affine {
            x: u256::from(0u8),
            y: u256::from(0u8),
        };
        // [1·identity + 2·G1] should equal [2·G1].
        let pts_with_id = [identity, g1_gen()];
        let scs = [u256::from(1u8), u256::from(2u8)];
        let result_with_id =
            crate::host::g1_msm_host_or_software(&env, &pts_with_id, &scs).unwrap();

        let pts_no_id = [g1_gen()];
        let scs_no_id = [u256::from(2u8)];
        let result_no_id =
            crate::host::g1_msm_host_or_software(&env, &pts_no_id, &scs_no_id).unwrap();

        assert_eq!(result_with_id, result_no_id);
    }

    /// Length mismatch must return `ZkError::InvalidInput` without panicking.
    #[test]
    fn g1_msm_length_mismatch_returns_invalid_input() {
        let env = Env::default();
        let pts = [g1_gen(), g1_gen()];
        let scs = [u256::from(1u8)];
        assert_eq!(
            crate::host::g1_msm_host_or_software(&env, &pts, &scs),
            Err(ZkError::InvalidInput)
        );
    }

    /// A negative-rejection test: a tampered evaluation must not verify after
    /// the host-MSM path is taken.
    #[test]
    fn host_msm_path_does_not_accept_tampered_evaluation() {
        let env = Env::default();
        let commitments = [g1_gen()];
        // Evaluation at or beyond the modulus must be rejected.
        let evaluations = [Bn254::FR_MODULUS];
        let inputs = KzgEvalProofInputs {
            commitments: &commitments,
            evaluations_at_zeta: &evaluations,
            commitment_at_zeta_omega: g1_gen(),
            evaluation_at_zeta_omega: u256::from(0u8),
            w_zeta: g1_gen(),
            w_zeta_omega: g1_gen(),
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: u256::from(13u8),
            omega: u256::from(17u8),
        };
        assert_eq!(
            verify_plonk_kzg(&env, &inputs, g2_gen()),
            Err(ZkError::InvalidFieldElement)
        );
    }
}
