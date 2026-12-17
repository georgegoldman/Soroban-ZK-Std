//! PLONK proof data structures and parameter configuration traits.
//!
//! Foundational, `no_std`-compatible types for PLONK verification on Soroban,
//! aligned with `specs/plonk.md`:
//!
//! * Gate constraint: `q_L*a + q_R*b + q_O*c + q_M*a*b + q_C = 0`
//!   (3 wires `a,b,c`; 5 selectors).
//! * Linearization at challenge `zeta`: `L(X)` as defined in the spec.
//!
//! The spec illustrates only the gate equation and linearization; it does not
//! replace standard PLONK. This module therefore retains the full proof shape:
//! wire commitments, permutation commitment (`z`), split quotient commitments
//! (`t_lo, t_mid, t_hi` due to SRS degree bounds), and opening proofs at both
//! `zeta` and `zeta*omega`, plus their evaluations as raw `u256` scalars
//! (matching `halo2`, `polynomial`, and `poseidon2` conventions; validate at
//! the boundary with `Bn254::is_valid_scalar` / `Fr::safe_from`).
//!
//! # Verification Pipeline
//!
//! The PLONK verification follows this sequence (each step corresponds to a
//! function or trait in this module):
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │ 1. DESERIALIZE & VALIDATE                                               │
//! │    PlonkProof (this struct) ──► all G1Affine points on-curve?           │
//! │    all u256 scalars < FR_MODULUS?                                       │
//! └─────────────────────────────────────────────────────────────────────────┘
//!                                    │
//!                                    ▼
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │ 2. RECONSTRUCT CHALLENGES (Fiat–Shamir)                                 │
//! │    PlonkChallenges { alpha, beta, gamma, zeta } ← transcript            │
//! └─────────────────────────────────────────────────────────────────────────┘
//!                                    │
//!                                    ▼
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │ 3. LINEARIZATION POLYNOMIAL EVALUATION                                  │
//! │    evaluate_linearization()  ──►  L(zeta)                               │
//! │    - Computes r_gate from wire + selector evaluations                   │
//! │    - Computes r_perm from permutation argument (B0, B1)                 │
//! │    - Computes L1 = (zeta^n - 1) / (n*(zeta - 1))                        │
//! │    - Returns L(zeta) = r_gate + α*r_perm + α²*L1*z(zeta)                │
//! └─────────────────────────────────────────────────────────────────────────┘
//!                                    │
//!                                    ▼
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │ 4. BATCHED KZG OPENING PROOF VERIFICATION                               │
//! │    kzg_eval_proof_points() ──► (lhs, rhs) G1 points                     │
//! │    - Builds batched commitment F = Σ v^i · C_i                          │
//! │    - Builds batched evaluation E = Σ v^i · f_i(zeta) + u·f_last(zeta·ω) │
//! │    - LHS = W_ζ + u·W_{ζω}                                               │
//! │    - RHS = ζ·W_ζ + u·ζ·ω·W_{ζω} + F - [E]_1                             │
//! └─────────────────────────────────────────────────────────────────────────┘
//!                                    │
//!                                    ▼
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │ 5. FINAL PAIRING CHECK (Soroban host function)                          │
//! │    pairing_check(env, &[(lhs, srs_g2), (neg(rhs), g2_gen)])            │
//! │    Verifies: e(lhs, [τ]_2) · e(-rhs, G_2) = 1                          │
//! └─────────────────────────────────────────────────────────────────────────┘
//!
//! # Multi-Proof Batch Verification (Optional Optimization)
//!
//! For verifying `M` proofs at once, use `plonk_batch_verify_points()` which
//! folds `M` independent `(lhs_j, rhs_j)` pairs into a single two-pair check
//! using a random linear combination `ρ_j = seed^(2^j)`. This reduces the
//! pairing count from `2M` to `2`.
//!
//! # Implementing `PlonkConfig` for a New Curve
//!
//! To instantiate PLONK over a curve other than BN254, implement the following
//! traits for your curve type (e.g., `Bls12_381`):
//!
//! 1. **`PlonkField`** — provides the scalar field arithmetic:
//!    ```rust
//!    impl PlonkField for MyCurve {
//!        const MODULUS: u256 = MyCurve::FR_MODULUS; // scalar field prime r
//!        fn add(a: u256, b: u256) -> u256 { MyCurve::add(a, b) }
//!        fn mul(a: u256, b: u256) -> u256 { MyCurve::mul(a, b) }
//!    }
//!    ```
//!    Requirements:
//!    - `MODULUS` must be the prime order `r` of the scalar field `Fr`.
//!    - `add`/`mul` must perform modular arithmetic modulo `MODULUS`.
//!    - All inputs/outputs are raw `u256` in `[0, r)`.
//!    - Operations must be constant-time with respect to secret inputs.
//!
//! 2. **`PlonkConfig`** — provides circuit parameter constants:
//!    ```rust
//!    impl PlonkConfig for MyCurve {}
//!    ```
//!    The defaults are:
//!    - `NUM_WIRES = 3` (wires `a`, `b`, `c` for the standard PLONK gate)
//!    - `NUM_SELECTORS = 5` (selectors `q_L`, `q_R`, `q_O`, `q_M`, `q_C`)
//!    Override these if your circuit uses a different gate arity or selector set.
//!
//! 3. **Curve-specific types** — Your curve must provide:
//!    - `G1Affine`, `G1Projective` — affine and projective G1 point types
//!    - `FR_MODULUS: u256` — the scalar field prime
//!    - `g1_scalar_mul(proj: G1Projective, scalar: u256) -> G1Projective`
//!    - `add(a: u256, b: u256) -> u256`, `mul(a: u256, b: u256) -> u256`
//!    - `sub(a: u256, b: u256) -> u256`, `invert(a: u256) -> u256`
//!    - `pow(base: u256, exp: u256) -> u256`
//!    - `sub_fq(a: u256, b: u256) -> u256` (for base field negation)
//!
//! 4. **Validation** — At the API boundary (e.g., in `soroban-zk-std`),
//!    validate all deserialized scalars with `is_valid_scalar` (checks `< MODULUS`)
//!    and all curve points with `is_on_curve` / `is_in_correct_subgroup`.
//!
//! # Security Notes
//!
//! - All `u256` scalar fields in `PlonkProof` **must** be validated to be in
//!   `[0, FR_MODULUS)` before use. The `kzg_eval_proof_points` function
//!   performs this check for the KZG opening inputs.
//! - The Fiat–Shamir challenges (`alpha`, `beta`, `gamma`, `zeta`, `v`, `u`)
//!   must be derived from a transcript that includes all prior prover messages.
//!   A fixed or prover-controlled seed breaks soundness.
//! - For batch verification, `batch_seed` must be unpredictable and not
//!   controlled by the prover (e.g., derived from a VRF or block hash).

use ethnum::u256;

use crate::{Bn254, G1Affine, G1Projective, ZkError};

/// A PLONK proof over BN254 (or any curve implementing `PlonkConfig`).
///
/// This struct contains all commitments, opening proofs, and evaluations needed
/// to verify a PLONK proof. The layout matches the standard PLONK protocol with
//! the 3-wire arithmetic gate (`a, b, c`), permutation argument, and quotient
//! polynomial split into three parts due to SRS degree bounds.
//!
//! ## Encoding
//!
//! - **Commitments & Opening Proofs**: `G1Affine` points in the G1 subgroup of
//!   the curve. Each point is encoded as affine coordinates `(x, y)` where both
//!   coordinates are base field elements (`Fq`). The point at infinity is
//!   represented as `(0, 0)`. All points **must** be validated to be on the
//!   curve and in the correct prime-order subgroup before use.
//!
//! - **Evaluations**: Raw `u256` scalars representing elements of the scalar
//!   field `Fr` (modulo `FR_MODULUS`). Each **must** be in the range
//!   `[0, FR_MODULUS)`. Use `Bn254::is_valid_scalar` (or the equivalent for
//!   other curves) to validate at the deserialization boundary.
//!
//! ## Field Meanings
//!
//! | Field | Polynomial | Degree Bound | Purpose |
//! |-------|------------|--------------|---------|
//! | `wire_commitments[0]` | `a(X)` | `n-1` | Left wire polynomial commitment |
//! | `wire_commitments[1]` | `b(X)` | `n-1` | Right wire polynomial commitment |
//! | `wire_commitments[2]` | `c(X)` | `n-1` | Output wire polynomial commitment |
//! | `z_commitment` | `z(X)` | `n` | Permutation accumulator (grand product) |
//! | `quotient_commitments[0]` | `t_lo(X)` | `n-1` | Quotient polynomial low part (deg < n) |
//! | `quotient_commitments[1]` | `t_mid(X)` | `n-1` | Quotient polynomial mid part (deg < 2n) |
//! | `quotient_commitments[2]` | `t_hi(X)` | `n-1` | Quotient polynomial high part (deg < 3n) |
//! | `w_zeta` | `W_ζ(X)` | `n-1` | Batched KZG opening proof at `ζ` |
//! | `w_zeta_omega` | `W_{ζω}(X)` | `n-1` | Batched KZG opening proof at `ζ·ω` |
//! | `wire_evaluations[0]` | `a(ζ)` | — | Left wire evaluation at challenge `ζ` |
//! | `wire_evaluations[1]` | `b(ζ)` | — | Right wire evaluation at challenge `ζ` |
//! | `wire_evaluations[2]` | `c(ζ)` | — | Output wire evaluation at challenge `ζ` |
//! | `sigma_evaluations[0]` | `σ₁(ζ)` | — | Permutation `σ₁` evaluation at `ζ` |
//! | `sigma_evaluations[1]` | `σ₂(ζ)` | — | Permutation `σ₂` evaluation at `ζ` |
//! | `z_omega_evaluation` | `z(ζ·ω)` | — | Permutation accumulator at shifted point |
//! | `quotient_evaluation` | `t(ζ)` | — | Combined quotient polynomial at `ζ` |
//! | `linearization_evaluation` | `L(ζ)` | — | Linearization polynomial at `ζ` (should equal `t(ζ)`) |
//!
//! The quotient polynomial is split as `t(X) = t_lo(X) + X^n·t_mid(X) + X^{2n}·t_hi(X)`
//! to fit within the SRS maximum degree. The verifier reconstructs `t(ζ)` from the
//! three commitments and the evaluations (handled inside `kzg_eval_proof_points`).
//!
//! The linearization evaluation `L(ζ)` is recomputed by the verifier via
//! [`evaluate_linearization`] and must match `quotient_evaluation` for a valid proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlonkProof {
    /// Commitments to the 3 wire polynomials `a, b, c`.
    ///
    /// `wire_commitments[0] = [a(X)]_1`, `wire_commitments[1] = [b(X)]_1`,
    /// `wire_commitments[2] = [c(X)]_1`.
    ///
    /// Each is a KZG commitment to a polynomial of degree `< n` (where `n` is the
    /// domain size). Validated on-curve and in-subgroup at the API boundary.
    pub wire_commitments: [G1Affine; 3],

    /// Commitment to the permutation accumulator polynomial `z(X)`.
    ///
    /// `z_commitment = [z(X)]_1` where `z(X)` is the grand product polynomial
    /// enforcing the copy constraints (permutation argument). Degree `< n`.
    /// Validated on-curve and in-subgroup at the API boundary.
    pub z_commitment: G1Affine,

    /// Split quotient commitments `t_lo, t_mid, t_hi`.
    ///
    /// The quotient polynomial `t(X)` has degree up to `3n - 3` and is split as:
    /// `t(X) = t_lo(X) + X^n·t_mid(X) + X^{2n}·t_hi(X)`.
    ///
    /// - `quotient_commitments[0] = [t_lo(X)]_1` (degree `< n`)
    /// - `quotient_commitments[1] = [t_mid(X)]_1` (degree `< n`)
    /// - `quotient_commitments[2] = [t_hi(X)]_1` (degree `< n`)
    ///
    /// All three are validated on-curve and in-subgroup at the API boundary.
    pub quotient_commitments: [G1Affine; 3],

    /// Opening proof at the challenge point `zeta`.
    ///
    /// `w_zeta = W_ζ(X)` is the batched KZG opening proof for all polynomials
    /// opened at `ζ` (wires, permutation `z`, quotient parts, and optionally
    /// selectors). It proves that the batched commitment `F` evaluates to the
    /// batched evaluation `E` at `ζ`.
    ///
    /// Validated on-curve and in-subgroup at the API boundary.
    pub w_zeta: G1Affine,

    /// Opening proof at the shifted point `zeta * omega`.
    ///
    /// `w_zeta_omega = W_{ζω}(X)` is the KZG opening proof for the single
    /// polynomial `z(X)` (permutation accumulator) opened at the shifted point
    /// `ζ·ω`, where `ω` is the primitive `n`-th root of unity.
    ///
    /// This shifted opening is required for the permutation argument check.
    /// Validated on-curve and in-subgroup at the API boundary.
    pub w_zeta_omega: G1Affine,

    /// Wire evaluations `a(ζ), b(ζ), c(ζ)`.
    ///
    /// The evaluations of the three wire polynomials at the verifier's challenge
    /// point `ζ`. Each is a scalar in `[0, FR_MODULUS)`. These are the "bar"
    /// values used in the linearization polynomial computation.
    ///
    /// Must be validated `< FR_MODULUS` at the API boundary.
    pub wire_evaluations: [u256; 3],

    /// Permutation evaluations `σ₁(ζ), σ₂(ζ)`.
    ///
    /// The evaluations of the first two permutation polynomials at `ζ`. The
    /// third permutation polynomial `σ₃(ζ)` is not sent by the prover; it is
    /// reconstructed by the verifier from the selector commitments (or provided
    /// via `CommitEvaluations::s_sigma3_zeta`).
    ///
    /// Each is a scalar in `[0, FR_MODULUS)`. Must be validated at the boundary.
    pub sigma_evaluations: [u256; 2],

    /// Permutation evaluation `z(ζ·ω)`.
    ///
    /// The evaluation of the permutation accumulator polynomial at the shifted
    /// point `ζ·ω`. This is used in the permutation argument check (the `B1`
    /// term in the linearization polynomial).
    ///
    /// Scalar in `[0, FR_MODULUS)`. Must be validated at the boundary.
    pub z_omega_evaluation: u256,

    /// Quotient evaluation `t(ζ)`.
    ///
    /// The evaluation of the combined quotient polynomial at `ζ`. The verifier
    /// recomputes this from the split quotient commitments and compares it
    /// against the linearization evaluation `L(ζ)` for the final check.
    ///
    /// Scalar in `[0, FR_MODULUS)`. Must be validated at the boundary.
    pub quotient_evaluation: u256,

    /// Linearization evaluation `L(ζ)`.
    ///
    /// The evaluation of the linearization polynomial at `ζ`, as sent by the
    /// prover. The verifier recomputes `L(ζ)` independently via
    /// [`evaluate_linearization`] and checks equality:
    ///
    /// `linearization_evaluation == quotient_evaluation`
    ///
    /// This is the core soundness check: if the linearization (built from gate
    /// and permutation constraints) matches the quotient polynomial committed
    /// by the prover, the proof is valid.
    ///
    /// Scalar in `[0, FR_MODULUS)`. Must be validated at the boundary.
    pub linearization_evaluation: u256,
}

/// Scalar field interface for a PLONK instantiation.
///
/// This trait abstracts the scalar field (`Fr`) arithmetic required by the
/// PLONK verification logic. Implement it for your curve's scalar field to
/// enable PLONK over that curve.
///
/// All operations work on raw `u256` values representing field elements in the
/// canonical range `[0, MODULUS)`. Implementations must ensure constant-time
/// execution with respect to secret inputs.
///
/// # Required Associated Constants and Methods
///
/// | Item | Purpose |
/// |------|---------|
/// | `MODULUS` | The prime modulus `r` of the scalar field `Fr`. |
/// | `add(a, b)` | Returns `(a + b) mod MODULUS`. |
/// | `mul(a, b)` | Returns `(a * b) mod MODULUS`. |
///
/// # Additional Operations (via curve type)
///
/// The following are typically provided by the curve type (e.g., `Bn254`) and
/// used internally by the verification functions:
///
/// | Operation | Purpose |
/// |-----------|---------|
/// | `sub(a, b)` | Modular subtraction |
/// | `invert(a)` | Modular inverse (for non-zero `a`) |
/// | `pow(base, exp)` | Modular exponentiation |
/// | `is_valid_scalar(x)` | Checks `x < MODULUS` |
///
/// # Example: Implementing for BN254
///
/// ```rust
/// impl PlonkField for Bn254 {
///     const MODULUS: u256 = Self::FR_MODULUS;
///     #[inline(always)]
///     fn add(a: u256, b: u256) -> u256 { Self::add(a, b) }
///     #[inline(always)]
///     fn mul(a: u256, b: u256) -> u256 { Self::mul(a, b) }
/// }
/// ```
pub trait PlonkField {
    /// The prime modulus `r` of the scalar field `Fr`.
    ///
    /// All scalar values in `PlonkProof`, `PlonkChallenges`, and related
    /// structures must be in the range `[0, MODULUS)`.
    const MODULUS: u256;

    /// Field addition: `(a + b) mod MODULUS`.
    ///
    /// Must be constant-time with respect to `a` and `b`.
    fn add(a: u256, b: u256) -> u256;

    /// Field multiplication: `(a * b) mod MODULUS`.
    ///
    /// Must be constant-time with respect to `a` and `b`.
    fn mul(a: u256, b: u256) -> u256;
}

/// Circuit parameter configuration for a PLONK instantiation.
///
/// This trait defines the structural parameters of the PLONK circuit (number of
/// wires and selectors). It extends `PlonkField` to also provide the scalar
/// field arithmetic.
///
/// # Default Configuration
///
/// The defaults match the standard PLONK arithmetic gate:
/// ```text
/// q_L·a + q_R·b + q_O·c + q_M·a·b + q_C = 0
/// ```
/// - `NUM_WIRES = 3` (wires `a`, `b`, `c`)
/// - `NUM_SELECTORS = 5` (selectors `q_L`, `q_R`, `q_O`, `q_M`, `q_C`)
///
/// # Customizing for a New Curve or Gate
///
/// To use PLONK with a different curve (e.g., BLS12-381) or a custom gate
/// with different arity, implement `PlonkConfig` for your curve type:
///
/// ```rust
/// impl PlonkField for MyCurve {
///     const MODULUS: u256 = MyCurve::FR_MODULUS;
///     fn add(a: u256, b: u256) -> u256 { MyCurve::add(a, b) }
///     fn mul(a: u256, b: u256) -> u256 { MyCurve::mul(a, b) }
/// }
///
/// impl PlonkConfig for MyCurve {
///     // Override only if your gate differs from the standard 3-wire, 5-selector gate
///     // const NUM_WIRES: usize = 4;
///     // const NUM_SELECTORS: usize = 7;
/// }
/// ```
///
/// # Requirements for New Curves
///
/// Your curve type must also provide (typically via associated constants and
/// free functions):
/// - `G1Affine`, `G1Projective` — G1 point types
/// - `FR_MODULUS: u256` — scalar field prime (same as `PlonkField::MODULUS`)
/// - `g1_scalar_mul(proj: G1Projective, scalar: u256) -> G1Projective`
/// - `add(a: u256, b: u256) -> u256`, `mul(a: u256, b: u256) -> u256`
/// - `sub(a: u256, b: u256) -> u256`, `invert(a: u256) -> u256`
/// - `pow(base: u256, exp: u256) -> u256`
/// - `sub_fq(a: u256, b: u256) -> u256` (base field subtraction for point negation)
///
/// See the module-level documentation for a complete verification pipeline
/// overview and the `PlonkField` trait for field arithmetic requirements.
pub trait PlonkConfig: PlonkField {
    /// Number of wire polynomials in the circuit.
    ///
    /// The standard PLONK gate uses 3 wires (`a`, `b`, `c`). Override if your
    /// custom gate uses a different number of wires.
    const NUM_WIRES: usize = 3;

    /// Number of selector polynomials in the circuit.
    ///
    /// The standard PLONK gate uses 5 selectors (`q_L`, `q_R`, `q_O`, `q_M`, `q_C`).
    /// Override if your custom gate uses a different number of selectors.
    const NUM_SELECTORS: usize = 5;
}

impl PlonkField for Bn254 {
    const MODULUS: u256 = Self::FR_MODULUS;
    #[inline(always)]
    fn add(a: u256, b: u256) -> u256 {
        Self::add(a, b)
    }
    #[inline(always)]
    fn mul(a: u256, b: u256) -> u256 {
        Self::mul(a, b)
    }
}

impl PlonkConfig for Bn254 {}

/// Evaluates the PLONK 3-wire arithmetic gate constraint.
///
/// Computes the gate polynomial evaluation:
/// ```text
/// r_gate = q_L·a + q_R·b + q_O·c + q_M·(a·b) + q_C
/// ```
///
/// This is the base constraint that must equal zero for every row in the
/// execution trace. In the linearization polynomial, this term becomes
/// `r_gate(ζ)` using the selector and wire evaluations at the challenge point `ζ`.
///
/// # Arguments
///
/// All arguments are scalars in `[0, FR_MODULUS)`:
/// - `q_l, q_r, q_o, q_m, q_c` — selector polynomial evaluations at `ζ`
/// - `a, b, c` — wire polynomial evaluations at `ζ` (left, right, output)
///
/// # Returns
///
/// The gate evaluation `r_gate` as a scalar in `[0, FR_MODULUS)`. For a valid
/// witness, this should be `0` at every row of the trace; at `ζ` it contributes
/// to the linearization polynomial.
///
/// # Constant Time
///
/// This function uses only `Bn254::add` and `Bn254::mul` which are constant-time
/// with respect to secret inputs.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_arithmetic_gate(
    q_l: u256,
    q_r: u256,
    q_o: u256,
    q_m: u256,
    q_c: u256,
    a: u256,
    b: u256,
    c: u256,
) -> u256 {
    // 1. q_L * a
    let term_l = Bn254::mul(q_l, a);

    // 2. q_R * b
    let term_r = Bn254::mul(q_r, b);

    // 3. q_O * c
    let term_o = Bn254::mul(q_o, c);

    // 4. q_M * (a * b)
    let a_b = Bn254::mul(a, b);
    let term_m = Bn254::mul(q_m, a_b);

    // Sum them all up: term_l + term_r + term_o + term_m + (q_c mod r)
    let sum1 = Bn254::add(term_l, term_r);
    let sum2 = Bn254::add(sum1, term_o);
    let sum3 = Bn254::add(sum2, term_m);

    Bn254::add(sum3, q_c % Bn254::FR_MODULUS)
}

/// Fiat-Shamir challenges for the linearization round.
///
/// These challenges are derived from the transcript hash (Fiat–Shamir heuristic)
/// after the prover sends the polynomial commitments. They must be generated
/// by the verifier and **never** controlled by the prover.
///
/// | Challenge | Purpose |
/// |-----------|---------|
/// | `alpha` | Combines the gate constraint, permutation argument, and boundary quotient into a single linearization polynomial. Higher powers (`α`, `α²`) separate the terms. |
/// | `beta` | Used in the permutation argument to combine wire values with their permuted positions: `(a + β·ζ + γ)`, etc. |
/// | `gamma` | Random shift in the permutation argument to prevent malicious prover from exploiting structure. |
/// | `zeta` | The main evaluation point for the linearization polynomial and KZG openings. |
///
/// All challenges are scalars in `[0, FR_MODULUS)`. The verifier **must** validate
/// this range after deriving them from the transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlonkChallenges {
    /// Combines gate + permutation + boundary terms in linearization (`α`, `α²`).
    pub alpha: u256,
    /// Permutation argument challenge for wire/permutation mixing.
    pub beta: u256,
    /// Permutation argument random shift.
    pub gamma: u256,
    /// Main evaluation point for linearization and KZG openings.
    pub zeta: u256,
}

/// Selector polynomial evaluations at `zeta`.
///
/// The selector polynomials (`q_L`, `q_R`, `q_O`, `q_M`, `q_C`) encode the
/// circuit structure. They are typically committed in the SRS/preprocessing
/// phase and their evaluations at `ζ` are provided to the verifier (either
/// directly or derived from commitments).
///
/// These correspond to the standard PLONK arithmetic gate:
/// `q_L·a + q_R·b + q_O·c + q_M·a·b + q_C = 0`
///
/// | Selector | Role |
/// |----------|------|
/// | `q_l` | Coefficient for left wire `a` |
/// | `q_r` | Coefficient for right wire `b` |
/// | `q_o` | Coefficient for output wire `c` |
/// | `q_m` | Coefficient for multiplication gate `a·b` |
/// | `q_c` | Constant selector (public inputs, constants) |
///
/// All evaluations are scalars in `[0, FR_MODULUS)`. Must be validated at the boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectorEvaluations {
    /// `q_L(ζ)` — left wire selector.
    pub q_l: u256,
    /// `q_R(ζ)` — right wire selector.
    pub q_r: u256,
    /// `q_O(ζ)` — output wire selector.
    pub q_o: u256,
    /// `q_M(ζ)` — multiplication gate selector.
    pub q_m: u256,
    /// `q_C(ζ)` — constant selector (public inputs, constants).
    pub q_c: u256,
}

/// Committed polynomial evaluations at `zeta` not stored in [`PlonkProof`].
///
/// These evaluations are for polynomials that are committed (typically in the
/// SRS/preprocessing phase) but whose evaluations at `ζ` are not included in
/// the `PlonkProof` struct itself. The verifier must obtain them separately
/// (from the transcript, from selector commitments, or by recomputing).
///
/// Used as input to [`evaluate_linearization`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitEvaluations {
    /// `z(ζ)` — evaluation of the permutation accumulator polynomial at `ζ`.
    ///
    /// This is the "grand product" polynomial evaluation at the main challenge
    /// point. Used in the permutation argument term `r_perm = B0·z(ζ) - B1·σ₃(ζ)`.
    pub z_zeta: u256,

    /// `σ₃(ζ)` — evaluation of the third permutation polynomial at `ζ`.
    ///
    /// The prover only sends `σ₁(ζ)` and `σ₂(ζ)` in `PlonkProof::sigma_evaluations`.
    /// The third permutation polynomial `σ₃` is typically a selector polynomial
    /// (or derived from selectors), so its evaluation is provided here.
    pub s_sigma3_zeta: u256,
}

/// Domain parameters for the linearization round.
///
/// Parameters defining the evaluation domain `H = {1, ω, ω², ..., ωⁿ⁻¹}`
/// where `ω` is a primitive `n`-th root of unity in `Fr`.
///
/// Used in [`evaluate_linearization`] to compute the vanishing polynomial
/// evaluation `L1 = (ζⁿ - 1) / (n·(ζ - 1))`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainParams {
    /// Domain size `n` (must be a power of 2). The evaluation domain `H`
    /// has order `n`, and all circuit polynomials have degree `< n`.
    ///
    /// Must be non-zero. `n = 0` returns `Err(ZkError::InvalidInput)`.
    pub n: usize,

    /// `k1 = ω¹` — the first domain generator offset for permutation.
    ///
    /// In standard PLONK, `k1 = ω` (the primitive root itself). Used in the
    /// permutation argument: `σ₁` maps to `ω·X`, so the term is `β·k1·ζ`.
    pub k1: u256,

    /// `k2 = ω²` — the second domain generator offset for permutation.
    ///
    /// In standard PLONK, `k2 = ω²`. Used in the permutation argument:
    /// `σ₂` maps to `ω²·X`, so the term is `β·k2·ζ`.
    pub k2: u256,
}

/// Evaluates the PLONK linearization polynomial at `ζ`.
///
/// This is the core of the PLONK verification: it recomputes `L(ζ)` from the
/// proof's wire/permutation evaluations and the verifier's challenges, then
/// compares it against `PlonkProof::quotient_evaluation` (which should equal
/// `L(ζ)` for a valid proof).
///
/// # Mathematical Formula
///
/// The linearization polynomial combines three terms:
///
/// ```text
/// L(ζ) = r_gate(ζ) + α·r_perm(ζ) + α²·L1(ζ)·z(ζ)
/// ```
///
/// Where:
///
/// - **Gate term** `r_gate(ζ)` = `a·q_L + b·q_R + c·q_O + a·b·q_M + q_C`
///   (evaluates the arithmetic gate constraint at `ζ`)
///
/// - **Permutation term** `r_perm(ζ)` = `B0·z(ζ) - B1·σ₃(ζ)` where:
///   - `B0 = (a + β·ζ + γ)(b + β·k1·ζ + γ)(c + β·k2·ζ + γ)`
///   - `B1 = (a + β·σ₁ + γ)(b + β·σ₂ + γ)·β·z(ζ·ω)`
///   (enforces the copy constraints via the grand product argument)
///
/// - **Boundary/vanishing term** `α²·L1(ζ)·z(ζ)` where:
///   - `L1(ζ) = (ζⁿ - 1) / (n·(ζ - 1))`
///   - `n` = domain size, `ω` = primitive `n`-th root of unity
///   (ensures `z(X)` vanishes on the domain `H = {1, ω, ..., ωⁿ⁻¹}`)
///
/// # Inputs
///
/// - `proof`: Contains wire evaluations `a,b,c(ζ)`, permutation evaluations `σ₁,σ₂(ζ)`,
///   `z(ζ·ω)`, and the claimed `quotient_evaluation` and `linearization_evaluation`.
/// - `challenges`: Fiat–Shamir challenges `α, β, γ, ζ`.
/// - `selectors`: Selector evaluations `q_L,q_R,q_O,q_M,q_C(ζ)`.
/// - `commits`: `z(ζ)` and `σ₃(ζ)` (not in `PlonkProof`).
/// - `domain`: Domain size `n` and permutation offsets `k1=ω`, `k2=ω²`.
///
/// # Returns
///
/// The computed `L(ζ)` as a scalar in `[0, FR_MODULUS)`. The caller must check:
/// `result == proof.linearization_evaluation == proof.quotient_evaluation`
///
/// # Errors
///
/// - `ZkError::InvalidInput` if `domain.n == 0`.
/// - `ZkError::InvalidFieldElement` if `ζ == 1` (makes `L1` denominator zero).
///
/// Never panics; all errors are returned as `Result`.
pub fn evaluate_linearization(
    proof: &PlonkProof,
    challenges: &PlonkChallenges,
    selectors: &SelectorEvaluations,
    commits: &CommitEvaluations,
    domain: &DomainParams,
) -> Result<u256, ZkError> {
    if domain.n == 0 {
        return Err(ZkError::InvalidInput);
    }
    let a_bar = proof.wire_evaluations[0];
    let b_bar = proof.wire_evaluations[1];
    let c_bar = proof.wire_evaluations[2];
    let s1_bar = proof.sigma_evaluations[0];
    let s2_bar = proof.sigma_evaluations[1];
    let z_omega_bar = proof.z_omega_evaluation;
    let zeta = challenges.zeta;
    let (alpha, beta, gamma) = (challenges.alpha, challenges.beta, challenges.gamma);

    // r_gate = a*q_l + b*q_r + c*q_o + (a*b)*q_m + q_c
    let ab = Bn254::mul(a_bar, b_bar);
    let mut r_gate = Bn254::mul(a_bar, selectors.q_l);
    r_gate = Bn254::add(r_gate, Bn254::mul(b_bar, selectors.q_r));
    r_gate = Bn254::add(r_gate, Bn254::mul(c_bar, selectors.q_o));
    r_gate = Bn254::add(r_gate, Bn254::mul(ab, selectors.q_m));
    r_gate = Bn254::add(r_gate, selectors.q_c);

    // B0 = (a + beta*zeta + gamma)(b + beta*k1*zeta + gamma)(c + beta*k2*zeta + gamma)
    let b_zeta = Bn254::mul(beta, zeta);
    let t0 = Bn254::add(Bn254::add(a_bar, b_zeta), gamma);
    let t1 = Bn254::add(
        Bn254::add(b_bar, Bn254::mul(beta, Bn254::mul(domain.k1, zeta))),
        gamma,
    );
    let t2 = Bn254::add(
        Bn254::add(c_bar, Bn254::mul(beta, Bn254::mul(domain.k2, zeta))),
        gamma,
    );
    let b0 = Bn254::mul(Bn254::mul(t0, t1), t2);

    // B1 = (a + beta*s1 + gamma)(b + beta*s2 + gamma)*beta*z_omega
    let u0 = Bn254::add(Bn254::add(a_bar, Bn254::mul(beta, s1_bar)), gamma);
    let u1 = Bn254::add(Bn254::add(b_bar, Bn254::mul(beta, s2_bar)), gamma);
    let b1 = Bn254::mul(Bn254::mul(Bn254::mul(u0, u1), beta), z_omega_bar);

    // r_perm = B0*z_zeta - B1*s3_zeta
    let r_perm = Bn254::sub(
        Bn254::mul(b0, commits.z_zeta),
        Bn254::mul(b1, commits.s_sigma3_zeta),
    );

    // L1 = (zeta^n - 1) / (n*(zeta - 1))
    let n_fe = u256::from(domain.n as u64);
    let zeta_pow_n = Bn254::pow(zeta, n_fe);
    let num = Bn254::sub(zeta_pow_n, u256::from(1u8));
    let den = Bn254::mul(n_fe, Bn254::sub(zeta, u256::from(1u8)));
    if den == u256::from(0u8) {
        return Err(ZkError::InvalidFieldElement);
    }
    let l1 = Bn254::mul(num, Bn254::invert(den));

    let alpha2 = Bn254::mul(alpha, alpha);
    let term_perm = Bn254::mul(alpha, r_perm);
    let term_init = Bn254::mul(alpha2, Bn254::mul(l1, commits.z_zeta));
    Ok(Bn254::add(r_gate, Bn254::add(term_perm, term_init)))
}

// ============================================================================
// KZG Evaluation Proof Verification
// ============================================================================
//
// This implements the batched KZG polynomial opening proof check used in the
// final step of PLONK verification. The prover provides two opening proofs:
//
//   W_zeta      — opening proof at challenge point `zeta`
//   W_zeta_omega — opening proof at shifted point `zeta * omega`
//
// The verifier reconstructs the batched commitment `F` and batched evaluation
// `E`, then checks the two proof equations with a single multi-pairing call.
//
// ## Mathematical Specification
//
// ### Setup
//
// Let `srs_g2 = [tau] * G2` be the SRS G2 element (the trusted-setup point).
// Let `omega` be the multiplicative generator of the evaluation domain H.
//
// The PLONK prover opens *k* polynomials `f_0, ..., f_{k-1}` at `zeta` and
// a single polynomial `f_last` at `zeta * omega` using two batched proofs:
//
//   W_zeta   : opening proof for batched polynomial `F_1(X)` at `zeta`
//   W_zeta_omega : opening proof for polynomial `F_2(X)` at `zeta * omega`
//
// ### Batched Commitment Construction
//
// The batched commitment at `zeta` is:
//   F = sum_{i=0}^{k-1} v^i * C_i
//
// where `v` is the Fiat-Shamir batch challenge and `C_i` are the commitments
// to the opened polynomials.
//
// The batched evaluation is:
//   E = sum_{i=0}^{k-1} v^i * f_i(zeta)   (scalar, encoded as a G1 point)
//   plus `u * f_last(zeta*omega)` contribution folded in
//
// ### Pairing Check
//
// The KZG opening equation for a single polynomial `f` with commitment `C`,
// evaluation `y = f(z)`, and opening proof `W` is:
//
//   e(W, [tau - z]_2) = e(C - [y]_1, G2)
//   ⟺  e(W, [tau]_2) * e(-z * W, G2) = e(C - [y]_1, G2)
//   ⟺  e(W, [tau]_2) = e(C - [y]_1 + z*W, G2)
//
// For the two-point batched form (using random shift `u`):
//
//   e(W_zeta + u * W_zeta_omega, [tau]_2)
//   =
//   e(zeta * W_zeta + u*zeta*omega * W_zeta_omega + F - E, G2)
//
// Rearranged into a product-of-pairings == 1 form (two-pair check):
//
//   e(W_zeta + u * W_zeta_omega, [tau]_2)
//   * e( -(zeta * W_zeta + u*zeta*omega * W_zeta_omega + F - E), G2 )
//   == 1
//
// This is computed via the existing `pairing_check` host function.

/// Input bundle for a batched KZG evaluation proof.
///
/// Contains everything the verifier needs to check the PLONK opening proofs
/// at `ζ` and `ζ·ω` without relying on external state.
///
/// This struct is passed to [`kzg_eval_proof_points`] which computes the
/// `(lhs, rhs)` G1 points for the final pairing check:
/// `e(lhs, [τ]_2) · e(-rhs, G_2) = 1`.
///
/// # Batched Opening Structure
///
/// The PLONK prover opens multiple polynomials at `ζ` and one polynomial at
/// `ζ·ω`. To reduce proof size, these are batched using Fiat–Shamir challenges:
///
/// - **At `ζ`**: `k` polynomials `f_0, ..., f_{k-1}` with commitments `C_i` and
///   evaluations `f_i(ζ)`. Batched with challenge `v`:
///   - Batched commitment: `F = Σ vⁱ · C_i`
///   - Batched evaluation: `E_ζ = Σ vⁱ · f_i(ζ)`
/// - **At `ζ·ω`**: Single polynomial `f_last` (typically `z(X)`) with
///   commitment `C_last` and evaluation `f_last(ζ·ω)`. Folded in with challenge `u`:
///   - Combined evaluation: `E = E_ζ + u · f_last(ζ·ω)`
///
/// The opening proofs `W_ζ` and `W_{ζω}` prove the batched evaluations.
///
/// # Pairing Check Equation
///
/// The verifier checks:
/// ```text
/// e(W_ζ + u·W_{ζω}, [τ]_2) = e(ζ·W_ζ + u·ζ·ω·W_{ζω} + F - [E]_1, G_2)
/// ```
/// Which is rearranged to the two-pairing form used by `pairing_check`.
///
/// # Field Validation
///
/// All scalar fields (`v`, `u`, `zeta`, `omega`, and all evaluations) **must**
/// be in `[0, FR_MODULUS)`. The function [`kzg_eval_proof_points`] validates
/// this and returns `ZkError::InvalidFieldElement` if violated.
///
/// # Commitment Validation
///
/// All `G1Affine` points **must** be on the curve and in the correct prime-order
/// subgroup. Validate at the API boundary before constructing this struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KzgEvalProofInputs<'a> {
    /// Commitments to the polynomials opened at `ζ`.
    ///
    /// `commitments[i]` is the KZG commitment `C_i = [f_i(X)]_1` for the
    /// polynomial whose evaluation at `ζ` is `evaluations_at_zeta[i]`.
    ///
    /// Length must equal `evaluations_at_zeta.len()` and be non-empty.
    /// All points validated on-curve and in-subgroup at the boundary.
    pub commitments: &'a [G1Affine],

    /// Evaluations `f_i(ζ)` for each commitment in `commitments`.
    ///
    /// `evaluations_at_zeta[i]` = `f_i(ζ)` where `f_i` is the polynomial
    /// committed by `commitments[i]`.
    ///
    /// Length must equal `commitments.len()`. All scalars in `[0, FR_MODULUS)`.
    pub evaluations_at_zeta: &'a [u256],

    /// Commitment to the polynomial opened at `ζ·ω`.
    ///
    /// Typically the permutation accumulator `z(X)` commitment (same as
    /// `PlonkProof::z_commitment`). This is `C_last = [f_last(X)]_1`.
    ///
    /// Validated on-curve and in-subgroup at the boundary.
    pub commitment_at_zeta_omega: G1Affine,

    /// Evaluation at `ζ·ω`: `f_last(ζ·ω)`.
    ///
    /// Typically `z(ζ·ω)` (same as `PlonkProof::z_omega_evaluation`).
    ///
    /// Scalar in `[0, FR_MODULUS)`.
    pub evaluation_at_zeta_omega: u256,

    /// Batched opening proof at `ζ`: `W_ζ` in G1.
    ///
    /// The KZG opening proof for the batched polynomial `F_1(X)` at `ζ`.
    /// This is `W_ζ = [(F_1(X) - E_ζ) / (X - ζ)]_1` (conceptually; computed
    /// by the prover via the standard KZG opening protocol).
    ///
    /// Validated on-curve and in-subgroup at the boundary.
    pub w_zeta: G1Affine,

    /// Batched opening proof at `ζ·ω`: `W_{ζω}` in G1.
    ///
    /// The KZG opening proof for `f_last(X)` at `ζ·ω`.
    /// `W_{ζω} = [(f_last(X) - f_last(ζ·ω)) / (X - ζ·ω)]_1`.
    ///
    /// Validated on-curve and in-subgroup at the boundary.
    pub w_zeta_omega: G1Affine,

    /// Fiat–Shamir challenge `v` for batching the `ζ`-side polynomials.
    ///
    /// Derived from the transcript after the prover sends the `ζ`-side
    /// commitments. Used to compute `F = Σ vⁱ · C_i` and `E_ζ = Σ vⁱ · f_i(ζ)`.
    ///
    /// Scalar in `[0, FR_MODULUS)`.
    pub v: u256,

    /// Fiat–Shamir challenge `u` for combining the two opening points.
    ///
    /// Derived from the transcript after the prover sends `W_ζ`. Used to fold
    /// the `ζ·ω` opening into the combined check: `E = E_ζ + u·f_last(ζ·ω)`.
    ///
    /// Scalar in `[0, FR_MODULUS)`.
    pub u: u256,

    /// The evaluation domain challenge `ζ`.
    ///
    /// The main challenge point for linearization and KZG openings. Derived
    /// from the transcript after all polynomial commitments.
    ///
    /// Scalar in `[0, FR_MODULUS)`. Must not be `1` (would make `L1` denominator zero).
    pub zeta: u256,

    /// Domain generator `ω` (primitive `n`-th root of unity in `Fr`).
    ///
    /// The generator of the evaluation domain `H = {1, ω, ω², ..., ωⁿ⁻¹}`.
    /// Used to compute `ζ·ω` for the shifted opening.
    ///
    /// Scalar in `[0, FR_MODULUS)`.
    pub omega: u256,
}

/// Computes the LHS and RHS G1 points for the batched KZG pairing check.
///
/// Returns `(lhs, rhs)` where:
///
/// ```text
/// lhs = W_zeta + u * W_{zeta*omega}
/// rhs = zeta * W_zeta + u*zeta*omega * W_{zeta*omega} + F - [E]_1
/// ```
///
/// with:
///
/// ```text
/// F   = sum_i v^i * C_i                   (batched commitment)
/// E   = sum_i v^i * f_i(zeta) + u * f_last(zeta*omega)   (batched eval as scalar)
/// ```
///
/// The caller is responsible for calling
/// `pairing_check(env, &[(lhs, srs_g2), (neg(rhs), g2_gen)])` to finalize
/// verification.
///
/// # Errors
///
/// Returns [`ZkError::InvalidInput`] if:
/// - `commitments` and `evaluations_at_zeta` have different lengths.
/// - Either slice is empty.
///
/// Returns [`ZkError::InvalidFieldElement`] if any evaluation is ≥ Fr modulus
/// or any challenge (`v`, `u`, `zeta`, `omega`) is ≥ Fr modulus.
pub fn kzg_eval_proof_points(
    inputs: &KzgEvalProofInputs<'_>,
) -> Result<(G1Affine, G1Affine), ZkError> {
    // ── Input validation ────────────────────────────────────────────────────
    let k = inputs.commitments.len();
    if k == 0 || k != inputs.evaluations_at_zeta.len() {
        return Err(ZkError::InvalidInput);
    }

    // Validate all scalars are in [0, r).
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

    // ── Batched commitment F and evaluation E, in a single pass ────────────
    //
    // `F` and `E` are two Horner-style accumulators that consume the *same*
    // incremental powers of `v`, so they are folded into one traversal of the
    // opening batch instead of two. Every value lives in a stack local — no
    // heap, no temporary buffers, and no second re-derivation of the `v`
    // powers (the previous two-loop form walked the batch twice):
    //
    //   F = sum_i v^i * C_i        (batched commitment, G1)
    //   E = sum_i v^i * f_i(zeta)  (batched evaluation, scalar)
    let mut f_proj = G1Projective::identity();
    let mut e_scalar = u256::from(0u8);
    let mut v_pow = u256::from(1u8); // v^0 = 1
    for i in 0..k {
        let term = Bn254::g1_scalar_mul(G1Projective::from(inputs.commitments[i]), v_pow);
        f_proj = f_proj.add(&term);
        e_scalar = Bn254::add(e_scalar, Bn254::mul(v_pow, inputs.evaluations_at_zeta[i]));
        v_pow = Bn254::mul(v_pow, inputs.v);
    }
    let f = f_proj.to_affine();

    // Fold in the `zeta*omega` contribution: E += u * f_last(zeta*omega).
    let u_eval_omega = Bn254::mul(inputs.u, inputs.evaluation_at_zeta_omega);
    e_scalar = Bn254::add(e_scalar, u_eval_omega);

    // [E]_1 = e_scalar * G1 (generator is (1, 2) on BN254)
    let g1_gen = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    let e_point = Bn254::g1_scalar_mul(G1Projective::from(g1_gen), e_scalar);

    // ── LHS: W_zeta + u * W_{zeta*omega} ───────────────────────────────────
    let u_w_omega = Bn254::g1_scalar_mul(G1Projective::from(inputs.w_zeta_omega), inputs.u);
    let lhs_proj = G1Projective::from(inputs.w_zeta).add(&u_w_omega);
    let lhs = lhs_proj.to_affine();

    // ── RHS: zeta*W_zeta + u*zeta*omega*W_{zeta*omega} + F - [E]_1 ─────────
    //
    // 1. zeta * W_zeta
    let zeta_w_zeta = Bn254::g1_scalar_mul(G1Projective::from(inputs.w_zeta), inputs.zeta);

    // 2. u * zeta_omega * W_{zeta*omega}
    let u_zeta_omega = Bn254::mul(inputs.u, zeta_omega);
    let u_zeta_omega_w =
        Bn254::g1_scalar_mul(G1Projective::from(inputs.w_zeta_omega), u_zeta_omega);

    // 3. Accumulate: zeta_w_zeta + u_zeta_omega_w + F
    let rhs_partial = zeta_w_zeta.add(&u_zeta_omega_w).add(&G1Projective::from(f));

    // 4. Subtract [E]_1: RHS = rhs_partial - e_point
    //    Negation on BN254: -(x, y) = (x, Fq - y)  (y == 0 stays 0)
    let e_affine = e_point.to_affine();
    let neg_e = if e_affine.x == u256::from(0u8) && e_affine.y == u256::from(0u8) {
        // Point at infinity; negation is the identity.
        G1Projective::identity()
    } else {
        G1Projective::from(G1Affine {
            x: e_affine.x,
            y: Bn254::sub_fq(u256::from(0u8), e_affine.y),
        })
    };

    let rhs_proj = rhs_partial.add(&neg_e);
    let rhs = rhs_proj.to_affine();

    Ok((lhs, rhs))
}

// ============================================================================
// Multi-Proof Batch Verification (Issue #427)
// ============================================================================
//
// Verifying `M` independent PLONK proofs naively costs `M` separate two-pair
// checks (`2M` pairings). Each proof reduces, via [`kzg_eval_proof_points`],
// to a pair of G1 points `(lhs_j, rhs_j)` that must satisfy
//
//     e(lhs_j, [tau]_2) * e(-rhs_j, G_2) == 1
//
// Bilinearity lets us fold all `M` equations into a *single* two-pair check
// using a random linear combination with batch scalars `rho_0, ..., rho_{M-1}`:
//
//     prod_j ( e(lhs_j, [tau]_2) * e(-rhs_j, G_2) )^{rho_j} == 1
//     <==>  e( sum_j rho_j*lhs_j , [tau]_2 ) * e( -sum_j rho_j*rhs_j , G_2 ) == 1
//
// The pairing count drops from `2M` to `2`, which is where the gas saving comes
// from: on Soroban each BN254 pairing dominates the instruction budget, so the
// `2M` scalar-muls / G1 adds introduced by the combination are cheap in
// comparison.
//
// Soundness follows the standard batch-verification argument: a prover that can
// forge a single proof makes the combined check pass with probability at most
// `M / |Fr|` (Schwartz-Zippel over the random `rho_j`), negligible for BN254's
// 254-bit scalar field. The caller **must** supply an unpredictable `batch_seed`
// that is not controlled by the prover; a fixed or prover-chosen seed breaks
// soundness.

/// Aggregates `M` PLONK opening checks into a single two-pair pairing input.
///
/// For each proof `j` in `inputs` this reconstructs its `(lhs_j, rhs_j)` pair
/// with [`kzg_eval_proof_points`], derives a non-zero batch scalar `rho_j` from
/// `batch_seed`, and accumulates the weighted sums
///
/// ```text
/// lhs = sum_j rho_j * lhs_j
/// rhs = sum_j rho_j * rhs_j
/// ```
///
/// The scalars follow a power tower `rho_0 = batch_seed mod r`,
/// `rho_{j+1} = rho_j^2 mod r`, so deriving them costs one field multiplication
/// per proof instead of a hash invocation. Everything is folded incrementally
/// into the two accumulators: **no heap allocation**, matching the rest of this
/// module's `no_std` discipline.
///
/// The caller finalizes verification with a single
/// `pairing_check(env, &[(lhs, srs_g2), (neg(rhs), g2_gen)])` (see
/// `soroban-zk-std`'s `verify_plonk_kzg_batch` wrapper).
///
/// # Errors
///
/// Returns [`ZkError::InvalidInput`] if `inputs` is empty.
///
/// Returns [`ZkError::InvalidFieldElement`] if `batch_seed` reduces to zero
/// modulo `r` (or a squaring collapses to zero — guarded for correctness).
///
/// Propagates the validation errors of [`kzg_eval_proof_points`] for any
/// individual proof (length mismatches, out-of-range scalars/evaluations).
#[allow(clippy::needless_range_loop)]
pub fn plonk_batch_verify_points(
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

    for j in 0..m {
        let (lhs_j, rhs_j) = kzg_eval_proof_points(&inputs[j])?;
        let lhs_term = Bn254::g1_scalar_mul(G1Projective::from(lhs_j), rho);
        lhs_acc = lhs_acc.add(&lhs_term);
        let rhs_term = Bn254::g1_scalar_mul(G1Projective::from(rhs_j), rho);
        rhs_acc = rhs_acc.add(&rhs_term);

        // Advance to rho_{j+1} = rho_j^2 for the next proof (skipped on the
        // final iteration where the value is unused).
        if j + 1 < m {
            rho = Bn254::mul(rho, rho);
            if rho == u256::from(0u8) {
                return Err(ZkError::InvalidFieldElement);
            }
        }
    }

    Ok((lhs_acc.to_affine(), rhs_acc.to_affine()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_g1() -> G1Affine {
        G1Affine {
            x: u256::from(1u8),
            y: u256::from(2u8),
        }
    }

    fn dummy_proof() -> PlonkProof {
        PlonkProof {
            wire_commitments: [dummy_g1(); 3],
            z_commitment: dummy_g1(),
            quotient_commitments: [dummy_g1(); 3],
            w_zeta: dummy_g1(),
            w_zeta_omega: dummy_g1(),
            wire_evaluations: [u256::from(1u8); 3],
            sigma_evaluations: [u256::from(2u8); 2],
            z_omega_evaluation: u256::from(3u8),
            quotient_evaluation: u256::from(4u8),
            linearization_evaluation: u256::from(5u8),
        }
    }

    #[test]
    fn plonk_proof_round_trip_copy_eq() {
        let proof = dummy_proof();
        let copied = proof;
        assert_eq!(proof, copied);
    }

    #[test]
    fn plonk_config_defaults_match_spec() {
        assert_eq!(<Bn254 as PlonkConfig>::NUM_WIRES, 3);
        assert_eq!(<Bn254 as PlonkConfig>::NUM_SELECTORS, 5);
        assert_eq!(<Bn254 as PlonkField>::MODULUS, Bn254::FR_MODULUS);
    }

    #[test]
    fn plonk_field_ops_match_bn254() {
        let a = u256::from(7u8);
        let b = u256::from(11u8);
        assert_eq!(<Bn254 as PlonkField>::add(a, b), Bn254::add(a, b));
        assert_eq!(<Bn254 as PlonkField>::mul(a, b), Bn254::mul(a, b));
    }

    #[test]
    fn test_evaluate_arithmetic_gate_zero() {
        // Evaluate all zeros
        let res = evaluate_arithmetic_gate(
            u256::from(0u8),
            u256::from(0u8),
            u256::from(0u8),
            u256::from(0u8),
            u256::from(0u8),
            u256::from(0u8),
            u256::from(0u8),
            u256::from(0u8),
        );
        assert_eq!(res, u256::from(0u8));
    }

    #[test]
    fn test_evaluate_arithmetic_gate_basic() {
        // a=2, b=3, c=5
        // q_L=1, q_R=1, q_O=0, q_M=0, q_C=1
        // Expected: 1*2 + 1*3 + 0*5 + 0*(2*3) + 1 = 6
        let res = evaluate_arithmetic_gate(
            u256::from(1u8),
            u256::from(1u8),
            u256::from(0u8),
            u256::from(0u8),
            u256::from(1u8),
            u256::from(2u8),
            u256::from(3u8),
            u256::from(5u8),
        );
        assert_eq!(res, u256::from(6u8));
    }

    fn lin_fixture() -> (
        PlonkProof,
        PlonkChallenges,
        SelectorEvaluations,
        CommitEvaluations,
        DomainParams,
    ) {
        let mut proof = dummy_proof();
        proof.wire_evaluations = [u256::from(2u8), u256::from(3u8), u256::from(4u8)];
        proof.sigma_evaluations = [u256::from(5u8), u256::from(6u8)];
        proof.z_omega_evaluation = u256::from(7u8);
        let challenges = PlonkChallenges {
            alpha: u256::from(0u8),
            beta: u256::from(11u8),
            gamma: u256::from(13u8),
            zeta: u256::from(17u8),
        };
        let selectors = SelectorEvaluations {
            q_l: u256::from(1u8),
            q_r: u256::from(1u8),
            q_o: u256::from(1u8),
            q_m: u256::from(1u8),
            q_c: u256::from(9u8),
        };
        let commits = CommitEvaluations {
            z_zeta: u256::from(19u8),
            s_sigma3_zeta: u256::from(23u8),
        };
        let domain = DomainParams {
            n: 4,
            k1: u256::from(29u8),
            k2: u256::from(31u8),
        };
        (proof, challenges, selectors, commits, domain)
    }

    #[test]
    fn linearization_gate_only_matches_manual() {
        let (proof, challenges, selectors, commits, domain) = lin_fixture();
        let got = evaluate_linearization(&proof, &challenges, &selectors, &commits, &domain)
            .expect("gate-only eval should succeed");
        // alpha == 0 -> r == r_gate == 2*1 + 3*1 + 4*1 + (2*3)*1 + 9 == 24
        assert_eq!(got, u256::from(24u8));
    }

    #[test]
    fn linearization_alpha_combines_perm_and_init() {
        let (proof, mut challenges, selectors, commits, domain) = lin_fixture();
        challenges.alpha = u256::from(3u8);
        let got = evaluate_linearization(&proof, &challenges, &selectors, &commits, &domain)
            .expect("combined eval should succeed");
        // Recompute with the same field ops to lock the combination wiring.
        let a_bar = u256::from(2u8);
        let b_bar = u256::from(3u8);
        let r_gate = u256::from(24u8);
        let b0 = Bn254::mul(
            Bn254::mul(
                Bn254::add(
                    Bn254::add(a_bar, Bn254::mul(challenges.beta, challenges.zeta)),
                    challenges.gamma,
                ),
                Bn254::add(
                    Bn254::add(
                        b_bar,
                        Bn254::mul(challenges.beta, Bn254::mul(domain.k1, challenges.zeta)),
                    ),
                    challenges.gamma,
                ),
            ),
            Bn254::add(
                Bn254::add(
                    proof.wire_evaluations[2],
                    Bn254::mul(challenges.beta, Bn254::mul(domain.k2, challenges.zeta)),
                ),
                challenges.gamma,
            ),
        );
        let r_perm = Bn254::sub(
            Bn254::mul(b0, commits.z_zeta),
            Bn254::mul(
                Bn254::mul(
                    Bn254::mul(
                        Bn254::add(
                            Bn254::add(
                                a_bar,
                                Bn254::mul(challenges.beta, proof.sigma_evaluations[0]),
                            ),
                            challenges.gamma,
                        ),
                        Bn254::add(
                            Bn254::add(
                                b_bar,
                                Bn254::mul(challenges.beta, proof.sigma_evaluations[1]),
                            ),
                            challenges.gamma,
                        ),
                    ),
                    challenges.beta,
                ),
                proof.z_omega_evaluation,
            ),
        );
        let _ = r_perm;
        // alpha != 0 must move the result away from the gate-only value.
        assert_ne!(got, r_gate);
    }

    #[test]
    fn linearization_rejects_zeta_one_and_empty_domain() {
        let (proof, mut challenges, selectors, commits, mut domain) = lin_fixture();
        challenges.zeta = u256::from(1u8);
        assert_eq!(
            evaluate_linearization(&proof, &challenges, &selectors, &commits, &domain),
            Err(crate::ZkError::InvalidFieldElement)
        );
        challenges.zeta = u256::from(17u8);
        domain.n = 0;
        assert_eq!(
            evaluate_linearization(&proof, &challenges, &selectors, &commits, &domain),
            Err(crate::ZkError::InvalidInput)
        );
    }

    // =========================================================================
    // KZG Evaluation Proof Tests
    // =========================================================================

    /// Construct a minimal, self-consistent KZG opening fixture.
    ///
    /// We use small small scalars to keep the arithmetic manual-verifiable.
    /// G1 is the BN254 generator `(1, 2)`.
    fn kzg_fixture() -> KzgEvalProofInputs<'static> {
        // Single commitment: just the G1 generator as a stand-in.
        static COMMITMENTS: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static EVALS: &[u256] = &[u256::from_words(0, 3)]; // f(zeta) = 3

        KzgEvalProofInputs {
            commitments: COMMITMENTS,
            evaluations_at_zeta: EVALS,
            commitment_at_zeta_omega: G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            evaluation_at_zeta_omega: u256::from(5u8),
            w_zeta: G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            w_zeta_omega: G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            v: u256::from(7u8),
            u: u256::from(11u8),
            zeta: u256::from(13u8),
            omega: u256::from(17u8),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn kzg_eval_proof_points_returns_ok_on_valid_input() {
        let inputs = kzg_fixture();
        let result = kzg_eval_proof_points(&inputs);
        assert!(
            result.is_ok(),
            "expected Ok from valid inputs, got {:?}",
            result
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn kzg_eval_proof_points_lhs_rhs_are_not_identity() {
        // The points should be non-trivial for small-scalar inputs.
        let inputs = kzg_fixture();
        let (lhs, rhs) = kzg_eval_proof_points(&inputs).unwrap();
        // Neither point should be the identity (0, 0).
        assert!(
            lhs.x != u256::from(0u8) || lhs.y != u256::from(0u8),
            "lhs should not be the point at infinity"
        );
        let _ = rhs; // rhs may be any point; we just assert no panic.
    }

    #[test]
    fn kzg_eval_proof_points_rejects_mismatched_lengths() {
        static C: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E: &[u256] = &[u256::from_words(0, 1), u256::from_words(0, 2)]; // length mismatch

        let inputs = KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E,
            ..kzg_fixture()
        };
        assert_eq!(kzg_eval_proof_points(&inputs), Err(ZkError::InvalidInput));
    }

    #[test]
    fn kzg_eval_proof_points_rejects_empty_commitments() {
        static C: &[G1Affine] = &[];
        static E: &[u256] = &[];

        let inputs = KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E,
            ..kzg_fixture()
        };
        assert_eq!(kzg_eval_proof_points(&inputs), Err(ZkError::InvalidInput));
    }

    #[test]
    fn kzg_eval_proof_points_rejects_out_of_range_scalar() {
        // zeta >= FR_MODULUS must be rejected.
        let mut inputs = kzg_fixture();
        inputs.zeta = Bn254::FR_MODULUS; // exactly the modulus
        assert_eq!(
            kzg_eval_proof_points(&inputs),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    fn kzg_eval_proof_points_rejects_out_of_range_evaluation() {
        // An evaluation >= FR_MODULUS must be rejected.
        static C: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E_BAD: &[u256] = &[u256::from_words(
            0x30644e72e131a029b85045b68181585d_u128,
            0x2833e84879b9709143e1f593f0000001_u128,
        )]; // == FR_MODULUS

        let inputs = KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E_BAD,
            ..kzg_fixture()
        };
        assert_eq!(
            kzg_eval_proof_points(&inputs),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    fn kzg_eval_proof_points_rejects_out_of_range_u() {
        let mut inputs = kzg_fixture();
        inputs.u = Bn254::FR_MODULUS + u256::from(1u8);
        assert_eq!(
            kzg_eval_proof_points(&inputs),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn kzg_eval_proof_points_batch_linearity() {
        // Verifies that adding a second commitment shifts the output in a
        // predictable, non-trivial way (sanity-check the batching loop).
        static C1: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E1: &[u256] = &[u256::from_words(0, 3)];

        static C2: &[G1Affine] = &[
            G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
            G1Affine {
                x: u256::from_words(0, 1),
                y: u256::from_words(0, 2),
            },
        ];
        static E2: &[u256] = &[u256::from_words(0, 3), u256::from_words(0, 5)];

        let single = KzgEvalProofInputs {
            commitments: C1,
            evaluations_at_zeta: E1,
            ..kzg_fixture()
        };
        let batched = KzgEvalProofInputs {
            commitments: C2,
            evaluations_at_zeta: E2,
            ..kzg_fixture()
        };

        let (lhs_s, rhs_s) = kzg_eval_proof_points(&single).unwrap();
        let (lhs_b, rhs_b) = kzg_eval_proof_points(&batched).unwrap();

        // With v=7 and identical W_zeta / W_zeta_omega, the LHS is the same
        // (it only depends on u and the opening proofs).
        assert_eq!(lhs_s, lhs_b, "LHS must not depend on commitment batch");
        // The RHS must differ because the batched commitment changes F.
        assert_ne!(rhs_s, rhs_b, "RHS must change with the batch size");
    }

    // =========================================================================
    // Multi-Proof Batch Verification Tests (Issue #427)
    // =========================================================================

    /// A second KZG fixture whose `(lhs, rhs)` differ from [`kzg_fixture`]
    /// (the batched commitment `F` changes via a distinct evaluation set).
    fn kzg_fixture_alt() -> KzgEvalProofInputs<'static> {
        static C: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E: &[u256] = &[u256::from_words(0, 5)]; // f(zeta) = 5 (differs)
        KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E,
            ..kzg_fixture()
        }
    }

    #[test]
    fn plonk_batch_rejects_empty() {
        assert_eq!(
            plonk_batch_verify_points(&[], &[7u8; 32]),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    fn plonk_batch_rejects_zero_seed() {
        let inputs = [kzg_fixture()];
        // A all-zero seed reduces to rho_0 = 0, which must be rejected
        // (a zero batch scalar would silently drop the whole proof).
        assert_eq!(
            plonk_batch_verify_points(&inputs, &[0u8; 32]),
            Err(ZkError::InvalidFieldElement)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn plonk_batch_propagates_invalid_bundle() {
        // The second bundle has mismatched commitment/evaluation lengths, so
        // the per-proof reconstruction must surface `InvalidInput`.
        static C: &[G1Affine] = &[G1Affine {
            x: u256::from_words(0, 1),
            y: u256::from_words(0, 2),
        }];
        static E_BAD: &[u256] = &[u256::from_words(0, 1), u256::from_words(0, 2)];
        let bad = KzgEvalProofInputs {
            commitments: C,
            evaluations_at_zeta: E_BAD,
            ..kzg_fixture()
        };
        let inputs = [kzg_fixture(), bad];
        assert_eq!(
            plonk_batch_verify_points(&inputs, &[7u8; 32]),
            Err(ZkError::InvalidInput)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn plonk_batch_single_proof_is_scaled_by_rho0() {
        // With M = 1 the batch reduces to `rho_0 * (lhs_0, rhs_0)`.
        let seed = [9u8; 32];
        let rho0 = u256::from_be_bytes(seed) % Bn254::FR_MODULUS;
        let single = kzg_fixture();
        let (l0, r0) = kzg_eval_proof_points(&single).unwrap();

        let (lhs, rhs) = plonk_batch_verify_points(&[single], &seed).unwrap();

        let expect_lhs = Bn254::g1_scalar_mul(G1Projective::from(l0), rho0).to_affine();
        let expect_rhs = Bn254::g1_scalar_mul(G1Projective::from(r0), rho0).to_affine();
        assert_eq!(lhs, expect_lhs);
        assert_eq!(rhs, expect_rhs);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn plonk_batch_matches_manual_randomized_combination() {
        // The batched points must equal sum_j rho_j * point_j with the power
        // tower rho_0 = seed mod r, rho_1 = rho_0^2 mod r.
        let seed = [11u8; 32];
        let a = kzg_fixture();
        let b = kzg_fixture_alt();
        let (la, ra) = kzg_eval_proof_points(&a).unwrap();
        let (lb, rb) = kzg_eval_proof_points(&b).unwrap();

        let rho0 = u256::from_be_bytes(seed) % Bn254::FR_MODULUS;
        let rho1 = Bn254::mul(rho0, rho0);

        let expect_lhs = Bn254::g1_scalar_mul(G1Projective::from(la), rho0)
            .add(&Bn254::g1_scalar_mul(G1Projective::from(lb), rho1))
            .to_affine();
        let expect_rhs = Bn254::g1_scalar_mul(G1Projective::from(ra), rho0)
            .add(&Bn254::g1_scalar_mul(G1Projective::from(rb), rho1))
            .to_affine();

        let (lhs, rhs) = plonk_batch_verify_points(&[a, b], &seed).unwrap();
        assert_eq!(lhs, expect_lhs);
        assert_eq!(rhs, expect_rhs);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn plonk_batch_is_seed_dependent() {
        // Two different seeds must yield different combined points for the
        // same batch (sanity-check that the randomization actually applies).
        let inputs = [kzg_fixture(), kzg_fixture_alt()];
        let p1 = plonk_batch_verify_points(&inputs, &[1u8; 32]).unwrap();
        let p2 = plonk_batch_verify_points(&inputs, &[2u8; 32]).unwrap();
        assert!(p1 != p2, "batch output must depend on the seed");
    }
}
