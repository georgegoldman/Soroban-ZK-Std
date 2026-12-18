//! Bulletproofs-style 64-bit range proof verifier & batch validation.
//! Bulletproofs-style 64-bit range proof verifier & batch validation.
//!
//! This module implements the Inner-Product Argument (IPA) at the core of
//! Bulletproofs and a 64-bit range-proof verification engine tailored for the
//! Soroban WASM runtime. All routines are `no_std`, allocation-free, and use
//! fixed-size arrays so the inner-product reduction scales strictly
//! logarithmically (`O(log n)`) without deep recursion.
//!
//! Generators are derived through a deterministic hash-to-curve so that no
//! discrete logarithm between the commitment base `G`, the blinding base `H`
//! and the vector generators `g`/`h` is known (soundness requirement).
//!
//! The Fiat-Shamir transcript uses a Poseidon2 sponge over BN254 Fr (t=3,
//! d=5, rate=2) as the challenge oracle, compatible with CAP-0075. The batch
//! weight oracle (`verify_batch`) uses SHA-256 for collision-resistant
//! per-proof weight derivation.

#![allow(clippy::needless_range_loop)]

use crate::{poseidon2, Bn254, G1Affine, G1Projective, ZkError};
use ethnum::u256;
use sha2::{Digest, Sha256};

/// Bit-length of the proven range. Values `v` must satisfy `0 <= v < 2^NBITS`.
pub const NBITS: usize = 64;
/// Length of the bit/commitment vectors (`a_L`, `a_R`, `g`, `h`).
const N: usize = NBITS;
/// Number of inner-product recursion rounds: `log2(N)`.
const IP_ROUNDS: usize = 64usize.trailing_zeros() as usize;

/// `2^64` — the exclusive upper bound of the proven range.
pub const TWO64: u256 = u256::from_words(0u128, 0x10000000000000000u128);

/// The BN254 G1 generator used as the value base `G` (x = 1, y = 2).
const G_VALUE: G1Affine = G1Affine {
    x: u256::from_words(0, 1),
    y: u256::from_words(0, 2),
};

/// The identity/point-at-infinity in affine coordinates.
const IDENTITY: G1Affine = G1Affine {
    x: u256::from_words(0u128, 0u128),
    y: u256::from_words(0u128, 0u128),
};

// ===========================================================================
// Field & point helpers (WASM-friendly, allocation-free)
// ===========================================================================

#[inline(always)]
fn f_add(a: u256, b: u256) -> u256 {
    Bn254::add(a, b)
}
#[inline(always)]
fn f_sub(a: u256, b: u256) -> u256 {
    Bn254::sub(a, b)
}
#[inline(always)]
fn f_mul(a: u256, b: u256) -> u256 {
    Bn254::mul(a, b)
}
#[inline(always)]
fn f_inv(a: u256) -> u256 {
    Bn254::invert(a)
}

/// `acc + s * pt` in the G1 group (projective accumulation, no allocation).
///
/// **Optimization (issue #449)**: Previously called `pt.scalar_mul(s)` which
/// converts the result to affine (costing one `Fq::invert` ≈ 5.85 M
/// instructions).  We now call `Bn254::g1_scalar_mul` directly in projective
/// coordinates and add in projective space, deferring any `to_affine`
/// conversion to the single final check.  This saves one ~5.85 M instruction
/// `Fq::invert` per call — critical when `add_scaled` is called O(N) times
/// inside `msm` and `compute_p`.
#[inline(always)]
fn add_scaled(acc: G1Projective, pt: &G1Affine, s: u256) -> G1Projective {
    // Zero scalar: no-op avoids a scalar-mul entirely.
    if s == u256::from(0u8) {
        return acc;
    }
    let scaled = Bn254::g1_scalar_mul(G1Projective::from(*pt), s);
    acc.add(&scaled)
}

// ---------------------------------------------------------------------------
// MSM (Issue #584): size-adaptive Pippenger bucket method
// ---------------------------------------------------------------------------
//
// The windowed bucket-method MSM lives in the crate root
// (`crate::g1_msm_pippenger`, reached through `crate::msm_auto`) so that
// `kzg_commit` and the Bulletproofs hot paths share a single implementation.
// It is allocation-free and its only sizeable stack object is one bucket array
// of at most 31 projective points (~3 KB), well inside the Soroban stack budget.

/// `s1 * p1 + s2 * p2`.
#[cfg(any(test, feature = "prover"))]
#[inline(always)]
fn lin_comb(p1: G1Affine, s1: u256, p2: G1Affine, s2: u256) -> G1Projective {
    let t1 = Bn254::g1_scalar_mul(G1Projective::from(p1), s1);
    let t2 = Bn254::g1_scalar_mul(G1Projective::from(p2), s2);
    t1.add(&t2)
}

/// Multi-scalar multiplication `sum_i scalars[i] * points[i]` (the core WASM
/// primitive used everywhere). Constant memory footprint, fixed length.
///
/// **Optimization (issue #450, reworked in #584)**: Dispatches through
/// `crate::msm_auto`, which uses double-and-add for the handful of terms where
/// bucket setup does not pay off and the bounded-stack Pippenger bucket method
/// (4- or 5-bit windows) for everything larger.
///
/// **Optimization (issue #449)**: All scalar multiplications stay in projective
/// space; we accumulate in projective and only convert once at the call-site
/// (via `to_affine` or `is_identity`). Previously every `add_scaled` call
/// converted the intermediate result back to affine for the final addition —
/// an O(N) × `Fq::invert` overhead that dominated verifier cost.
fn msm(points: &[G1Affine], scalars: &[u256]) -> G1Projective {
    debug_assert_eq!(points.len(), scalars.len());
    crate::msm_auto(points, scalars)
}

/// Sum of a slice of points (all coefficients = 1).
fn sum_points(points: &[G1Affine]) -> G1Projective {
    let mut acc = G1Projective::identity();
    for p in points {
        acc = acc.add(&G1Projective::from(*p));
    }
    acc
}

// ---------------------------------------------------------------------------
// Batch inversion  (Montgomery's trick)
// ---------------------------------------------------------------------------
//
// Converting `K` independent field elements each with one Fermat inversion
// (cost: K × ~5.5 M instructions) to a single inversion + 2(K−1) muls
// (cost: ~5.5 M + 2(K−1) × ~670 instructions).
//
// For K = IP_ROUNDS = 6 this saves 5 × 5.5 M ≈ 27.5 M instructions per
// IPA verification.  The savings compound across batch verification.
//
// Inputs:  `xs[0..k]`  — values to invert (none may be zero).
// Outputs: `out[0..k]` — the corresponding inverses.
//
// # Precondition
// All elements of `xs[0..k]` MUST be non-zero.  The Fiat-Shamir transcript
// guarantees this because challenges are drawn from a non-zero check loop.
fn batch_invert_fr(xs: &[u256], out: &mut [u256]) {
    let k = xs.len();
    debug_assert_eq!(k, out.len());
    if k == 0 {
        return;
    }
    if k == 1 {
        out[0] = f_inv(xs[0]);
        return;
    }

    // prefix[i] = x[0] * x[1] * ... * x[i]
    let mut prefix = [u256::from(0u8); IP_ROUNDS];
    prefix[0] = xs[0];
    for i in 1..k {
        prefix[i] = f_mul(prefix[i - 1], xs[i]);
    }

    // inv_all = (x[0] * ... * x[k-1])^{-1}
    let mut acc_inv = f_inv(prefix[k - 1]);

    // Reverse pass: recover individual inverses.
    for i in (1..k).rev() {
        // xs[i]^{-1} = acc_inv * prefix[i-1]
        out[i] = f_mul(acc_inv, prefix[i - 1]);
        // Update accumulator: now holds (x[0]*...*x[i-1])^{-1}
        acc_inv = f_mul(acc_inv, xs[i]);
    }
    out[0] = acc_inv;
}

/// Inner product of two equal-length vectors over the scalar field.
#[cfg(any(test, feature = "prover"))]
fn inner_prod(a: &[u256], b: &[u256]) -> u256 {
    let mut acc = u256::from(0u8);
    for i in 0..a.len() {
        acc = f_add(acc, f_mul(a[i], b[i]));
    }
    acc
}

/// Negate a projective point (`-P`).
fn neg_proj(p: G1Projective) -> G1Projective {
    let aff = p.to_affine();
    let ny = if aff.y == u256::from(0u8) {
        u256::from(0u8)
    } else {
        Bn254::sub_fq(u256::from(0u8), aff.y)
    };
    G1Projective::from(G1Affine { x: aff.x, y: ny })
}

mod transcript;
pub use transcript::{
    BatchTranscript, TranscriptIPA, TranscriptIPAInit, TranscriptInit, TranscriptPhase2,
};

#[cfg(any(test, feature = "prover"))]
mod prover;
#[cfg(any(test, feature = "prover"))]
pub use prover::{commit_value, prove};

mod verifier;
pub use verifier::{validate_proof, verify, verify_batch, BatchVerifyContext, MAX_BATCH};

// ===========================================================================
// Hash-to-curve (try-and-increment) for sound generator derivation
// ===========================================================================

/// Modular exponentiation over the base field `Fq` (used for square roots).
fn pow_fq(mut base: u256, mut exp: u256) -> u256 {
    let mut res = u256::from(1u8);
    while exp > u256::from(0u8) {
        if exp & u256::from(1u8) != u256::from(0u8) {
            res = Bn254::mul_fq(res, base);
        }
        base = Bn254::mul_fq(base, base);
        exp >>= 1;
    }
    res
}

/// Returns `(x, y)` on the BN254 curve `y^2 = x^3 + 3` if `x` is a valid
/// x-coordinate with a quadratic-residue RHS, else `None`.
fn g1_from_x(x: u256) -> Option<G1Affine> {
    if x >= Bn254::FQ_MODULUS {
        return None;
    }
    let x3 = Bn254::mul_fq(Bn254::mul_fq(x, x), x);
    let rhs = Bn254::add_fq(x3, Bn254::G1_B);
    // BN254 Fq is 3 mod 4, so sqrt(a) = a^((q+1)/4).
    let exp = (Bn254::FQ_MODULUS + u256::from(1u8)) >> 2;
    let y = pow_fq(rhs, exp);
    if Bn254::mul_fq(y, y) != rhs {
        return None;
    }
    Some(G1Affine { x, y })
}

/// Deterministic hash of arbitrary bytes into `Fq` using Poseidon2.
fn hash_to_fq(bytes: &[u8]) -> u256 {
    poseidon2::hash_to_fq(bytes)
}

/// Try-and-increment hash-to-curve producing a fixed, sound G1 point.
fn hash_to_curve(seed: &[u8]) -> G1Affine {
    let mut x = hash_to_fq(seed);
    loop {
        if let Some(pt) = g1_from_x(x) {
            return pt;
        }
        x = Bn254::add_fq(x, u256::from(1u8));
    }
}

/// Deterministic per-index generator point derived from a tag byte + index.
fn gen_point(tag: u8, index: u32) -> G1Affine {
    let mut buf = [0u8; 5];
    buf[0] = tag;
    buf[1..5].copy_from_slice(&index.to_be_bytes());
    hash_to_curve(&buf)
}

// ===========================================================================
// Generators
// ===========================================================================

/// The public generator set required for range-proof proving & verification.
///
/// * `G` (value base) is the fixed BN254 generator.
/// * `h_blind` is the Pedersen blinding base, derived via hash-to-curve so its
///   discrete log relative to `G` is unknown.
/// * `g`, `h` are the vector commitment bases.
#[derive(Clone, Copy)]
pub struct Generators {
    pub g: [G1Affine; N],
    pub h: [G1Affine; N],
    pub h_blind: G1Affine,
}

impl Generators {
    /// Derive the full generator set deterministically (independent of any
    /// trusted setup).
    pub fn new() -> Self {
        let mut g = [IDENTITY; N];
        let mut h = [IDENTITY; N];
        for i in 0..N {
            g[i] = gen_point(b'g', i as u32);
            h[i] = gen_point(b'h', i as u32);
        }
        Self {
            g,
            h,
            h_blind: gen_point(b'H', 0),
        }
    }
}

impl Default for Generators {
    fn default() -> Self {
        Self::new()
    }
}

// ===========================================================================
// Proof structures
// ===========================================================================

/// Inner-product argument: `log2(N)` folding points plus the final scalars.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InnerProductProof {
    pub l: [G1Affine; IP_ROUNDS],
    pub r: [G1Affine; IP_ROUNDS],
    pub a: u256,
    pub b: u256,
}

/// A 64-bit range proof for a single committed value `V = v*G + gamma*H`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RangeProof {
    /// Pedersen commitment to the value being proven in range.
    pub v: G1Affine,
    pub a: G1Affine,
    pub s: G1Affine,
    pub t1: G1Affine,
    pub t2: G1Affine,
    /// `tau_x` — blinding of the polynomial t-check.
    pub taux: u256,
    /// `mu` — blinding of the inner-product commitment `P`.
    pub mu: u256,
    /// `t_hat` — claimed evaluation `<l(x), r(x)>`.
    pub t_hat: u256,
    pub ip_proof: InnerProductProof,
}

// ===========================================================================
// BulletproofProof — self-contained proof + generator mapping (issue #442)
// ===========================================================================

/// A fully self-contained Bulletproof that binds the range proof to the
/// orthogonal generator sets used during proving and verification.
///
/// # Motivation
///
/// [`RangeProof`] and [`Generators`] are independent types: a `RangeProof`
/// carries the cryptographic witness data while `Generators` holds the
/// vector commitment bases and blinding point. Callers must always pass
/// them together to [`verify`] or [`verify_batch`]. `BulletproofProof`
/// bundles both into a single struct so that a proof can be parsed,
/// serialised, and verified without tracking the generators separately.
///
/// # Layout
///
/// | Field        | Description |
/// |-------------|-------------|
/// | `generators` | The orthogonal generator sets `g`, `h`, and blinding base `H`. |
/// | `proof`      | The range proof (commitments, L/R rounds, final scalars). |
///
/// # Example (with `prover` feature)
///
/// ```ignore
/// let bp = BulletproofProof::new(proof, generators);
/// assert!(bp.verify());
/// ```
#[derive(Clone, Copy)]
pub struct BulletproofProof {
    /// The orthogonal generator sets (`g[0..N]`, `h[0..N]`, `h_blind`)
    /// against which the proof was computed.
    pub generators: Generators,
    /// The 64-bit range proof containing vector commitments (`A`, `S`),
    /// polynomial commitments (`T1`, `T2`), the blinding scalars (`taux`,
    /// `mu`), the evaluation `t_hat`, and the inner-product argument with
    /// `L`/`R` round points and the final scalars `a`, `b`.
    pub proof: RangeProof,
}

impl BulletproofProof {
    /// Construct a new `BulletproofProof` from an existing proof and its
    /// generator set.
    pub fn new(proof: RangeProof, generators: Generators) -> Self {
        Self { generators, proof }
    }

    /// Verify this Bulletproof against its embedded generators.
    ///
    /// Returns `true` iff the range proof is valid with respect to the
    /// stored generator set.
    pub fn verify(&self) -> bool {
        verify(&self.generators, &self.proof)
    }

    /// Returns a read-only reference to the inner-product proof
    /// (the `L`/`R` round points and final scalars `a`, `b`).
    pub fn ip_proof(&self) -> &InnerProductProof {
        &self.proof.ip_proof
    }

    /// Returns a read-only reference to the underlying [`RangeProof`].
    pub fn range_proof(&self) -> &RangeProof {
        &self.proof
    }

    /// Returns a read-only reference to the [`Generators`].
    pub fn gens(&self) -> &Generators {
        &self.generators
    }

    /// Returns the Pedersen commitment `V = v*G + gamma*H` that this proof
    /// attests is a commitment to a 64-bit value.
    pub fn commitment(&self) -> G1Affine {
        self.proof.v
    }

    /// Returns the `L` round points from the inner-product argument.
    pub fn l_vec(&self) -> &[G1Affine; IP_ROUNDS] {
        &self.proof.ip_proof.l
    }

    /// Returns the `R` round points from the inner-product argument.
    pub fn r_vec(&self) -> &[G1Affine; IP_ROUNDS] {
        &self.proof.ip_proof.r
    }

    /// Returns the final scalar `a` from the inner-product argument.
    pub fn final_a(&self) -> u256 {
        self.proof.ip_proof.a
    }

    /// Returns the final scalar `b` from the inner-product argument.
    pub fn final_b(&self) -> u256 {
        self.proof.ip_proof.b
    }

    /// Returns the orthogonal `g`-vector generators.
    pub fn g_generators(&self) -> &[G1Affine; N] {
        &self.generators.g
    }

    /// Returns the orthogonal `h`-vector generators.
    pub fn h_generators(&self) -> &[G1Affine; N] {
        &self.generators.h
    }

    /// Returns the Pedersen blinding base `H`.
    pub fn blinding_generator(&self) -> G1Affine {
        self.generators.h_blind
    }
}

/// A borrowed view of a Bulletproof binding a [`RangeProof`] reference to a
/// [`Generators`] reference, avoiding copies of the large generator arrays
/// when the caller already owns the data.
#[derive(Clone, Copy)]
pub struct BulletproofProofRef<'a> {
    /// The orthogonal generator sets used for this proof.
    pub generators: &'a Generators,
    /// The range proof data.
    pub proof: &'a RangeProof,
}

impl<'a> BulletproofProofRef<'a> {
    /// Create a borrowed view binding a proof to its generators.
    pub fn new(proof: &'a RangeProof, generators: &'a Generators) -> Self {
        Self { generators, proof }
    }

    /// Verify this Bulletproof against its referenced generators.
    pub fn verify(&self) -> bool {
        verify(self.generators, self.proof)
    }

    /// Returns the Pedersen commitment `V`.
    pub fn commitment(&self) -> G1Affine {
        self.proof.v
    }

    /// Returns the `L` round points.
    pub fn l_vec(&self) -> &[G1Affine; IP_ROUNDS] {
        &self.proof.ip_proof.l
    }

    /// Returns the `R` round points.
    pub fn r_vec(&self) -> &[G1Affine; IP_ROUNDS] {
        &self.proof.ip_proof.r
    }

    /// Returns the final scalars `(a, b)`.
    pub fn final_scalars(&self) -> (u256, u256) {
        (self.proof.ip_proof.a, self.proof.ip_proof.b)
    }

    /// Returns the orthogonal `g`-vector generators.
    pub fn g_generators(&self) -> &[G1Affine; N] {
        &self.generators.g
    }

    /// Returns the orthogonal `h`-vector generators.
    pub fn h_generators(&self) -> &[G1Affine; N] {
        &self.generators.h
    }

    /// Returns the Pedersen blinding base `H`.
    pub fn blinding_generator(&self) -> G1Affine {
        self.generators.h_blind
    }

    /// Promote to an owned [`BulletproofProof`] by copying both the proof
    /// and the generators.
    pub fn to_owned(&self) -> BulletproofProof {
        BulletproofProof {
            generators: *self.generators,
            proof: *self.proof,
        }
    }
}

// ===========================================================================
// Range-proof glue (shared helper used by both prover & verifier)
// ===========================================================================

/// `h_tilde[i] = y^{-i} * h[i]`, used to absorb the `y^n` weighting into the
/// `h` generators.
fn compute_h_tilde(h: &[G1Affine; N], y: u256) -> [G1Affine; N] {
    let y_inv = f_inv(y);
    let mut out = [IDENTITY; N];
    let mut yp = u256::from(1u8);
    for i in 0..N {
        out[i] = h[i].scalar_mul(yp);
        yp = f_mul(yp, y_inv);
    }
    out
}

/// Reconstructs the inner-product commitment point `P` from the public data.
/// This is the exact relation that binds the bit vectors to the proof; the
/// prover and verifier MUST compute it identically.
#[allow(clippy::too_many_arguments)]
fn compute_p(
    gens: &Generators,
    a: &G1Affine,
    s: &G1Affine,
    y: u256,
    z: u256,
    x: u256,
    t_hat: u256,
    mu: u256,
) -> G1Affine {
    let sum_g = sum_points(&gens.g);
    let sum_h = sum_points(&gens.h);

    // Σ (2^i * h_tilde_i)
    let h_tilde = compute_h_tilde(&gens.h, y);
    let mut sum_2_htilde = G1Projective::identity();
    let mut two = u256::from(1u8);
    for i in 0..N {
        sum_2_htilde = add_scaled(sum_2_htilde, &h_tilde[i], two);
        two = f_mul(two, u256::from(2u8));
    }

    let mut p = G1Projective::from(*a);
    p = add_scaled(p, s, x);
    p = add_scaled(p, &gens.h_blind, f_sub(t_hat, mu));
    p = add_scaled(p, &sum_g.to_affine(), f_sub(u256::from(0u8), z));
    p = add_scaled(p, &sum_h.to_affine(), z);
    p = add_scaled(p, &sum_2_htilde.to_affine(), f_mul(z, z));
    p.to_affine()
}

#[cfg(test)]
mod tests {
    use super::prover::ipa_prove;
    use super::transcript::{derive_challenges, nonzero_challenge};
    use super::verifier::{
        batch_seed, compute_g_scalar, compute_h_scalar, compute_ipa_scalars, ipa_challenges,
        ipa_fold, ipa_verify,
    };
    use super::*;
    use crate::ZkError;

    fn gens() -> Generators {
        Generators::new()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn generators_are_on_curve() {
        let g = gens();
        assert!(Bn254::is_valid_g1(g.h_blind.x, g.h_blind.y));
        for i in 0..N {
            assert!(Bn254::is_valid_g1(g.g[i].x, g.g[i].y));
            assert!(Bn254::is_valid_g1(g.h[i].x, g.h[i].y));
        }
        // Distinctness sanity.
        assert_ne!(g.g[0], g.g[1]);
        assert_ne!(g.h[0], g.h[1]);
        assert_ne!(g.g[0], g.h[0]);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn ipa_round_trip() {
        let g = gens();
        let q = g.h_blind;
        let mut a = [u256::from(0u8); N];
        let mut b = [u256::from(0u8); N];
        for i in 0..N {
            a[i] = (u256::from(i as u64) + u256::from(1u8)) % Bn254::FR_MODULUS;
            b[i] = (u256::from((N - i) as u64) + u256::from(3u8)) % Bn254::FR_MODULUS;
        }
        // P = <a,g> + <b,h> + <a,b>*Q
        let mut p = msm(&g.g, &a);
        p = p.add(&msm(&g.h, &b));
        let ab = inner_prod(&a, &b);
        p = add_scaled(p, &q, ab);
        let tr = TranscriptIPAInit {
            sponge: poseidon2::Poseidon2Sponge::new(),
        };
        let proof = ipa_prove(p.to_affine(), g.g, g.h, a, b, &q, tr);
        assert!(ipa_verify(p.to_affine(), g.g, g.h, &q, &proof));
    }

    #[test]
    fn transcript_retries_zero_challenges() {
        let mut challenges = [u256::from(0u8), u256::from(7u8)].into_iter();
        assert_eq!(
            nonzero_challenge(|| challenges.next().unwrap()),
            u256::from(7u8)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn ipa_tampered_fails() {
        let g = gens();
        let q = g.h_blind;
        let a = [u256::from(2u8); N];
        let b = [u256::from(3u8); N];
        let mut p = msm(&g.g, &a);
        p = p.add(&msm(&g.h, &b));
        p = add_scaled(p, &q, inner_prod(&a, &b));
        let tr = TranscriptIPAInit {
            sponge: poseidon2::Poseidon2Sponge::new(),
        };
        let mut proof = ipa_prove(p.to_affine(), g.g, g.h, a, b, &q, tr);
        // Tamper with final scalar.
        proof.a = f_add(proof.a, u256::from(1u8));
        assert!(!ipa_verify(p.to_affine(), g.g, g.h, &q, &proof));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_zero_valid() {
        let g = gens();
        let proof = prove(&g, u256::from(0u8), u256::from(777u32), &[1u8; 64]).unwrap();
        assert!(verify(&g, &proof));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_max_valid() {
        let g = gens();
        let max = TWO64 - u256::from(1u8);
        let proof = prove(&g, max, u256::from(12345u32), &[2u8; 64]).unwrap();
        assert!(verify(&g, &proof));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_mid_value_valid() {
        let g = gens();
        let v = u256::from(0xdeadbeefcafeu128);
        let proof = prove(&g, v, u256::from(99u32), &[3u8; 64]).unwrap();
        assert!(verify(&g, &proof));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_overflow_rejected() {
        let g = gens();
        // Exactly 2^64 is out of the 64-bit range.
        let res = prove(&g, TWO64, u256::from(1u8), &[4u8; 64]);
        assert_eq!(res, Err(ZkError::InvalidInput));
        // A value well above 2^64 (modular representation) is also rejected.
        let above = TWO64 + u256::from(0x1234u16);
        let res2 = prove(&g, above, u256::from(1u8), &[5u8; 64]);
        assert_eq!(res2, Err(ZkError::InvalidInput));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_negative_modular_rejected() {
        let g = gens();
        // A "negative" value mapped into the field as r - 1 is far above 2^64
        // and therefore not a valid 64-bit unsigned integer.
        let neg_field = Bn254::FR_MODULUS - u256::from(1u8);
        let res = prove(&g, neg_field, u256::from(1u8), &[6u8; 64]);
        assert_eq!(res, Err(ZkError::InvalidInput));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_tampered_fails() {
        let g = gens();
        let mut proof = prove(&g, u256::from(42u8), u256::from(7u8), &[8u8; 64]).unwrap();
        // Flip the claimed inner product.
        proof.t_hat = f_add(proof.t_hat, u256::from(1u8));
        assert!(!verify(&g, &proof));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn range_proof_wrong_commitment_fails() {
        let g = gens();
        let mut proof = prove(&g, u256::from(42u8), u256::from(7u8), &[9u8; 64]).unwrap();
        // Swap to a different valid-looking commitment (should not verify).
        proof.v = commit_value(&g, u256::from(43u8), u256::from(7u8));
        assert!(!verify(&g, &proof));
    }

    // ───────────────────────────────────────────────────────────────────────
    // Optimised batch-verification tests (issue #445)
    // ───────────────────────────────────────────────────────────────────────

    /// Three valid proofs (boundary + midpoint) all pass optimised batch verify.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_all_valid() {
        let g = gens();
        let proofs = [
            prove(&g, u256::from(0u8), u256::from(1u8), &[11u8; 64]).unwrap(),
            prove(&g, TWO64 - u256::from(1u8), u256::from(2u8), &[12u8; 64]).unwrap(),
            prove(&g, u256::from(0xabcdu128), u256::from(3u8), &[13u8; 64]).unwrap(),
        ];
        assert!(verify_batch(&g, &proofs));
    }

    /// A batch containing even one tampered proof must be rejected.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_with_invalid_fails() {
        let g = gens();
        let mut good = prove(&g, u256::from(5u8), u256::from(1u8), &[14u8; 64]).unwrap();
        let bad = prove(&g, u256::from(6u8), u256::from(1u8), &[15u8; 64]).unwrap();
        good.t_hat = f_add(good.t_hat, u256::from(1u8));
        let proofs = [good, bad];
        assert!(!verify_batch(&g, &proofs));
    }

    /// An empty slice is trivially valid.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_empty_is_true() {
        let g = gens();
        let empty: [RangeProof; 0] = [];
        assert!(verify_batch(&g, &empty));
    }

    /// A single-element batch must agree with the scalar verifier.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_single_matches_scalar_verify() {
        let g = gens();
        let v = u256::from(0xdeadbeef_u64);
        let proof = prove(&g, v, u256::from(42u8), &[20u8; 64]).unwrap();
        // Both paths must agree on valid proof.
        assert!(verify(&g, &proof));
        assert!(verify_batch(&g, &[proof]));
        // And on a tampered proof.
        let mut bad = proof;
        bad.taux = f_add(bad.taux, u256::from(1u8));
        assert!(!verify(&g, &bad));
        assert!(!verify_batch(&g, &[bad]));
    }

    /// Optimised batch agrees with naïve per-proof verify for all-valid batches.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_optimized_agrees_with_scalar_all_valid() {
        let g = gens();
        let values: &[u64] = &[0, 1, 255, 0xffff, 0xdead_beef, u64::MAX];
        let mut proofs = [prove(&g, u256::from(0u8), u256::from(1u8), &[0u8; 64]).unwrap(); 6];
        for (idx, &v) in values.iter().enumerate() {
            let randomness = [idx as u8 + 30u8; 64];
            proofs[idx] =
                prove(&g, u256::from(v), u256::from(idx as u64 + 1), &randomness).unwrap();
        }
        // Every individual proof is valid.
        for p in &proofs {
            assert!(verify(&g, p), "scalar verify should pass");
        }
        // The batch must also pass.
        assert!(verify_batch(&g, &proofs), "batch verify should pass");
    }

    /// Optimised batch correctly rejects when the first proof is invalid.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_first_invalid_rejected() {
        let g = gens();
        let mut p0 = prove(&g, u256::from(10u8), u256::from(1u8), &[40u8; 64]).unwrap();
        let p1 = prove(&g, u256::from(20u8), u256::from(2u8), &[41u8; 64]).unwrap();
        let p2 = prove(&g, u256::from(30u8), u256::from(3u8), &[42u8; 64]).unwrap();
        // Corrupt the first proof's IPA scalar.
        p0.ip_proof.a = f_add(p0.ip_proof.a, u256::from(1u8));
        assert!(!verify_batch(&g, &[p0, p1, p2]));
    }

    /// Optimised batch correctly rejects when the last proof is invalid.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_last_invalid_rejected() {
        let g = gens();
        let p0 = prove(&g, u256::from(10u8), u256::from(1u8), &[50u8; 64]).unwrap();
        let p1 = prove(&g, u256::from(20u8), u256::from(2u8), &[51u8; 64]).unwrap();
        let mut p2 = prove(&g, u256::from(30u8), u256::from(3u8), &[52u8; 64]).unwrap();
        p2.v = commit_value(&g, u256::from(31u8), u256::from(3u8));
        assert!(!verify_batch(&g, &[p0, p1, p2]));
    }

    /// Tampered IPA L-point is caught by the batch verifier.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_tampered_ipa_l_rejected() {
        let g = gens();
        let p0 = prove(&g, u256::from(7u8), u256::from(5u8), &[60u8; 64]).unwrap();
        let mut p1 = prove(&g, u256::from(8u8), u256::from(6u8), &[61u8; 64]).unwrap();
        // Flip x-coordinate of the first IPA L point.
        p1.ip_proof.l[0].x = f_add(p1.ip_proof.l[0].x, u256::from(1u8));
        assert!(!verify_batch(&g, &[p0, p1]));
    }

    // ───────────────────────────────────────────────────────────────────────
    // BatchVerifyContext tests
    // ───────────────────────────────────────────────────────────────────────

    /// Empty context verifies as true.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_ctx_empty_is_true() {
        let g = gens();
        let ctx = BatchVerifyContext::new();
        assert!(ctx.verify(&g));
        assert!(ctx.is_empty());
        assert_eq!(ctx.len(), 0);
    }

    /// Single proof added via context verifies correctly.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_ctx_single_proof() {
        let g = gens();
        let proof = prove(&g, u256::from(99u8), u256::from(7u8), &[70u8; 64]).unwrap();
        let mut ctx = BatchVerifyContext::new();
        ctx.add(proof).expect("add should succeed");
        assert_eq!(ctx.len(), 1);
        assert!(!ctx.is_empty());
        assert!(ctx.verify(&g));
    }

    /// Multiple valid proofs added one-by-one all pass.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_ctx_multiple_valid() {
        let g = gens();
        let mut ctx = BatchVerifyContext::new();
        let values: &[u64] = &[0, 1, 1000, u64::MAX / 2];
        for (idx, &v) in values.iter().enumerate() {
            let proof = prove(
                &g,
                u256::from(v),
                u256::from(idx as u64 + 1),
                &[80u8 + idx as u8; 64],
            )
            .unwrap();
            ctx.add(proof).expect("add should succeed");
        }
        assert_eq!(ctx.len(), 4);
        assert!(ctx.verify(&g));
    }

    /// Context correctly rejects a batch that includes an invalid proof.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_ctx_invalid_proof_rejected() {
        let g = gens();
        let mut ctx = BatchVerifyContext::new();
        let good = prove(&g, u256::from(55u8), u256::from(3u8), &[90u8; 64]).unwrap();
        let mut bad = prove(&g, u256::from(66u8), u256::from(4u8), &[91u8; 64]).unwrap();
        bad.t_hat = f_add(bad.t_hat, u256::from(1u8));
        ctx.add(good).unwrap();
        ctx.add(bad).unwrap();
        assert!(!ctx.verify(&g));
    }

    /// Context returns an error when MAX_BATCH capacity is exceeded.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_ctx_overflow_returns_err() {
        let g = gens();
        let proof = prove(&g, u256::from(1u8), u256::from(1u8), &[92u8; 64]).unwrap();
        let mut ctx = BatchVerifyContext::new();
        for _ in 0..MAX_BATCH {
            ctx.add(proof).expect("should succeed within capacity");
        }
        assert_eq!(ctx.add(proof), Err(()));
    }

    /// After clear(), the context behaves as if freshly constructed.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_ctx_clear_resets() {
        let g = gens();
        let proof = prove(&g, u256::from(2u8), u256::from(9u8), &[93u8; 64]).unwrap();
        let mut ctx = BatchVerifyContext::new();
        ctx.add(proof).unwrap();
        assert_eq!(ctx.len(), 1);
        ctx.clear();
        assert_eq!(ctx.len(), 0);
        assert!(ctx.is_empty());
        // After clearing, verify on empty set returns true.
        assert!(ctx.verify(&g));
    }

    // ───────────────────────────────────────────────────────────────────────
    // compute_ipa_scalars helper tests
    // ───────────────────────────────────────────────────────────────────────

    /// For constant x-challenges = x, s[0] = x^{-K} and s[N-1] = x^{+K}.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn ipa_scalars_all_same_challenge() {
        let x = u256::from(7u8) % Bn254::FR_MODULUS;
        let challenges = [x; IP_ROUNDS];
        let (s, s_inv) = compute_ipa_scalars(&challenges);

        // Verify s[i] * s_inv[i] == 1 for all i.
        for i in 0..N {
            let prod = f_mul(s[i], s_inv[i]);
            assert_eq!(prod, u256::from(1u8), "s * s_inv != 1 at i={i}");
        }

        // s[0]: all bits of 0 are 0, so every factor is x^{-1} → s[0] = x^{-K}.
        let x_inv = f_inv(x);
        let mut expected_s0 = u256::from(1u8);
        for _ in 0..IP_ROUNDS {
            expected_s0 = f_mul(expected_s0, x_inv);
        }
        assert_eq!(s[0], expected_s0, "s[0] mismatch");

        // s[N-1]: all bits of (N-1) are 1 for N=64, so every factor is x → s[N-1] = x^K.
        let mut expected_sn = u256::from(1u8);
        for _ in 0..IP_ROUNDS {
            expected_sn = f_mul(expected_sn, x);
        }
        assert_eq!(s[N - 1], expected_sn, "s[N-1] mismatch");
    }

    /// compute_g_scalar and compute_h_scalar are consistent with each other.
    #[test]
    fn g_h_scalar_helpers_consistent() {
        let r = u256::from(5u8);
        let a = u256::from(3u8);
        let b = u256::from(2u8);
        let s = u256::from(7u8);
        let s_inv = f_inv(s);
        let y_inv_pow = u256::from(1u8); // y^0

        let gs = compute_g_scalar(r, a, s);
        let hs = compute_h_scalar(r, b, s_inv, y_inv_pow);

        // Both must be non-zero (random inputs are non-zero mod r).
        assert_ne!(gs, u256::from(0u8));
        assert_ne!(hs, u256::from(0u8));

        // Manual: g_scalar = r*a*s = 5*3*7 = 105
        let expected_gs = f_mul(f_mul(r, a), s);
        assert_eq!(gs, expected_gs);

        // Manual: h_scalar = r*b*s_inv*1 = 5*2*s_inv
        let expected_hs = f_mul(f_mul(r, b), s_inv);
        assert_eq!(hs, expected_hs);
    }

    // ───────────────────────────────────────────────────────────────────────
    // BulletproofProof struct tests (issue #442)
    // ───────────────────────────────────────────────────────────────────────

    /// A valid proof wrapped in BulletproofProof verifies via `.verify()`.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn bulletproof_proof_verify_valid() {
        let g = gens();
        let proof = prove(&g, u256::from(42u8), u256::from(7u8), &[100u8; 64]).unwrap();
        let bp = BulletproofProof::new(proof, g);
        assert!(bp.verify());
    }

    /// A tampered proof wrapped in BulletproofProof fails verification.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn bulletproof_proof_verify_tampered() {
        let g = gens();
        let mut proof = prove(&g, u256::from(42u8), u256::from(7u8), &[101u8; 64]).unwrap();
        proof.t_hat = f_add(proof.t_hat, u256::from(1u8));
        let bp = BulletproofProof::new(proof, g);
        assert!(!bp.verify());
    }

    /// Accessor methods return correct data from the wrapped proof.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn bulletproof_proof_accessors() {
        let g = gens();
        let proof = prove(&g, u256::from(99u8), u256::from(3u8), &[102u8; 64]).unwrap();
        let bp = BulletproofProof::new(proof, g);

        // Commitment matches.
        assert_eq!(bp.commitment(), proof.v);

        // L/R round vectors match.
        assert_eq!(*bp.l_vec(), proof.ip_proof.l);
        assert_eq!(*bp.r_vec(), proof.ip_proof.r);

        // Final scalars match.
        assert_eq!(bp.final_a(), proof.ip_proof.a);
        assert_eq!(bp.final_b(), proof.ip_proof.b);

        // Generator accessors return the same arrays.
        assert_eq!(bp.g_generators()[0], g.g[0]);
        assert_eq!(bp.h_generators()[0], g.h[0]);
        assert_eq!(bp.blinding_generator(), g.h_blind);

        // range_proof() and gens() return references to the inner data.
        assert_eq!(*bp.range_proof(), proof);
        assert_eq!(bp.gens().h_blind, g.h_blind);
    }

    /// BulletproofProofRef verifies without copying the generator arrays.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn bulletproof_proof_ref_verify() {
        let g = gens();
        let proof = prove(&g, u256::from(10u8), u256::from(5u8), &[103u8; 64]).unwrap();
        let bp_ref = BulletproofProofRef::new(&proof, &g);
        assert!(bp_ref.verify());
    }

    /// BulletproofProofRef accessors return correct data.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn bulletproof_proof_ref_accessors() {
        let g = gens();
        let proof = prove(&g, u256::from(77u8), u256::from(2u8), &[104u8; 64]).unwrap();
        let bp_ref = BulletproofProofRef::new(&proof, &g);

        assert_eq!(bp_ref.commitment(), proof.v);
        let (a, b) = bp_ref.final_scalars();
        assert_eq!(a, proof.ip_proof.a);
        assert_eq!(b, proof.ip_proof.b);
        assert_eq!(bp_ref.g_generators()[0], g.g[0]);
        assert_eq!(bp_ref.blinding_generator(), g.h_blind);
    }

    /// Promoting a BulletproofProofRef to owned BulletproofProof preserves
    /// verification.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn bulletproof_proof_ref_to_owned() {
        let g = gens();
        let proof = prove(&g, u256::from(55u8), u256::from(11u8), &[105u8; 64]).unwrap();
        let bp_ref = BulletproofProofRef::new(&proof, &g);
        let bp_owned = bp_ref.to_owned();
        assert!(bp_owned.verify());
        assert_eq!(bp_owned.commitment(), proof.v);
    }

    // ───────────────────────────────────────────────────────────────────────
    // Structural validation & transcript binding (issue #569)
    // ───────────────────────────────────────────────────────────────────────

    /// A freshly generated proof passes structural validation.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn validate_proof_accepts_fresh_proof() {
        let g = gens();
        let proof = prove(&g, u256::from(1234u32), u256::from(9u8), &[110u8; 64]).unwrap();
        assert_eq!(validate_proof(&proof), Ok(()));
    }

    /// Off-curve commitments and IPA round points are rejected by
    /// `validate_proof`, by `verify` and by `verify_batch`.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn validate_proof_rejects_off_curve_points() {
        let g = gens();
        let base = prove(&g, u256::from(7u8), u256::from(1u8), &[111u8; 64]).unwrap();
        let off_curve = |p: G1Affine| G1Affine {
            x: f_add(p.x, u256::from(1u8)),
            y: f_add(p.y, u256::from(1u8)),
        };

        let cases: [fn(&mut RangeProof) -> G1Affine; 7] = [
            |p| p.v,
            |p| p.a,
            |p| p.s,
            |p| p.t1,
            |p| p.t2,
            |p| p.ip_proof.l[3],
            |p| p.ip_proof.r[3],
        ];
        for (idx, get) in cases.iter().enumerate() {
            let mut proof = base;
            let bad = off_curve(get(&mut proof));
            match idx {
                0 => proof.v = bad,
                1 => proof.a = bad,
                2 => proof.s = bad,
                3 => proof.t1 = bad,
                4 => proof.t2 = bad,
                5 => proof.ip_proof.l[3] = bad,
                _ => proof.ip_proof.r[3] = bad,
            }
            assert_eq!(
                validate_proof(&proof),
                Err(ZkError::InvalidInput),
                "case {idx} should be rejected by validation"
            );
            assert!(!verify(&g, &proof), "case {idx} accepted by verify");
            assert!(
                !verify_batch(&g, &[base, proof]),
                "case {idx} accepted by verify_batch"
            );
        }
    }

    /// Scalars at or above `FR_MODULUS` are non-canonical and rejected.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn validate_proof_rejects_non_canonical_scalars() {
        let g = gens();
        let base = prove(&g, u256::from(8u8), u256::from(2u8), &[112u8; 64]).unwrap();

        let cases: [fn(&mut RangeProof); 6] = [
            |p| p.taux = Bn254::FR_MODULUS,
            |p| p.mu = Bn254::FR_MODULUS,
            |p| p.t_hat = Bn254::FR_MODULUS,
            |p| p.t_hat = Bn254::FR_MODULUS + u256::from(1u8),
            |p| p.ip_proof.a = Bn254::FR_MODULUS,
            |p| p.ip_proof.b = Bn254::FR_MODULUS,
        ];
        for (idx, mutate) in cases.iter().enumerate() {
            let mut proof = base;
            mutate(&mut proof);
            assert_eq!(
                validate_proof(&proof),
                Err(ZkError::InvalidFieldElement),
                "case {idx} should be rejected by validation"
            );
            assert!(!verify(&g, &proof), "case {idx} accepted by verify");
            assert!(
                !verify_batch(&g, &[proof]),
                "case {idx} accepted by verify_batch"
            );
        }

        // `FR_MODULUS - 1` is the largest canonical scalar and is accepted.
        let mut proof = base;
        proof.t_hat = Bn254::FR_MODULUS - u256::from(1u8);
        assert_eq!(validate_proof(&proof), Ok(()));
    }

    /// The batch seed must change when *any* single proof field changes —
    /// otherwise a prover could fix the absorbed prefix and solve the rest
    /// against known weights (issue #569).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_seed_binds_every_proof_field() {
        let g = gens();
        let p0 = prove(&g, u256::from(11u8), u256::from(1u8), &[120u8; 64]).unwrap();
        let p1 = prove(&g, u256::from(12u8), u256::from(2u8), &[121u8; 64]).unwrap();
        let original = batch_seed(&[p0, p1]);

        let flips: [fn(&mut RangeProof); 16] = [
            |p| p.v.x = f_add(p.v.x, u256::from(1u8)),
            |p| p.a.y = f_add(p.a.y, u256::from(1u8)),
            |p| p.s.x = f_add(p.s.x, u256::from(1u8)),
            |p| p.t1.y = f_add(p.t1.y, u256::from(1u8)),
            |p| p.t2.x = f_add(p.t2.x, u256::from(1u8)),
            |p| p.taux = f_add(p.taux, u256::from(1u8)),
            |p| p.mu = f_add(p.mu, u256::from(1u8)),
            |p| p.t_hat = f_add(p.t_hat, u256::from(1u8)),
            |p| p.ip_proof.l[0].x = f_add(p.ip_proof.l[0].x, u256::from(1u8)),
            |p| p.ip_proof.l[3].x = f_add(p.ip_proof.l[3].x, u256::from(1u8)),
            |p| {
                p.ip_proof.l[IP_ROUNDS - 1].y =
                    f_add(p.ip_proof.l[IP_ROUNDS - 1].y, u256::from(1u8))
            },
            |p| p.ip_proof.r[0].y = f_add(p.ip_proof.r[0].y, u256::from(1u8)),
            |p| p.ip_proof.r[3].x = f_add(p.ip_proof.r[3].x, u256::from(1u8)),
            |p| {
                p.ip_proof.r[IP_ROUNDS - 1].y =
                    f_add(p.ip_proof.r[IP_ROUNDS - 1].y, u256::from(1u8))
            },
            |p| p.ip_proof.a = f_add(p.ip_proof.a, u256::from(1u8)),
            |p| p.ip_proof.b = f_add(p.ip_proof.b, u256::from(1u8)),
        ];
        for (idx, mutate) in flips.iter().enumerate() {
            let mut p = p1;
            mutate(&mut p);
            assert_ne!(
                batch_seed(&[p0, p]),
                original,
                "field mutation {idx} did not change the batch seed"
            );
        }

        // Proof ordering is bound as well.
        assert_ne!(batch_seed(&[p1, p0]), original, "proof order not bound");
    }

    /// Prover and verifier derive identical Fiat-Shamir challenges, and the
    /// verifier's IPA fold reproduces the point the prover committed to.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn prover_and_verifier_transcripts_agree() {
        let g = gens();
        let proof = prove(&g, u256::from(99u8), u256::from(3u8), &[130u8; 64]).unwrap();

        // Verifier-side challenges.
        let (y, z, x, tr_ipa) = derive_challenges(&proof);
        let p = compute_p(&g, &proof.a, &proof.s, y, z, x, proof.t_hat, proof.mu);
        let verifier_rounds = ipa_challenges(tr_ipa, p, &proof.ip_proof);

        // Independent replay of the documented prover absorption order.
        let (fy, fz, tr_ph2) = TranscriptInit::new().commit_phase1(&proof.v, &proof.a, &proof.s);
        let (fx, tr_ipa_init) = tr_ph2.commit_phase2(&proof.t1, &proof.t2);
        assert_eq!((y, z, x), (fy, fz, fx), "phase 1/2 challenges diverged");

        let mut tr = tr_ipa_init.init_ipa(&p);
        let mut manual_rounds = [u256::from(0u8); IP_ROUNDS];
        let mut manual_fold = G1Projective::from(p);
        for k in 0..IP_ROUNDS {
            let xk = tr.challenge_round(&proof.ip_proof.l[k], &proof.ip_proof.r[k]);
            manual_rounds[k] = xk;
            let xk2 = f_mul(xk, xk);
            let xk_inv = f_inv(xk);
            let xk_inv2 = f_mul(xk_inv, xk_inv);
            manual_fold = add_scaled(manual_fold, &proof.ip_proof.l[k], xk2);
            manual_fold = add_scaled(manual_fold, &proof.ip_proof.r[k], xk_inv2);
        }
        assert_eq!(
            manual_rounds, verifier_rounds,
            "IPA round challenges diverged"
        );

        // The verifier's batched fold must equal the manual replay.
        let (_, _, _, tr_ipa_fold) = derive_challenges(&proof);
        let (folded, gf, hf, a, b) = ipa_fold(
            p,
            g.g,
            compute_h_tilde(&g.h, y),
            &proof.ip_proof,
            tr_ipa_fold,
        );
        assert_eq!(folded.to_affine(), manual_fold.to_affine());

        // And the IPA equation P_fold = a·g_fold + b·h_fold + ab·H holds.
        let mut rhs = G1Projective::from(gf.scalar_mul(a));
        rhs = add_scaled(rhs, &hf, b);
        rhs = add_scaled(rhs, &g.h_blind, f_mul(a, b));
        assert!(folded.add(&neg_proj(rhs)).is_identity());
    }

    /// Corrupting any single proof element must be rejected by both the scalar
    /// and the batch verifier (negative forgery coverage, issue #569).
    #[test]
    #[cfg_attr(miri, ignore)]
    fn forged_proof_elements_rejected() {
        let g = gens();
        let base = prove(&g, u256::from(4242u32), u256::from(77u8), &[140u8; 64]).unwrap();
        assert!(verify(&g, &base));
        assert!(verify_batch(&g, &[base]));

        // Replace a point with a *valid curve point* so rejection cannot come
        // from structural validation alone.
        let names = ["s", "t1", "t2", "r[3]"];
        let forgeries: [fn(&mut RangeProof); 4] = [
            |p| p.s = G_VALUE,
            |p| p.t1 = G_VALUE,
            |p| p.t2 = G_VALUE,
            |p| p.ip_proof.r[3] = G_VALUE,
        ];
        for (name, forge) in names.iter().zip(forgeries.iter()) {
            let mut proof = base;
            (*forge)(&mut proof);
            assert!(!verify(&g, &proof), "single verify accepted forged {name}");
            assert!(
                !verify_batch(&g, &[proof]),
                "batch verify accepted forged {name}"
            );
        }

        // Out-of-field `t_hat` (non-canonical encoding).
        let mut out_of_field = base;
        out_of_field.t_hat = Bn254::FR_MODULUS + u256::from(1u8);
        assert!(!verify(&g, &out_of_field));
        assert!(!verify_batch(&g, &[out_of_field]));
    }

    /// In a multi-proof batch, forging a proof that is *not* first must be
    /// rejected — the weights bind every proof's full contents.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn batch_forged_middle_proof_rejected() {
        let g = gens();
        let p0 = prove(&g, u256::from(1u8), u256::from(1u8), &[150u8; 64]).unwrap();
        let mut p1 = prove(&g, u256::from(2u8), u256::from(2u8), &[151u8; 64]).unwrap();
        let p2 = prove(&g, u256::from(3u8), u256::from(3u8), &[152u8; 64]).unwrap();
        assert!(verify_batch(&g, &[p0, p1, p2]));

        // `mu` was previously *not* absorbed before the batch seed was squeezed.
        p1.mu = f_add(p1.mu, u256::from(1u8));
        assert!(!verify_batch(&g, &[p0, p1, p2]));

        // Same for the trailing IPA round point `r[5]`.
        let mut p1 = prove(&g, u256::from(2u8), u256::from(2u8), &[153u8; 64]).unwrap();
        p1.ip_proof.r[IP_ROUNDS - 1] = G_VALUE;
        assert!(!verify_batch(&g, &[p0, p1, p2]));
    }
}
