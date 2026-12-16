//! Bulletproofs-style 64-bit range proof verifier and batch validation.
//!
//! This module implements the Inner-Product Argument (IPA) at the core of
//! Bulletproofs and a 64-bit range-proof verification engine tailored for the
//! Soroban WASM runtime. All routines are `no_std`, allocation-free, and use
//! fixed-size arrays so the inner-product reduction scales strictly
//! logarithmically (`O(log n)`) without deep recursion.
//!
//! # Parameters, Supported Range Sizes, and Aggregation Limits
//!
//! | Parameter | Value | Description |
//! |-----------|-------|-------------|
//! | Bit width (`NBITS`) | `64` | Fixed range width; proves `0 <= v < 2^64` ([`TWO64`]). |
//! | IPA rounds | `6` (`log2(64)`) | Folding steps in [`InnerProductProof`] (`6` `L` points, `6` `R` points, `2` final scalars). |
//! | Values per proof | `1` | Each [`RangeProof`] attests to a single Pedersen commitment `V = v*G + gamma*H`. |
//! | Slice batch limit ([`verify_batch`]) | Unbounded `&[RangeProof]` | Collapses `m` proofs into one flat MSM over shared generators `g[0..64]`, `h[0..64]`. |
//! | Context batch limit ([`BatchVerifyContext`]) | [`MAX_BATCH`] (`32`) | Fixed-capacity stack accumulator sized for Soroban's 64 KB WASM stack. |
//!
//! - **Range bounds**: Only 64-bit unsigned ranges (`0 <= v < 2^64`) are
//!   supported; arbitrary bit widths and multi-value aggregated single proofs
//!   (proving `m` values inside one IPA) are not implemented. When the
//!   `prover` feature is enabled, `prove` rejects `v >= 2^64` with
//!   `ZkError::InvalidInput`.
//! - **Batch aggregation**: Multiple independent 64-bit [`RangeProof`]s
//!   sharing the same [`Generators`] can be verified together via
//!   [`verify_batch`] (flat-MSM optimization from Bünz et al. 2018,
//!   Appendix A.2) or incrementally via [`BatchVerifyContext`] (up to
//!   [`MAX_BATCH`] = `32` proofs per context). An empty batch trivially
//!   returns `true`.
//!
//! # Security and Soundness Assumptions
//!
//! Soundness and zero-knowledge of this implementation rely on the following
//! cryptographic assumptions:
//!
//! 1. **Discrete Logarithm Problem (DLP) on BN254 `G1`**:
//!    - Arithmetic operates over the BN254 `G1` curve (`y^2 = x^3 + 3` over
//!      `Fq`, prime-order scalar field `Fr`, cofactor `1`).
//!    - Pedersen commitments `V = v*G + gamma*H` are computationally binding
//!      and perfectly hiding under the DLP assumption in `G1`.
//!    - **Transparent generator derivation**: `G` is the standard BN254 `G1`
//!      generator `(1, 2)`. The blinding base `H` (`h_blind`) and vector
//!      generators `g[0..64]` and `h[0..64]` are derived deterministically via
//!      try-and-increment hash-to-curve using Poseidon2 (`hash_to_fq`) over
//!      `tag || index_be32` (`tag` in `{b'g', b'h', b'H'}`). Because no party
//!      knows any non-trivial discrete-logarithm relation among `G`, `H`,
//!      `g_i`, and `h_i`, no trusted setup is required.
//! 2. **Random Oracle Model (Fiat-Shamir heuristic)**:
//!    - Non-interactive soundness of the range proof and IPA holds in the
//!      Random Oracle Model (ROM), instantiated with a Poseidon2 sponge over
//!      BN254 `Fr` (`t = 3`, `d = 5`, `rate = 2`, compatible with CAP-0075).
//!    - Batch verification soundness relies on the ROM for both the Poseidon2
//!      batch-seed sponge and SHA-256 weight expansion: a batch containing at
//!      least one invalid proof passes with probability at most `m / |Fr|`.
//! 3. **Canonical Input Validation**:
//!    - [`validate_proof`] runs before any transcript absorption or group
//!      arithmetic in both [`verify`] and [`verify_batch`]. It rejects
//!      off-curve or identity points (`Bn254::is_valid_g1`; cofactor `1`
//!      implies curve membership is sufficient for subgroup membership) and
//!      non-canonical scalars (`>= Bn254::FR_MODULUS`), preventing malleability
//!      and invalid-curve attacks.
//! 4. **Blinding Entropy (Prover)**:
//!    - Zero-knowledge requires fresh, unpredictable 64-byte CSPRNG entropy
//!      for every call to `prove`; reusing randomness leaks witness data.
//!
//! # Fiat-Shamir Transcript Layout
//!
//! All scalar challenges squeezed from the Poseidon2 sponge pass through a
//! rejection loop that skips `0`, guaranteeing every challenge is invertible
//! in `Fr`.
//!
//! ## Single-Proof Transcript
//!
//! Enforced at compile time by the typestate chain
//! [`TranscriptInit`] -> [`TranscriptPhase2`] -> [`TranscriptIPAInit`] ->
//! [`TranscriptIPA`]:
//!
//! 1. **Domain separation** (`TranscriptInit::new`):
//!    - Absorb `hash_to_fq(b"soroban-bp-v1")`.
//! 2. **Phase 1** (`TranscriptInit::commit_phase1`):
//!    - Absorb `[V.x, V.y, A.x, A.y, S.x, S.y]`.
//!    - Squeeze non-zero challenge `y`, then non-zero challenge `z`.
//! 3. **Phase 2** (`TranscriptPhase2::commit_phase2`):
//!    - Absorb `[T1.x, T1.y, T2.x, T2.y]`.
//!    - Squeeze non-zero challenge `x`.
//! 4. **IPA initialization** (`TranscriptIPAInit::init_ipa`):
//!    - Absorb `[P0.x, P0.y]`, where `P0` is the reconstructed inner-product
//!      commitment point.
//! 5. **IPA folding rounds** (`TranscriptIPA::challenge_round`, for `round = 0..6`):
//!    - Absorb `[L[round].x, L[round].y, R[round].x, R[round].y]`.
//!    - Absorb `round` (as a `u256` field element).
//!    - Squeeze non-zero round challenge `x_round`.
//!
//! ## Batch-Weight Transcript (`verify_batch`)
//!
//! To prevent adaptive weight-cancellation attacks, [`BatchTranscript`]
//! commits to **every** point and scalar of **every** proof in the batch
//! before any weight is derived. Each absorbed element is prefixed with a
//! type tag (`0x01` = point, `0x02` = scalar, `0x03` = proof index) so
//! values from different slots cannot collide:
//!
//! 1. **Domain separation** (`BatchTranscript::new`):
//!    - Absorb `hash_to_fq(b"soroban-bp-batch")`.
//! 2. **Per-proof absorption** (for `j = 0..m`):
//!    - Index: `[0x03, j]`.
//!    - Commitments `V`, `A`, `S`, `T1`, `T2`: `[0x01, p.x, p.y]` each.
//!    - Scalars `taux`, `mu`, `t_hat`: `[0x02, s]` each.
//!    - IPA round points (for `k = 0..6`): `ip_proof.l[k]`, `ip_proof.r[k]`
//!      as `[0x01, p.x, p.y]` each.
//!    - Final IPA scalars `ip_proof.a`, `ip_proof.b`: `[0x02, s]` each.
//! 3. **Per-proof weight expansion**:
//!    - Squeeze non-zero `base` from the Poseidon2 sponge.
//!    - Derive each proof's weight as
//!      `r_j = u256::from_be_bytes(SHA-256(base.to_be_bytes() || (j as u32).to_be_bytes())) mod Fr`.

#![allow(clippy::needless_range_loop)]

use crate::{Bn254, G1Affine, G1Projective, ZkError};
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

// ===========================================================================
// Fiat-Shamir transcript (Poseidon2 sponge)
// ===========================================================================

use crate::poseidon2;

/// A Fiat-Shamir transcript state machine tailored for Bulletproofs.
/// It uses a Poseidon2 sponge and enforces the correct order of absorption.
pub struct TranscriptInit {
    sponge: poseidon2::Poseidon2Sponge,
}

fn nonzero_challenge(mut squeeze: impl FnMut() -> u256) -> u256 {
    loop {
        let challenge = squeeze();
        if challenge != u256::from(0u8) {
            return challenge;
        }
    }
}

impl TranscriptInit {
    pub fn new() -> Self {
        let mut sponge = poseidon2::Poseidon2Sponge::new();
        sponge.absorb(&[poseidon2::hash_to_fq(b"soroban-bp-v1")]);
        Self { sponge }
    }

    /// Absorbs the three round-1 commitments `(V, A, S)` and squeezes the
    /// `(y, z)` challenges, handing the sponge state over to phase 2.
    pub fn commit_phase1(
        mut self,
        v: &G1Affine,
        a: &G1Affine,
        s: &G1Affine,
    ) -> (u256, u256, TranscriptPhase2) {
        self.sponge.absorb(&[v.x, v.y, a.x, a.y, s.x, s.y]);
        let y = nonzero_challenge(|| self.sponge.squeeze());
        let z = nonzero_challenge(|| self.sponge.squeeze());
        (
            y,
            z,
            TranscriptPhase2 {
                sponge: self.sponge,
            },
        )
    }
}

impl Default for TranscriptInit {
    fn default() -> Self {
        Self::new()
    }
}

/// Second phase of the Fiat-Shamir transcript: the polynomial commitments
/// `(T1, T2)` have not been absorbed yet.
pub struct TranscriptPhase2 {
    sponge: poseidon2::Poseidon2Sponge,
}

impl TranscriptPhase2 {
    /// Absorbs `(T1, T2)`, squeezes the `x` challenge and returns the
    /// transcript state that seeds the inner-product argument.
    pub fn commit_phase2(mut self, t1: &G1Affine, t2: &G1Affine) -> (u256, TranscriptIPAInit) {
        self.sponge.absorb(&[t1.x, t1.y, t2.x, t2.y]);
        let x = nonzero_challenge(|| self.sponge.squeeze());
        (
            x,
            TranscriptIPAInit {
                sponge: self.sponge,
            },
        )
    }
}

/// Transcript state carried into the inner-product argument.
pub struct TranscriptIPAInit {
    pub sponge: poseidon2::Poseidon2Sponge,
}

impl TranscriptIPAInit {
    /// Absorbs the IPA statement point `p0` and returns the per-round
    /// transcript.
    pub fn init_ipa(mut self, p0: &G1Affine) -> TranscriptIPA {
        self.sponge.absorb(&[p0.x, p0.y]);
        TranscriptIPA {
            sponge: self.sponge,
            round: 0,
        }
    }
}

/// Per-round Fiat-Shamir transcript for the inner-product argument.
pub struct TranscriptIPA {
    sponge: poseidon2::Poseidon2Sponge,
    round: u32,
}

impl TranscriptIPA {
    /// Absorbs the round cross-terms `(L, R)` together with the round index
    /// and squeezes the next challenge.
    pub fn challenge_round(&mut self, l: &G1Affine, r: &G1Affine) -> u256 {
        self.sponge.absorb(&[l.x, l.y, r.x, r.y]);
        self.sponge.absorb(&[u256::from(self.round as u64)]);
        self.round += 1;
        nonzero_challenge(|| self.sponge.squeeze())
    }
}

/// Type tags that domain-separate the values absorbed into the batch weight
/// transcript.  Every absorbed value is prefixed with the tag of its kind so
/// that a point coordinate can never occupy the transcript slot of a scalar
/// (or vice versa) under a different proof encoding.
const BATCH_TAG_POINT: u256 = u256::from_words(0, 0x01);
const BATCH_TAG_SCALAR: u256 = u256::from_words(0, 0x02);
const BATCH_TAG_INDEX: u256 = u256::from_words(0, 0x03);

/// A generic transcript for batch verification weight generation.
///
/// **Security (issue #569):** the batch weights `r_j` are Fiat-Shamir derived
/// from *every* field of *every* proof in the batch (see [`batch_seed`]), so a
/// prover cannot fix a subset of the proof elements and then solve for the
/// remaining ones against weights it already knows.  The transcript is
/// domain-separated by the `soroban-bp-batch` label, by a per-value type tag,
/// and by the index of each proof inside the batch.
pub struct BatchTranscript {
    sponge: poseidon2::Poseidon2Sponge,
}

impl BatchTranscript {
    pub fn new() -> Self {
        let mut sponge = poseidon2::Poseidon2Sponge::new();
        sponge.absorb(&[poseidon2::hash_to_fq(b"soroban-bp-batch")]);
        Self { sponge }
    }

    /// Absorb a curve point, tagged as a point.
    pub fn absorb_point(&mut self, p: &G1Affine) {
        self.sponge.absorb(&[BATCH_TAG_POINT, p.x, p.y]);
    }

    /// Absorb a scalar-field element, tagged as a scalar.
    pub fn absorb_scalar(&mut self, s: u256) {
        self.sponge.absorb(&[BATCH_TAG_SCALAR, s]);
    }

    /// Absorb the position of a proof inside the batch, tagged as an index.
    pub fn absorb_index(&mut self, index: usize) {
        self.sponge
            .absorb(&[BATCH_TAG_INDEX, u256::from(index as u64)]);
    }

    /// Produce the next non-zero challenge scalar in `[1, r)`.
    fn challenge(&mut self) -> u256 {
        nonzero_challenge(|| self.sponge.squeeze())
    }
}

impl Default for BatchTranscript {
    fn default() -> Self {
        Self::new()
    }
}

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
// Inner-product argument (recursion-free, O(log n))
// ===========================================================================

/// Proves `P = <a, g> + <b, h> + (a*b)*Q` by recursive folding.
#[cfg(any(test, feature = "prover"))]
fn ipa_prove(
    p0: G1Affine,
    g0: [G1Affine; N],
    h0: [G1Affine; N],
    a0: [u256; N],
    b0: [u256; N],
    q: &G1Affine,
    tr_ipa_init: TranscriptIPAInit,
) -> InnerProductProof {
    let mut g = g0;
    let mut h = h0;
    let mut a = a0;
    let mut b = b0;
    let mut p = G1Projective::from(p0);
    let mut l = [IDENTITY; IP_ROUNDS];
    let mut r = [IDENTITY; IP_ROUNDS];

    let mut tr = tr_ipa_init.init_ipa(&p0);

    let mut n = N;
    let mut round = 0;
    while n > 1 {
        let half = n / 2;

        // Slices are only used to compute the round points; released before the
        // in-place fold below mutates `a`/`b`.
        let (lp, rp) = {
            let a_l = &a[0..half];
            let a_r = &a[half..n];
            let b_l = &b[0..half];
            let b_r = &b[half..n];
            let g_l = &g[0..half];
            let g_r = &g[half..n];
            let h_l = &h[0..half];
            let h_r = &h[half..n];

            let c_l = inner_prod(a_l, b_r);
            let c_r = inner_prod(a_r, b_l);

            let mut l_pt = msm(g_r, a_l);
            l_pt = l_pt.add(&msm(h_l, b_r));
            l_pt = add_scaled(l_pt, q, c_l);

            let mut r_pt = msm(g_l, a_r);
            r_pt = r_pt.add(&msm(h_r, b_l));
            r_pt = add_scaled(r_pt, q, c_r);

            (l_pt.to_affine(), r_pt.to_affine())
        };

        l[round] = lp;
        r[round] = rp;

        let x = tr.challenge_round(&lp, &rp);
        let x_inv = f_inv(x);
        let x2 = f_mul(x, x);
        let x2_inv = f_mul(x_inv, x_inv);

        for i in 0..half {
            let ai_l = a[i];
            let ai_r = a[half + i];
            let bi_l = b[i];
            let bi_r = b[half + i];
            a[i] = f_add(f_mul(ai_l, x), f_mul(ai_r, x_inv));
            b[i] = f_add(f_mul(bi_l, x_inv), f_mul(bi_r, x));
            g[i] = lin_comb(g[i], x_inv, g[half + i], x).to_affine();
            h[i] = lin_comb(h[i], x, h[half + i], x_inv).to_affine();
        }

        p = add_scaled(p, &lp, x2);
        p = add_scaled(p, &rp, x2_inv);

        n = half;
        round += 1;
    }

    InnerProductProof {
        l,
        r,
        a: a[0],
        b: b[0],
    }
}

/// Folds the generators of an inner-product argument and returns the final
/// base points `g[0]`, `h[0]` together with the folded commitment `p` and the
/// claimed final scalars `a`, `b` from `proof`. The caller checks
/// `p == a*g[0] + b*h[0] + (a*b)*Q`.
///
/// **Optimization (issue #449)**: The original code called `f_inv(x)` once
/// per round (IP_ROUNDS inversions total).  We now batch-invert all round
/// challenges at once (Montgomery's trick), saving (IP_ROUNDS − 1) × ~5.5 M
/// ≈ **27.5 M instructions** per `ipa_fold` call.
fn ipa_fold(
    p0: G1Affine,
    g0: [G1Affine; N],
    h0: [G1Affine; N],
    proof: &InnerProductProof,
    tr_ipa_init: TranscriptIPAInit,
) -> (G1Projective, G1Affine, G1Affine, u256, u256) {
    let mut p = G1Projective::from(p0);
    let x_challenges = ipa_challenges(tr_ipa_init, p0, proof);
    let (g_scalars, h_scalars) = compute_ipa_scalars(&x_challenges);
    let g_fold = msm(&g0, &g_scalars).to_affine();
    let h_fold = msm(&h0, &h_scalars).to_affine();

    // Batch-invert all round challenges: 1 inversion + 2*(K-1) muls.
    let mut x_inv = [u256::from(0u8); IP_ROUNDS];
    batch_invert_fr(&x_challenges, &mut x_inv);

    for round in 0..IP_ROUNDS {
        let lp = proof.l[round];
        let rp = proof.r[round];
        let x = x_challenges[round];
        let x_inv_r = x_inv[round];
        let x2 = f_mul(x, x);
        let x2_inv = f_mul(x_inv_r, x_inv_r);
        p = add_scaled(p, &lp, x2);
        p = add_scaled(p, &rp, x2_inv);
    }

    (p, g_fold, h_fold, proof.a, proof.b)
}

/// Verifier for testing `ipa_verify`
#[cfg(test)]
fn ipa_verify(
    p0: G1Affine,
    g0: [G1Affine; N],
    h0: [G1Affine; N],
    q: &G1Affine,
    proof: &InnerProductProof,
) -> bool {
    let tr_ipa = TranscriptIPAInit {
        sponge: poseidon2::Poseidon2Sponge::new(),
    };
    let (p, g0f, h0f, a, b) = ipa_fold(p0, g0, h0, proof, tr_ipa);
    let ab = f_mul(a, b);
    let mut target = G1Projective::from(g0f.scalar_mul(a));
    target = add_scaled(target, &h0f, b);
    target = add_scaled(target, q, ab);
    // Check p == target  <=>  p - target == infinity
    let diff = p.add(&neg_proj(target));
    diff.is_identity()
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

/// Derives the range-proof Fiat-Shamir challenges `(y, z, x)` identically for
/// prover and verifier.
fn derive_challenges(proof: &RangeProof) -> (u256, u256, u256, TranscriptIPAInit) {
    let tr = TranscriptInit::new();
    let (y, z, tr_ph2) = tr.commit_phase1(&proof.v, &proof.a, &proof.s);
    let (x, tr_ipa) = tr_ph2.commit_phase2(&proof.t1, &proof.t2);
    (y, z, x, tr_ipa)
}

// ===========================================================================
// Prover (gated: tests + `prover` feature)
// ===========================================================================

#[cfg(any(test, feature = "prover"))]
mod prover {
    use super::*;
    use crate::ZkError;

    /// Deterministic scalar stream from a 64-byte CSPRNG sequence.
    /// Production deployments MUST use a real random source for blinding
    /// factors.
    fn derive_scalar(randomness: &[u8; 64], idx: u32) -> Result<u256, ZkError> {
        let mut buf = [0u8; 72];
        buf[0..64].copy_from_slice(randomness);
        buf[64..68].copy_from_slice(&idx.to_be_bytes());
        buf[68..72].copy_from_slice(b"bpSc");
        let scalar = hash_to_fq(&buf) % Bn254::FR_MODULUS;
        if scalar == u256::from(0u8) {
            return Err(ZkError::InvalidInput);
        }
        Ok(scalar)
    }

    /// Commit to `v` with blinding `gamma`: `V = v*G + gamma*H`.
    pub fn commit_value(gens: &Generators, v: u256, gamma: u256) -> G1Affine {
        let vg = G_VALUE.scalar_mul(v);
        let gh = gens.h_blind.scalar_mul(gamma);
        G1Projective::from(vg)
            .add(&G1Projective::from(gh))
            .to_affine()
    }

    /// Produce a 64-bit range proof for `v`. Returns [`ZkError::InvalidInput`]
    /// if `v >= 2^64` (out of range / would require >64 bits).
    pub fn prove(
        gens: &Generators,
        v: u256,
        gamma: u256,
        randomness: &[u8; 64],
    ) -> Result<RangeProof, ZkError> {
        if v >= TWO64 {
            return Err(ZkError::InvalidInput);
        }

        let mut a_l = [u256::from(0u8); N];
        let mut a_r = [u256::from(0u8); N];
        let mut tv = v;
        for i in 0..N {
            let bit = tv & u256::from(1u8);
            a_l[i] = bit;
            a_r[i] = if bit == u256::from(0u8) {
                Bn254::FR_MODULUS - u256::from(1u8)
            } else {
                u256::from(0u8)
            };
            tv >>= 1;
        }

        let alpha = derive_scalar(randomness, 0)?;
        let rho = derive_scalar(randomness, 1)?;
        let mut s_l = [u256::from(0u8); N];
        let mut s_r = [u256::from(0u8); N];
        for i in 0..N {
            s_l[i] = derive_scalar(randomness, 2 + i as u32)?;
            s_r[i] = derive_scalar(randomness, 2 + N as u32 + i as u32)?;
        }

        let a_pt = {
            let acc = msm(&gens.g, &a_l);
            let acc = acc.add(&msm(&gens.h, &a_r));
            add_scaled(acc, &gens.h_blind, alpha).to_affine()
        };
        let s_pt = {
            let acc = msm(&gens.g, &s_l);
            let acc = acc.add(&msm(&gens.h, &s_r));
            add_scaled(acc, &gens.h_blind, rho).to_affine()
        };
        let v_pt = commit_value(gens, v, gamma);

        let tr = TranscriptInit::new();
        let (y, z, tr_ph2) = tr.commit_phase1(&v_pt, &a_pt, &s_pt);

        let mut y_vec = [u256::from(0u8); N];
        let mut yp = u256::from(1u8);
        for i in 0..N {
            y_vec[i] = yp;
            yp = f_mul(yp, y);
        }
        let z2 = f_mul(z, z);

        // Canonical Bulletproofs polynomials:
        //   l(X) = a_L - z*1 + X*s_L
        //   r(X) = y^n ∘ (a_R + z*1 + X*s_R) + z^2 * 2^n
        let mut base_r = [u256::from(0u8); N];
        let mut base_rs = [u256::from(0u8); N];
        let mut two = u256::from(1u8);
        for i in 0..N {
            let yr = f_mul(y_vec[i], a_r[i]);
            let zy = f_mul(z, y_vec[i]);
            base_r[i] = f_add(f_add(yr, zy), f_mul(z2, two));
            base_rs[i] = f_mul(y_vec[i], s_r[i]);
            two = f_mul(two, u256::from(2u8));
        }

        // t1 = <a_L - z*1, base_rs> + <s_L, base_r>
        let mut sum_base_rs = u256::from(0u8);
        for i in 0..N {
            sum_base_rs = f_add(sum_base_rs, base_rs[i]);
        }
        let t1 = f_sub(
            f_add(inner_prod(&a_l, &base_rs), inner_prod(&s_l, &base_r)),
            f_mul(z, sum_base_rs),
        );
        let t2 = inner_prod(&s_l, &base_rs);

        let tau1 = derive_scalar(randomness, 2 + 2 * N as u32)?;
        let tau2 = derive_scalar(randomness, 2 + 2 * N as u32 + 1)?;

        let t1_pt = add_scaled(
            G1Projective::from(G_VALUE.scalar_mul(t1)),
            &gens.h_blind,
            tau1,
        )
        .to_affine();
        let t2_pt = add_scaled(
            G1Projective::from(G_VALUE.scalar_mul(t2)),
            &gens.h_blind,
            tau2,
        )
        .to_affine();

        let (x, tr_ipa) = tr_ph2.commit_phase2(&t1_pt, &t2_pt);

        let mut l_x = [u256::from(0u8); N];
        let mut r_x = [u256::from(0u8); N];
        for i in 0..N {
            l_x[i] = f_add(f_sub(a_l[i], z), f_mul(x, s_l[i]));
            r_x[i] = f_add(base_r[i], f_mul(x, base_rs[i]));
        }
        let t_hat = inner_prod(&l_x, &r_x);
        let x2 = f_mul(x, x);
        let taux = f_add(f_add(f_mul(x2, tau2), f_mul(x, tau1)), f_mul(z2, gamma));
        let mu = f_add(alpha, f_mul(x, rho));

        let p = compute_p(gens, &a_pt, &s_pt, y, z, x, t_hat, mu);
        let h_tilde = compute_h_tilde(&gens.h, y);
        let ip_proof = ipa_prove(p, gens.g, h_tilde, l_x, r_x, &gens.h_blind, tr_ipa);

        Ok(RangeProof {
            v: v_pt,
            a: a_pt,
            s: s_pt,
            t1: t1_pt,
            t2: t2_pt,
            taux,
            mu,
            t_hat,
            ip_proof,
        })
    }
}

#[cfg(any(test, feature = "prover"))]
pub use prover::{commit_value, prove};

// ===========================================================================
// Verifier
// ===========================================================================

/// Computes the combined residual point of all range-proof equations. The
/// proof is valid iff this point equals the identity.
///
/// * t-check:  `(t_hat - delta)*G + taux*H - x^2*T2 - x*T1 - z^2*V == 0`
/// * ipa:      `P - a*gf - b*hf - (a*b)*H == 0`
fn compute_residual(gens: &Generators, proof: &RangeProof) -> G1Projective {
    let (y, z, x, tr_ipa) = derive_challenges(proof);
    let z2 = f_mul(z, z);

    // delta = (z - z^2) * (1 + y + ... + y^{n-1}) - z^3 * (2^n - 1)
    let delta = {
        let mut yp = u256::from(1u8);
        let mut sy = u256::from(0u8);
        for _ in 0..N {
            sy = f_add(sy, yp);
            yp = f_mul(yp, y);
        }
        let vmax = f_sub(TWO64, u256::from_words(0u128, 1u128));
        let z3 = f_mul(f_mul(z, z), z);
        f_sub(f_mul(f_sub(z, z2), sy), f_mul(z3, vmax))
    };

    // E1 (t-check residual)
    let x2 = f_mul(x, x);
    let mut e1 = G1Projective::from(G_VALUE.scalar_mul(f_sub(proof.t_hat, delta)));
    e1 = add_scaled(e1, &gens.h_blind, proof.taux);
    e1 = add_scaled(e1, &proof.t2, f_sub(u256::from(0u8), x2));
    e1 = add_scaled(e1, &proof.t1, f_sub(u256::from(0u8), x));
    e1 = add_scaled(e1, &proof.v, f_sub(u256::from(0u8), z2));

    // E2 (ipa residual)
    let p = compute_p(gens, &proof.a, &proof.s, y, z, x, proof.t_hat, proof.mu);
    let h_tilde = compute_h_tilde(&gens.h, y);
    let (pf, gf, hf, a, b) = ipa_fold(p, gens.g, h_tilde, &proof.ip_proof, tr_ipa);
    let mut target = G1Projective::from(gf.scalar_mul(a));
    target = add_scaled(target, &hf, b);
    target = add_scaled(target, &gens.h_blind, f_mul(a, b));
    let e2 = pf.add(&neg_proj(target));

    e1.add(&e2)
}

// ===========================================================================
// Structural proof validation (issue #569)
// ===========================================================================

/// Validates a [`RangeProof`] before any group or field arithmetic is run.
///
/// Checks, in order:
/// 1. every curve point (`v, a, s, t1, t2`, all `ip_proof.l[k]`, all
///    `ip_proof.r[k]`) is a canonical, non-identity BN254 G1 point that
///    satisfies the curve equation (`Bn254::is_valid_g1`);
/// 2. every scalar (`taux, mu, t_hat, ip_proof.a, ip_proof.b`) is canonical,
///    i.e. strictly less than `Bn254::FR_MODULUS`.
///
/// # Why this matters
/// A point that is not on the curve (or a coordinate `>= FQ_MODULUS`) makes the
/// group law undefined, and a scalar `>= FR_MODULUS` is a second, non-canonical
/// encoding of a field element.  Both are malleability vectors: a proof could
/// be re-encoded into a different byte string that behaves like the original.
/// Rejecting them up front keeps verification deterministic and canonical.
///
/// BN254 G1 has cofactor 1, so curve membership implies subgroup membership;
/// `is_valid_g1` is therefore sufficient for `G1` points.
pub fn validate_proof(proof: &RangeProof) -> Result<(), ZkError> {
    let points = [proof.v, proof.a, proof.s, proof.t1, proof.t2];
    for p in points.iter() {
        if !Bn254::is_valid_g1(p.x, p.y) {
            return Err(ZkError::InvalidInput);
        }
    }
    for point in proof.ip_proof.l.iter().chain(proof.ip_proof.r.iter()) {
        if !Bn254::is_valid_g1(point.x, point.y) {
            return Err(ZkError::InvalidInput);
        }
    }

    let scalars = [
        proof.taux,
        proof.mu,
        proof.t_hat,
        proof.ip_proof.a,
        proof.ip_proof.b,
    ];
    for s in scalars.iter() {
        if *s >= Bn254::FR_MODULUS {
            return Err(ZkError::InvalidFieldElement);
        }
    }

    Ok(())
}

/// Verify a single 64-bit range proof.
///
/// Malformed proofs (off-curve points, non-canonical scalars) are rejected by
/// [`validate_proof`] before the residual equation is evaluated.
pub fn verify(gens: &Generators, proof: &RangeProof) -> bool {
    validate_proof(proof).is_ok() && compute_residual(gens, proof).is_identity()
}

// ===========================================================================
// Batch verification — optimised flat-MSM (Bünz et al. 2018, Appendix A.2)
// ===========================================================================
//
// Key insight: all proofs share the *same* generator vectors `gens.g` and
// `gens.h`. Instead of running a full `ipa_fold` per proof (which internally
// scales each generator by its per-proof folding factors), we collect
// *all* per-generator contributions across every proof into two running
// accumulators `g_scalars[i]` and `h_scalars[i]` and execute a single flat
// MSM at the end. This merges `m` independent O(N log N) verifications into
// one O(m N log N) scalar accumulation pass and *one* O(m N) point pass,
// eliminating O(m) redundant scalar-multiplication setup overheads.
//
// ─────────────────────────────────────────────────────────────────────────
// Per-generator scalar derivation (flattened IPA coefficients)
// ─────────────────────────────────────────────────────────────────────────
//
// After `IP_ROUNDS` rounds of the inner-product argument, the folded
// generator g_0 is a linear combination of all original generators:
//
//   g_fold = Σ_i  s_i * g[i]   where  s_i = Π_{k=0}^{K-1} x_k^{b_{i,k}}
//
// The exponent b_{i,k} ∈ {-1, +1}: it is -1 if bit k of i is 0, and +1 if
// bit k of i is 1.  Symmetrically for h:  the h-coefficient is the inverse:
//
//   h_fold = Σ_i  s_i^{-1} * h_tilde[i]
//
// The IPA final check becomes:
//   proof.a * g_fold + proof.b * h_fold + proof.a*proof.b * H_blind ≡ P_fold
//
// Substituting the linear combination:
//   Σ_i (proof.a * s_i) * g[i]  +  Σ_i (proof.b / s_i) * h_tilde[i]
//   + proof.a*proof.b * H_blind  -  P_fold ≡ 0
//
// We weight each proof j by r_j and sum:
//   Σ_j r_j * [ Σ_i (a_j * s_{j,i}) * g[i]  +  Σ_i (b_j / s_{j,i}) * h_tilde[i]
//              +  a_j*b_j * H_blind  +  P_fold contribution  +  t-check ]  ≡ 0
//
// Collecting by base point:
//   g_scalars[i]   = Σ_j r_j * a_j * s_{j,i}
//   h_scalars[i]   = Σ_j r_j * b_j * s_{j,i}^{-1}   (s against h_tilde_i, not h_i)
//
// The h_tilde weighting (y^{-i} factor) is *already* folded into s_{j,i}^{-1}
// via the h-folding rule in ipa_fold, so we work on the original h generators
// and track the product from h's point of view separately.

/// Derives the flat per-generator IPA coefficients for one proof.
///
/// Returns arrays `(s, s_inv)` of length `N` where:
/// - `s[i]   = Π_{k=0}^{K-1} x_k ^{+1 if bit(K-1-k, i)=1 else -1}`
/// - `s_inv[i] = 1 / s[i]`
///
/// These are the scalars that describe how each original generator `g[i]` and
/// `h[i]` contribute to the folded generators `g_fold` and `h_fold` at the
/// end of the inner-product argument.
///
/// ## Bit-ordering note
///
/// `ipa_fold` processes round `k` with half-size `N >> (k+1)`.  In round 0
/// the split is at `N/2`, so generators with index `≥ N/2` (i.e., bit
/// `IP_ROUNDS-1` of `i` set) receive the `x_0` factor; in round 1 the split
/// is at `N/4` (bit `IP_ROUNDS-2`), etc.  The bit examined in round `k` is
/// therefore bit `IP_ROUNDS-1-k` of the original index, **not** bit `k`.
///
/// ## Optimization (issue #449)
///
/// Previously this function computed `IP_ROUNDS` individual `f_inv` calls
/// (each costing ~5.5 M instructions via Fermat's little theorem).  We now
/// use `batch_invert_fr` (Montgomery's trick): 1 inversion + 2(K−1)
/// multiplications.  For K=6 this saves 5 × 5.5 M ≈ **27.5 M instructions**
/// per IPA verification, and the savings multiply across batched proofs.
fn compute_ipa_scalars(x_challenges: &[u256; IP_ROUNDS]) -> ([u256; N], [u256; N]) {
    // Batch-invert all round challenges in one Montgomery-trick pass:
    // 1 inversion + 2*(K-1) multiplications instead of K inversions.
    let mut x_inv = [u256::from(0u8); IP_ROUNDS];
    batch_invert_fr(x_challenges, &mut x_inv);

    let mut s = [u256::from(0u8); N];
    let mut s_inv_arr = [u256::from(0u8); N];

    for i in 0..N {
        // In round k the generator split is at the (IP_ROUNDS-1-k)-th bit of i.
        // When that bit is 1 the generator is in the upper half and picks up x_k;
        // when it is 0 the generator is in the lower half and picks up x_k^{-1}.
        let mut si = u256::from(1u8);
        let mut si_inv = u256::from(1u8);
        for k in 0..IP_ROUNDS {
            let bit = (i >> (IP_ROUNDS - 1 - k)) & 1;
            if bit == 1 {
                si = f_mul(si, x_challenges[k]);
                si_inv = f_mul(si_inv, x_inv[k]);
            } else {
                si = f_mul(si, x_inv[k]);
                si_inv = f_mul(si_inv, x_challenges[k]);
            }
        }
        s[i] = si;
        s_inv_arr[i] = si_inv;
    }

    (s, s_inv_arr)
}

/// Computes the per-round IPA challenge scalars for a proof by replaying the
/// Fiat-Shamir transcript through the inner-product argument.
///
/// This mirrors the transcript logic inside `ipa_prove` / `ipa_fold` exactly
/// (statement point absorption followed by one `(L, R, round)` absorption per
/// round) but only extracts the `x` challenges without performing any point
/// arithmetic, keeping it cheap.
fn ipa_challenges(
    tr_ipa_init: TranscriptIPAInit,
    p0: G1Affine,
    proof: &InnerProductProof,
) -> [u256; IP_ROUNDS] {
    let mut tr = tr_ipa_init.init_ipa(&p0);
    let mut challenges = [u256::from(0u8); IP_ROUNDS];
    for round in 0..IP_ROUNDS {
        challenges[round] = tr.challenge_round(&proof.l[round], &proof.r[round]);
    }
    challenges
}

/// Derives the per-generator scalar for generator `g[i]` contributed by
/// proof `j` in the optimised flat MSM.
///
/// `a_j` is the final IPA scalar from `proof.ip_proof.a`.
/// `r_j` is the per-proof batch weight.
/// `s_ji` is `compute_ipa_scalars(..)[0][i]`.
///
/// Returns `r_j * a_j * s_ji  mod r`.
#[inline(always)]
fn compute_g_scalar(r_j: u256, a_j: u256, s_ji: u256) -> u256 {
    f_mul(r_j, f_mul(a_j, s_ji))
}

/// Derives the per-generator scalar for generator `h[i]` contributed by
/// proof `j` in the optimised flat MSM.
///
/// `b_j` is the final IPA scalar from `proof.ip_proof.b`.
/// `r_j` is the per-proof batch weight.
/// `s_inv_ji` is `compute_ipa_scalars(..)[1][i]`.
/// `y_inv_pow_i` is `y_j^{-i}` — the h_tilde weighting factor for index `i`.
///
/// The h-generator contribution in the IPA final equation is:
///   `b_j * h_fold  =  Σ_i  b_j * s_{j,i}^{-1} * y_j^{-i} * h[i]`
///
/// So the full coefficient against the original `h[i]` is:
///   `r_j * b_j * s_inv_ji * y_inv_pow_i  mod r`.
#[inline(always)]
fn compute_h_scalar(r_j: u256, b_j: u256, s_inv_ji: u256, y_inv_pow_i: u256) -> u256 {
    f_mul(r_j, f_mul(b_j, f_mul(s_inv_ji, y_inv_pow_i)))
}

/// Derives the shared batch seed from **every** field of **every** proof.
///
/// **Security (issue #569):** an earlier version absorbed only
/// `(v, a, ip_proof.l[0])` per proof before squeezing the seed.  A malicious
/// prover could therefore fix `(v, a, l[0])`, precompute the resulting weights
/// `r_j`, and then solve for the remaining proof elements (which are
/// unconstrained by the weights) to make an invalid statement pass the random
/// linear combination.  Absorbing the complete proof — the commitments
/// `v, a, s, t1, t2`, the scalars `taux, mu, t_hat`, all `l[0..IP_ROUNDS]` and
/// `r[0..IP_ROUNDS]` round points, and the final scalars `a, b` — restores the
/// Fiat-Shamir guarantee: the weights depend on data the prover must commit to
/// *before* it can learn them.
///
/// The transcript is domain-separated by its `soroban-bp-batch` label, by a
/// type tag on each absorbed value (point / scalar / index) and by the index of
/// each proof inside the batch, so that neither re-ordering a batch nor
/// re-encoding a value into a different slot leaves the seed unchanged.
///
/// Callers must validate the proofs first ([`validate_proof`]) so that only
/// canonical scalars (`< FR_MODULUS`) reach the sponge.
fn batch_seed(proofs: &[RangeProof]) -> u256 {
    let mut tr = BatchTranscript::new();
    for (j, p) in proofs.iter().enumerate() {
        tr.absorb_index(j);
        tr.absorb_point(&p.v);
        tr.absorb_point(&p.a);
        tr.absorb_point(&p.s);
        tr.absorb_point(&p.t1);
        tr.absorb_point(&p.t2);
        tr.absorb_scalar(p.taux);
        tr.absorb_scalar(p.mu);
        tr.absorb_scalar(p.t_hat);
        for k in 0..IP_ROUNDS {
            tr.absorb_point(&p.ip_proof.l[k]);
            tr.absorb_point(&p.ip_proof.r[k]);
        }
        tr.absorb_scalar(p.ip_proof.a);
        tr.absorb_scalar(p.ip_proof.b);
    }
    tr.challenge()
}

/// Optimised batch verifier (Bünz et al. flattened-MSM technique).
///
/// Instead of calling [`compute_residual`] per proof (which internally runs a
/// full `ipa_fold` per proof), this function accumulates *all* scalar
/// contributions for the shared generator bases `g[0..N]` and `h[0..N]` into
/// a single flat MSM, saving O(m-1) redundant scalar-mul setup costs.
///
/// # Cost model
/// - `m` transcript replays to extract IPA challenges               (cheap)
/// - `m * N` field multiplications to fill `g_scalars`/`h_scalars` (cheap)
/// - `m * IP_ROUNDS` point additions for the P_fold accumulation    (medium)
/// - `1` flat MSM of `2*N + 3*m + 2` base points                   (dominant)
///
/// For `m = 8` proofs and `N = 64` this is roughly 3× cheaper than 8
/// independent calls to [`verify`].
///
/// # Algebraic construction
///
/// Each proof j must satisfy two equations weighted by `r_j`:
///
/// **t-check (E1):**
/// ```text
/// r_j * [(t̂_j - δ_j)·G  +  τ_j·H  -  x²·T2  -  x·T1  -  z²·V]  =  0
/// ```
///
/// **IPA final check (E2):**
/// ```text
/// r_j * [P_fold  -  a_j·g_fold  -  b_j·h_fold  -  a_j·b_j·H]  =  0
/// ```
///
/// where `g_fold = Σ_i s_ji · g[i]`  and  `h_fold = Σ_i s_inv_ji · y⁻ⁱ · h[i]`.
///
/// Expanding and grouping by base point:
/// - `g[i]`:   coefficient = `−Σ_j r_j · a_j · s_ji`
/// - `h[i]`:   coefficient = `−Σ_j r_j · b_j · s_inv_ji · y_j^{−i}`
/// - `G`:      coefficient = `+Σ_j r_j · (t̂_j − δ_j)`
/// - `H`:      coefficient = `+Σ_j r_j · (τ_j − a_j·b_j)`
/// - `T2_j`:   coefficient = `−r_j · x_j²`
/// - `T1_j`:   coefficient = `−r_j · x_j`
/// - `V_j`:    coefficient = `−r_j · z_j²`
/// - `P_fold_j`: coefficient = `+r_j`
///
/// All accumulated into one `is_identity()` check.
fn verify_batch_optimized(gens: &Generators, proofs: &[RangeProof]) -> bool {
    if proofs.is_empty() {
        return true;
    }

    // ── Step 0: Reject non-canonical proofs up front ───────────────────────
    //
    // Off-curve points and scalars `>= FR_MODULUS` must never reach the
    // transcript or the group arithmetic (issue #569).
    for proof in proofs {
        if validate_proof(proof).is_err() {
            return false;
        }
    }

    // ── Step 1: Derive per-proof weights from a shared seed ────────────────
    //
    // The seed commits to the *entire* batch (every point and scalar of every
    // proof), so an adversary cannot fix a subset of the proof elements and
    // precompute weights that cancel the invalid terms.
    let base = batch_seed(proofs);

    // ── Step 2: Accumulate per-base-point scalars ──────────────────────────
    //
    // Shared generators:
    //   g_acc[i] = Σ_j  r_j · a_j · s_ji          (negated in final MSM)
    //   h_acc[i] = Σ_j  r_j · b_j · s_inv_ji · y_j^{-i}  (negated in final MSM)
    //
    // Shared fixed bases:
    //   g_val_sc = Σ_j  r_j · (t̂_j − δ_j)
    //   h_bld_sc = Σ_j  r_j · (τ_j + a_j·b_j)
    //
    // Per-proof variable points are accumulated directly into `batch_acc`.
    let mut g_acc = [u256::from(0u8); N];
    let mut h_acc = [u256::from(0u8); N];
    let mut g_val_sc = u256::from(0u8);
    let mut h_bld_sc = u256::from(0u8);
    let mut batch_acc = G1Projective::identity();

    for (j, proof) in proofs.iter().enumerate() {
        // r_j = SHA-256(base ‖ j) mod r — collision-resistant, unpredictable.
        let mut hasher = Sha256::new();
        hasher.update(base.to_be_bytes());
        hasher.update((j as u32).to_be_bytes());
        let hash = hasher.finalize();
        let rj = u256::from_words(
            u128::from_be_bytes(hash[0..16].try_into().unwrap()),
            u128::from_be_bytes(hash[16..32].try_into().unwrap()),
        ) % Bn254::FR_MODULUS;

        // Fiat-Shamir challenges.
        let (y, z, x, tr_ipa) = derive_challenges(proof);
        let z2 = f_mul(z, z);
        let x2 = f_mul(x, x);

        // δ_j = (z − z²)·Σy^i − z³·(2⁶⁴ − 1)
        let delta = {
            let mut yp = u256::from(1u8);
            let mut sy = u256::from(0u8);
            for _ in 0..N {
                sy = f_add(sy, yp);
                yp = f_mul(yp, y);
            }
            let vmax = f_sub(TWO64, u256::from_words(0u128, 1u128));
            let z3 = f_mul(z2, z);
            f_sub(f_mul(f_sub(z, z2), sy), f_mul(z3, vmax))
        };

        // Accumulate G and H_blind scalars (t-check terms).
        g_val_sc = f_add(g_val_sc, f_mul(rj, f_sub(proof.t_hat, delta)));
        h_bld_sc = f_add(h_bld_sc, f_mul(rj, proof.taux));

        // t-check variable points: −r_j·x²·T2, −r_j·x·T1, −r_j·z²·V.
        let neg = |s: u256| f_sub(u256::from(0u8), s);
        batch_acc = add_scaled(batch_acc, &proof.t2, f_mul(rj, neg(x2)));
        batch_acc = add_scaled(batch_acc, &proof.t1, f_mul(rj, neg(x)));
        batch_acc = add_scaled(batch_acc, &proof.v, f_mul(rj, neg(z2)));

        // Reconstruct P_j (the inner-product commitment point).
        let p_pt = compute_p(gens, &proof.a, &proof.s, y, z, x, proof.t_hat, proof.mu);

        // Replay the IPA Fiat-Shamir transcript to get per-round challenges.
        let x_chals = ipa_challenges(tr_ipa, p_pt, &proof.ip_proof);

        // Flat IPA coefficients: s[i] and s_inv[i] describe how g_fold and
        // h_fold decompose into the original generators.
        let (s, s_inv) = compute_ipa_scalars(&x_chals);

        let a_j = proof.ip_proof.a;
        let b_j = proof.ip_proof.b;

        // Accumulate shared-generator scalars.
        // h_tilde[i] = y^{-i} · h[i], so the h[i] coefficient picks up y^{-i}.
        let y_inv = f_inv(y);
        let mut y_inv_pow = u256::from(1u8); // y^{-i}; starts at y^0 = 1
        for i in 0..N {
            g_acc[i] = f_add(g_acc[i], compute_g_scalar(rj, a_j, s[i]));
            h_acc[i] = f_add(h_acc[i], compute_h_scalar(rj, b_j, s_inv[i], y_inv_pow));
            y_inv_pow = f_mul(y_inv_pow, y_inv);
        }

        // IPA −a_j·b_j contributes negatively to H_blind (matching P_fold − a·g_fold − b·h_fold − a·b·H = 0).
        h_bld_sc = f_sub(h_bld_sc, f_mul(rj, f_mul(a_j, b_j)));

        // Fold P_j by applying the IPA challenges (only IP_ROUNDS point ops).
        // This cannot be shared across proofs — each proof has a unique P_j.
        // Optimization (issue #449): batch-invert all round xk values.
        let mut xk_inv = [u256::from(0u8); IP_ROUNDS];
        batch_invert_fr(&x_chals, &mut xk_inv);
        let mut p_fold = G1Projective::from(p_pt);
        for round in 0..IP_ROUNDS {
            let lp = proof.ip_proof.l[round];
            let rp = proof.ip_proof.r[round];
            let xk = x_chals[round];
            let xk_i = xk_inv[round];
            p_fold = add_scaled(p_fold, &lp, f_mul(xk, xk));
            p_fold = add_scaled(p_fold, &rp, f_mul(xk_i, xk_i));
        }
        // +r_j · P_fold (the IPA equation says P_fold = a·g_fold + b·h_fold + ab·H;
        // the g/h/H contributions are already captured; P_fold appears positive).
        batch_acc = add_scaled(batch_acc, &p_fold.to_affine(), rj);
    }

    // ── Step 3: Single flat MSM ────────────────────────────────────────────
    //
    // g/h contributions enter negated: the IPA equation is
    //   P_fold − a·g_fold − b·h_fold − ab·H = 0
    // so g_acc[i] (which is +r_j·a_j·s_ji) must be subtracted.
    let neg_sc = |s: u256| f_sub(u256::from(0u8), s);

    // Fixed base points.
    let mut total = G1Projective::from(G_VALUE.scalar_mul(g_val_sc));
    total = add_scaled(total, &gens.h_blind, h_bld_sc);

    // Shared generators (negated).
    for i in 0..N {
        total = add_scaled(total, &gens.g[i], neg_sc(g_acc[i]));
        total = add_scaled(total, &gens.h[i], neg_sc(h_acc[i]));
    }

    // Per-proof variable points (T1, T2, V, P_fold — already sign-correct).
    total = total.add(&batch_acc);

    total.is_identity()
}

/// Verify a batch of range proofs via the optimised flat-MSM technique.
///
/// All per-proof residual equations are collapsed into a single multi-scalar
/// multiplication using independent Fiat-Shamir-derived weights, so the cost
/// grows sub-linearly compared with `m` independent [`verify`] calls.
///
/// # Correctness guarantee
/// A random linear combination of valid equations is valid; a combination that
/// includes at least one invalid equation is invalid except with negligible
/// probability (the probability that randomly-chosen weights exactly cancel the
/// invalid contribution is at most `m/|Fr|`).
pub fn verify_batch(gens: &Generators, proofs: &[RangeProof]) -> bool {
    verify_batch_optimized(gens, proofs)
}

// ===========================================================================
// BatchVerifyContext — ergonomic incremental proof accumulation
// ===========================================================================

/// Maximum number of proofs that a [`BatchVerifyContext`] can hold before it
/// must be flushed. Sized conservatively to fit in Soroban's 64 KB stack.
pub const MAX_BATCH: usize = 32;

/// An accumulator that lets callers add proofs one at a time and then verify
/// the whole batch in a single optimised MSM.
///
/// # Example
/// ```ignore
/// let mut ctx = BatchVerifyContext::new();
/// ctx.add(proof_a);
/// ctx.add(proof_b);
/// assert!(ctx.verify(&gens));
/// ```
pub struct BatchVerifyContext {
    proofs: [RangeProof; MAX_BATCH],
    len: usize,
}

impl BatchVerifyContext {
    /// Create an empty accumulator.
    pub fn new() -> Self {
        // SAFETY: RangeProof is Copy+PartialEq; zero-initialising via the
        // identity point for all fields is a valid (though meaningless) value.
        Self {
            proofs: [RangeProof {
                v: IDENTITY,
                a: IDENTITY,
                s: IDENTITY,
                t1: IDENTITY,
                t2: IDENTITY,
                taux: u256::from(0u8),
                mu: u256::from(0u8),
                t_hat: u256::from(0u8),
                ip_proof: InnerProductProof {
                    l: [IDENTITY; IP_ROUNDS],
                    r: [IDENTITY; IP_ROUNDS],
                    a: u256::from(0u8),
                    b: u256::from(0u8),
                },
            }; MAX_BATCH],
            len: 0,
        }
    }

    /// Add a proof to the accumulator.
    ///
    /// Returns `Err(())` if the context is already full (see [`MAX_BATCH`]).
    #[allow(clippy::result_unit_err)]
    pub fn add(&mut self, proof: RangeProof) -> Result<(), ()> {
        if self.len >= MAX_BATCH {
            return Err(());
        }
        self.proofs[self.len] = proof;
        self.len += 1;
        Ok(())
    }

    /// Returns the number of proofs currently held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no proofs have been added yet.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Verify all accumulated proofs in a single batched MSM.
    ///
    /// Does **not** reset the context; call [`clear`][Self::clear] afterwards
    /// if you want to reuse the accumulator.
    pub fn verify(&self, gens: &Generators) -> bool {
        verify_batch_optimized(gens, &self.proofs[..self.len])
    }

    /// Remove all proofs from the accumulator.
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl Default for BatchVerifyContext {
    fn default() -> Self {
        Self::new()
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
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
