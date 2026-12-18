//! Bulletproofs 64-bit range-proof verifier, proof validation, and batch
//! verification engine.

use super::transcript::derive_challenges;
use super::*;
#[cfg(test)]
use crate::poseidon2;

/// Folds the generators of an inner-product argument and returns the final
/// base points `g[0]`, `h[0]` together with the folded commitment `p` and the
/// claimed final scalars `a`, `b` from `proof`. The caller checks
/// `p == a*g[0] + b*h[0] + (a*b)*Q`.
///
/// **Optimization (issue #449)**: The original code called `f_inv(x)` once
/// per round (IP_ROUNDS inversions total).  We now batch-invert all round
/// challenges at once (Montgomery's trick), saving (IP_ROUNDS − 1) × ~5.5 M
/// ≈ **27.5 M instructions** per `ipa_fold` call.
pub(super) fn ipa_fold(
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
pub(super) fn ipa_verify(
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
pub(super) fn compute_ipa_scalars(x_challenges: &[u256; IP_ROUNDS]) -> ([u256; N], [u256; N]) {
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
pub(super) fn ipa_challenges(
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
pub(super) fn compute_g_scalar(r_j: u256, a_j: u256, s_ji: u256) -> u256 {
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
pub(super) fn compute_h_scalar(r_j: u256, b_j: u256, s_inv_ji: u256, y_inv_pow_i: u256) -> u256 {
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
pub(super) fn batch_seed(proofs: &[RangeProof]) -> u256 {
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
