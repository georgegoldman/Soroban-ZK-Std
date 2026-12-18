//! Bulletproofs 64-bit range-proof prover (gated behind eature = "prover"
//! or cfg(test)).

use super::*;
use crate::ZkError;

/// Proves `P = <a, g> + <b, h> + (a*b)*Q` by recursive folding.
pub(super) fn ipa_prove(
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
