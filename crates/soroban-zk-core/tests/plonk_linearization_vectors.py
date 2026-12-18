#!/usr/bin/env python3
"""Independent reference computation of PLONK linearization test vectors over BN254 Fr.

Computes the exact expected outputs of `evaluate_linearization` in
`crates/soroban-zk-core/src/plonk.rs` using Python's arbitrary-precision
modular arithmetic:

    r_gate = a*q_l + b*q_r + c*q_o + a*b*q_m + q_c
    B0     = (a + beta*zeta + gamma)
           * (b + beta*k1*zeta + gamma)
           * (c + beta*k2*zeta + gamma)
    B1     = (a + beta*s1 + gamma)
           * (b + beta*s2 + gamma)
           * beta * z_omega
    r_perm = B0*z_zeta - B1*s3_zeta
    L1     = (zeta^n - 1) / (n * (zeta - 1))
    r      = r_gate + alpha*r_perm + alpha^2*L1*z_zeta   (all mod Fr)

Run:
    python3 crates/soroban-zk-core/tests/plonk_linearization_vectors.py
"""

# BN254 scalar field modulus r (Fr)
R = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001


def evaluate_linearization(
    *,
    a: int,
    b: int,
    c: int,
    s1: int,
    s2: int,
    z_omega: int,
    alpha: int,
    beta: int,
    gamma: int,
    zeta: int,
    q_l: int,
    q_r: int,
    q_o: int,
    q_m: int,
    q_c: int,
    z_zeta: int,
    s_sigma3_zeta: int,
    n: int,
    k1: int,
    k2: int,
) -> int:
    r_gate = (a * q_l + b * q_r + c * q_o + a * b * q_m + q_c) % R

    t0 = (a + beta * zeta + gamma) % R
    t1 = (b + beta * k1 * zeta + gamma) % R
    t2 = (c + beta * k2 * zeta + gamma) % R
    b0 = (t0 * t1 * t2) % R

    u0 = (a + beta * s1 + gamma) % R
    u1 = (b + beta * s2 + gamma) % R
    b1 = (u0 * u1 * beta * z_omega) % R

    r_perm = (b0 * z_zeta - b1 * s_sigma3_zeta) % R

    num = (pow(zeta, n, R) - 1) % R
    den = (n * (zeta - 1)) % R
    assert den != 0, "L1 denominator must be non-zero"
    l1 = (num * pow(den, -1, R)) % R

    return (r_gate + alpha * r_perm + pow(alpha, 2, R) * l1 * z_zeta) % R


def fmt_u256_words(val: int) -> str:
    hi = (val >> 128) & ((1 << 128) - 1)
    lo = val & ((1 << 128) - 1)
    return f"u256::from_words(0x{hi:032x}_u128, 0x{lo:032x}_u128)"


VECTORS = {
    "lin_fixture_alpha_3": dict(
        a=2,
        b=3,
        c=4,
        s1=5,
        s2=6,
        z_omega=7,
        alpha=3,
        beta=11,
        gamma=13,
        zeta=17,
        q_l=1,
        q_r=1,
        q_o=1,
        q_m=1,
        q_c=9,
        z_zeta=19,
        s_sigma3_zeta=23,
        n=4,
        k1=29,
        k2=31,
    ),
    "tiny_domain_wraparound": dict(
        a=1,
        b=2,
        c=3,
        s1=10,
        s2=20,
        z_omega=30,
        alpha=5,
        beta=7,
        gamma=11,
        zeta=2,
        q_l=4,
        q_r=5,
        q_o=6,
        q_m=7,
        q_c=8,
        z_zeta=1,
        s_sigma3_zeta=50,
        n=4,
        k1=2,
        k2=3,
    ),
    "near_modulus_elements": dict(
        a=R - 1,
        b=R - 2,
        c=R - 3,
        s1=R - 5,
        s2=R - 7,
        z_omega=R - 11,
        alpha=R - 13,
        beta=R - 17,
        gamma=R - 19,
        zeta=R - 23,
        q_l=R - 29,
        q_r=R - 31,
        q_o=R - 37,
        q_m=R - 41,
        q_c=R - 43,
        z_zeta=R - 47,
        s_sigma3_zeta=R - 53,
        n=8,
        k1=R - 59,
        k2=R - 61,
    ),
}


def main() -> None:
    for name, params in VECTORS.items():
        res = evaluate_linearization(**params)
        print(f"{name}:")
        print(f"  hex   = 0x{res:064x}")
        print(f"  words = {fmt_u256_words(res)}")


if __name__ == "__main__":
    main()
