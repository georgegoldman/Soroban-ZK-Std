use ark_bn254::G1Affine as ArkG1Affine;
use ark_ec::AffineRepr;
use ark_ff::Zero;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ethnum::u256;
use soroban_zk_core::{Bn254, G1Affine, G2Projective};

#[test]
fn g1_compressed_matches_arkworks_generator_and_infinity() {
    let ark = ArkG1Affine::generator();
    let mut expected = Vec::new();
    ark.serialize_compressed(&mut expected).unwrap();

    let local = G1Affine {
        x: u256::from(1u8),
        y: u256::from(2u8),
    };
    assert_eq!(local.to_compressed_bytes().as_slice(), expected.as_slice());
    assert_eq!(
        ArkG1Affine::deserialize_compressed(expected.as_slice()).unwrap(),
        ark
    );
    let decoded = G1Affine::from_compressed_bytes(&local.to_compressed_bytes()).unwrap();
    assert_eq!(decoded, local);

    let negative_ark = -ark;
    let negative_local = G1Affine {
        x: local.x,
        y: Bn254::sub_fq(u256::from(0u8), local.y),
    };
    let mut negative_expected = Vec::new();
    negative_ark
        .serialize_compressed(&mut negative_expected)
        .unwrap();
    assert_eq!(
        negative_local.to_compressed_bytes().as_slice(),
        negative_expected.as_slice()
    );
    assert_eq!(
        G1Affine::from_compressed_bytes(&negative_local.to_compressed_bytes()),
        Ok(negative_local)
    );

    let mut infinity = Vec::new();
    ArkG1Affine::zero()
        .serialize_compressed(&mut infinity)
        .unwrap();
    let local_infinity = G1Affine {
        x: u256::from(0u8),
        y: u256::from(0u8),
    };
    assert_eq!(
        local_infinity.to_compressed_bytes().as_slice(),
        infinity.as_slice()
    );
    assert!(
        ArkG1Affine::deserialize_compressed(infinity.as_slice())
            .unwrap()
            .is_zero()
    );
    assert_eq!(
        G1Affine::from_compressed_bytes(&local_infinity.to_compressed_bytes()),
        Ok(local_infinity)
    );
}

#[test]
fn g1_compressed_rejects_noncanonical_and_reserved_flags() {
    assert!(G1Affine::from_compressed_bytes(&[0xff; 32]).is_err());
    let mut reserved = [0u8; 32];
    reserved[31] = 0xc0;
    assert!(G1Affine::from_compressed_bytes(&reserved).is_err());
}

#[test]
fn fr_tonelli_shanks_handles_squares_and_nonresidues() {
    assert_eq!(
        Bn254::sqrt_fr(u256::from(0u8)),
        Some(u256::from(0u8))
    );
    let root = Bn254::sqrt_fr(u256::from(4u8)).unwrap();
    assert_eq!(Bn254::mul(root, root), u256::from(4u8));

    let non_residue = (2u64..100)
        .map(u256::from)
        .find(|value| Bn254::legendre_fr(*value) == -1)
        .unwrap();
    assert_eq!(Bn254::sqrt_fr(non_residue), None);
    assert_eq!(Bn254::sqrt_fr(Bn254::FR_MODULUS), None);
}

#[test]
fn fq2_inverse_and_square_root_round_trip() {
    let value = (u256::from(7u8), u256::from(11u8));
    let inverse = Bn254::fq2_inv(value);
    assert_eq!(
        Bn254::fq2_mul(value, inverse),
        (u256::from(1u8), u256::from(0u8))
    );

    let square = Bn254::fq2_sq(value);
    let root = Bn254::fq2_sqrt(square).unwrap();
    assert_eq!(Bn254::fq2_sq(root), square);
    assert_eq!(
        Bn254::fq2_sqrt((u256::from(0u8), u256::from(0u8))),
        Some((u256::from(0u8), u256::from(0u8)))
    );
}

fn ark_fq_to_u256(value: ark_bn254::Fq) -> u256 {
    use ark_ff::BigInteger;

    let encoded = value.into_bigint().to_bytes_be();
    let mut bytes = [0u8; 32];
    bytes[32 - encoded.len()..].copy_from_slice(&encoded);
    u256::from_be_bytes(bytes)
}

#[test]
fn g2_projective_finite_point_converts_to_affine() {
    use ark_bn254::G2Affine as ArkG2Affine;

    let ark = ArkG2Affine::generator();
    let affine = soroban_zk_core::G2Affine {
        x: (ark_fq_to_u256(ark.x.c0), ark_fq_to_u256(ark.x.c1)),
        y: (ark_fq_to_u256(ark.y.c0), ark_fq_to_u256(ark.y.c1)),
    };
    let z = (u256::from(2u8), u256::from(3u8));
    let z2 = Bn254::fq2_sq(z);
    let z3 = Bn254::fq2_mul(z2, z);
    let projective = G2Projective {
        x: Bn254::fq2_mul(affine.x, z2),
        y: Bn254::fq2_mul(affine.y, z3),
        z,
    };
    assert_eq!(projective.to_affine(), affine);
}

#[test]
fn legendre_symbols_cover_zero_square_and_nonresidue() {
    assert_eq!(Bn254::legendre_fq(u256::from(0u8)), 0);
    assert_eq!(Bn254::legendre_fq(u256::from(1u8)), 1);
    assert_eq!(Bn254::legendre_fr(u256::from(0u8)), 0);
    assert_eq!(Bn254::legendre_fr(u256::from(1u8)), 1);

    let non_residue = (2u64..100)
        .map(u256::from)
        .find(|value| Bn254::legendre_fq(*value) == -1)
        .unwrap();
    assert_eq!(Bn254::legendre_fq(non_residue), -1);
}

#[test]
fn g2_projective_identity_converts_to_affine_identity() {
    let affine = G2Projective::identity().to_affine();
    assert_eq!(affine.x, (u256::from(0u8), u256::from(0u8)));
    assert_eq!(affine.y, (u256::from(0u8), u256::from(0u8)));
}
