// SPDX-License-Identifier: Apache-2.0
use ethnum::u256;
use soroban_zk_core::{
    bulletproofs::{BulletproofProof, BULLETPROOF_BYTES},
    plonk::{PlonkProof, PLONK_PROOF_BYTES},
    Bn254, G1Affine, ZkError,
};

fn append_generator(bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&u256::from(1u8).to_be_bytes());
    bytes.extend_from_slice(&u256::from(2u8).to_be_bytes());
}

fn append_scalar(bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&[0; 32]);
}

fn plonk_vector() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PLONK_PROOF_BYTES);
    for _ in 0..9 {
        append_generator(&mut bytes);
    }
    for _ in 0..8 {
        append_scalar(&mut bytes);
    }
    bytes
}

fn bulletproof_vector() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(BULLETPROOF_BYTES);
    for _ in 0..134 {
        append_generator(&mut bytes);
    }
    for _ in 0..3 {
        append_scalar(&mut bytes);
    }
    for _ in 0..12 {
        append_generator(&mut bytes);
    }
    for _ in 0..2 {
        append_scalar(&mut bytes);
    }
    bytes
}

#[test]
#[cfg_attr(miri, ignore)]
fn plonk_proof_deserialization_accepts_test_vector_and_rejects_malformed_data() {
    let bytes = plonk_vector();
    let proof = PlonkProof::from_bytes(&bytes).expect("generator vector should decode");
    assert_eq!(
        proof.wire_commitments[0],
        G1Affine {
            x: u256::from(1u8),
            y: u256::from(2u8),
        }
    );
    assert_eq!(
        PlonkProof::from_bytes(&bytes[..bytes.len() - 1]),
        Err(ZkError::DeserializationError)
    );

    let mut invalid_point = bytes.clone();
    invalid_point[..32].copy_from_slice(&Bn254::FQ_MODULUS.to_be_bytes());
    assert_eq!(
        PlonkProof::from_bytes(&invalid_point),
        Err(ZkError::DeserializationError)
    );

    let mut invalid_scalar = bytes;
    invalid_scalar[9 * 64..9 * 64 + 32].copy_from_slice(&Bn254::FR_MODULUS.to_be_bytes());
    assert_eq!(
        PlonkProof::from_bytes(&invalid_scalar),
        Err(ZkError::DeserializationError)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn bulletproof_deserialization_accepts_test_vector_and_rejects_malformed_data() {
    let bytes = bulletproof_vector();
    let proof = BulletproofProof::from_bytes(&bytes).expect("generator vector should decode");
    assert_eq!(
        proof.commitment(),
        G1Affine {
            x: u256::from(1u8),
            y: u256::from(2u8),
        }
    );
    assert!(matches!(
        BulletproofProof::from_bytes(&bytes[..bytes.len() - 1]),
        Err(ZkError::DeserializationError)
    ));

    let mut invalid_point = bytes.clone();
    invalid_point[..32].copy_from_slice(&Bn254::FQ_MODULUS.to_be_bytes());
    assert!(matches!(
        BulletproofProof::from_bytes(&invalid_point),
        Err(ZkError::DeserializationError)
    ));

    let mut invalid_scalar = bytes;
    invalid_scalar[146 * 64..146 * 64 + 32].copy_from_slice(&Bn254::FR_MODULUS.to_be_bytes());
    assert!(matches!(
        BulletproofProof::from_bytes(&invalid_scalar),
        Err(ZkError::DeserializationError)
    ));
}
