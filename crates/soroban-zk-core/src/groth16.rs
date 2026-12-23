use ark_bn254::{Bn254, Fr};
use ark_groth16::prepare_verifying_key;

pub use ark_groth16::{Proof, VerifyingKey};

pub struct Groth16Verifier {
    vk: VerifyingKey<Bn254>,
}

impl Groth16Verifier {
    pub fn new(vk: VerifyingKey<Bn254>) -> Self {
        Self { vk }
    }

    pub fn verify(
        &self,
        proof: &Proof<Bn254>,
        public_inputs: &[Fr],
    ) -> Result<bool, ark_groth16::VerificationError> {
        let pvk = prepare_verifying_key(&self.vk);
        ark_groth16::verify_proof(&pvk, proof, public_inputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::{G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};

    /// Constructs a mathematically valid `(VerifyingKey, Proof, public_inputs)`
    /// tuple satisfying the Groth16 pairing equation:
    /// `e(A, B) == e(alpha, beta) * e(L, gamma) * e(C, delta)`.
    ///
    /// With `alpha = G1`, `beta = gamma = delta = G2`, `gamma_abc = [G1, G1]`,
    /// and public input `x = 1`: `L = G1 + 1*G1 = 2*G1`.
    /// Setting `A = 5*G1`, `B = G2`, `C = 2*G1` gives
    /// `e(5*G1, G2) == e(G1, G2) * e(2*G1, G2) * e(2*G1, G2)`.
    fn valid_fixture() -> (Groth16Verifier, Proof<Bn254>, Vec<Fr>) {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let vk = VerifyingKey::<Bn254> {
            alpha_g1: g1,
            beta_g2: g2,
            gamma_g2: g2,
            delta_g2: g2,
            gamma_abc_g1: vec![g1, g1],
        };

        let proof = Proof::<Bn254> {
            a: (g1.into_group() * Fr::from(5u64)).into_affine(),
            b: g2,
            c: (g1.into_group() * Fr::from(2u64)).into_affine(),
        };

        let public_inputs = vec![Fr::from(1u64)];
        (Groth16Verifier::new(vk), proof, public_inputs)
    }

    #[test]
    fn valid_proof_verifies() {
        let (verifier, proof, inputs) = valid_fixture();
        assert_eq!(verifier.verify(&proof, &inputs), Ok(true));
    }

    #[test]
    fn tampered_proof_a_rejected() {
        let (verifier, mut proof, inputs) = valid_fixture();
        proof.a = -proof.a;
        assert_eq!(verifier.verify(&proof, &inputs), Ok(false));
    }

    #[test]
    fn tampered_proof_b_rejected() {
        let (verifier, mut proof, inputs) = valid_fixture();
        proof.b = -proof.b;
        assert_eq!(verifier.verify(&proof, &inputs), Ok(false));
    }

    #[test]
    fn tampered_proof_c_rejected() {
        let (verifier, mut proof, inputs) = valid_fixture();
        proof.c = -proof.c;
        assert_eq!(verifier.verify(&proof, &inputs), Ok(false));
    }

    #[test]
    fn wrong_public_input_counts_rejected_without_panic() {
        let (verifier, proof, _) = valid_fixture();

        // Too few public inputs (expected 1, passed 0)
        assert!(verifier.verify(&proof, &[]).is_err());

        // Too many public inputs (expected 1, passed 2)
        assert!(verifier
            .verify(&proof, &[Fr::from(1u64), Fr::from(2u64)])
            .is_err());
    }
}
