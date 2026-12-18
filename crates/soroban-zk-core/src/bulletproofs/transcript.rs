//! Fiat-Shamir transcript state machines for Bulletproofs range proofs and
//! batch verification.

use super::RangeProof;
use crate::G1Affine;
use ethnum::u256;

// ===========================================================================
// Fiat-Shamir transcript (Poseidon2 sponge)
// ===========================================================================

use crate::poseidon2;

/// A Fiat-Shamir transcript state machine tailored for Bulletproofs.
/// It uses a Poseidon2 sponge and enforces the correct order of absorption.
pub struct TranscriptInit {
    sponge: poseidon2::Poseidon2Sponge,
}

pub(super) fn nonzero_challenge(mut squeeze: impl FnMut() -> u256) -> u256 {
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
    pub(super) fn challenge(&mut self) -> u256 {
        nonzero_challenge(|| self.sponge.squeeze())
    }
}

impl Default for BatchTranscript {
    fn default() -> Self {
        Self::new()
    }
}

/// Derives the range-proof Fiat-Shamir challenges `(y, z, x)` identically for
/// prover and verifier.
pub(super) fn derive_challenges(proof: &RangeProof) -> (u256, u256, u256, TranscriptIPAInit) {
    let tr = TranscriptInit::new();
    let (y, z, tr_ph2) = tr.commit_phase1(&proof.v, &proof.a, &proof.s);
    let (x, tr_ipa) = tr_ph2.commit_phase2(&proof.t1, &proof.t2);
    (y, z, x, tr_ipa)
}
