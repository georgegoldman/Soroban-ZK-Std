//! Noir / Barretenberg UltraHonk verifier (Issue #574).
//!
//! This module verifies non-ZK, non-recursive Barretenberg `UltraKeccakFlavor`
//! proofs on BN254 as produced by Noir `nargo` + `bb` (target: bb v0.87.0).
//! The layout, Fiat-Shamir transcript, 26-relation Sumcheck and Shplemini
//! (Gemini + Shplonk + KZG) reduction match Barretenberg's native verifier:
//!
//! 1. [`parse_verification_key`] parses the 1,760-byte `UltraKeccakFlavor`
//!    verification key (4 big-endian `u64` header words + 27 G1 commitments).
//! 2. [`parse_proof`] parses the 14,592-byte proof (456 field words, with G1
//!    points encoded as four 32-byte `(lo136, hi118)` limbs per coordinate).
//! 3. [`generate_ultrahonk_challenges`] replays the Oink + Sumcheck + Gemini +
//!    Shplonk transcript with either Keccak-256 (bit-compatible with
//!    Barretenberg's `UltraKeccakFlavor`) or the crate's Poseidon2 sponge.
//! 4. The Sumcheck rounds check `S_i(0) + S_i(1)` and barycentrically evaluate
//!    each round univariate; the final target is compared against the batched
//!    26-subrelation Honk relation.
//! 5. The Shplemini reduction folds the unshifted and shifted claims, Gemini
//!    fold evaluations, the constant term and the KZG quotient into one G1
//!    MSM, then performs a single two-pair [`pairing_check`].
//!
//! All parsing and verification paths are `no_std`, bounded, and return
//! [`Result<T, ZkError>`]; hostile bytes are rejected before any host call.

use alloc::vec::Vec as Buffer;
use ethnum::u256;
use soroban_sdk::crypto::bn254::{Bn254Fr as SdkFr, Bn254G1Affine as SdkG1Affine};
use soroban_sdk::{Bytes, BytesN, Env, Vec as HostVec, U256};
use soroban_zk_core::sumcheck::{batch_inverse, check_round_sum, evaluate_univariate};
use soroban_zk_core::{poseidon2, Bn254, G1Affine, ZkError};

use crate::pairing::{pairing_check, G2Affine};

// ── Protocol sizes ──────────────────────────────────────────────────────────

/// Serialized proof size in bytes (456 BN254 words).
pub const ULTRAHONK_PROOF_BYTES: usize = 14_592;
/// Serialized proof size in 32-byte field words.
pub const ULTRAHONK_PROOF_FIELDS: usize = 456;
/// Serialized `UltraKeccakFlavor` verification-key size in bytes.
pub const ULTRAHONK_VK_BYTES: usize = 1_760;
/// Maximum supported `log2(circuit_size)` (Barretenberg pads to 28 rounds).
pub const MAX_LOG_N: usize = 28;
/// Number of evaluations sent per Sumcheck round univariate (degree 7).
pub const NUM_UNIVARIATE_EVALS: usize = 8;
/// Number of Sumcheck entities (35 unshifted + 5 to-be-shifted).
pub const NUM_ENTITIES: usize = 40;
/// Number of unshifted entities.
pub const NUM_UNSHIFTED_ENTITIES: usize = 35;
/// Number of shifted entities.
pub const NUM_SHIFTED_ENTITIES: usize = 5;
/// Number of Honk subrelations.
pub const NUM_SUBRELATIONS: usize = 26;
/// Number of independent alpha batching challenges (`NUM_SUBRELATIONS - 1`).
pub const NUM_ALPHAS: usize = 25;
/// Number of pairing-point objects carried in the proof public inputs.
pub const PAIRING_POINTS_SIZE: usize = 16;
/// Number of G1 commitments in the verification key.
pub const NUM_VK_COMMITMENTS: usize = 27;

const _: () = assert!(ULTRAHONK_PROOF_BYTES == ULTRAHONK_PROOF_FIELDS * 32);
const _: () = assert!(NUM_SUBRELATIONS == NUM_ALPHAS + 1);

/// Wire indices of the 40 UltraHonk entities in `sumcheck_evaluations`.
pub mod wire {
    pub const Q_M: usize = 0;
    pub const Q_C: usize = 1;
    pub const Q_L: usize = 2;
    pub const Q_R: usize = 3;
    pub const Q_O: usize = 4;
    pub const Q_4: usize = 5;
    pub const Q_LOOKUP: usize = 6;
    pub const Q_ARITH: usize = 7;
    pub const Q_RANGE: usize = 8;
    pub const Q_ELLIPTIC: usize = 9;
    pub const Q_AUX: usize = 10;
    pub const Q_POSEIDON2_EXTERNAL: usize = 11;
    pub const Q_POSEIDON2_INTERNAL: usize = 12;
    pub const SIGMA1: usize = 13;
    pub const SIGMA2: usize = 14;
    pub const SIGMA3: usize = 15;
    pub const SIGMA4: usize = 16;
    pub const ID1: usize = 17;
    pub const ID2: usize = 18;
    pub const ID3: usize = 19;
    pub const ID4: usize = 20;
    pub const TABLE1: usize = 21;
    pub const TABLE2: usize = 22;
    pub const TABLE3: usize = 23;
    pub const TABLE4: usize = 24;
    pub const LAGRANGE_FIRST: usize = 25;
    pub const LAGRANGE_LAST: usize = 26;
    pub const W_L: usize = 27;
    pub const W_R: usize = 28;
    pub const W_O: usize = 29;
    pub const W_4: usize = 30;
    pub const Z_PERM: usize = 31;
    pub const LOOKUP_INVERSES: usize = 32;
    pub const LOOKUP_READ_COUNTS: usize = 33;
    pub const LOOKUP_READ_TAGS: usize = 34;
    pub const W_L_SHIFT: usize = 35;
    pub const W_R_SHIFT: usize = 36;
    pub const W_O_SHIFT: usize = 37;
    pub const W_4_SHIFT: usize = 38;
    pub const Z_PERM_SHIFT: usize = 39;
}

// ── Types ───────────────────────────────────────────────────────────────────

/// Parsed `UltraKeccakFlavor` verification key.
///
/// `commitments` follows Barretenberg's `PrecomputedEntities` order:
/// `q_m, q_c, q_l, q_r, q_o, q_4, q_lookup, q_arith, q_delta_range, q_elliptic,
/// q_aux, q_poseidon2_external, q_poseidon2_internal, s1..s4, id1..id4,
/// t1..t4, lagrange_first, lagrange_last`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UltraHonkVerificationKey {
    pub circuit_size: u64,
    pub log_circuit_size: u64,
    pub public_inputs_size: u64,
    pub pub_inputs_offset: u64,
    pub commitments: [G1Affine; NUM_VK_COMMITMENTS],
}

/// Parsed Barretenberg UltraHonk proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UltraHonkProof {
    pub pairing_point_object: [u256; PAIRING_POINTS_SIZE],
    pub w1: G1Affine,
    pub w2: G1Affine,
    pub w3: G1Affine,
    pub lookup_read_counts: G1Affine,
    pub lookup_read_tags: G1Affine,
    pub w4: G1Affine,
    pub lookup_inverses: G1Affine,
    pub z_perm: G1Affine,
    pub sumcheck_univariates: [[u256; NUM_UNIVARIATE_EVALS]; MAX_LOG_N],
    pub sumcheck_evaluations: [u256; NUM_ENTITIES],
    pub gemini_fold_comms: [G1Affine; MAX_LOG_N - 1],
    pub gemini_a_evaluations: [u256; MAX_LOG_N],
    pub shplonk_q: G1Affine,
    pub kzg_quotient: G1Affine,
}

/// Relation parameters produced by the Oink transcript rounds.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RelationParameters {
    pub eta: u256,
    pub eta_two: u256,
    pub eta_three: u256,
    pub beta: u256,
    pub gamma: u256,
    pub public_inputs_delta: u256,
}

/// All Fiat-Shamir challenges of the UltraHonk protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UltraHonkChallenges {
    pub relation_parameters: RelationParameters,
    pub alphas: [u256; NUM_ALPHAS],
    pub gate_challenges: [u256; MAX_LOG_N],
    pub sumcheck_challenges: [u256; MAX_LOG_N],
    pub rho: u256,
    pub gemini_r: u256,
    pub shplonk_nu: u256,
    pub shplonk_z: u256,
}

/// Hash function used by the Fiat-Shamir transcript.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum UltraHonkHash {
    /// Barretenberg `UltraKeccakFlavor` transcript (Keccak-256 host function).
    Keccak,
    /// Domain-separated Poseidon2 sponge over the same transcript encoding.
    Poseidon2,
}

/// Default (non-recursive) pairing-point object of bb v0.87, as sixteen 68-bit
/// limbs serialized in the first 16 proof words.
const DEFAULT_PAIRING_POINTS: [u128; PAIRING_POINTS_SIZE] = [
    0x42ab5d6d1986846cf,
    0xb75c020998797da78,
    0x5a107acb64952eca,
    0x31e97a575e9d,
    0xb5666547acf8bd5a4,
    0xc410db10a01750aeb,
    0xd722669117f9758a4,
    0x178cbf4206471,
    0xe91b8a11e7842c38,
    0x7fd51009034b3357f,
    0x9889939f81e9c7402,
    0xf94656a2ca48,
    0x6fb128b46c1ddb67f,
    0x93fe27776f50224bd,
    0x4a0c80c0da527a081,
    0x1b52c2020d746,
];

/// BN254 G2 structured reference string `[x]_2` used by KZG
/// (`Barretenberg vk.g2_x`), encoded as EIP-197 `x1 || x0 || y1 || y0`.
const SRS_G2_BYTES: [u8; 128] = [
    0x26, 0x0e, 0x01, 0xb2, 0x51, 0xf6, 0xf1, 0xc7, 0xe7, 0xff, 0x4e, 0x58, 0x07, 0x91, 0xde, 0xe8,
    0xea, 0x51, 0xd8, 0x7a, 0x35, 0x8e, 0x03, 0x8b, 0x4e, 0xfe, 0x30, 0xfa, 0xc0, 0x93, 0x83, 0xc1,
    0x01, 0x18, 0xc4, 0xd5, 0xb8, 0x37, 0xbc, 0xc2, 0xbc, 0x89, 0xb5, 0xb3, 0x98, 0xb5, 0x97, 0x4e,
    0x9f, 0x59, 0x44, 0x07, 0x3b, 0x32, 0x07, 0x8b, 0x7e, 0x23, 0x1f, 0xec, 0x93, 0x88, 0x83, 0xb0,
    0x04, 0xfc, 0x63, 0x69, 0xf7, 0x11, 0x0f, 0xe3, 0xd2, 0x51, 0x56, 0xc1, 0xbb, 0x9a, 0x72, 0x85,
    0x9c, 0xf2, 0xa0, 0x46, 0x41, 0xf9, 0x9b, 0xa4, 0xee, 0x41, 0x3c, 0x80, 0xda, 0x6a, 0x5f, 0xe4,
    0x22, 0xfe, 0xbd, 0xa3, 0xc0, 0xc0, 0x63, 0x2a, 0x56, 0x47, 0x5b, 0x42, 0x14, 0xe5, 0x61, 0x5e,
    0x11, 0xe6, 0xdd, 0x3f, 0x96, 0xe6, 0xce, 0xa2, 0x85, 0x4a, 0x87, 0xd4, 0xda, 0xcc, 0x5e, 0x55,
];

// ── Small field helpers ─────────────────────────────────────────────────────

#[inline(always)]
fn fzero() -> u256 {
    u256::from(0u8)
}

#[inline(always)]
fn fone() -> u256 {
    u256::from(1u8)
}

#[inline(always)]
fn fsmall(value: u64) -> u256 {
    u256::from(value)
}

#[inline(always)]
fn fadd(a: u256, b: u256) -> u256 {
    Bn254::add(a, b)
}

#[inline(always)]
fn fsub(a: u256, b: u256) -> u256 {
    Bn254::sub(a, b)
}

#[inline(always)]
fn fmul(a: u256, b: u256) -> u256 {
    Bn254::mul(a, b)
}

#[inline(always)]
fn fpow5(x: u256) -> u256 {
    let x2 = fmul(x, x);
    fmul(fmul(x2, x2), x)
}

#[inline(always)]
fn is_identity(point: &G1Affine) -> bool {
    point.x == fzero() && point.y == fzero()
}

// ── Byte parsing ────────────────────────────────────────────────────────────

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], ZkError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(ZkError::DeserializationError)?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(ZkError::DeserializationError)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        self.offset = end;
        Ok(out)
    }

    fn fr(&mut self) -> Result<u256, ZkError> {
        let word = self.take::<32>()?;
        let value = u256::from_be_bytes(word);
        if Bn254::is_valid_scalar(value) {
            Ok(value)
        } else {
            Err(ZkError::DeserializationError)
        }
    }

    fn g1_proof(&mut self) -> Result<G1Affine, ZkError> {
        let chunk = self.take::<128>()?;
        parse_proof_g1_chunk(&chunk)
    }

    fn g1_vk(&mut self) -> Result<G1Affine, ZkError> {
        let chunk = self.take::<64>()?;
        parse_vk_g1_chunk(&chunk)
    }
}

fn bytes_are(bytes: &[u8; 32], fill: u8) -> bool {
    bytes.iter().all(|&b| b == fill)
}

fn is_infinity_encoding(x: &[u8; 32], y: &[u8; 32]) -> bool {
    (bytes_are(x, 0x00) && bytes_are(y, 0x00)) || (bytes_are(x, 0xff) && bytes_are(y, 0xff))
}

fn limbs_are_canonical(lo: &[u8; 32], hi: &[u8; 32]) -> bool {
    if lo[..15].iter().any(|&b| b != 0) {
        return false;
    }
    if hi[..17].iter().any(|&b| b != 0) {
        return false;
    }
    hi[17] < 0x40
}

fn combine_limbs(lo: &[u8; 32], hi: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..15].copy_from_slice(&hi[17..]);
    out[15..].copy_from_slice(&lo[15..]);
    out
}

fn parse_proof_g1_chunk(chunk: &[u8; 128]) -> Result<G1Affine, ZkError> {
    let mut x_lo = [0u8; 32];
    let mut x_hi = [0u8; 32];
    let mut y_lo = [0u8; 32];
    let mut y_hi = [0u8; 32];
    x_lo.copy_from_slice(&chunk[..32]);
    x_hi.copy_from_slice(&chunk[32..64]);
    y_lo.copy_from_slice(&chunk[64..96]);
    y_hi.copy_from_slice(&chunk[96..128]);
    if !limbs_are_canonical(&x_lo, &x_hi) || !limbs_are_canonical(&y_lo, &y_hi) {
        return Err(ZkError::DeserializationError);
    }
    let x_bytes = combine_limbs(&x_lo, &x_hi);
    let y_bytes = combine_limbs(&y_lo, &y_hi);
    if is_infinity_encoding(&x_bytes, &y_bytes) {
        return Err(ZkError::DeserializationError);
    }
    let x = Bn254::fq_from_bytes(x_bytes).ok_or(ZkError::DeserializationError)?;
    let y = Bn254::fq_from_bytes(y_bytes).ok_or(ZkError::DeserializationError)?;
    if !Bn254::is_valid_g1(x, y) {
        return Err(ZkError::DeserializationError);
    }
    Ok(G1Affine { x, y })
}

fn parse_vk_g1_chunk(chunk: &[u8; 64]) -> Result<G1Affine, ZkError> {
    let mut x_bytes = [0u8; 32];
    let mut y_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&chunk[..32]);
    y_bytes.copy_from_slice(&chunk[32..64]);
    if is_infinity_encoding(&x_bytes, &y_bytes) {
        return Err(ZkError::DeserializationError);
    }
    let x = Bn254::fq_from_bytes(x_bytes).ok_or(ZkError::DeserializationError)?;
    let y = Bn254::fq_from_bytes(y_bytes).ok_or(ZkError::DeserializationError)?;
    if !Bn254::is_valid_g1(x, y) {
        return Err(ZkError::DeserializationError);
    }
    Ok(G1Affine { x, y })
}

/// Parses a 1,760-byte `UltraKeccakFlavor` verification key.
pub fn parse_verification_key(bytes: &[u8]) -> Result<UltraHonkVerificationKey, ZkError> {
    if bytes.len() != ULTRAHONK_VK_BYTES {
        return Err(ZkError::DeserializationError);
    }
    let mut reader = Reader::new(bytes);
    let circuit_size = u64::from_be_bytes(reader.take::<8>()?);
    let log_circuit_size = u64::from_be_bytes(reader.take::<8>()?);
    let public_inputs_size = u64::from_be_bytes(reader.take::<8>()?);
    let pub_inputs_offset = u64::from_be_bytes(reader.take::<8>()?);

    if log_circuit_size == 0 || log_circuit_size > MAX_LOG_N as u64 {
        return Err(ZkError::InvalidInput);
    }
    if public_inputs_size < PAIRING_POINTS_SIZE as u64 {
        return Err(ZkError::InvalidInput);
    }
    if circuit_size != (1u64 << log_circuit_size) {
        return Err(ZkError::InvalidInput);
    }
    if pub_inputs_offset > circuit_size {
        return Err(ZkError::InvalidInput);
    }

    let mut commitments = [G1Affine {
        x: fzero(),
        y: fzero(),
    }; NUM_VK_COMMITMENTS];
    for slot in commitments.iter_mut() {
        *slot = reader.g1_vk()?;
    }
    if reader.offset != ULTRAHONK_VK_BYTES {
        return Err(ZkError::DeserializationError);
    }

    Ok(UltraHonkVerificationKey {
        circuit_size,
        log_circuit_size,
        public_inputs_size,
        pub_inputs_offset,
        commitments,
    })
}

/// Parses a 14,592-byte Barretenberg UltraHonk proof.
pub fn parse_proof(bytes: &[u8]) -> Result<UltraHonkProof, ZkError> {
    if bytes.len() != ULTRAHONK_PROOF_BYTES {
        return Err(ZkError::DeserializationError);
    }
    let mut reader = Reader::new(bytes);

    let mut pairing_point_object = [fzero(); PAIRING_POINTS_SIZE];
    for slot in pairing_point_object.iter_mut() {
        *slot = reader.fr()?;
    }

    let w1 = reader.g1_proof()?;
    let w2 = reader.g1_proof()?;
    let w3 = reader.g1_proof()?;
    let lookup_read_counts = reader.g1_proof()?;
    let lookup_read_tags = reader.g1_proof()?;
    let w4 = reader.g1_proof()?;
    let lookup_inverses = reader.g1_proof()?;
    let z_perm = reader.g1_proof()?;

    let mut sumcheck_univariates = [[fzero(); NUM_UNIVARIATE_EVALS]; MAX_LOG_N];
    for row in sumcheck_univariates.iter_mut() {
        for cell in row.iter_mut() {
            *cell = reader.fr()?;
        }
    }

    let mut sumcheck_evaluations = [fzero(); NUM_ENTITIES];
    for slot in sumcheck_evaluations.iter_mut() {
        *slot = reader.fr()?;
    }

    let mut gemini_fold_comms = [G1Affine {
        x: fzero(),
        y: fzero(),
    }; MAX_LOG_N - 1];
    for slot in gemini_fold_comms.iter_mut() {
        *slot = reader.g1_proof()?;
    }

    let mut gemini_a_evaluations = [fzero(); MAX_LOG_N];
    for slot in gemini_a_evaluations.iter_mut() {
        *slot = reader.fr()?;
    }

    let shplonk_q = reader.g1_proof()?;
    let kzg_quotient = reader.g1_proof()?;

    if reader.offset != ULTRAHONK_PROOF_BYTES {
        return Err(ZkError::DeserializationError);
    }

    Ok(UltraHonkProof {
        pairing_point_object,
        w1,
        w2,
        w3,
        lookup_read_counts,
        lookup_read_tags,
        w4,
        lookup_inverses,
        z_perm,
        sumcheck_univariates,
        sumcheck_evaluations,
        gemini_fold_comms,
        gemini_a_evaluations,
        shplonk_q,
        kzg_quotient,
    })
}

/// True when the proof carries Barretenberg's default (non-recursive)
/// pairing-point object.
pub fn has_default_pairing_points(proof: &UltraHonkProof) -> bool {
    DEFAULT_PAIRING_POINTS
        .iter()
        .enumerate()
        .all(|(i, &limb)| proof.pairing_point_object[i] == u256::from_words(0, limb))
}

/// Rejects non-zero padding in the Gemini evaluation slots beyond `log_n`.
pub fn validate_gemini_padding(proof: &UltraHonkProof, log_n: usize) -> Result<(), ZkError> {
    if log_n == 0 || log_n > MAX_LOG_N {
        return Err(ZkError::InvalidInput);
    }
    if proof.gemini_a_evaluations[log_n..]
        .iter()
        .any(|&value| value != fzero())
    {
        return Err(ZkError::InvalidInput);
    }
    Ok(())
}

// ── Fiat-Shamir transcript ──────────────────────────────────────────────────

fn hash_digest(env: &Env, hash: UltraHonkHash, data: &[u8]) -> [u8; 32] {
    match hash {
        UltraHonkHash::Keccak => {
            let bytes = Bytes::from_slice(env, data);
            env.crypto().keccak256(&bytes).to_array()
        }
        UltraHonkHash::Poseidon2 => poseidon2::hash_to_fr(data).to_be_bytes(),
    }
}

fn hash_to_fr(env: &Env, hash: UltraHonkHash, data: &[u8]) -> u256 {
    let digest = hash_digest(env, hash, data);
    u256::from_be_bytes(digest) % Bn254::FR_MODULUS
}

fn split_challenge_from_fr(challenge: u256) -> (u256, u256) {
    let bytes = challenge.to_be_bytes();
    let mut low_bytes = [0u8; 32];
    low_bytes[16..].copy_from_slice(&bytes[16..]);
    let mut high_bytes = [0u8; 32];
    high_bytes[16..].copy_from_slice(&bytes[..16]);
    (
        u256::from_be_bytes(low_bytes),
        u256::from_be_bytes(high_bytes),
    )
}

fn push_u64_be32(buffer: &mut Buffer<u8>, value: u64) {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    buffer.extend_from_slice(&word);
}

fn push_fr(buffer: &mut Buffer<u8>, value: u256) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn push_coord_halves(buffer: &mut Buffer<u8>, coord: &[u8; 32]) {
    let mut low = [0u8; 32];
    low[15..].copy_from_slice(&coord[15..]);
    buffer.extend_from_slice(&low);

    let mut high = [0u8; 32];
    high[17..].copy_from_slice(&coord[..15]);
    buffer.extend_from_slice(&high);
}

fn push_point(buffer: &mut Buffer<u8>, point: &G1Affine) {
    let x_bytes = point.x.to_be_bytes();
    let y_bytes = point.y.to_be_bytes();
    push_coord_halves(buffer, &x_bytes);
    push_coord_halves(buffer, &y_bytes);
}

/// Replays the complete UltraHonk Fiat-Shamir transcript.
///
/// `public_inputs` is the concatenation of canonical 32-byte user public inputs
/// (without the 16-word pairing-point object). The returned challenges are
/// deterministic for a given `(vk, proof, public_inputs, hash)` tuple.
pub fn generate_ultrahonk_challenges(
    env: &Env,
    vk: &UltraHonkVerificationKey,
    proof: &UltraHonkProof,
    public_inputs: &[u8],
    hash: UltraHonkHash,
) -> Result<UltraHonkChallenges, ZkError> {
    if vk.log_circuit_size == 0 || vk.log_circuit_size as usize > MAX_LOG_N {
        return Err(ZkError::InvalidInput);
    }
    if !public_inputs.len().is_multiple_of(32) {
        return Err(ZkError::InvalidInput);
    }
    let provided = (public_inputs.len() / 32) as u64;
    let pis_total = provided
        .checked_add(PAIRING_POINTS_SIZE as u64)
        .ok_or(ZkError::InvalidInput)?;

    // 1) eta, eta_two, eta_three
    let mut data = Buffer::new();
    push_u64_be32(&mut data, vk.circuit_size);
    push_u64_be32(&mut data, pis_total);
    push_u64_be32(&mut data, vk.pub_inputs_offset);
    data.extend_from_slice(public_inputs);
    for value in proof.pairing_point_object.iter() {
        push_fr(&mut data, *value);
    }
    for point in [&proof.w1, &proof.w2, &proof.w3] {
        push_point(&mut data, point);
    }
    let first = hash_to_fr(env, hash, &data);
    let (eta, eta_two) = split_challenge_from_fr(first);
    let second = hash_to_fr(env, hash, &first.to_be_bytes());
    let (eta_three, _) = split_challenge_from_fr(second);
    let mut previous = second;

    // 2) beta, gamma
    let mut data = Buffer::new();
    push_fr(&mut data, previous);
    for point in [
        &proof.lookup_read_counts,
        &proof.lookup_read_tags,
        &proof.w4,
    ] {
        push_point(&mut data, point);
    }
    previous = hash_to_fr(env, hash, &data);
    let (beta, gamma) = split_challenge_from_fr(previous);

    // 3) alpha_0 .. alpha_24
    let mut data = Buffer::new();
    push_fr(&mut data, previous);
    for point in [&proof.lookup_inverses, &proof.z_perm] {
        push_point(&mut data, point);
    }
    previous = hash_to_fr(env, hash, &data);
    let mut alphas = [fzero(); NUM_ALPHAS];
    let (a0, a1) = split_challenge_from_fr(previous);
    alphas[0] = a0;
    alphas[1] = a1;
    for i in 1..(NUM_ALPHAS / 2) {
        previous = hash_to_fr(env, hash, &previous.to_be_bytes());
        let (lo, hi) = split_challenge_from_fr(previous);
        alphas[2 * i] = lo;
        alphas[2 * i + 1] = hi;
    }
    if NUM_ALPHAS % 2 == 1 && NUM_ALPHAS > 2 {
        previous = hash_to_fr(env, hash, &previous.to_be_bytes());
        let (last, _) = split_challenge_from_fr(previous);
        alphas[NUM_ALPHAS - 1] = last;
    }

    // 4) gate-separator challenges beta_0 .. beta_27
    let mut gate_challenges = [fzero(); MAX_LOG_N];
    for challenge in gate_challenges.iter_mut() {
        previous = hash_to_fr(env, hash, &previous.to_be_bytes());
        *challenge = split_challenge_from_fr(previous).0;
    }

    // 5) Sumcheck round challenges u_0 .. u_27
    let mut sumcheck_challenges = [fzero(); MAX_LOG_N];
    for (round, challenge) in sumcheck_challenges.iter_mut().enumerate() {
        let mut data = Buffer::new();
        push_fr(&mut data, previous);
        for value in proof.sumcheck_univariates[round].iter() {
            push_fr(&mut data, *value);
        }
        previous = hash_to_fr(env, hash, &data);
        *challenge = split_challenge_from_fr(previous).0;
    }

    // 6) rho
    let mut data = Buffer::new();
    push_fr(&mut data, previous);
    for value in proof.sumcheck_evaluations.iter() {
        push_fr(&mut data, *value);
    }
    previous = hash_to_fr(env, hash, &data);
    let rho = split_challenge_from_fr(previous).0;

    // 7) Gemini folding challenge r
    let mut data = Buffer::new();
    push_fr(&mut data, previous);
    for point in proof.gemini_fold_comms.iter() {
        push_point(&mut data, point);
    }
    previous = hash_to_fr(env, hash, &data);
    let gemini_r = split_challenge_from_fr(previous).0;

    // 8) Shplonk batching challenge nu
    let mut data = Buffer::new();
    push_fr(&mut data, previous);
    for value in proof.gemini_a_evaluations.iter() {
        push_fr(&mut data, *value);
    }
    previous = hash_to_fr(env, hash, &data);
    let shplonk_nu = split_challenge_from_fr(previous).0;

    // 9) Shplonk evaluation point z
    let mut data = Buffer::new();
    push_fr(&mut data, previous);
    push_point(&mut data, &proof.shplonk_q);
    previous = hash_to_fr(env, hash, &data);
    let shplonk_z = split_challenge_from_fr(previous).0;

    Ok(UltraHonkChallenges {
        relation_parameters: RelationParameters {
            eta,
            eta_two,
            eta_three,
            beta,
            gamma,
            public_inputs_delta: fzero(),
        },
        alphas,
        gate_challenges,
        sumcheck_challenges,
        rho,
        gemini_r,
        shplonk_nu,
        shplonk_z,
    })
}

/// Validates that concatenated public inputs are canonical 32-byte Fr words.
pub fn validate_public_inputs_canonical(public_inputs: &[u8]) -> Result<(), ZkError> {
    if !public_inputs.len().is_multiple_of(32) {
        return Err(ZkError::InvalidInput);
    }
    let (chunks, _) = public_inputs.as_chunks::<32>();
    for chunk in chunks {
        let value = u256::from_be_bytes(*chunk);
        if !Bn254::is_valid_scalar(value) {
            return Err(ZkError::InvalidFieldElement);
        }
    }
    Ok(())
}

fn compute_public_input_delta(
    public_inputs: &[u8],
    pairing_point_object: &[u256; PAIRING_POINTS_SIZE],
    beta: u256,
    gamma: u256,
    offset: u64,
    n: u64,
) -> Result<u256, ZkError> {
    let beta_n = fmul(beta, fsmall(n.wrapping_add(offset)));
    let beta_off = fmul(beta, fsmall(offset.wrapping_add(1)));
    let mut numerator_acc = fadd(gamma, beta_n);
    let mut denominator_acc = fsub(gamma, beta_off);
    let mut numerator = fone();
    let mut denominator = fone();

    let (chunks, _) = public_inputs.as_chunks::<32>();
    for chunk in chunks {
        let value = u256::from_be_bytes(*chunk);
        if !Bn254::is_valid_scalar(value) {
            return Err(ZkError::InvalidFieldElement);
        }
        numerator = fmul(numerator, fadd(numerator_acc, value));
        denominator = fmul(denominator, fadd(denominator_acc, value));
        numerator_acc = fadd(numerator_acc, beta);
        denominator_acc = fsub(denominator_acc, beta);
    }
    for value in pairing_point_object.iter() {
        numerator = fmul(numerator, fadd(numerator_acc, *value));
        denominator = fmul(denominator, fadd(denominator_acc, *value));
        numerator_acc = fadd(numerator_acc, beta);
        denominator_acc = fsub(denominator_acc, beta);
    }
    if denominator == fzero() {
        return Err(ZkError::InvalidInput);
    }
    Ok(fmul(numerator, Bn254::invert(denominator)))
}

// ── 26-subrelation Honk relation ────────────────────────────────────────────

fn accumulate_arithmetic_relation(
    p: &[u256; NUM_ENTITIES],
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let one = fone();
    let two = fsmall(2);
    let three = fsmall(3);
    let neg_half = Bn254::LEGENDRE_EXP_FR;

    let q_arith = p[wire::Q_ARITH];
    let qm = p[wire::Q_M];
    let wr = p[wire::W_R];
    let wl = p[wire::W_L];
    let ql = p[wire::Q_L];
    let qr = p[wire::Q_R];
    let qo = p[wire::Q_O];
    let q4 = p[wire::Q_4];
    let w4 = p[wire::W_4];
    let qc = p[wire::Q_C];
    let w4_shift = p[wire::W_4_SHIFT];
    let wl_shift = p[wire::W_L_SHIFT];
    let wo = p[wire::W_O];

    let mut accum = fmul(fmul(fmul(fmul(fsub(q_arith, three), qm), wr), wl), neg_half);
    accum = fadd(accum, fmul(ql, wl));
    accum = fadd(accum, fmul(qr, wr));
    accum = fadd(accum, fmul(qo, wo));
    accum = fadd(accum, fmul(q4, w4));
    accum = fadd(accum, qc);
    accum = fmul(
        fmul(fadd(accum, fmul(fsub(q_arith, one), w4_shift)), q_arith),
        domain_sep,
    );
    sub[0] = accum;

    let mut gate1 = fadd(fsub(fadd(wl, w4), wl_shift), qm);
    gate1 = fmul(gate1, fsub(q_arith, two));
    gate1 = fmul(gate1, fsub(q_arith, one));
    gate1 = fmul(gate1, q_arith);
    sub[1] = fmul(gate1, domain_sep);
}

fn accumulate_permutation_relation(
    p: &[u256; NUM_ENTITIES],
    rp: &RelationParameters,
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let wl = p[wire::W_L];
    let wr = p[wire::W_R];
    let wo = p[wire::W_O];
    let w4 = p[wire::W_4];
    let z_perm = p[wire::Z_PERM];
    let lagrange_first = p[wire::LAGRANGE_FIRST];
    let z_perm_shift = p[wire::Z_PERM_SHIFT];
    let lagrange_last = p[wire::LAGRANGE_LAST];

    let numerator = fmul(
        fmul(
            fmul(
                fadd(fadd(wl, fmul(p[wire::ID1], rp.beta)), rp.gamma),
                fadd(fadd(wr, fmul(p[wire::ID2], rp.beta)), rp.gamma),
            ),
            fadd(fadd(wo, fmul(p[wire::ID3], rp.beta)), rp.gamma),
        ),
        fadd(fadd(w4, fmul(p[wire::ID4], rp.beta)), rp.gamma),
    );
    let denominator = fmul(
        fmul(
            fmul(
                fadd(fadd(wl, fmul(p[wire::SIGMA1], rp.beta)), rp.gamma),
                fadd(fadd(wr, fmul(p[wire::SIGMA2], rp.beta)), rp.gamma),
            ),
            fadd(fadd(wo, fmul(p[wire::SIGMA3], rp.beta)), rp.gamma),
        ),
        fadd(fadd(w4, fmul(p[wire::SIGMA4], rp.beta)), rp.gamma),
    );

    let left = fmul(fadd(z_perm, lagrange_first), numerator);
    let right = fmul(
        fadd(z_perm_shift, fmul(lagrange_last, rp.public_inputs_delta)),
        denominator,
    );
    sub[2] = fmul(fsub(left, right), domain_sep);
    sub[3] = fmul(fmul(lagrange_last, z_perm_shift), domain_sep);
}

fn accumulate_lookup_relation(
    p: &[u256; NUM_ENTITIES],
    rp: &RelationParameters,
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let write_term = fadd(
        fadd(
            fadd(
                fadd(p[wire::TABLE1], rp.gamma),
                fmul(p[wire::TABLE2], rp.eta),
            ),
            fmul(p[wire::TABLE3], rp.eta_two),
        ),
        fmul(p[wire::TABLE4], rp.eta_three),
    );
    let derived_entry_2 = fadd(p[wire::W_R], fmul(p[wire::Q_M], p[wire::W_R_SHIFT]));
    let derived_entry_3 = fadd(p[wire::W_O], fmul(p[wire::Q_C], p[wire::W_O_SHIFT]));
    let read_term = fadd(
        fadd(
            fadd(
                fadd(
                    fadd(p[wire::W_L], rp.gamma),
                    fmul(p[wire::Q_R], p[wire::W_L_SHIFT]),
                ),
                fmul(derived_entry_2, rp.eta),
            ),
            fmul(derived_entry_3, rp.eta_two),
        ),
        fmul(p[wire::Q_O], rp.eta_three),
    );

    let lookup_read_tags = p[wire::LOOKUP_READ_TAGS];
    let q_lookup = p[wire::Q_LOOKUP];
    let inv_exists = fsub(
        fadd(lookup_read_tags, q_lookup),
        fmul(lookup_read_tags, q_lookup),
    );
    let inv = p[wire::LOOKUP_INVERSES];
    sub[4] = fmul(
        fsub(fmul(fmul(read_term, write_term), inv), inv_exists),
        domain_sep,
    );
    sub[5] = fsub(
        fmul(q_lookup, fmul(write_term, inv)),
        fmul(p[wire::LOOKUP_READ_COUNTS], fmul(read_term, inv)),
    );
}

fn accumulate_delta_range_relation(
    p: &[u256; NUM_ENTITIES],
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let minus_one = fsub(fzero(), fone());
    let minus_two = fsub(fzero(), fsmall(2));
    let minus_three = fsub(fzero(), fsmall(3));
    let wl = p[wire::W_L];
    let wr = p[wire::W_R];
    let wo = p[wire::W_O];
    let w4 = p[wire::W_4];
    let wl_shift = p[wire::W_L_SHIFT];
    let deltas = [fsub(wr, wl), fsub(wo, wr), fsub(w4, wo), fsub(wl_shift, w4)];
    let negs = [minus_one, minus_two, minus_three];
    let q_range_dom = fmul(p[wire::Q_RANGE], domain_sep);

    for i in 0..4 {
        let delta = deltas[i];
        let mut acc = delta;
        for &neg in &negs {
            acc = fmul(acc, fadd(delta, neg));
        }
        sub[6 + i] = fmul(acc, q_range_dom);
    }
}

fn accumulate_elliptic_relation(
    p: &[u256; NUM_ENTITIES],
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let one = fone();
    let nine = fsmall(9);
    let x1 = p[wire::W_R];
    let y1 = p[wire::W_O];
    let x2 = p[wire::W_L_SHIFT];
    let y2 = p[wire::W_4_SHIFT];
    let x3 = p[wire::W_R_SHIFT];
    let y3 = p[wire::W_O_SHIFT];
    let q_sign = p[wire::Q_L];
    let q_double = p[wire::Q_M];
    let q_gate = p[wire::Q_ELLIPTIC];

    let delta_x = fsub(x2, x1);
    let y1_sq = fmul(y1, y1);
    let y2_sq = fmul(y2, y2);
    let y1y2 = fmul(fmul(y1, y2), q_sign);
    let x_add_term = fmul(fmul(fadd(fadd(x3, x2), x1), delta_x), delta_x);
    let x_add_id = fadd(fadd(fsub(fsub(x_add_term, y2_sq), y1_sq), y1y2), y1y2);
    let y_diff = fsub(fmul(y2, q_sign), y1);
    let y_add_id = fadd(fmul(fadd(y1, y3), delta_x), fmul(fsub(x3, x1), y_diff));

    let b_neg = fsmall(17);
    let x_pow_4 = fmul(fadd(y1_sq, b_neg), x1);
    let y1_sqr_mul_4 = fadd(fadd(y1_sq, y1_sq), fadd(y1_sq, y1_sq));
    let x_pow_4_mul_9 = fmul(x_pow_4, nine);
    let x_double_id = fsub(fmul(fadd(fadd(x3, x1), x1), y1_sqr_mul_4), x_pow_4_mul_9);
    let x1_sqr_mul_3 = fmul(fadd(fadd(x1, x1), x1), x1);
    let y_double_id = fsub(
        fmul(x1_sqr_mul_3, fsub(x1, x3)),
        fmul(fadd(y1, y1), fadd(y1, y3)),
    );

    let q_gate_dom = fmul(q_gate, domain_sep);
    let add_factor = fmul(fsub(one, q_double), q_gate_dom);
    let double_factor = fmul(q_double, q_gate_dom);
    sub[10] = fadd(fmul(x_add_id, add_factor), fmul(x_double_id, double_factor));
    sub[11] = fadd(fmul(y_add_id, add_factor), fmul(y_double_id, double_factor));
}

fn accumulate_auxiliary_relation(
    p: &[u256; NUM_ENTITIES],
    rp: &RelationParameters,
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let one = fone();
    let limb_size = u256::from_words(0u128, 1u128 << 68);
    let sublimb_shift = u256::from(1u64 << 14);

    let wl = p[wire::W_L];
    let wr = p[wire::W_R];
    let wo = p[wire::W_O];
    let w4 = p[wire::W_4];
    let wl_shift = p[wire::W_L_SHIFT];
    let wr_shift = p[wire::W_R_SHIFT];
    let wo_shift = p[wire::W_O_SHIFT];
    let w4_shift = p[wire::W_4_SHIFT];
    let ql = p[wire::Q_L];
    let qr = p[wire::Q_R];
    let qo = p[wire::Q_O];
    let q4 = p[wire::Q_4];
    let qm = p[wire::Q_M];
    let qc = p[wire::Q_C];
    let q_aux = p[wire::Q_AUX];
    let q_arith = p[wire::Q_ARITH];

    let mut limb_subproduct = fadd(fmul(wl, wr_shift), fmul(wl_shift, wr));
    let base_nnf2 = fsub(fadd(fmul(wl, w4), fmul(wr, wo)), wo_shift);
    let non_native_field_gate_2 = fmul(
        fadd(fsub(fmul(base_nnf2, limb_size), w4_shift), limb_subproduct),
        q4,
    );
    limb_subproduct = fadd(fmul(limb_size, limb_subproduct), fmul(wl_shift, wr_shift));
    let non_native_field_gate_1 = fmul(fsub(limb_subproduct, fadd(wo, w4)), qo);
    let non_native_field_gate_3 = fmul(
        fadd(fsub(w4, fadd(wo_shift, w4_shift)), limb_subproduct),
        qm,
    );
    let non_native_field_identity = fmul(
        fadd(
            fadd(non_native_field_gate_1, non_native_field_gate_2),
            non_native_field_gate_3,
        ),
        qr,
    );

    let mut limb_accumulator_1 = fadd(fmul(wr_shift, sublimb_shift), wl_shift);
    limb_accumulator_1 = fadd(fmul(limb_accumulator_1, sublimb_shift), wo);
    limb_accumulator_1 = fadd(fmul(limb_accumulator_1, sublimb_shift), wr);
    limb_accumulator_1 = fadd(fmul(limb_accumulator_1, sublimb_shift), wl);
    limb_accumulator_1 = fmul(fsub(limb_accumulator_1, w4), q4);

    let mut limb_accumulator_2 = fadd(fmul(wo_shift, sublimb_shift), wr_shift);
    limb_accumulator_2 = fadd(fmul(limb_accumulator_2, sublimb_shift), wl_shift);
    limb_accumulator_2 = fadd(fmul(limb_accumulator_2, sublimb_shift), w4);
    limb_accumulator_2 = fadd(fmul(limb_accumulator_2, sublimb_shift), wo);
    limb_accumulator_2 = fmul(fsub(limb_accumulator_2, w4_shift), qm);
    let limb_accumulator_identity = fmul(fadd(limb_accumulator_1, limb_accumulator_2), qo);

    let memory_record = fadd(
        fadd(
            fadd(fmul(wo, rp.eta_three), fmul(wr, rp.eta_two)),
            fmul(wl, rp.eta),
        ),
        qc,
    );
    let access_type = fsub(w4, memory_record);
    let memory_record_shifted = fsub(memory_record, w4);
    let index_delta = fsub(wl_shift, wl);
    let record_delta = fsub(w4_shift, w4);
    let index_is_monotonic = fsub(fmul(index_delta, index_delta), index_delta);
    let adjacent_match = fmul(fsub(one, index_delta), record_delta);
    let rom_gate_common = fmul(fmul(fmul(ql, qr), q_aux), domain_sep);
    sub[13] = fmul(adjacent_match, rom_gate_common);
    sub[14] = fmul(index_is_monotonic, rom_gate_common);

    let access_check = fsub(fmul(access_type, access_type), access_type);
    let raw_next_access = fadd(
        fadd(fmul(wo_shift, rp.eta_three), fmul(wr_shift, rp.eta_two)),
        fmul(wl_shift, rp.eta),
    );
    let next_gate_access_type = fsub(w4_shift, raw_next_access);
    let value_delta = fsub(wo_shift, wo);
    let adjacent_match_read = fmul(
        fmul(fsub(one, index_delta), value_delta),
        fsub(one, next_gate_access_type),
    );
    let ram_gate_common = fmul(fmul(q_arith, q_aux), domain_sep);
    sub[15] = fmul(adjacent_match_read, ram_gate_common);
    sub[16] = fmul(index_is_monotonic, ram_gate_common);
    sub[17] = fmul(
        fsub(
            fmul(next_gate_access_type, next_gate_access_type),
            next_gate_access_type,
        ),
        ram_gate_common,
    );

    let rom_consistency_check = fmul(fmul(memory_record_shifted, ql), qr);
    let ram_timestamp_check = fsub(fmul(fsub(one, index_delta), fsub(wr_shift, wr)), wo);
    let ram_consistency_check = fmul(access_check, q_arith);
    let memory_identity = fadd(
        fadd(
            fadd(
                rom_consistency_check,
                fmul(fmul(ram_timestamp_check, q4), ql),
            ),
            fmul(fmul(memory_record_shifted, qm), ql),
        ),
        ram_consistency_check,
    );
    let auxiliary_identity = fadd(
        fadd(memory_identity, non_native_field_identity),
        limb_accumulator_identity,
    );
    sub[12] = fmul(fmul(auxiliary_identity, q_aux), domain_sep);
}

fn accumulate_poseidon_external_relation(
    p: &[u256; NUM_ENTITIES],
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    let u1 = fpow5(fadd(p[wire::W_L], p[wire::Q_L]));
    let u2 = fpow5(fadd(p[wire::W_R], p[wire::Q_R]));
    let u3 = fpow5(fadd(p[wire::W_O], p[wire::Q_O]));
    let u4 = fpow5(fadd(p[wire::W_4], p[wire::Q_4]));
    let t0 = fadd(u1, u2);
    let t1 = fadd(u3, u4);
    let t2 = fadd(fadd(u2, u2), t1);
    let t3 = fadd(fadd(u4, u4), t0);
    let v4 = fadd(fadd(fadd(fadd(t1, t1), t1), t1), t3);
    let v2 = fadd(fadd(fadd(fadd(t0, t0), t0), t0), t2);
    let v1 = fadd(t3, v2);
    let v3 = fadd(t2, v4);
    let q_poseidon_dom = fmul(p[wire::Q_POSEIDON2_EXTERNAL], domain_sep);
    sub[18] = fmul(fsub(v1, p[wire::W_L_SHIFT]), q_poseidon_dom);
    sub[19] = fmul(fsub(v2, p[wire::W_R_SHIFT]), q_poseidon_dom);
    sub[20] = fmul(fsub(v3, p[wire::W_O_SHIFT]), q_poseidon_dom);
    sub[21] = fmul(fsub(v4, p[wire::W_4_SHIFT]), q_poseidon_dom);
}

fn accumulate_poseidon_internal_relation(
    p: &[u256; NUM_ENTITIES],
    sub: &mut [u256; NUM_SUBRELATIONS],
    domain_sep: u256,
) {
    // Poseidon2 internal-matrix diagonal (BN254, state width 4), matching
    // Barretenberg `relations/poseidon2_internal_relation.hpp`.
    let diag = [
        u256::from_words(
            0x10dc6e9c006ea38b04b1e03b4bd9490c_u128,
            0x0d03f98929ca1d7fb56821fd19d3b6e7_u128,
        ),
        u256::from_words(
            0x0c28145b6a44df3e0149b3d0a30b3bb5_u128,
            0x99df9756d4dd9b84a86b38cfb45a740b_u128,
        ),
        u256::from_words(
            0x00544b8338791518b2c7645a50392798_u128,
            0xb21f75bb60e3596170067d00141cac15_u128,
        ),
        u256::from_words(
            0x222c01175718386f2e2e82eb122789e3_u128,
            0x52e105a3b8fa852613bc534433ee428b_u128,
        ),
    ];
    let u1 = fpow5(fadd(p[wire::W_L], p[wire::Q_L]));
    let u2 = p[wire::W_R];
    let u3 = p[wire::W_O];
    let u4 = p[wire::W_4];
    let u_sum = fadd(fadd(u1, u2), fadd(u3, u4));
    let w1 = fadd(fmul(u1, diag[0]), u_sum);
    let w2 = fadd(fmul(u2, diag[1]), u_sum);
    let w3 = fadd(fmul(u3, diag[2]), u_sum);
    let w4 = fadd(fmul(u4, diag[3]), u_sum);
    let q_poseidon_dom = fmul(p[wire::Q_POSEIDON2_INTERNAL], domain_sep);
    sub[22] = fmul(fsub(w1, p[wire::W_L_SHIFT]), q_poseidon_dom);
    sub[23] = fmul(fsub(w2, p[wire::W_R_SHIFT]), q_poseidon_dom);
    sub[24] = fmul(fsub(w3, p[wire::W_O_SHIFT]), q_poseidon_dom);
    sub[25] = fmul(fsub(w4, p[wire::W_4_SHIFT]), q_poseidon_dom);
}

fn accumulate_relation_evaluations(
    evaluations: &[u256; NUM_ENTITIES],
    rp: &RelationParameters,
    alphas: &[u256; NUM_ALPHAS],
    domain_sep: u256,
) -> u256 {
    let mut sub = [fzero(); NUM_SUBRELATIONS];
    accumulate_arithmetic_relation(evaluations, &mut sub, domain_sep);
    accumulate_permutation_relation(evaluations, rp, &mut sub, domain_sep);
    accumulate_lookup_relation(evaluations, rp, &mut sub, domain_sep);
    accumulate_delta_range_relation(evaluations, &mut sub, domain_sep);
    accumulate_elliptic_relation(evaluations, &mut sub, domain_sep);
    accumulate_auxiliary_relation(evaluations, rp, &mut sub, domain_sep);
    accumulate_poseidon_external_relation(evaluations, &mut sub, domain_sep);
    accumulate_poseidon_internal_relation(evaluations, &mut sub, domain_sep);

    let mut accumulator = sub[0];
    for i in 1..NUM_SUBRELATIONS {
        accumulator = fadd(accumulator, fmul(sub[i], alphas[i - 1]));
    }
    accumulator
}

/// Verifies the Sumcheck rounds and the final Honk relation evaluation.
pub fn verify_ultrahonk_sumcheck(
    proof: &UltraHonkProof,
    vk: &UltraHonkVerificationKey,
    challenges: &UltraHonkChallenges,
) -> Result<bool, ZkError> {
    let log_n = vk.log_circuit_size as usize;
    if log_n == 0 || log_n > MAX_LOG_N {
        return Err(ZkError::InvalidInput);
    }
    let mut round_target = fzero();
    let mut pow_partial = fone();

    for round in 0..log_n {
        let round_univariate = &proof.sumcheck_univariates[round];
        match check_round_sum(round_univariate, round_target) {
            Ok(()) => {}
            Err(ZkError::ConstraintUnsatisfied) => return Ok(false),
            Err(err) => return Err(err),
        }
        let challenge = challenges.sumcheck_challenges[round];
        round_target = evaluate_univariate(round_univariate, challenge)?;
        let gate_challenge = challenges.gate_challenges[round];
        pow_partial = fmul(
            pow_partial,
            fadd(fone(), fmul(challenge, fsub(gate_challenge, fone()))),
        );
    }

    let relation_value = accumulate_relation_evaluations(
        &proof.sumcheck_evaluations,
        &challenges.relation_parameters,
        &challenges.alphas,
        pow_partial,
    );
    Ok(relation_value == round_target)
}

// ── Shplemini (Gemini + Shplonk + KZG) ──────────────────────────────────────

fn g2_from_eip197(bytes: &[u8; 128]) -> G2Affine {
    let mut x1 = [0u8; 32];
    let mut x0 = [0u8; 32];
    let mut y1 = [0u8; 32];
    let mut y0 = [0u8; 32];
    x1.copy_from_slice(&bytes[..32]);
    x0.copy_from_slice(&bytes[32..64]);
    y1.copy_from_slice(&bytes[64..96]);
    y0.copy_from_slice(&bytes[96..128]);
    G2Affine {
        x: (u256::from_be_bytes(x0), u256::from_be_bytes(x1)),
        y: (u256::from_be_bytes(y0), u256::from_be_bytes(y1)),
    }
}

fn neg_g1(point: G1Affine) -> G1Affine {
    if is_identity(&point) {
        point
    } else {
        G1Affine {
            x: point.x,
            y: Bn254::sub_fq(fzero(), point.y),
        }
    }
}

fn g1_msm(env: &Env, points: &[G1Affine], scalars: &[u256]) -> Result<G1Affine, ZkError> {
    if points.len() != scalars.len() {
        return Err(ZkError::InvalidInput);
    }
    let mut host_points: HostVec<SdkG1Affine> = HostVec::new(env);
    let mut host_scalars: HostVec<SdkFr> = HostVec::new(env);
    for (point, scalar) in points.iter().zip(scalars.iter()) {
        if *scalar == fzero() {
            continue;
        }
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&point.x.to_be_bytes());
        bytes[32..].copy_from_slice(&point.y.to_be_bytes());
        host_points.push_back(SdkG1Affine::from_bytes(BytesN::from_array(env, &bytes)));
        let scalar_word = U256::from_be_bytes(env, &Bytes::from_array(env, &scalar.to_be_bytes()));
        host_scalars.push_back(SdkFr::from_u256(scalar_word));
    }
    if host_points.is_empty() {
        return Ok(G1Affine {
            x: fzero(),
            y: fzero(),
        });
    }
    let result = env
        .crypto()
        .bn254()
        .g1_msm(host_points, host_scalars)
        .to_array();
    let mut x_bytes = [0u8; 32];
    let mut y_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&result[..32]);
    y_bytes.copy_from_slice(&result[32..64]);
    if bytes_are(&x_bytes, 0x00) && bytes_are(&y_bytes, 0x00) {
        return Ok(G1Affine {
            x: fzero(),
            y: fzero(),
        });
    }
    let x = Bn254::fq_from_bytes(x_bytes).ok_or(ZkError::DeserializationError)?;
    let y = Bn254::fq_from_bytes(y_bytes).ok_or(ZkError::DeserializationError)?;
    if !Bn254::is_valid_g1(x, y) {
        return Err(ZkError::DeserializationError);
    }
    Ok(G1Affine { x, y })
}

/// Runs the Shplemini reduction and performs the single KZG pairing check.
///
/// Returns `Ok(true)` when the reduced pairing equation holds and `Ok(false)`
/// when the opening claim is invalid. Malformed proof/VK data is rejected at
/// parse time, before this function runs.
pub fn verify_shplemini(
    env: &Env,
    proof: &UltraHonkProof,
    vk: &UltraHonkVerificationKey,
    challenges: &UltraHonkChallenges,
) -> Result<bool, ZkError> {
    let log_n = vk.log_circuit_size as usize;
    if log_n == 0 || log_n > MAX_LOG_N {
        return Err(ZkError::InvalidInput);
    }
    let one = fone();
    let two = fsmall(2);

    let mut r_pows = [fzero(); MAX_LOG_N];
    r_pows[0] = challenges.gemini_r;
    for i in 1..log_n {
        r_pows[i] = fmul(r_pows[i - 1], r_pows[i - 1]);
    }

    const MAX_BATCH: usize = 3 * MAX_LOG_N + 1;
    let batch_size = 3 + log_n + 2 * (log_n - 1);
    let mut to_invert = [fzero(); MAX_BATCH];
    let mut inverted = [fzero(); MAX_BATCH];

    let shplonk_z = challenges.shplonk_z;
    to_invert[0] = fsub(shplonk_z, r_pows[0]);
    to_invert[1] = fadd(shplonk_z, r_pows[0]);
    to_invert[2] = challenges.gemini_r;
    for j in (1..=log_n).rev() {
        let u = challenges.sumcheck_challenges[j - 1];
        to_invert[3 + (log_n - j)] = fadd(fmul(r_pows[j - 1], fsub(one, u)), u);
    }
    let further_base = 3 + log_n;
    for j in 1..log_n {
        to_invert[further_base + 2 * (j - 1)] = fsub(shplonk_z, r_pows[j]);
        to_invert[further_base + 2 * (j - 1) + 1] = fadd(shplonk_z, r_pows[j]);
    }
    if batch_inverse(&to_invert[..batch_size], &mut inverted[..batch_size]).is_err() {
        return Ok(false);
    }
    if inverted[..batch_size].iter().any(|&value| value == fzero()) {
        return Ok(false);
    }

    let pos0 = inverted[0];
    let neg0 = inverted[1];
    let gemini_r_inv = inverted[2];

    const TOTAL: usize = 1 + NUM_UNSHIFTED_ENTITIES + MAX_LOG_N + 1;
    let mut scalars = [fzero(); TOTAL];
    let mut coms = [G1Affine {
        x: fzero(),
        y: fzero(),
    }; TOTAL];

    let unshifted = fadd(fmul(challenges.shplonk_nu, neg0), pos0);
    let shifted = fmul(gemini_r_inv, fsub(pos0, fmul(challenges.shplonk_nu, neg0)));
    let neg_unshifted = fsub(fzero(), unshifted);
    let neg_shifted = fsub(fzero(), shifted);

    scalars[0] = one;
    coms[0] = proof.shplonk_q;

    let mut rho_pow = one;
    let mut eval_acc = fzero();
    let mut eval_scalars = [fzero(); NUM_ENTITIES];
    for (idx, evaluation) in proof.sumcheck_evaluations.iter().enumerate() {
        let base = if idx < NUM_UNSHIFTED_ENTITIES {
            neg_unshifted
        } else {
            neg_shifted
        };
        eval_scalars[idx] = fmul(base, rho_pow);
        eval_acc = fadd(eval_acc, fmul(*evaluation, rho_pow));
        rho_pow = fmul(rho_pow, challenges.rho);
    }
    for (unshifted_idx, shifted_idx) in [(27, 35), (28, 36), (29, 37), (30, 38), (31, 39)] {
        eval_scalars[unshifted_idx] = fadd(eval_scalars[unshifted_idx], eval_scalars[shifted_idx]);
    }

    // Verification key precomputed commitments.
    coms[1..(NUM_VK_COMMITMENTS + 1)].copy_from_slice(&vk.commitments[..NUM_VK_COMMITMENTS]);
    scalars[1..(NUM_VK_COMMITMENTS + 1)].copy_from_slice(&eval_scalars[..NUM_VK_COMMITMENTS]);
    // Proof unshifted commitments.
    let proof_points = [
        (proof.w1, eval_scalars[27]),
        (proof.w2, eval_scalars[28]),
        (proof.w3, eval_scalars[29]),
        (proof.w4, eval_scalars[30]),
        (proof.z_perm, eval_scalars[31]),
        (proof.lookup_inverses, eval_scalars[32]),
        (proof.lookup_read_counts, eval_scalars[33]),
        (proof.lookup_read_tags, eval_scalars[34]),
    ];
    for (offset, (point, scalar)) in proof_points.iter().enumerate() {
        coms[1 + NUM_VK_COMMITMENTS + offset] = *point;
        scalars[1 + NUM_VK_COMMITMENTS + offset] = *scalar;
    }

    // Folding rounds reconstruct the positive Gemini fold evaluations.
    let mut fold_pos = [fzero(); MAX_LOG_N];
    let mut cur = eval_acc;
    for j in (1..=log_n).rev() {
        let r2 = r_pows[j - 1];
        let u = challenges.sumcheck_challenges[j - 1];
        let fold_lin = fsub(fmul(r2, fsub(one, u)), u);
        let numerator = fsub(
            fmul(fmul(r2, cur), two),
            fmul(proof.gemini_a_evaluations[j - 1], fold_lin),
        );
        cur = fmul(numerator, inverted[3 + (log_n - j)]);
        fold_pos[j - 1] = cur;
    }

    let nu_sq = fmul(challenges.shplonk_nu, challenges.shplonk_nu);
    let mut const_acc = fadd(
        fmul(fold_pos[0], pos0),
        fmul(
            fmul(proof.gemini_a_evaluations[0], challenges.shplonk_nu),
            neg0,
        ),
    );
    let mut v_pow = nu_sq;
    let base = 1 + NUM_UNSHIFTED_ENTITIES;
    for j in 1..log_n {
        let pos_inv = inverted[further_base + 2 * (j - 1)];
        let neg_inv = inverted[further_base + 2 * (j - 1) + 1];
        let sp = fmul(v_pow, pos_inv);
        let sn = fmul(fmul(v_pow, challenges.shplonk_nu), neg_inv);
        scalars[base + j - 1] = fsub(fzero(), fadd(sp, sn));
        const_acc = fadd(
            fadd(const_acc, fmul(proof.gemini_a_evaluations[j], sn)),
            fmul(fold_pos[j], sp),
        );
        v_pow = fmul(v_pow, nu_sq);
        coms[base + j - 1] = proof.gemini_fold_comms[j - 1];
    }
    coms[(base + log_n - 1)..(base + MAX_LOG_N - 1)]
        .copy_from_slice(&proof.gemini_fold_comms[(log_n - 1)..(MAX_LOG_N - 1)]);

    let one_idx = base + (MAX_LOG_N - 1);
    coms[one_idx] = G1Affine { x: fone(), y: two };
    scalars[one_idx] = const_acc;
    let q_idx = one_idx + 1;
    coms[q_idx] = proof.kzg_quotient;
    scalars[q_idx] = shplonk_z;

    let p0 = g1_msm(env, &coms, &scalars)?;
    if is_identity(&p0) {
        return Ok(false);
    }
    let p1 = neg_g1(proof.kzg_quotient);
    if is_identity(&p1) {
        return Ok(false);
    }
    let srs_g2 = g2_from_eip197(&SRS_G2_BYTES);
    let pairs = [(p0, G2Affine::generator()), (p1, srs_g2)];
    pairing_check(env, &pairs)
}

// ── Top-level verifier ──────────────────────────────────────────────────────

/// Verifies an UltraHonk proof with the selected Fiat-Shamir hash.
///
/// Returns `Ok(true)` for a valid proof, `Ok(false)` when the proof is
/// well-formed but fails Sumcheck or the Shplemini pairing check, and `Err`
/// for malformed verification-key/proof bytes or public inputs.
pub fn verify_ultrahonk_with_hash(
    env: &Env,
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs: &[u8],
    hash: UltraHonkHash,
) -> Result<bool, ZkError> {
    let vk = parse_verification_key(vk_bytes)?;
    let proof = parse_proof(proof_bytes)?;

    if !has_default_pairing_points(&proof) {
        return Err(ZkError::InvalidInput);
    }
    let log_n = vk.log_circuit_size as usize;
    validate_gemini_padding(&proof, log_n)?;

    if !public_inputs.len().is_multiple_of(32) {
        return Err(ZkError::InvalidInput);
    }
    validate_public_inputs_canonical(public_inputs)?;
    let provided = (public_inputs.len() / 32) as u64;
    let expected = vk
        .public_inputs_size
        .checked_sub(PAIRING_POINTS_SIZE as u64)
        .ok_or(ZkError::InvalidInput)?;
    if provided != expected {
        return Err(ZkError::InvalidInput);
    }

    let mut challenges = generate_ultrahonk_challenges(env, &vk, &proof, public_inputs, hash)?;
    challenges.relation_parameters.public_inputs_delta = compute_public_input_delta(
        public_inputs,
        &proof.pairing_point_object,
        challenges.relation_parameters.beta,
        challenges.relation_parameters.gamma,
        vk.pub_inputs_offset,
        vk.circuit_size,
    )?;

    if !verify_ultrahonk_sumcheck(&proof, &vk, &challenges)? {
        return Ok(false);
    }
    verify_shplemini(env, &proof, &vk, &challenges)
}

/// Verifies a Barretenberg `UltraKeccakFlavor` proof with Keccak-256.
///
/// `vk_bytes` must be the 1,760-byte `bb write_vk --output_format bytes` key;
/// `proof_bytes` must be the 14,592-byte `bb prove --output_format bytes`
/// proof; `public_inputs` is the 32-byte big-endian field-element
/// concatenation emitted by `bb prove` (without the pairing-point object).
pub fn verify_ultrahonk(
    env: &Env,
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs: &[u8],
) -> Result<bool, ZkError> {
    verify_ultrahonk_with_hash(
        env,
        vk_bytes,
        proof_bytes,
        public_inputs,
        UltraHonkHash::Keccak,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_size_constants_are_consistent() {
        assert_eq!(ULTRAHONK_PROOF_FIELDS, 456);
        assert_eq!(ULTRAHONK_PROOF_BYTES, 14_592);
        assert_eq!(ULTRAHONK_VK_BYTES, 1_760);
        assert_eq!(MAX_LOG_N, 28);
        assert_eq!(NUM_ENTITIES, 40);
        assert_eq!(NUM_UNSHIFTED_ENTITIES + NUM_SHIFTED_ENTITIES, NUM_ENTITIES);
        assert_eq!(NUM_SUBRELATIONS, 26);
        assert_eq!(NUM_ALPHAS, 25);
    }

    #[test]
    fn parse_rejects_bad_lengths_and_headers() {
        assert_eq!(
            parse_verification_key(&[0u8; 10]).err(),
            Some(ZkError::DeserializationError)
        );
        assert_eq!(
            parse_proof(&[0u8; 10]).err(),
            Some(ZkError::DeserializationError)
        );

        let mut vk = [0u8; ULTRAHONK_VK_BYTES];
        // circuit_size = 2, log_n = 10 (mismatch), public_inputs_size = 16.
        vk[7] = 2;
        vk[15] = 10;
        vk[23] = 16;
        assert_eq!(
            parse_verification_key(&vk).err(),
            Some(ZkError::InvalidInput)
        );

        let mut bad_log = [0u8; ULTRAHONK_VK_BYTES];
        bad_log[7] = 1;
        bad_log[15] = (MAX_LOG_N + 1) as u8;
        assert_eq!(
            parse_verification_key(&bad_log).err(),
            Some(ZkError::InvalidInput)
        );
    }

    #[test]
    fn relation_accumulation_is_deterministic_for_zero_inputs() {
        let evals = [fzero(); NUM_ENTITIES];
        let rp = RelationParameters {
            eta: fsmall(1),
            eta_two: fsmall(2),
            eta_three: fsmall(3),
            beta: fsmall(4),
            gamma: fsmall(5),
            public_inputs_delta: fsmall(6),
        };
        let alphas = [fsmall(7); NUM_ALPHAS];
        assert_eq!(
            accumulate_relation_evaluations(&evals, &rp, &alphas, fone()),
            fzero()
        );
    }

    #[test]
    fn gemini_padding_rejects_nonzero_tail() {
        let proof = empty_proof();
        assert_eq!(validate_gemini_padding(&proof, 4), Ok(()));
        let mut bad = proof;
        bad.gemini_a_evaluations[7] = fone();
        assert_eq!(validate_gemini_padding(&bad, 4), Err(ZkError::InvalidInput));
        assert_eq!(validate_gemini_padding(&bad, 0), Err(ZkError::InvalidInput));
    }

    fn empty_proof() -> UltraHonkProof {
        UltraHonkProof {
            pairing_point_object: [fzero(); PAIRING_POINTS_SIZE],
            w1: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            w2: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            w3: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            lookup_read_counts: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            lookup_read_tags: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            w4: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            lookup_inverses: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            z_perm: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            sumcheck_univariates: [[fzero(); NUM_UNIVARIATE_EVALS]; MAX_LOG_N],
            sumcheck_evaluations: [fzero(); NUM_ENTITIES],
            gemini_fold_comms: [G1Affine {
                x: fzero(),
                y: fzero(),
            }; MAX_LOG_N - 1],
            gemini_a_evaluations: [fzero(); MAX_LOG_N],
            shplonk_q: G1Affine {
                x: fzero(),
                y: fzero(),
            },
            kzg_quotient: G1Affine {
                x: fzero(),
                y: fzero(),
            },
        }
    }
}
