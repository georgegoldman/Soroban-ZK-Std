import { ProofConfig, ProofType } from '../types/gas';

// Protocol 25 transaction instruction ceiling (CAP-0074/CAP-0075).
const TX_INSTRUCTION_CAP = 400_000_000;

// Thresholds expressed as fractions of the 400M composite transaction budget:
// 25% (100M single-op budget), 62.5% (250M), and 100% (400M composite cap).
const COMPLEXITY_THRESHOLDS = {
  medium: 100_000_000,
  high: 250_000_000,
  extreme: TX_INSTRUCTION_CAP,
};

// Measured Protocol 25 host costs (soroban-sdk 25.3.0, release build):
// - BN254 4-pair pairing check: 29,327,515 instructions
// - G1 scalar multiplication (worst case): ~69,000,000 instructions
// - Poseidon2 permutation (~2 inputs): ~1,007,753 instructions
// - Groth16 verify (1 public input): 29,327,515 + MSM(2) 138,140,000 = 167,467,515
const GROTH16_BASE =
  29_327_515 + 69_000_000; // 4-pair pairing + C public-input MSM scalar mul
const GROTH16_PER_INPUT = 69_140_000; // measured MSM(2) / per extra public input

const POSEIDON2_PERMUTATION = 1_007_753;
const BN254_PAIRING_PER_PAIR = 29_327_515 / 4; // 7,331,878.75

const groth16: ProofConfig = {
  id: 'Groth16',
  name: 'Groth16 Verification',
  description:
    'Calibrated Groth16 single-proof verification using the CAP-0074 BN254 pairing host function (4 pairs) plus public-input MSM.',
  baseCost: GROTH16_BASE,
  perInputCost: GROTH16_PER_INPUT,
  baseReadBytes: 512, // contract instance + verifying key header
  perInputReadBytes: 96, // IC G1 point (64 B) + nullifier lookup (32 B)
  baseWriteBytes: 64, // proof result / event entry
  perInputWriteBytes: 32, // nullifier entry
  persistentBaseBytes: 448, // VK: alpha/beta/gamma/delta
  perInputPersistentBytes: 64, // IC G1 point per public input
  perIterationPersistentBytes: 32, // nullifier per verification
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const groth16Batch: ProofConfig = {
  id: 'Groth16 Batch',
  name: 'Groth16 Batch Verification',
  description:
    'Calibrated batch Groth16 verification with shared multi-pairing and random linear combination; each iteration adds another proof.',
  baseCost: 84_000_000, // amortized 4-pair pairing + first MSM scalar
  perInputCost: GROTH16_PER_INPUT,
  baseReadBytes: 512,
  perInputReadBytes: 96,
  perIterationReadBytes: 256,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  perIterationWriteBytes: 32,
  persistentBaseBytes: 448,
  perInputPersistentBytes: 64,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const plonk: ProofConfig = {
  id: 'PLONK',
  name: 'PLONK-KZG Verification',
  description:
    'Calibrated PLONK-KZG single-proof verification (2-pair KZG check, commitment MSM and Poseidon2 Fiat-Shamir transcript).',
  baseCost: 52_000_000, // KZG pairing + commitment MSM + verifier setup
  perInputCost: 1_010_000, // public input scalar check + transcript absorb
  perRoundCost: POSEIDON2_PERMUTATION, // one Poseidon2 transcript permutation
  baseReadBytes: 768, // contract + SRS G2 point + VK commitments
  perInputReadBytes: 96,
  perRoundReadBytes: 64,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  persistentBaseBytes: 896, // SRS G2 + fixed verification key entries
  perInputPersistentBytes: 64,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const plonkBatch: ProofConfig = {
  id: 'PLONK Batch',
  name: 'PLONK-KZG Batch Verification',
  description:
    'Calibrated PLONK-KZG batch verification combining KZG opening checks and shared transcript setup across iterations.',
  baseCost: 44_000_000,
  perInputCost: 1_010_000,
  perRoundCost: POSEIDON2_PERMUTATION,
  baseReadBytes: 768,
  perInputReadBytes: 96,
  perRoundReadBytes: 64,
  perIterationReadBytes: 384,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  perIterationWriteBytes: 32,
  persistentBaseBytes: 896,
  perInputPersistentBytes: 64,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const bulletproofs: ProofConfig = {
  id: 'Bulletproofs',
  name: 'Bulletproofs Range Proof',
  description:
    'Calibrated Bulletproofs range-proof verification: generator MSM, batch inversion and IPA folding rounds (CAP-0075 curve ops).',
  baseCost: 168_000_000, // 64-point generator MSM + initial commitments
  perInputCost: 1_000_000,
  perRoundCost: 9_800_000, // IPA folding round (two MSM accumulators + inversion)
  baseReadBytes: 1_024,
  perInputReadBytes: 64,
  perRoundReadBytes: 128,
  baseWriteBytes: 128,
  perInputWriteBytes: 32,
  perIterationWriteBytes: 32,
  persistentBaseBytes: 1_024,
  perInputPersistentBytes: 32,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const halo2Ipa: ProofConfig = {
  id: 'Halo2 IPA',
  name: 'Halo2 IPA Verification',
  description:
    'Calibrated Halo2 inner-product-argument verification over BN254/Pasta commitments with transcript hashing per round.',
  baseCost: 120_000_000, // commitment MSM + verifier setup
  perInputCost: 2_500_000, // instance column evaluation
  perRoundCost: 6_200_000, // IPA folding round
  baseReadBytes: 896,
  perInputReadBytes: 96,
  perRoundReadBytes: 64,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  perIterationWriteBytes: 32,
  persistentBaseBytes: 832,
  perInputPersistentBytes: 64,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const starkFri: ProofConfig = {
  id: 'STARK / FRI',
  name: 'STARK / FRI Verification',
  description:
    'Calibrated transparent STARK verification with FRI low-degree folding rounds and Poseidon2 Merkle transcript hashing.',
  baseCost: 180_000_000, // trace commitment + constraint evaluation setup
  perInputCost: 1_000_000,
  perConstraintCost: 2_000, // constraint polynomial evaluation
  perRoundCost: 3_500_000, // FRI folding / Merkle layer
  baseReadBytes: 1_024,
  perInputReadBytes: 32,
  perConstraintReadBytes: 4,
  perRoundReadBytes: 256,
  baseWriteBytes: 128,
  perInputWriteBytes: 32,
  perIterationWriteBytes: 64,
  persistentBaseBytes: 1_024,
  perInputPersistentBytes: 32,
  perIterationPersistentBytes: 64,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const poseidon: ProofConfig = {
  id: 'Poseidon Hash',
  name: 'Poseidon2 Hash',
  description:
    'Host-measured CAP-0075 Poseidon2 permutation over BN254 (~1,007,753 instructions per 2-input rate block).',
  baseCost: POSEIDON2_PERMUTATION,
  perInputCost: 1_007_000,
  perRoundCost: POSEIDON2_PERMUTATION / 8, // per permutation round (default 8)
  baseReadBytes: 256,
  perInputReadBytes: 32,
  perRoundReadBytes: 64,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  persistentBaseBytes: 256,
  perInputPersistentBytes: 32,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const rescuePrime: ProofConfig = {
  id: 'Rescue-Prime',
  name: 'Rescue-Prime Hash',
  description:
    'Calibrated Rescue-Prime algebraic hash over the BN254 scalar field using host-accelerated field operations (CAP-0075).',
  baseCost: 4_200_000,
  perInputCost: 450_000,
  perRoundCost: 180_000,
  baseReadBytes: 256,
  perInputReadBytes: 32,
  perRoundReadBytes: 64,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  persistentBaseBytes: 256,
  perInputPersistentBytes: 32,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const pairingCheck: ProofConfig = {
  id: 'Pairing Check',
  name: 'Pairing Check (BN254)',
  description:
    'Host-measured CAP-0074 BN254 multi-pairing check (4 pairs = 29,327,515 instructions; ~7.33M per pair).',
  baseCost: 0,
  perInputCost: BN254_PAIRING_PER_PAIR,
  baseReadBytes: 128,
  perInputReadBytes: 192, // G1 point (64 B) + G2 point (128 B)
  baseWriteBytes: 0,
  perInputWriteBytes: 0,
  persistentBaseBytes: 0,
  perInputPersistentBytes: 0,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const merkleProof: ProofConfig = {
  id: 'Merkle Proof',
  name: 'Merkle Tree Proof',
  description:
    'Calibrated Merkle path verification hashing each sibling pair with the CAP-0075 Poseidon2 host permutation.',
  baseCost: POSEIDON2_PERMUTATION,
  perInputCost: 0,
  perRoundCost: POSEIDON2_PERMUTATION, // one Poseidon2 compression per depth
  baseReadBytes: 256,
  perInputReadBytes: 0,
  perRoundReadBytes: 96,
  baseWriteBytes: 64,
  perInputWriteBytes: 0,
  persistentBaseBytes: 256,
  perInputPersistentBytes: 0,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

const customVerification: ProofConfig = {
  id: 'Custom Verification',
  name: 'Custom Constraint Verification',
  description: 'Flexible constraint evaluation for custom ZK logic.',
  baseCost: 100_000,
  perInputCost: 10_000,
  perConstraintCost: 5_000,
  baseReadBytes: 512,
  perInputReadBytes: 32,
  perConstraintReadBytes: 4,
  baseWriteBytes: 64,
  perInputWriteBytes: 32,
  persistentBaseBytes: 512,
  perInputPersistentBytes: 32,
  perIterationPersistentBytes: 32,
  complexityThresholds: COMPLEXITY_THRESHOLDS,
};

export const canonicalProofTypes: ProofType[] = [
  'Groth16',
  'Groth16 Batch',
  'PLONK',
  'PLONK Batch',
  'Bulletproofs',
  'Halo2 IPA',
  'STARK / FRI',
  'Poseidon Hash',
  'Rescue-Prime',
  'Pairing Check',
  'Merkle Proof',
  'Custom Verification',
];

export const mockProofConfigs: Record<ProofType, ProofConfig> = {
  Groth16: groth16,
  'Groth16 Batch': groth16Batch,
  PLONK: plonk,
  'PLONK Batch': plonkBatch,
  Bulletproofs: bulletproofs,
  'Halo2 IPA': halo2Ipa,
  'STARK / FRI': starkFri,
  'Poseidon Hash': poseidon,
  'Rescue-Prime': rescuePrime,
  'Pairing Check': pairingCheck,
  'Merkle Proof': merkleProof,
  'Custom Verification': customVerification,
  // Clean aliases for naming variants and shared links.
  'PLONK-KZG': plonk,
  'PLONK-KZG Batch': plonkBatch,
  'STARK/FRI': starkFri,
  Poseidon2: poseidon,
  'Rescue Prime': rescuePrime,
};
