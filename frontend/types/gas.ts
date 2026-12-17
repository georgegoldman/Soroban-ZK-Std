export type ProofType =
  | 'Groth16'
  | 'Groth16 Batch'
  | 'PLONK'
  | 'PLONK Batch'
  | 'Bulletproofs'
  | 'Halo2 IPA'
  | 'STARK / FRI'
  | 'Poseidon Hash'
  | 'Rescue-Prime'
  | 'Pairing Check'
  | 'Merkle Proof'
  | 'Custom Verification'
  // Clean aliases kept for backwards compatibility and shareable links.
  | 'PLONK-KZG'
  | 'PLONK-KZG Batch'
  | 'STARK/FRI'
  | 'Poseidon2'
  | 'Rescue Prime';

export interface GasCalculatorInputs {
  proofType: ProofType;
  constraints: number;
  proofSize: number; // in bytes
  publicInputs: number;
  iterationCount: number;
  hashRounds: number;
}

export interface GasEstimationResult {
  instructionCount: number;
  instructionCap: number;
  instructionCapPercent: number;
  relativeComplexity: 'Low' | 'Medium' | 'High' | 'Extreme';
  efficiencyLevel: number; // 0 to 100
  warnings: string[];
  ledgerReadBytes: number;
  ledgerWriteBytes: number;
  ledgerFootprintBytes: number;
  persistentStorageBytes: number;
  persistentTtlDays: number;
  inclusionFeeStroops: number;
  resourceFeeStroops: number;
  totalFeeStroops: number;
  inclusionFeeXlm: number;
  resourceFeeXlm: number;
  totalFeeXlm: number;
  persistentTtlRentStroops: number;
  persistentTtlRentXlm: number;
}

export interface ProofConfig {
  id: ProofType;
  name: string;
  description: string;
  /** Calibrated Protocol 25 instruction formula coefficients. */
  baseCost: number;
  perInputCost: number;
  perConstraintCost?: number;
  perRoundCost?: number;
  /** Calibrated Protocol 25 ledger-byte formula coefficients. */
  baseReadBytes: number;
  perInputReadBytes: number;
  perConstraintReadBytes?: number;
  perRoundReadBytes?: number;
  perIterationReadBytes?: number;
  baseWriteBytes: number;
  perInputWriteBytes: number;
  perConstraintWriteBytes?: number;
  perRoundWriteBytes?: number;
  perIterationWriteBytes?: number;
  /** Persistent VK/nullifier bytes used for the 30-day TTL rent estimate. */
  persistentBaseBytes: number;
  perInputPersistentBytes: number;
  perIterationPersistentBytes?: number;
  complexityThresholds: {
    medium: number;
    high: number;
    extreme: number;
  };
}
