import { GasCalculatorInputs, GasEstimationResult, ProofConfig } from '../types/gas';
import { mockProofConfigs } from '../data/mockProofConfigs';

export const SOROBAN_TX_INSTRUCTION_CAP = 400_000_000;
export const STROOPS_PER_XLM = 10_000_000;
export const BASE_INCLUSION_FEE_STROOPS = 100;

export const PERSISTENT_TTL_DAYS = 30;
export const LEDGERS_PER_DAY = 17_280; // ~5 second ledgers
export const PERSISTENT_TTL_LEDGERS = PERSISTENT_TTL_DAYS * LEDGERS_PER_DAY;
// Protocol 25 StateArchivalSettings persistent rent rate approximation in
// stroops per byte per ledger. Rent scales linearly with entry size and TTL.
export const PERSISTENT_RENT_STROOPS_PER_BYTE_PER_LEDGER = 0.0001;

// Protocol 25 Soroban resource fee cost parameters (resource units per stroop).
export const RESOURCE_FEE_COST_PARAMS = {
  cpuInstructionsPerStroop: 10_000,
  memoryBytesPerStroop: 40,
  ledgerReadBytesPerStroop: 1_000,
  ledgerWriteBytesPerStroop: 1_000,
  txBytesPerStroop: 1_000,
} as const;

function normalizedCount(value: number, fallback = 0): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.max(0, Math.trunc(value));
}

function countOrAtLeastOne(value: number): number {
  return Math.max(1, normalizedCount(value, 1));
}

function byteValue(value: number | undefined): number {
  return normalizedCount(value ?? 0);
}

export function estimateGas(inputs: GasCalculatorInputs): GasEstimationResult {
  const config: ProofConfig = mockProofConfigs[inputs.proofType] ?? mockProofConfigs.Groth16;

  const publicInputs = normalizedCount(inputs.publicInputs);
  const constraints = normalizedCount(inputs.constraints);
  const proofSize = normalizedCount(inputs.proofSize);
  const iterations = countOrAtLeastOne(inputs.iterationCount);
  const hashRounds = normalizedCount(inputs.hashRounds);

  // Calibrated Protocol 25 instruction formula.
  let instructionCount = config.baseCost;
  instructionCount += publicInputs * config.perInputCost;
  instructionCount += constraints * (config.perConstraintCost ?? 0);
  instructionCount += hashRounds * (config.perRoundCost ?? 0);
  instructionCount *= iterations;
  instructionCount = Math.round(instructionCount);

  // Calibrated ledger read/write byte footprint.
  const ledgerReadBytes = Math.round(
    byteValue(config.baseReadBytes) +
      publicInputs * byteValue(config.perInputReadBytes) +
      constraints * byteValue(config.perConstraintReadBytes) +
      hashRounds * byteValue(config.perRoundReadBytes) +
      iterations * byteValue(config.perIterationReadBytes) +
      proofSize * iterations,
  );

  const ledgerWriteBytes = Math.round(
    byteValue(config.baseWriteBytes) +
      publicInputs * byteValue(config.perInputWriteBytes) +
      constraints * byteValue(config.perConstraintWriteBytes) +
      hashRounds * byteValue(config.perRoundWriteBytes) +
      iterations * byteValue(config.perIterationWriteBytes),
  );

  const ledgerFootprintBytes = ledgerReadBytes + ledgerWriteBytes;

  // Persistent VK + nullifier storage footprint used for TTL rent.
  const persistentStorageBytes = Math.round(
    byteValue(config.persistentBaseBytes) +
      publicInputs * byteValue(config.perInputPersistentBytes) * iterations +
      byteValue(config.perIterationPersistentBytes) * iterations,
  );

  // Estimated Soroban inclusion + resource fee.
  const memoryBytes = 1_024 + proofSize * iterations + ledgerFootprintBytes;
  const transactionSizeBytes = 128 + proofSize * iterations + publicInputs * 32;
  const inclusionFeeStroops = BASE_INCLUSION_FEE_STROOPS;
  const resourceFeeStroops =
    Math.ceil(instructionCount / RESOURCE_FEE_COST_PARAMS.cpuInstructionsPerStroop) +
    Math.ceil(memoryBytes / RESOURCE_FEE_COST_PARAMS.memoryBytesPerStroop) +
    Math.ceil(ledgerReadBytes / RESOURCE_FEE_COST_PARAMS.ledgerReadBytesPerStroop) +
    Math.ceil(ledgerWriteBytes / RESOURCE_FEE_COST_PARAMS.ledgerWriteBytesPerStroop) +
    Math.ceil(transactionSizeBytes / RESOURCE_FEE_COST_PARAMS.txBytesPerStroop);
  const totalFeeStroops = inclusionFeeStroops + resourceFeeStroops;

  // 30-day persistent storage TTL rent for VK + nullifier entries.
  const persistentTtlRentStroops = Math.ceil(
    persistentStorageBytes *
      PERSISTENT_RENT_STROOPS_PER_BYTE_PER_LEDGER *
      PERSISTENT_TTL_LEDGERS,
  );

  // Determine relative complexity.
  let relativeComplexity: GasEstimationResult['relativeComplexity'] = 'Low';
  if (instructionCount >= config.complexityThresholds.extreme) {
    relativeComplexity = 'Extreme';
  } else if (instructionCount >= config.complexityThresholds.high) {
    relativeComplexity = 'High';
  } else if (instructionCount >= config.complexityThresholds.medium) {
    relativeComplexity = 'Medium';
  }

  // Efficiency level (0-100), 100 being the most efficient.
  const maxAcceptable = config.complexityThresholds.extreme * 2;
  let efficiencyLevel = 100 - (instructionCount / maxAcceptable) * 100;
  efficiencyLevel = Math.max(0, Math.min(100, efficiencyLevel));

  const instructionCapPercent =
    Math.round((instructionCount / SOROBAN_TX_INSTRUCTION_CAP) * 10_000) / 100;

  const warnings: string[] = [];
  if (relativeComplexity === 'Extreme') {
    warnings.push('Instruction count exceeds extreme threshold. May hit Soroban resource limits.');
  }
  if (instructionCount > SOROBAN_TX_INSTRUCTION_CAP) {
    warnings.push('Estimated instructions exceed the 400M Soroban transaction instruction cap.');
  }
  if (publicInputs > 100) {
    warnings.push('High number of public inputs can bloat transaction size.');
  }
  if (proofSize > 4096) {
    warnings.push('Proof size is larger than 4KB, which increases base transaction cost.');
  }

  return {
    instructionCount,
    instructionCap: SOROBAN_TX_INSTRUCTION_CAP,
    instructionCapPercent,
    relativeComplexity,
    efficiencyLevel: Math.round(efficiencyLevel),
    warnings,
    ledgerReadBytes,
    ledgerWriteBytes,
    ledgerFootprintBytes,
    persistentStorageBytes,
    persistentTtlDays: PERSISTENT_TTL_DAYS,
    inclusionFeeStroops,
    resourceFeeStroops,
    totalFeeStroops,
    inclusionFeeXlm: inclusionFeeStroops / STROOPS_PER_XLM,
    resourceFeeXlm: resourceFeeStroops / STROOPS_PER_XLM,
    totalFeeXlm: totalFeeStroops / STROOPS_PER_XLM,
    persistentTtlRentStroops,
    persistentTtlRentXlm: persistentTtlRentStroops / STROOPS_PER_XLM,
  };
}
