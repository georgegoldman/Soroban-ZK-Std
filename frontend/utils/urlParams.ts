import { GasCalculatorInputs, ProofType } from '@/types/gas';
import { mockProofConfigs } from '@/data/mockProofConfigs';

const proofTypes = Object.keys(mockProofConfigs) as ProofType[];

const DEFAULT_INPUTS: GasCalculatorInputs = {
  proofType: 'Groth16',
  constraints: 1000,
  proofSize: 256,
  publicInputs: 1,
  iterationCount: 1,
  hashRounds: 8,
};

// Validation ranges for numeric inputs only
const NUMERIC_VALIDATION_RANGES: Record<
  Exclude<keyof GasCalculatorInputs, 'proofType'>,
  { min: number; max: number }
> = {
  constraints: { min: 0, max: 1000000 },
  proofSize: { min: 0, max: 10000000 },
  publicInputs: { min: 0, max: 10000 },
  iterationCount: { min: 1, max: 1000 },
  hashRounds: { min: 1, max: 1000 },
};

/**
 * Validates and clamps a numeric value to its allowed range
 */
function clampValue<
  T extends Exclude<keyof GasCalculatorInputs, 'proofType'>
>(
  key: T,
  value: number
): number {
  const range = NUMERIC_VALIDATION_RANGES[key];
  if (!Number.isFinite(value)) return DEFAULT_INPUTS[key];
  return Math.max(range.min, Math.min(range.max, Math.trunc(value)));
}

/**
 * Validates and clamps the proofType value
 */
function clampProofType(value: string): ProofType {
  if (proofTypes.includes(value as ProofType)) {
    return value as ProofType;
  }
  return DEFAULT_INPUTS.proofType;
}

/**
 * Encodes GasCalculatorInputs to a URLSearchParams object
 */
export function encodeInputs(inputs: GasCalculatorInputs): URLSearchParams {
  const params = new URLSearchParams();
  
  params.set('proofType', inputs.proofType);
  params.set('constraints', String(inputs.constraints));
  params.set('proofSize', String(inputs.proofSize));
  params.set('publicInputs', String(inputs.publicInputs));
  params.set('iterationCount', String(inputs.iterationCount));
  params.set('hashRounds', String(inputs.hashRounds));
  
  return params;
}

/**
 * Decodes URLSearchParams to GasCalculatorInputs with validation and clamping
 */
export function decodeInputs(searchParams: URLSearchParams): GasCalculatorInputs {
  const proofType = clampProofType(searchParams.get('proofType') ?? '');
  
  return {
    proofType,
    constraints: clampValue('constraints', Number(searchParams.get('constraints'))),
    proofSize: clampValue('proofSize', Number(searchParams.get('proofSize'))),
    publicInputs: clampValue('publicInputs', Number(searchParams.get('publicInputs'))),
    iterationCount: clampValue('iterationCount', Number(searchParams.get('iterationCount'))),
    hashRounds: clampValue('hashRounds', Number(searchParams.get('hashRounds'))),
  };
}

/**
 * Merges URL params with defaults, ensuring all required fields are present
 */
export function getInputsFromSearchParams(searchParams: URLSearchParams): GasCalculatorInputs {
  return decodeInputs(searchParams);
}