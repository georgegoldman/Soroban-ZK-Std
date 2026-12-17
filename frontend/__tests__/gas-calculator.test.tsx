import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import {
  GasCalculator,
  DEFAULT_GAS_CALCULATOR_INPUTS,
  parseGasCalculatorQuery,
  serializeGasCalculatorInputs,
} from '@/components/gas-calculator/GasCalculator';
import { mockProofConfigs, canonicalProofTypes } from '@/data/mockProofConfigs';
import {
  estimateGas,
  SOROBAN_TX_INSTRUCTION_CAP,
  STROOPS_PER_XLM,
} from '@/utils/gasEstimators';
import { GasCalculatorInputs } from '@/types/gas';

const defaultInputs: GasCalculatorInputs = {
  ...DEFAULT_GAS_CALCULATOR_INPUTS,
};

describe('mockProofConfigs', () => {
  it('includes calibrated Protocol 25 proof systems and aliases', () => {
    expect(canonicalProofTypes).toEqual(
      expect.arrayContaining([
        'Groth16',
        'Groth16 Batch',
        'PLONK',
        'PLONK Batch',
        'Bulletproofs',
        'Halo2 IPA',
        'STARK / FRI',
        'Poseidon Hash',
        'Rescue-Prime',
      ]),
    );
    expect(mockProofConfigs['PLONK-KZG']).toBe(mockProofConfigs.PLONK);
    expect(mockProofConfigs['STARK/FRI']).toBe(mockProofConfigs['STARK / FRI']);
    expect(mockProofConfigs.Poseidon2).toBe(mockProofConfigs['Poseidon Hash']);
    expect(mockProofConfigs.Groth16.baseCost).not.toBe(2_000_000);
  });

  it('calibrates Groth16 to the measured pairing + MSM composite', () => {
    const result = estimateGas({ ...defaultInputs, proofType: 'Groth16', publicInputs: 1 });

    // 29,327,515 pairing + 69,000,000 MSM scalar + 69,140,000 extra MSM point.
    expect(result.instructionCount).toBe(167_467_515);
  });
});

describe('estimateGas', () => {
  it('uses the base cost at zero public inputs and keeps efficiency in range', () => {
    const result = estimateGas({ ...defaultInputs, publicInputs: 0 });

    expect(result.instructionCount).toBe(98_327_515);
    expect(result.efficiencyLevel).toBeGreaterThanOrEqual(0);
    expect(result.efficiencyLevel).toBeLessThanOrEqual(100);
    expect(result.warnings).toEqual([]);
  });

  it('reports threshold warnings only after a limit is exceeded', () => {
    expect(estimateGas({ ...defaultInputs, publicInputs: 100 }).warnings).not.toContain(
      'High number of public inputs can bloat transaction size.',
    );
    expect(estimateGas({ ...defaultInputs, publicInputs: 101 }).warnings).toContain(
      'High number of public inputs can bloat transaction size.',
    );
    expect(estimateGas({ ...defaultInputs, proofSize: 4096 }).warnings).toEqual([]);
    expect(estimateGas({ ...defaultInputs, proofSize: 4097 }).warnings).toContain(
      'Proof size is larger than 4KB, which increases base transaction cost.',
    );
  });

  it('classifies the extreme threshold and clamps efficiency for repeated iterations', () => {
    const result = estimateGas({
      ...defaultInputs,
      proofType: 'Groth16',
      publicInputs: 0,
      iterationCount: 5,
    });

    expect(result.instructionCount).toBe(491_637_575);
    expect(result.relativeComplexity).toBe('Extreme');
    expect(result.efficiencyLevel).toBe(39);
    expect(result.warnings).toContain(
      'Instruction count exceeds extreme threshold. May hit Soroban resource limits.',
    );
    expect(result.warnings).toContain(
      'Estimated instructions exceed the 400M Soroban transaction instruction cap.',
    );
  });

  it('computes cap percentage, ledger footprint, fees and TTL rent', () => {
    const result = estimateGas({ ...defaultInputs, proofType: 'Groth16', publicInputs: 1 });

    expect(result.instructionCap).toBe(SOROBAN_TX_INSTRUCTION_CAP);
    expect(result.instructionCapPercent).toBeCloseTo(41.87, 2);
    expect(result.ledgerReadBytes).toBe(512 + 96 + 256);
    expect(result.ledgerWriteBytes).toBe(64 + 32);
    expect(result.ledgerFootprintBytes).toBe(
      result.ledgerReadBytes + result.ledgerWriteBytes,
    );
    expect(result.persistentStorageBytes).toBe(448 + 64 + 32);
    expect(result.inclusionFeeStroops).toBe(100);
    expect(result.resourceFeeStroops).toBeGreaterThan(0);
    expect(result.totalFeeStroops).toBe(
      result.inclusionFeeStroops + result.resourceFeeStroops,
    );
    expect(result.totalFeeXlm).toBeCloseTo(
      result.totalFeeStroops / STROOPS_PER_XLM,
      10,
    );
    expect(result.persistentTtlDays).toBe(30);
    expect(result.persistentTtlRentStroops).toBeGreaterThan(0);
    expect(result.persistentTtlRentXlm).toBeCloseTo(
      result.persistentTtlRentStroops / STROOPS_PER_XLM,
      10,
    );
  });

  it('rejects negative and non-finite inputs safely', () => {
    const result = estimateGas({
      ...defaultInputs,
      publicInputs: -10,
      constraints: Number.NaN,
      proofSize: -256,
      iterationCount: Number.POSITIVE_INFINITY,
      hashRounds: -8,
    });

    expect(result.instructionCount).toBe(mockProofConfigs.Groth16.baseCost);
    expect(result.ledgerReadBytes).toBeGreaterThan(0);
    expect(Number.isFinite(result.totalFeeStroops)).toBe(true);
  });

  it('includes batch, transparent and hash proof systems', () => {
    for (const proofType of [
      'Groth16 Batch',
      'PLONK Batch',
      'Bulletproofs',
      'Halo2 IPA',
      'STARK / FRI',
      'Rescue-Prime',
    ] as const) {
      const result = estimateGas({ ...defaultInputs, proofType });
      expect(result.instructionCount).toBeGreaterThan(0);
      expect(result.ledgerReadBytes).toBeGreaterThan(0);
      expect(result.ledgerWriteBytes).toBeGreaterThan(0);
      expect(result.persistentStorageBytes).toBeGreaterThan(0);
    }
  });
});

describe('query parameter helpers', () => {
  it('parses and serializes shareable links', () => {
    expect(parseGasCalculatorQuery('?proof=Groth16&inputs=4')).toEqual({
      proofType: 'Groth16',
      publicInputs: 4,
    });
    expect(parseGasCalculatorQuery('?proof=PLONK-KZG&inputs=2&iterations=3')).toEqual({
      proofType: 'PLONK',
      publicInputs: 2,
      iterationCount: 3,
    });
    expect(parseGasCalculatorQuery('?proof=Unknown&inputs=abc')).toEqual({});

    const query = serializeGasCalculatorInputs({
      ...defaultInputs,
      publicInputs: 4,
    });
    expect(query).toBe('?proof=Groth16&inputs=4');
  });

  it('ignores negative and malformed query values', () => {
    const parsed = parseGasCalculatorQuery(
      '?proof=Groth16&inputs=-2&proofSize=nope&iterations=-1&rounds=4',
    );
    expect(parsed.publicInputs).toBe(0);
    expect(parsed.proofSize).toBeUndefined();
    expect(parsed.iterationCount).toBe(1);
    expect(parsed.hashRounds).toBe(4);
  });
});

describe('GasCalculator', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/tools/gas-calculator');
  });

  it('updates the displayed estimate when inputs and proof type change', () => {
    render(<GasCalculator />);

    expect(screen.getByText('167,467,515')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Public Inputs'), {
      target: { value: '3' },
    });
    expect(screen.getByText('305,747,515')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Proof System / Operation'), {
      target: { value: 'Poseidon Hash' },
    });
    expect(screen.getByLabelText('Proof System / Operation')).toHaveValue('Poseidon Hash');
    expect(screen.getByLabelText('Depth / Rounds')).toBeInTheDocument();
    expect(screen.queryByLabelText('Constraints')).not.toBeInTheDocument();
  });

  it('displays cap usage, ledger bytes, fees and TTL rent', () => {
    render(<GasCalculator />);

    expect(screen.getByTestId('instruction-cap-percent')).toHaveTextContent(
      '41.87% of 400M Soroban tx instruction cap',
    );
    expect(screen.getByTestId('ledger-read-bytes')).toHaveTextContent('864 bytes');
    expect(screen.getByTestId('ledger-write-bytes')).toHaveTextContent('96 bytes');
    expect(screen.getByTestId('persistent-storage-bytes')).toHaveTextContent('544 bytes');
    expect(screen.getByTestId('inclusion-fee')).toHaveTextContent('100 stroops');
    expect(screen.getByTestId('resource-fee')).toHaveTextContent('stroops');
    expect(screen.getByTestId('total-fee')).toHaveTextContent('XLM');
    expect(screen.getByTestId('persistent-ttl-rent')).toHaveTextContent('stroops');
    expect(screen.getByText('30-Day Persistent VK/Nullifier TTL Rent')).toBeInTheDocument();
  });

  it('hydrates form inputs from URL query parameters and syncs changes back', async () => {
    window.history.replaceState(null, '', '/tools/gas-calculator?proof=Groth16&inputs=4');
    render(<GasCalculator />);

    await waitFor(() => {
      expect(screen.getByLabelText('Public Inputs')).toHaveValue(4);
    });
    expect(screen.getByText('374,887,515')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Public Inputs'), {
      target: { value: '5' },
    });

    await waitFor(() => {
      expect(window.location.search).toBe('?proof=Groth16&inputs=5');
    });
  });
});
