import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { GasCalculator } from '@/components/gas-calculator/GasCalculator';
import { estimateGas } from '@/utils/gasEstimators';
import { GasCalculatorInputs } from '@/types/gas';

const defaultInputs: GasCalculatorInputs = {
  proofType: 'Groth16',
  constraints: 1000,
  proofSize: 256,
  publicInputs: 1,
  iterationCount: 1,
  hashRounds: 8,
};

describe('estimateGas', () => {
  it('uses the base cost at zero public inputs and keeps efficiency in range', () => {
    const result = estimateGas({ ...defaultInputs, publicInputs: 0 });

    expect(result.instructionCount).toBe(2_000_000);
    expect(result.efficiencyLevel).toBeGreaterThanOrEqual(0);
    expect(result.efficiencyLevel).toBeLessThanOrEqual(100);
    expect(result.warnings).toEqual([]);
  });

  it('reports threshold warnings only after a limit is exceeded', () => {
    expect(estimateGas({ ...defaultInputs, publicInputs: 100 }).warnings).toEqual([]);
    expect(estimateGas({ ...defaultInputs, publicInputs: 101 }).warnings).toContain(
      'High number of public inputs can bloat transaction size.'
    );
    expect(estimateGas({ ...defaultInputs, proofSize: 4096 }).warnings).toEqual([]);
    expect(estimateGas({ ...defaultInputs, proofSize: 4097 }).warnings).toContain(
      'Proof size is larger than 4KB, which increases base transaction cost.'
    );
  });

  it('classifies the extreme threshold and clamps efficiency for repeated iterations', () => {
    const result = estimateGas({
      ...defaultInputs,
      proofType: 'Groth16',
      publicInputs: 0,
      iterationCount: 5,
    });

    expect(result.instructionCount).toBe(10_000_000);
    expect(result.relativeComplexity).toBe('Extreme');
    expect(result.efficiencyLevel).toBe(50);
    expect(result.warnings).toContain(
      'Instruction count exceeds extreme threshold. May hit Soroban resource limits.'
    );
  });

  // Edge-case: zero public inputs produces a finite, non-NaN instruction count
  it('returns a finite instruction count for zero public inputs', () => {
    const result = estimateGas({ ...defaultInputs, publicInputs: 0 });

    expect(Number.isFinite(result.instructionCount)).toBe(true);
    expect(result.instructionCount).toBeGreaterThan(0);
  });

  // Edge-case: maximum allowed public inputs (at the warning boundary)
  it('handles the maximum public-input count (100) without NaN or negative values', () => {
    const result = estimateGas({ ...defaultInputs, publicInputs: 100 });

    expect(Number.isFinite(result.instructionCount)).toBe(true);
    expect(result.instructionCount).toBeGreaterThan(0);
    expect(result.efficiencyLevel).toBeGreaterThanOrEqual(0);
    expect(result.efficiencyLevel).toBeLessThanOrEqual(100);
    // 100 is exactly at the threshold boundary — no warning expected
    expect(result.warnings).not.toContain(
      'High number of public inputs can bloat transaction size.'
    );
  });

  // Edge-case: NaN public inputs must not propagate NaN into the result
  it('does not produce NaN in the result when publicInputs is NaN', () => {
    const result = estimateGas({ ...defaultInputs, publicInputs: Number.NaN });

    expect(Number.isNaN(result.instructionCount)).toBe(false);
    expect(Number.isNaN(result.efficiencyLevel)).toBe(false);
  });

  // Edge-case: negative public inputs must not produce a negative instruction count
  it('does not produce a negative instruction count for negative publicInputs', () => {
    const result = estimateGas({ ...defaultInputs, publicInputs: -10 });

    expect(result.instructionCount).toBeGreaterThanOrEqual(0);
    expect(Number.isNaN(result.instructionCount)).toBe(false);
  });
});

describe('GasCalculator', () => {
  it('updates the displayed estimate when inputs and proof type change', () => {
    render(<GasCalculator />);

    expect(screen.getByText('2,050,000')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Public Inputs'), {
      target: { value: '3' },
    });
    expect(screen.getByText('2,150,000')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Proof System / Operation'), {
      target: { value: 'Poseidon Hash' },
    });
    expect(screen.getByText('Poseidon Hash')).toBeInTheDocument();
    expect(screen.getByLabelText('Depth / Rounds')).toBeInTheDocument();
    expect(screen.queryByLabelText('Constraints')).not.toBeInTheDocument();
  });

  // Edge-case: zero public inputs — rendered output must never show "NaN"
  it('renders a valid instruction count (no NaN) when Public Inputs is set to 0', () => {
    render(<GasCalculator />);

    fireEvent.change(screen.getByLabelText('Public Inputs'), {
      target: { value: '0' },
    });

    // The displayed number must be a formatted integer, not "NaN"
    expect(screen.getByText('2,000,000')).toBeInTheDocument();
    expect(screen.queryByText(/NaN/)).not.toBeInTheDocument();
  });

  // Edge-case: maximum public inputs (100) — rendered output must never show "NaN"
  it('renders a valid instruction count (no NaN) when Public Inputs is set to 100', () => {
    render(<GasCalculator />);

    fireEvent.change(screen.getByLabelText('Public Inputs'), {
      target: { value: '100' },
    });

    // baseCost(2_000_000) + 100 * perInputCost(50_000) = 7_000_000
    expect(screen.getByText('7,000,000')).toBeInTheDocument();
    expect(screen.queryByText(/NaN/)).not.toBeInTheDocument();
  });

  // Edge-case: empty input field — rendered output must never show "NaN"
  it('does not display NaN in the output when the Public Inputs field is cleared', () => {
    render(<GasCalculator />);

    fireEvent.change(screen.getByLabelText('Public Inputs'), {
      target: { value: '' },
    });

    expect(screen.queryByText(/NaN/)).not.toBeInTheDocument();
  });
});
