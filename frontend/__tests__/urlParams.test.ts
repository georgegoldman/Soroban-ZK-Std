import { encodeInputs, decodeInputs, getInputsFromSearchParams } from '@/utils/urlParams';
import { GasCalculatorInputs } from '@/types/gas';

describe('urlParams', () => {
  const validInputs: GasCalculatorInputs = {
    proofType: 'Groth16',
    constraints: 1000,
    proofSize: 256,
    publicInputs: 1,
    iterationCount: 1,
    hashRounds: 8,
  };

  describe('encodeInputs', () => {
    it('encodes all inputs to URLSearchParams', () => {
      const params = encodeInputs(validInputs);

      expect(params.get('proofType')).toBe('Groth16');
      expect(params.get('constraints')).toBe('1000');
      expect(params.get('proofSize')).toBe('256');
      expect(params.get('publicInputs')).toBe('1');
      expect(params.get('iterationCount')).toBe('1');
      expect(params.get('hashRounds')).toBe('8');
    });

    it('encodes different proof types', () => {
      const params = encodeInputs({ ...validInputs, proofType: 'PLONK' });
      expect(params.get('proofType')).toBe('PLONK');
    });

    it('encodes zero and large values correctly', () => {
      const params = encodeInputs({
        ...validInputs,
        constraints: 0,
        proofSize: 0,
        publicInputs: 0,
        iterationCount: 100,
        hashRounds: 50,
      });

      expect(params.get('constraints')).toBe('0');
      expect(params.get('proofSize')).toBe('0');
      expect(params.get('publicInputs')).toBe('0');
      expect(params.get('iterationCount')).toBe('100');
      expect(params.get('hashRounds')).toBe('50');
    });
  });

  describe('decodeInputs', () => {
    it('decodes valid URLSearchParams to GasCalculatorInputs', () => {
      const params = new URLSearchParams({
        proofType: 'PLONK',
        constraints: '2000',
        proofSize: '512',
        publicInputs: '5',
        iterationCount: '3',
        hashRounds: '16',
      });

      const inputs = decodeInputs(params);

      expect(inputs).toEqual({
        proofType: 'PLONK',
        constraints: 2000,
        proofSize: 512,
        publicInputs: 5,
        iterationCount: 3,
        hashRounds: 16,
      });
    });

    it('uses defaults for missing parameters', () => {
      const params = new URLSearchParams({});
      const inputs = decodeInputs(params);

      expect(inputs.proofType).toBe('Groth16');
      expect(inputs.constraints).toBe(1000);
      expect(inputs.proofSize).toBe(256);
      expect(inputs.publicInputs).toBe(1);
      expect(inputs.iterationCount).toBe(1);
      expect(inputs.hashRounds).toBe(8);
    });

    it('clamps negative values to minimum', () => {
      const params = new URLSearchParams({
        constraints: '-100',
        proofSize: '-50',
        publicInputs: '-10',
        iterationCount: '-5',
        hashRounds: '-2',
      });

      const inputs = decodeInputs(params);

      expect(inputs.constraints).toBe(0);
      expect(inputs.proofSize).toBe(0);
      expect(inputs.publicInputs).toBe(0);
      expect(inputs.iterationCount).toBe(1); // min is 1
      expect(inputs.hashRounds).toBe(1); // min is 1
    });

    it('clamps values exceeding maximum', () => {
      const params = new URLSearchParams({
        constraints: '2000000', // max is 1000000
        proofSize: '20000000', // max is 10000000
        publicInputs: '20000', // max is 10000
        iterationCount: '2000', // max is 1000
        hashRounds: '2000', // max is 1000
      });

      const inputs = decodeInputs(params);

      expect(inputs.constraints).toBe(1000000);
      expect(inputs.proofSize).toBe(10000000);
      expect(inputs.publicInputs).toBe(10000);
      expect(inputs.iterationCount).toBe(1000);
      expect(inputs.hashRounds).toBe(1000);
    });

    it('handles non-finite values', () => {
      const params = new URLSearchParams({
        constraints: 'NaN',
        proofSize: 'Infinity',
        publicInputs: '-Infinity',
      });

      const inputs = decodeInputs(params);

      expect(inputs.constraints).toBe(1000);
      expect(inputs.proofSize).toBe(256);
      expect(inputs.publicInputs).toBe(1);
    });

    it('truncates decimal values', () => {
      const params = new URLSearchParams({
        constraints: '1000.9',
        proofSize: '256.7',
        publicInputs: '1.5',
        iterationCount: '1.9',
        hashRounds: '8.1',
      });

      const inputs = decodeInputs(params);

      expect(inputs.constraints).toBe(1000);
      expect(inputs.proofSize).toBe(256);
      expect(inputs.publicInputs).toBe(1);
      expect(inputs.iterationCount).toBe(1);
      expect(inputs.hashRounds).toBe(8);
    });

    it('defaults to Groth16 for invalid proof type', () => {
      const params = new URLSearchParams({ proofType: 'InvalidType' });
      const inputs = decodeInputs(params);
      expect(inputs.proofType).toBe('Groth16');
    });

    it('accepts valid proof types', () => {
      const proofTypes = [
        'Groth16',
        'PLONK',
        'Poseidon Hash',
        'Pairing Check',
        'Merkle Proof',
        'Custom Verification',
      ];

      for (const proofType of proofTypes) {
        const params = new URLSearchParams({ proofType });
        const inputs = decodeInputs(params);
        expect(inputs.proofType).toBe(proofType);
      }
    });
  });

  describe('encode/decode roundtrip', () => {
    it('preserves valid inputs through encode/decode cycle', () => {
      const params = encodeInputs(validInputs);
      const decoded = decodeInputs(params);
      expect(decoded).toEqual(validInputs);
    });

    it('preserves various valid inputs through encode/decode cycle', () => {
      const testCases: GasCalculatorInputs[] = [
        { ...validInputs, proofType: 'PLONK', constraints: 5000, publicInputs: 10 },
        { ...validInputs, proofType: 'Poseidon Hash', hashRounds: 20, iterationCount: 5 },
        { ...validInputs, proofType: 'Merkle Proof', hashRounds: 32 },
        { ...validInputs, proofType: 'Custom Verification', constraints: 10000, publicInputs: 50 },
        { ...validInputs, constraints: 0, proofSize: 0, publicInputs: 0, iterationCount: 1, hashRounds: 1 },
      ];

      for (const inputs of testCases) {
        const params = encodeInputs(inputs);
        const decoded = decodeInputs(params);
        expect(decoded).toEqual(inputs);
      }
    });

    it('clamps invalid values during decode after encode with out-of-range values', () => {
      // Manually create params with out-of-range values
      const params = new URLSearchParams({
        proofType: 'Groth16',
        constraints: '2000000',
        proofSize: '20000000',
        publicInputs: '20000',
        iterationCount: '2000',
        hashRounds: '2000',
      });

      const decoded = decodeInputs(params);
      const reEncoded = encodeInputs(decoded);
      const reDecoded = decodeInputs(reEncoded);

      // Should be clamped to max values
      expect(reDecoded.constraints).toBe(1000000);
      expect(reDecoded.proofSize).toBe(10000000);
      expect(reDecoded.publicInputs).toBe(10000);
      expect(reDecoded.iterationCount).toBe(1000);
      expect(reDecoded.hashRounds).toBe(1000);
    });
  });

  describe('getInputsFromSearchParams', () => {
    it('returns decoded inputs from search params', () => {
      const params = new URLSearchParams({
        proofType: 'PLONK',
        constraints: '2000',
      });

      const inputs = getInputsFromSearchParams(params);
      expect(inputs.proofType).toBe('PLONK');
      expect(inputs.constraints).toBe(2000);
      // Others should be defaults
      expect(inputs.proofSize).toBe(256);
      expect(inputs.publicInputs).toBe(1);
    });
  });
});