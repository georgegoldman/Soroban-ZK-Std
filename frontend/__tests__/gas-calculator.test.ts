import { getIntegrationSnippet } from '@/components/gas-calculator/GasCalculator';

describe('getIntegrationSnippet', () => {
  it('uses groth16_verify for Groth16 with the selected public-input count', () => {
    const snippet = getIntegrationSnippet('Groth16', 3, 1, 8);

    expect(snippet).toContain('groth16_verify');
    expect(snippet).toContain('[u256; 3]');
  });

  it('uses verify_plonk_kzg for PLONK', () => {
    const snippet = getIntegrationSnippet('PLONK', 1, 1, 8);

    expect(snippet).toContain('verify_plonk_kzg');
  });

  it('uses hash_to_field for Poseidon Hash and rounds for Merkle Proof', () => {
    expect(getIntegrationSnippet('Poseidon Hash', 1, 1, 8)).toContain('hash_to_field');
    expect(getIntegrationSnippet('Merkle Proof', 1, 1, 4)).toContain('[U256; 4]');
  });

  it('normalizes negative and non-finite public-input values', () => {
    expect(getIntegrationSnippet('Groth16', -5, 1, 8)).toContain('[u256; 0]');
    expect(getIntegrationSnippet('Groth16', Number.NaN, 1, 8)).toContain('[u256; 0]');
  });

  // Edge-case: zero public inputs
  it('renders zero public inputs correctly without NaN in the snippet', () => {
    const snippet = getIntegrationSnippet('Groth16', 0, 1, 8);

    expect(snippet).toContain('[u256; 0]');
    expect(snippet).not.toContain('NaN');
  });

  // Edge-case: maximum allowed public inputs (threshold is 100)
  it('renders the maximum public-input count (100) correctly', () => {
    const snippet = getIntegrationSnippet('Groth16', 100, 1, 8);

    expect(snippet).toContain('[u256; 100]');
    expect(snippet).not.toContain('NaN');
  });

  // Edge-case: NaN input produces zero, not "NaN"
  it('replaces NaN public inputs with 0 so the snippet never contains NaN', () => {
    const snippet = getIntegrationSnippet('Groth16', Number.NaN, 1, 8);

    expect(snippet).toContain('[u256; 0]');
    expect(snippet).not.toContain('NaN');
  });

  // Edge-case: negative values clamp to zero
  it('clamps negative public inputs to 0', () => {
    expect(getIntegrationSnippet('Groth16', -1, 1, 8)).toContain('[u256; 0]');
    expect(getIntegrationSnippet('Groth16', -99, 1, 8)).toContain('[u256; 0]');
    expect(getIntegrationSnippet('Groth16', -99, 1, 8)).not.toContain('NaN');
  });

  // Edge-case: empty-string coerced to NaN (mimics an empty <input> value)
  it('treats an empty value (NaN after coercion) the same as NaN', () => {
    const snippet = getIntegrationSnippet('Groth16', Number(''), 1, 8);

    expect(snippet).toContain('[u256; 0]');
    expect(snippet).not.toContain('NaN');
  });

  // Edge-case: Infinity clamps to 0 (non-finite guard)
  it('clamps Infinity to 0', () => {
    expect(getIntegrationSnippet('Groth16', Infinity, 1, 8)).toContain('[u256; 0]');
    expect(getIntegrationSnippet('Groth16', -Infinity, 1, 8)).toContain('[u256; 0]');
  });
});
