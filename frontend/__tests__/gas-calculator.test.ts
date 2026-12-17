import { getIntegrationSnippet, getStellarCliCommand } from '@/components/gas-calculator/GasCalculator';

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

  it('covers calibrated batch, transparent and hash proof systems', () => {
    expect(getIntegrationSnippet('Groth16 Batch', 2, 3, 8)).toContain(
      '[Groth16Proof; 3]',
    );
    expect(getIntegrationSnippet('PLONK Batch', 2, 3, 8)).toContain(
      'verify_plonk_kzg_batch',
    );
    expect(getIntegrationSnippet('Bulletproofs', 1, 1, 8)).toContain(
      'verify_range_proof',
    );
    expect(getIntegrationSnippet('Halo2 IPA', 1, 1, 8)).toContain('verify_ipa');
    expect(getIntegrationSnippet('STARK / FRI', 1, 1, 8)).toContain('verify_stark');
    expect(getIntegrationSnippet('Rescue-Prime', 1, 1, 8)).toContain('rescue_hash');
  });

  it('normalizes negative and non-finite public-input values', () => {
    expect(getIntegrationSnippet('Groth16', -5, 1, 8)).toContain('[u256; 0]');
    expect(getIntegrationSnippet('Groth16', Number.NaN, 1, 8)).toContain('[u256; 0]');
  });
});

describe('getStellarCliCommand', () => {
  it('maps calibrated proof systems to their contract entry points', () => {
    expect(getStellarCliCommand('Groth16 Batch')).toContain('groth16_batch_verify');
    expect(getStellarCliCommand('Bulletproofs')).toContain('verify_range_proof');
    expect(getStellarCliCommand('STARK / FRI')).toContain('verify_stark');
    expect(getStellarCliCommand('Rescue-Prime')).toContain('rescue_hash');
  });
});
