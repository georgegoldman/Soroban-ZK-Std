import {
  BN254_Q,
  BN254_R,
  isOnG1Curve,
  isOnG2Curve,
  isValidFq,
  isValidFr,
  validateSnarkJsBundle,
} from '../components/playground/bn254';
import {
  bigintToBeHex32,
  generateCargoToml,
  generateLibRs,
  generateStellarCli,
  serializeG1Hex,
  serializeG2Hex,
  serializeProofHex,
} from '../components/playground/codegen';
import { PLAYGROUND_SAMPLES } from '../components/playground/samples';

const ZERO = BigInt(0);
const ONE = BigInt(1);
const TWO = BigInt(2);
const THREE = BigInt(3);
const NEG_ONE = BigInt(-1);

describe('BN254 BigInt Field & Curve Validator', () => {
  describe('Field bounds (Fq and Fr)', () => {
    it('accepts boundary values 0 and modulus - 1', () => {
      expect(isValidFq(ZERO)).toBe(true);
      expect(isValidFq(BN254_Q - ONE)).toBe(true);
      expect(isValidFr(ZERO)).toBe(true);
      expect(isValidFr(BN254_R - ONE)).toBe(true);
    });

    it('rejects negative values and values >= modulus', () => {
      expect(isValidFq(NEG_ONE)).toBe(false);
      expect(isValidFq(BN254_Q)).toBe(false);
      expect(isValidFq(BN254_Q + ONE)).toBe(false);
      expect(isValidFr(NEG_ONE)).toBe(false);
      expect(isValidFr(BN254_R)).toBe(false);
      expect(isValidFr(BN254_R + ONE)).toBe(false);
    });
  });

  describe('G1 curve equation (y^2 == x^3 + 3 mod q)', () => {
    it('accepts generator (1, 2) and point at infinity (0, 0)', () => {
      expect(isOnG1Curve({ x: ONE, y: TWO })).toBe(true);
      expect(isOnG1Curve({ x: ZERO, y: ZERO })).toBe(true);
    });

    it('rejects off-curve G1 points and out-of-range coordinates', () => {
      expect(isOnG1Curve({ x: ONE, y: THREE })).toBe(false);
      expect(isOnG1Curve({ x: TWO, y: TWO })).toBe(false);
      expect(isOnG1Curve({ x: BN254_Q + ONE, y: TWO })).toBe(false);
    });
  });

  describe('G2 Fq2 twist equation (y^2 == x^3 + 3/(9+u))', () => {
    const g2Gen = {
      x: {
        c0: BigInt('10857046999023057135944570762232829481370756359578518086990519993285655852781'),
        c1: BigInt('11559732032986387107991004021392285783925812861821192530917403151452391805634'),
      },
      y: {
        c0: BigInt('8495653923123431417604973247489272438418190587263600148770280649306958101930'),
        c1: BigInt('4082367875863433681332203403145435568316851327593401208105741076214120093531'),
      },
    };

    it('accepts canonical BN254 G2 generator and infinity', () => {
      expect(isOnG2Curve(g2Gen)).toBe(true);
      expect(
        isOnG2Curve({ x: { c0: ZERO, c1: ZERO }, y: { c0: ZERO, c1: ZERO } })
      ).toBe(true);
    });

    it('rejects perturbed G2 point off the Fq2 twist', () => {
      expect(
        isOnG2Curve({
          x: { c0: g2Gen.x.c0 + ONE, c1: g2Gen.x.c1 },
          y: g2Gen.y,
        })
      ).toBe(false);
    });
  });

  describe('validateSnarkJsBundle', () => {
    it('validates built-in Multiplier2 and Poseidon Preimage samples', () => {
      for (const sample of PLAYGROUND_SAMPLES.slice(0, 2)) {
        const res = validateSnarkJsBundle(
          sample.vkJson,
          sample.proofJson,
          sample.publicJson
        );
        expect(res.valid).toBe(true);
        expect(res.vk).not.toBeNull();
        expect(res.proof).not.toBeNull();
        expect(res.publicInputs).not.toBeNull();
        expect(res.badges.some((b) => b.severity === 'error')).toBe(false);
      }
    });

    it('rejects the built-in invalid sample with line-level badges', () => {
      const invalidSample = PLAYGROUND_SAMPLES[2];
      const res = validateSnarkJsBundle(
        invalidSample.vkJson,
        invalidSample.proofJson,
        invalidSample.publicJson
      );
      expect(res.valid).toBe(false);
      const errors = res.badges.filter((b) => b.severity === 'error');
      expect(errors.length).toBeGreaterThanOrEqual(2);
      expect(errors.some((e) => e.field === 'vk_alpha_1' && e.line !== null)).toBe(true);
      expect(errors.some((e) => e.field === 'public[0]')).toBe(true);
    });

    it('rejects IC length mismatch against public.json', () => {
      const sample = PLAYGROUND_SAMPLES[0];
      const res = validateSnarkJsBundle(
        sample.vkJson,
        sample.proofJson,
        JSON.stringify(['1', '2'])
      );
      expect(res.valid).toBe(false);
      expect(res.badges.some((b) => b.field === 'length' && b.severity === 'error')).toBe(
        true
      );
    });

    it('rejects malformed JSON gracefully', () => {
      const res = validateSnarkJsBundle('{bad', '{}', '[]');
      expect(res.valid).toBe(false);
      expect(res.badges.some((b) => b.source === 'vk' && b.field === 'syntax')).toBe(true);
    });
  });
});

describe('Soroban Codegen & EIP-197 Proof Serializer', () => {
  const sample = PLAYGROUND_SAMPLES[0];
  const parsed = validateSnarkJsBundle(
    sample.vkJson,
    sample.proofJson,
    sample.publicJson
  );

  it('serializes G1, G2 (c1 before c0), and 256-byte proof_bytes', () => {
    expect(parsed.valid).toBe(true);
    const proof = parsed.proof!;

    const g1Hex = serializeG1Hex(proof.pi_a);
    expect(g1Hex).toHaveLength(128); // 64 bytes
    expect(g1Hex).toBe(bigintToBeHex32(ONE) + bigintToBeHex32(TWO));

    const g2Hex = serializeG2Hex(proof.pi_b);
    expect(g2Hex).toHaveLength(256); // 128 bytes
    // Verify EIP-197 / CAP-0074 order: x_c1 || x_c0 || y_c1 || y_c0
    expect(g2Hex.slice(0, 64)).toBe(bigintToBeHex32(proof.pi_b.x.c1));
    expect(g2Hex.slice(64, 128)).toBe(bigintToBeHex32(proof.pi_b.x.c0));
    expect(g2Hex.slice(128, 192)).toBe(bigintToBeHex32(proof.pi_b.y.c1));
    expect(g2Hex.slice(192, 256)).toBe(bigintToBeHex32(proof.pi_b.y.c0));

    const proofHex = serializeProofHex(proof);
    expect(proofHex).toHaveLength(512); // 256 bytes
  });

  it('generates #![no_std] zero-panic lib.rs, Cargo.toml, and Stellar CLI', () => {
    const libRs = generateLibRs(parsed.vk!);
    expect(libRs).toContain('#![no_std]');
    expect(libRs).toContain('Result<bool, ZkError>');
    expect(libRs).toContain('Groth16Proof::from_bytes');
    expect(libRs).toContain('groth16_verify');
    expect(libRs).not.toContain('.unwrap()');

    const cargoToml = generateCargoToml();
    expect(cargoToml).toContain('crate-type = ["cdylib"]');
    expect(cargoToml).toContain('soroban-zk-std');
    expect(cargoToml).toContain('opt-level = "z"');

    const proofHex = serializeProofHex(parsed.proof!);
    const cli = generateStellarCli(proofHex, parsed.publicInputs!);
    expect(cli).toContain('stellar contract invoke');
    expect(cli).toContain('--network testnet');
    expect(cli).toContain(`--proof_bytes ${proofHex}`);
    expect(cli).toContain(`--public_inputs '["33"]'`);
  });
});
