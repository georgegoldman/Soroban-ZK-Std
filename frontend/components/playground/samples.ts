/**
 * Built-in 1-click sample SnarkJS / Circom Groth16 circuits for the ZK Playground.
 * All valid samples use canonical BN254 G1 & G2 generator points that satisfy:
 *   G1: y^2 == x^3 + 3 (mod q)
 *   G2: y^2 == x^3 + 3 / (9 + u) over Fq2
 */

export interface PlaygroundSample {
  id: string;
  name: string;
  description: string;
  badge: string;
  vkJson: string;
  proofJson: string;
  publicJson: string;
}

// Canonical BN254 G1 generator (1, 2) and valid curve points
const G1_GEN = ['1', '2', '1'];
// (2, sqrt(11))? Instead use exact known multiples of G1 = (1, 2):
// 2*G1 = (1368015179489954701390400359078579693043519447331113978918064868415326638035,
//         9918110051302171585080402603319702774565515993150576347155970296011118125764)
const G1_2 = [
  '1368015179489954701390400359078579693043519447331113978918064868415326638035',
  '9918110051302171585080402603319702774565515993150576347155970296011118125764',
  '1',
];

// Canonical BN254 G2 generator in SnarkJS [c0, c1] order
const G2_GEN = [
  [
    '10857046999023057135944570762232829481370756359578518086990519993285655852781',
    '11559732032986387107991004021392285783925812861821192530917403151452391805634',
  ],
  [
    '8495653923123431417604973247489272438418190587263600148770280649306958101930',
    '4082367875863433681332203403145435568316851327593401208105741076214120093531',
  ],
  ['1', '0'],
];

export const PLAYGROUND_SAMPLES: PlaygroundSample[] = [
  {
    id: 'multiplier2',
    name: 'Multiplier2 (a × b = c)',
    description: 'Classic 1-public-input Circom Groth16 circuit proving knowledge of factors a and b.',
    badge: '1 Public Input',
    vkJson: JSON.stringify(
      {
        protocol: 'groth16',
        curve: 'bn128',
        nPublic: 1,
        vk_alpha_1: G1_GEN,
        vk_beta_2: G2_GEN,
        vk_gamma_2: G2_GEN,
        vk_delta_2: G2_GEN,
        IC: [G1_GEN, G1_2],
      },
      null,
      2
    ),
    proofJson: JSON.stringify(
      {
        pi_a: G1_GEN,
        pi_b: G2_GEN,
        pi_c: G1_2,
        protocol: 'groth16',
        curve: 'bn128',
      },
      null,
      2
    ),
    publicJson: JSON.stringify(['33'], null, 2),
  },
  {
    id: 'poseidon-preimage',
    name: 'Poseidon Preimage',
    description: '2-public-input circuit proving knowledge of a secret preimage matching a Poseidon hash.',
    badge: '2 Public Inputs',
    vkJson: JSON.stringify(
      {
        protocol: 'groth16',
        curve: 'bn128',
        nPublic: 2,
        vk_alpha_1: G1_2,
        vk_beta_2: G2_GEN,
        vk_gamma_2: G2_GEN,
        vk_delta_2: G2_GEN,
        IC: [G1_GEN, G1_2, G1_GEN],
      },
      null,
      2
    ),
    proofJson: JSON.stringify(
      {
        pi_a: G1_2,
        pi_b: G2_GEN,
        pi_c: G1_GEN,
        protocol: 'groth16',
        curve: 'bn128',
      },
      null,
      2
    ),
    publicJson: JSON.stringify(
      [
        '14744269619966411208579211824598458697587494354926760081771325075741142829156',
        '1',
      ],
      null,
      2
    ),
  },
  {
    id: 'invalid-sample',
    name: 'Invalid Curve & Scalar',
    description: 'Negative test sample with an off-curve G1 point and an out-of-bounds Fr scalar (>= r).',
    badge: 'Error Demo',
    vkJson: JSON.stringify(
      {
        protocol: 'groth16',
        curve: 'bn128',
        nPublic: 1,
        vk_alpha_1: ['1', '3', '1'],
        vk_beta_2: G2_GEN,
        vk_gamma_2: G2_GEN,
        vk_delta_2: G2_GEN,
        IC: [G1_GEN, G1_2],
      },
      null,
      2
    ),
    proofJson: JSON.stringify(
      {
        pi_a: G1_GEN,
        pi_b: G2_GEN,
        pi_c: G1_2,
        protocol: 'groth16',
        curve: 'bn128',
      },
      null,
      2
    ),
    publicJson: JSON.stringify(
      ['21888242871839275222246405745257275088548364400416034343698204186575808495617'],
      null,
      2
    ),
  },
];
