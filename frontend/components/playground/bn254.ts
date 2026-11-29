/**
 * Client-side BigInt BN254 field and curve validator for SnarkJS / Circom Groth16 JSON artifacts.
 *
 * Curve parameters (alt_bn128 / BN254):
 *   Base field modulus q = 21888242871839275222246405745257275088696311157297823662689037894645226208583
 *   Scalar field order r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
 *   G1: y^2 = x^3 + 3 (mod q)
 *   G2: y^2 = x^3 + 3 / (9 + u) over Fq2 = Fq[u] / (u^2 + 1)
 */

export const BN254_Q = BigInt(
  '21888242871839275222246405745257275088696311157297823662689037894645226208583'
);

export const BN254_R = BigInt(
  '21888242871839275222246405745257275088548364400416034343698204186575808495617'
);

const ZERO = BigInt(0);
const ONE = BigInt(1);
const THREE = BigInt(3);
const NINE = BigInt(9);

export interface Fq2 {
  c0: bigint;
  c1: bigint;
}

export interface G1Point {
  x: bigint;
  y: bigint;
}

export interface G2Point {
  x: Fq2;
  y: Fq2;
}

export interface ParsedVerificationKey {
  protocol: string;
  curve: string;
  nPublic: number;
  alpha: G1Point;
  beta: G2Point;
  gamma: G2Point;
  delta: G2Point;
  ic: G1Point[];
}

export interface ParsedProof {
  protocol: string;
  curve: string;
  pi_a: G1Point;
  pi_b: G2Point;
  pi_c: G1Point;
}

export type BadgeSeverity = 'valid' | 'error' | 'warning';

export interface ValidationBadge {
  source: 'vk' | 'proof' | 'public';
  field: string;
  severity: BadgeSeverity;
  message: string;
  line: number | null;
}

export interface ValidationResult {
  valid: boolean;
  vk: ParsedVerificationKey | null;
  proof: ParsedProof | null;
  publicInputs: bigint[] | null;
  badges: ValidationBadge[];
}

/** Modular reduction into [0, m). */
export function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= ZERO ? r : r + m;
}

/** Fq2 addition in Fq[u] / (u^2 + 1). */
export function fq2Add(a: Fq2, b: Fq2): Fq2 {
  return {
    c0: mod(a.c0 + b.c0, BN254_Q),
    c1: mod(a.c1 + b.c1, BN254_Q),
  };
}

/** Fq2 subtraction in Fq[u] / (u^2 + 1). */
export function fq2Sub(a: Fq2, b: Fq2): Fq2 {
  return {
    c0: mod(a.c0 - b.c0, BN254_Q),
    c1: mod(a.c1 - b.c1, BN254_Q),
  };
}

/** Fq2 multiplication in Fq[u] / (u^2 + 1) where u^2 = -1. */
export function fq2Mul(a: Fq2, b: Fq2): Fq2 {
  const c0 = mod(a.c0 * b.c0 - a.c1 * b.c1, BN254_Q);
  const c1 = mod(a.c0 * b.c1 + a.c1 * b.c0, BN254_Q);
  return { c0, c1 };
}

/** Checks whether a BigInt is a canonical BN254 base field element: 0 <= v < q. */
export function isValidFq(v: bigint): boolean {
  return v >= ZERO && v < BN254_Q;
}

/** Checks whether a BigInt is a canonical BN254 scalar field element: 0 <= v < r. */
export function isValidFr(v: bigint): boolean {
  return v >= ZERO && v < BN254_R;
}

/**
 * Validates that (x, y) is a canonical BN254 G1 point:
 *   0 <= x < q, 0 <= y < q, and either (0, 0) (point at infinity) or y^2 == x^3 + 3 (mod q).
 */
export function isOnG1Curve(pt: G1Point): boolean {
  if (!isValidFq(pt.x) || !isValidFq(pt.y)) {
    return false;
  }
  if (pt.x === ZERO && pt.y === ZERO) {
    return true;
  }
  const lhs = mod(pt.y * pt.y, BN254_Q);
  const rhs = mod(pt.x * pt.x * pt.x + THREE, BN254_Q);
  return lhs === rhs;
}

/**
 * Validates that (x, y) is a canonical BN254 G2 point on the sextic twist:
 *   y^2 = x^3 + 3 / (9 + u) over Fq2 = Fq[u] / (u^2 + 1)
 * Equivalently: (9 + u) * (y^2 - x^3) == 3 + 0*u in Fq2.
 */
export function isOnG2Curve(pt: G2Point): boolean {
  if (
    !isValidFq(pt.x.c0) ||
    !isValidFq(pt.x.c1) ||
    !isValidFq(pt.y.c0) ||
    !isValidFq(pt.y.c1)
  ) {
    return false;
  }
  if (pt.x.c0 === ZERO && pt.x.c1 === ZERO && pt.y.c0 === ZERO && pt.y.c1 === ZERO) {
    return true;
  }
  const y2 = fq2Mul(pt.y, pt.y);
  const x2 = fq2Mul(pt.x, pt.x);
  const x3 = fq2Mul(x2, pt.x);
  const diff = fq2Sub(y2, x3);
  const xi: Fq2 = { c0: NINE, c1: ONE };
  const lhs = fq2Mul(xi, diff);
  return lhs.c0 === THREE && lhs.c1 === ZERO;
}

/** Parses a decimal or 0x-hex string (or number) into a non-negative BigInt. */
export function parseBigIntField(raw: unknown): bigint | null {
  if (typeof raw === 'bigint') {
    return raw;
  }
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || !Number.isSafeInteger(raw)) {
      return null;
    }
    return BigInt(raw);
  }
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (!/^(0x[0-9a-fA-F]+|\d+)$/.test(trimmed)) {
    return null;
  }
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

/** Finds the 1-based line number of a JSON key in raw text for line-level badges. */
export function findKeyLine(jsonText: string, key: string): number | null {
  const lines = jsonText.split(/\r?\n/);
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`"${escaped}"\\s*:`);
  for (let i = 0; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      return i + 1;
    }
  }
  return null;
}

function parseG1Array(raw: unknown): G1Point | null {
  if (!Array.isArray(raw) || raw.length < 2) {
    return null;
  }
  const x = parseBigIntField(raw[0]);
  const y = parseBigIntField(raw[1]);
  if (x === null || y === null) {
    return null;
  }
  return { x, y };
}

function parseG2Array(raw: unknown): G2Point | null {
  if (!Array.isArray(raw) || raw.length < 2) {
    return null;
  }
  const xArr = raw[0];
  const yArr = raw[1];
  if (!Array.isArray(xArr) || xArr.length < 2 || !Array.isArray(yArr) || yArr.length < 2) {
    return null;
  }
  const xc0 = parseBigIntField(xArr[0]);
  const xc1 = parseBigIntField(xArr[1]);
  const yc0 = parseBigIntField(yArr[0]);
  const yc1 = parseBigIntField(yArr[1]);
  if (xc0 === null || xc1 === null || yc0 === null || yc1 === null) {
    return null;
  }
  return {
    x: { c0: xc0, c1: xc1 },
    y: { c0: yc0, c1: yc1 },
  };
}

/**
 * Validates and parses SnarkJS `verification_key.json`, `proof.json`, and `public.json`.
 * Returns structured points and line-level visual badges for every checked field.
 */
export function validateSnarkJsBundle(
  vkJson: string,
  proofJson: string,
  publicJson: string
): ValidationResult {
  const badges: ValidationBadge[] = [];
  let hasError = false;

  const pushBadge = (badge: ValidationBadge) => {
    if (badge.severity === 'error') {
      hasError = true;
    }
    badges.push(badge);
  };

  // --- 1. Parse verification_key.json ---
  let parsedVk: ParsedVerificationKey | null = null;
  let vkObj: Record<string, unknown> | null = null;
  try {
    const raw = JSON.parse(vkJson);
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      vkObj = raw as Record<string, unknown>;
    } else {
      pushBadge({
        source: 'vk',
        field: 'root',
        severity: 'error',
        message: 'verification_key.json must be a JSON object',
        line: 1,
      });
    }
  } catch (err) {
    pushBadge({
      source: 'vk',
      field: 'syntax',
      severity: 'error',
      message: `Invalid JSON: ${(err as Error).message}`,
      line: 1,
    });
  }

  if (vkObj) {
    const protocol = typeof vkObj.protocol === 'string' ? vkObj.protocol : 'groth16';
    const curve = typeof vkObj.curve === 'string' ? vkObj.curve : 'bn128';
    const nPublic = typeof vkObj.nPublic === 'number' ? vkObj.nPublic : 0;

    if (protocol.toLowerCase() !== 'groth16') {
      pushBadge({
        source: 'vk',
        field: 'protocol',
        severity: 'error',
        message: `Unsupported protocol "${protocol}" (expected "groth16")`,
        line: findKeyLine(vkJson, 'protocol'),
      });
    }
    if (!['bn128', 'bn254', 'alt_bn128'].includes(curve.toLowerCase())) {
      pushBadge({
        source: 'vk',
        field: 'curve',
        severity: 'error',
        message: `Unsupported curve "${curve}" (expected "bn128" / BN254)`,
        line: findKeyLine(vkJson, 'curve'),
      });
    }

    const alpha = parseG1Array(vkObj.vk_alpha_1);
    const alphaLine = findKeyLine(vkJson, 'vk_alpha_1');
    if (!alpha) {
      pushBadge({
        source: 'vk',
        field: 'vk_alpha_1',
        severity: 'error',
        message: 'Missing or malformed G1 point vk_alpha_1',
        line: alphaLine,
      });
    } else if (!isOnG1Curve(alpha)) {
      pushBadge({
        source: 'vk',
        field: 'vk_alpha_1',
        severity: 'error',
        message: 'vk_alpha_1 fails BN254 G1 equation y^2 == x^3 + 3 (mod q) or >= q',
        line: alphaLine,
      });
    } else {
      pushBadge({
        source: 'vk',
        field: 'vk_alpha_1',
        severity: 'valid',
        message: 'Valid BN254 G1 point (y^2 == x^3 + 3 mod q)',
        line: alphaLine,
      });
    }

    const g2Fields: Array<['vk_beta_2' | 'vk_gamma_2' | 'vk_delta_2', G2Point | null]> = [
      ['vk_beta_2', parseG2Array(vkObj.vk_beta_2)],
      ['vk_gamma_2', parseG2Array(vkObj.vk_gamma_2)],
      ['vk_delta_2', parseG2Array(vkObj.vk_delta_2)],
    ];

    for (const [name, pt] of g2Fields) {
      const line = findKeyLine(vkJson, name);
      if (!pt) {
        pushBadge({
          source: 'vk',
          field: name,
          severity: 'error',
          message: `Missing or malformed G2 point ${name}`,
          line,
        });
      } else if (!isOnG2Curve(pt)) {
        pushBadge({
          source: 'vk',
          field: name,
          severity: 'error',
          message: `${name} fails BN254 G2 Fq2 twist equation y^2 == x^3 + 3/(9+u)`,
          line,
        });
      } else {
        pushBadge({
          source: 'vk',
          field: name,
          severity: 'valid',
          message: 'Valid BN254 G2 point on Fq2 twist',
          line,
        });
      }
    }

    const icRaw = vkObj.IC;
    const icLine = findKeyLine(vkJson, 'IC');
    const icPoints: G1Point[] = [];
    let icValid = true;
    if (!Array.isArray(icRaw) || icRaw.length === 0) {
      icValid = false;
      pushBadge({
        source: 'vk',
        field: 'IC',
        severity: 'error',
        message: 'IC must be a non-empty array of G1 points',
        line: icLine,
      });
    } else {
      for (let i = 0; i < icRaw.length; i++) {
        const pt = parseG1Array(icRaw[i]);
        if (!pt || !isOnG1Curve(pt)) {
          icValid = false;
          pushBadge({
            source: 'vk',
            field: `IC[${i}]`,
            severity: 'error',
            message: `IC[${i}] fails BN254 G1 curve validation`,
            line: icLine,
          });
        } else {
          icPoints.push(pt);
        }
      }
      if (icValid) {
        pushBadge({
          source: 'vk',
          field: 'IC',
          severity: 'valid',
          message: `All ${icPoints.length} IC G1 points validated on curve`,
          line: icLine,
        });
      }
    }

    if (alpha && g2Fields[0][1] && g2Fields[1][1] && g2Fields[2][1] && icValid) {
      parsedVk = {
        protocol,
        curve,
        nPublic: nPublic || icPoints.length - 1,
        alpha,
        beta: g2Fields[0][1],
        gamma: g2Fields[1][1],
        delta: g2Fields[2][1],
        ic: icPoints,
      };
    }
  }

  // --- 2. Parse proof.json ---
  let parsedProof: ParsedProof | null = null;
  let proofObj: Record<string, unknown> | null = null;
  try {
    const raw = JSON.parse(proofJson);
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      proofObj = raw as Record<string, unknown>;
    } else {
      pushBadge({
        source: 'proof',
        field: 'root',
        severity: 'error',
        message: 'proof.json must be a JSON object',
        line: 1,
      });
    }
  } catch (err) {
    pushBadge({
      source: 'proof',
      field: 'syntax',
      severity: 'error',
      message: `Invalid JSON: ${(err as Error).message}`,
      line: 1,
    });
  }

  if (proofObj) {
    const protocol = typeof proofObj.protocol === 'string' ? proofObj.protocol : 'groth16';
    const curve = typeof proofObj.curve === 'string' ? proofObj.curve : 'bn128';

    const piA = parseG1Array(proofObj.pi_a);
    const piALine = findKeyLine(proofJson, 'pi_a');
    if (!piA || !isOnG1Curve(piA)) {
      pushBadge({
        source: 'proof',
        field: 'pi_a',
        severity: 'error',
        message: !piA
          ? 'Missing or malformed G1 point pi_a'
          : 'pi_a fails BN254 G1 equation y^2 == x^3 + 3 (mod q)',
        line: piALine,
      });
    } else {
      pushBadge({
        source: 'proof',
        field: 'pi_a',
        severity: 'valid',
        message: 'Valid BN254 G1 proof point A',
        line: piALine,
      });
    }

    const piB = parseG2Array(proofObj.pi_b);
    const piBLine = findKeyLine(proofJson, 'pi_b');
    if (!piB || !isOnG2Curve(piB)) {
      pushBadge({
        source: 'proof',
        field: 'pi_b',
        severity: 'error',
        message: !piB
          ? 'Missing or malformed G2 point pi_b'
          : 'pi_b fails BN254 G2 Fq2 twist equation',
        line: piBLine,
      });
    } else {
      pushBadge({
        source: 'proof',
        field: 'pi_b',
        severity: 'valid',
        message: 'Valid BN254 G2 proof point B',
        line: piBLine,
      });
    }

    const piC = parseG1Array(proofObj.pi_c);
    const piCLine = findKeyLine(proofJson, 'pi_c');
    if (!piC || !isOnG1Curve(piC)) {
      pushBadge({
        source: 'proof',
        field: 'pi_c',
        severity: 'error',
        message: !piC
          ? 'Missing or malformed G1 point pi_c'
          : 'pi_c fails BN254 G1 equation y^2 == x^3 + 3 (mod q)',
        line: piCLine,
      });
    } else {
      pushBadge({
        source: 'proof',
        field: 'pi_c',
        severity: 'valid',
        message: 'Valid BN254 G1 proof point C',
        line: piCLine,
      });
    }

    if (piA && piB && piC && isOnG1Curve(piA) && isOnG2Curve(piB) && isOnG1Curve(piC)) {
      parsedProof = { protocol, curve, pi_a: piA, pi_b: piB, pi_c: piC };
    }
  }

  // --- 3. Parse public.json ---
  let publicInputs: bigint[] | null = null;
  try {
    const raw = JSON.parse(publicJson);
    if (!Array.isArray(raw)) {
      pushBadge({
        source: 'public',
        field: 'root',
        severity: 'error',
        message: 'public.json must be a JSON array of scalar strings',
        line: 1,
      });
    } else {
      const scalars: bigint[] = [];
      let allScalarsValid = true;
      for (let i = 0; i < raw.length; i++) {
        const val = parseBigIntField(raw[i]);
        if (val === null) {
          allScalarsValid = false;
          pushBadge({
            source: 'public',
            field: `public[${i}]`,
            severity: 'error',
            message: `public[${i}] is not a valid integer scalar`,
            line: i + 2,
          });
        } else if (!isValidFr(val)) {
          allScalarsValid = false;
          pushBadge({
            source: 'public',
            field: `public[${i}]`,
            severity: 'error',
            message: `public[${i}] exceeds BN254 scalar field modulus r (must be < r)`,
            line: i + 2,
          });
        } else {
          scalars.push(val);
        }
      }

      if (allScalarsValid) {
        publicInputs = scalars;
        pushBadge({
          source: 'public',
          field: 'public',
          severity: 'valid',
          message: `All ${scalars.length} public input(s) within Fr scalar bounds (< r)`,
          line: 1,
        });
      }

      if (parsedVk && publicInputs && parsedVk.ic.length - 1 !== publicInputs.length) {
        pushBadge({
          source: 'public',
          field: 'length',
          severity: 'error',
          message: `Expected ${parsedVk.ic.length - 1} public input(s) for IC length ${parsedVk.ic.length}, got ${publicInputs.length}`,
          line: 1,
        });
      }
    }
  } catch (err) {
    pushBadge({
      source: 'public',
      field: 'syntax',
      severity: 'error',
      message: `Invalid JSON: ${(err as Error).message}`,
      line: 1,
    });
  }

  return {
    valid: !hasError && parsedVk !== null && parsedProof !== null && publicInputs !== null,
    vk: parsedVk,
    proof: parsedProof,
    publicInputs,
    badges,
  };
}
