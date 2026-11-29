/**
 * Soroban-ZK-Std code generator and EIP-197 / CAP-0074 proof serializer.
 *
 * Encodes BN254 Groth16 proofs into the 256-byte big-endian layout expected by
 * `soroban_zk_std::Groth16Proof::from_bytes`:
 *   A (64 bytes: x || y) || B (128 bytes: x_c1 || x_c0 || y_c1 || y_c0) || C (64 bytes: x || y)
 */

import { G1Point, G2Point, ParsedProof, ParsedVerificationKey } from './bn254';

/** Encodes a BigInt as a 32-byte (64 hex char) lowercase big-endian hex string. */
export function bigintToBeHex32(value: bigint): string {
  if (value < BigInt(0)) {
    throw new RangeError('Field element must be non-negative');
  }
  const hex = value.toString(16);
  if (hex.length > 64) {
    throw new RangeError('Field element exceeds 256 bits');
  }
  return hex.padStart(64, '0');
}

/** Encodes a BigInt as a 32-byte Rust `[u8; 32]` hex literal array. */
export function bigintToRustBytes32(value: bigint): string {
  const hex = bigintToBeHex32(value);
  const bytes: string[] = [];
  for (let i = 0; i < 64; i += 2) {
    bytes.push(`0x${hex.slice(i, i + 2)}`);
  }
  return `[${bytes.join(', ')}]`;
}

/** Serializes a BN254 G1 point to 64 bytes (128 hex chars): x || y (big-endian). */
export function serializeG1Hex(pt: G1Point): string {
  return bigintToBeHex32(pt.x) + bigintToBeHex32(pt.y);
}

/**
 * Serializes a BN254 G2 point to 128 bytes (256 hex chars) in EIP-197 / CAP-0074 order:
 *   x_c1 || x_c0 || y_c1 || y_c0 (each 32-byte big-endian).
 */
export function serializeG2Hex(pt: G2Point): string {
  return (
    bigintToBeHex32(pt.x.c1) +
    bigintToBeHex32(pt.x.c0) +
    bigintToBeHex32(pt.y.c1) +
    bigintToBeHex32(pt.y.c0)
  );
}

/** Serializes a Groth16 proof as 256 bytes (512 hex chars): A || B || C. */
export function serializeProofHex(proof: ParsedProof): string {
  return (
    serializeG1Hex(proof.pi_a) +
    serializeG2Hex(proof.pi_b) +
    serializeG1Hex(proof.pi_c)
  );
}

function formatG1Rust(pt: G1Point, indent: string): string {
  return [
    `${indent}G1Affine {`,
    `${indent}    x: u256::from_be_bytes(${bigintToRustBytes32(pt.x)}),`,
    `${indent}    y: u256::from_be_bytes(${bigintToRustBytes32(pt.y)}),`,
    `${indent}}`,
  ].join('\n');
}

function formatG2Rust(pt: G2Point, indent: string): string {
  return [
    `${indent}G2Affine {`,
    `${indent}    x_c1: u256::from_be_bytes(${bigintToRustBytes32(pt.x.c1)}),`,
    `${indent}    x_c0: u256::from_be_bytes(${bigintToRustBytes32(pt.x.c0)}),`,
    `${indent}    y_c1: u256::from_be_bytes(${bigintToRustBytes32(pt.y.c1)}),`,
    `${indent}    y_c0: u256::from_be_bytes(${bigintToRustBytes32(pt.y.c0)}),`,
    `${indent}}`,
  ].join('\n');
}

/** Generates a deployable `#![no_std]` zero-panic Soroban Groth16 verifier contract (`lib.rs`). */
export function generateLibRs(
  vk: ParsedVerificationKey,
  contractName = 'Groth16VerifierContract'
): string {
  const icEntries = vk.ic.map((pt) => formatG1Rust(pt, '        ')).join(',\n');

  return `#![no_std]

use ethnum::u256;
use soroban_sdk::{contract, contractimpl, Bytes, Env, Vec, U256};
use soroban_zk_core::{G1Affine, ZkError};
use soroban_zk_std::{groth16_verify, G2Affine, Groth16Proof, Groth16VerifyingKey};

#[contract]
pub struct ${contractName};

fn verifying_key() -> Groth16VerifyingKey<'static> {
    const IC: &[G1Affine] = &[
${icEntries}
    ];

    Groth16VerifyingKey {
        alpha_g1: ${formatG1Rust(vk.alpha, '        ').trimStart()},
        beta_g2: ${formatG2Rust(vk.beta, '        ').trimStart()},
        gamma_g2: ${formatG2Rust(vk.gamma, '        ').trimStart()},
        delta_g2: ${formatG2Rust(vk.delta, '        ').trimStart()},
        ic: IC,
    }
}

#[contractimpl]
impl ${contractName} {
    /// Verifies a 256-byte EIP-197 / CAP-0074 encoded Groth16 proof against public inputs.
    pub fn verify(
        env: Env,
        proof_bytes: Bytes,
        public_inputs: Vec<U256>,
    ) -> Result<bool, ZkError> {
        if proof_bytes.len() != 256 {
            return Err(ZkError::DeserializationError);
        }

        let mut raw_proof = [0u8; 256];
        proof_bytes.copy_into_slice(&mut raw_proof);
        let proof = Groth16Proof::from_bytes(&raw_proof)?;

        let vk = verifying_key();
        if public_inputs.len() as usize != vk.ic.len().saturating_sub(1) {
            return Err(ZkError::InvalidInput);
        }

        let mut scalars = [u256::ZERO; ${Math.max(1, vk.ic.length - 1)}];
        for (idx, input) in public_inputs.iter().enumerate() {
            let mut buf = [0u8; 32];
            input.to_be_bytes().copy_into_slice(&mut buf);
            scalars[idx] = u256::from_be_bytes(buf);
        }

        groth16_verify(&env, &vk, &proof, &scalars[..public_inputs.len() as usize])
    }
}
`;
}

/** Generates a `Cargo.toml` configured for Soroban WASM (< 64 KB release profile). */
export function generateCargoToml(packageName = 'soroban-groth16-verifier'): string {
  return `[package]
name = "${packageName}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
soroban-sdk = { version = "29.0.1", default-features = false }
soroban-zk-std = { version = "0.1.4", default-features = false }
soroban-zk-core = "0.1.0"
ethnum = { version = "1.5.3", default-features = false }

[profile.release]
opt-level = "z"
overflow-checks = true
debug = 0
strip = "symbols"
debug-assertions = false
panic = "abort"
codegen-units = 1
lto = true
`;
}

/** Generates ready-to-run `stellar contract build`, `deploy`, and `invoke` Testnet commands. */
export function generateStellarCli(
  proofHex: string,
  publicInputs: bigint[],
  contractId = '<CONTRACT_ID>'
): string {
  const inputsJson = JSON.stringify(publicInputs.map((v) => v.toString()));
  return `# 1. Build optimized Soroban WASM
stellar contract build

# 2. Deploy to Stellar Testnet
stellar contract deploy \\
  --wasm target/wasm32v1-none/release/soroban_groth16_verifier.wasm \\
  --source alice \\
  --network testnet

# 3. Verify the Groth16 proof on-chain
stellar contract invoke \\
  --id ${contractId} \\
  --source alice \\
  --network testnet \\
  -- \\
  verify \\
  --proof_bytes ${proofHex} \\
  --public_inputs '${inputsJson}'`;
}
