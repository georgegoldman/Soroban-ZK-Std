# soroban-zk-core

**Core zero-knowledge cryptographic primitives for Soroban smart contracts.**

This crate provides the foundational mathematical primitives used by `soroban-zk-std` and other ZK-enabled Soroban contracts. It is strictly `#![no_std]`, zero-panic (using `Result<T, ZkError>`), and designed for WebAssembly targets with a minimal footprint.

## Features

| Feature | Description |
|---------|-------------|
| `prover` | Enables range-proof prover (Bulletproofs). Disable for verifier-only WASM deployments to minimize code size. |
| `wasm-msm` | WebAssembly-specialized MSM / vector-matrix kernels (Issue #449). No-op on non-Wasm targets. |
| `wasm-prover` | Convenience feature enabling both `prover` and `wasm-msm` for Wasm prover builds. |

## Primitives

- **BN254 Elliptic Curve Arithmetic**: G1/G2 operations, scalar multiplication, pairing checks, Montgomery multiplication
- **Hash Functions**: Poseidon2, Rescue Prime, SHA-256 (padding & word packing)
- **Zero-Knowledge Proof Systems**:
  - Bulletproofs (range proofs, inner product arguments)
  - Halo2 (IPA-based polynomial commitments, custom gates)
  - Plonk (KZG polynomial commitments)
  - Groth16 (verifier primitives)
- **ElGamal Encryption**: Over BN254 G1 for shielded balances
- **Polynomial Arithmetic**: Dense/sparse polynomials, evaluation, commitment schemes
- **Cryptographic Memory Hygiene**: `zeroize` re-exports for sensitive data wiping

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
soroban-zk-core = "0.1.0"
```

For prover functionality (Bulletproofs range proofs):

```toml
[dependencies]
soroban-zk-core = { version = "0.1.0", features = ["prover"] }
```

For WebAssembly prover builds:

```toml
[dependencies]
soroban-zk-core = { version = "0.1.0", features = ["wasm-prover"] }
```

## Usage

### BN254 Field Arithmetic

```rust
#![no_std]
use soroban_zk_core::{Bn254, Fr, SafeFrom, ZkError};

fn example() -> Result<(), ZkError> {
    // Convert u256 to field element (validated at runtime)
    let a = Fr::safe_from(42u64.into())?;
    let b = Fr::safe_from(100u64.into())?;
    
    // Field operations (constant-time)
    let sum = Bn254::add_fr(a.inner(), b.inner());
    let product = Bn254::mul_fr(a.inner(), b.inner());
    let inverse = Bn254::inv_fr(a.inner())?;
    
    Ok(())
}
```

### ElGamal Encryption (Shielded Balances)

```rust
#![no_std]
use soroban_zk_core::{ElGamalCiphertext, G1Affine, u256, ZkError};

fn encrypt_amount(amount: u256, pub_key: &G1Affine, ephemeral: u256) -> Result<ElGamalCiphertext, ZkError> {
    ElGamalCiphertext::try_encrypt(amount, pub_key, ephemeral)
}
```

### Poseidon2 Hashing

```rust
#![no_std]
use soroban_zk_core::poseidon2::poseidon2_permutation;

fn hash(inputs: &[u256; 3]) -> [u256; 3] {
    poseidon2_permutation(*inputs)
}
```

## Design Principles

1. **`#![no_std]`**: No standard library dependencies. Uses `core` and `alloc` (optional) only.
2. **Zero Panics**: All fallible operations return `Result<T, ZkError>`. No `unwrap()` or `expect()` in production code paths.
3. **Constant Time**: Cryptographic operations (add, mul, inv, scalar_mul) are constant-time to prevent side-channel attacks.
4. **Minimal WASM Footprint**: Features allow stripping prover code for verifier-only deployments (< 64 KB contract limit).
5. **Spec Compliant**: Implements EIP-196 / CAP-0074 BN254 parameters and CAP-0075 host function mappings.

## Testing

Run the test suite:

```bash
cargo test -p soroban-zk-core
```

Run with prover features:

```bash
cargo test -p soroban-zk-core --features prover
```

Property-based tests (requires `proptest`):

```bash
cargo test -p soroban-zk-core --tests
```

## License

Licensed under Apache-2.0. See [LICENSE](../LICENSE) for details.

## Contributing

See the [main repository](https://github.com/georgegoldman/Soroban-ZK-Std) for contribution guidelines, architecture overview, and the "Green Light" checklist.