# soroban-zk-core

Pure `#![no_std]` cryptographic primitives for Soroban ZK Standard.

This crate holds the BN254 field and curve math, proof-system primitives,
hashing helpers, and memory-hygiene types. It has no `soroban-sdk` dependency,
so it can run on-chain in a Soroban contract, off-chain on the host, or in a
test harness.

## Module map

| Module | Purpose |
| --- | --- |
| [`bulletproofs`](src/bulletproofs.rs) | Bulletproofs-style 64-bit range-proof verifier, batch validation, and IPA engine. |
| [`elgamal`](src/lib.rs) | EC-ElGamal over BN254 G1: `ElGamalCiphertext` encrypt/decrypt, homomorphic add, rerandomize, and small-value recovery. |
| [`error`](src/lib.rs) | Re-exports `ZkError`, the error type used by fallible operations in this crate. |
| [`halo2`](src/halo2.rs) | Halo2/PLONKish primitives: custom gates, permutation argument, domain, params, and openings. |
| [`halo2_ipa`](src/halo2_ipa.rs) | Stack-only Halo2 IPA transcript and verifier state structs. |
| [`halo2_ipa_batch`](src/halo2_ipa_batch.rs) | Batch IPA verification through randomized linear combinations. |
| [`hash`](src/hash.rs) | Small SHA-256 wrapper that returns a 32-byte `Hash`. |
| [`ipa_generators`](src/ipa_generators.rs) | Constant-time IPA generator-vector folding and commitment helpers. |
| [`plonk`](src/plonk.rs) | PLONK proof and config types plus KZG evaluation-proof helpers. |
| [`polynomial`](src/polynomial.rs) | Dense and sparse BN254 polynomials with fixed capacity. |
| [`poseidon2`](src/poseidon2.rs) | Software Poseidon2 sponge over BN254 Fr, compatible with CAP-0075. |
| [`rescue`](src/rescue.rs) | Rescue-Prime MDS linear layer and round helpers over BN254 Fr. |
| [`sha256_padding`](src/sha256_padding.rs) | FIPS-180-4 SHA-256 message padding, allocation-free. |
| [`sha256_words`](src/sha256_words.rs) | Bit-packing helpers between 32-byte field elements and `[u32; 8]` SHA-256 words. |
| [`zeroize`](src/zeroize.rs) | Volatile-zeroing RAII guards: `SensitiveBuffer` and `SensitiveVec`. |

The crate root also defines the main types:
`Bn254` (field and curve arithmetic), `Fr`, `G1Affine`, `G1Projective`,
`ZkError`, and the `SafeFrom` conversion trait.
The `kani_tests` module exists only with `#[cfg(kani)]` for formal verification.

## Feature flags

This crate has no default features.

| Feature | Purpose |
| --- | --- |
| `prover` | Enables the range-proof prover and prover-only tests and benchmarks. Turn it off for verifier-only WASM builds to save code size. |
| `wasm-msm` | Enables the Wasm-specialized MSM and vector-matrix kernels. It does nothing on non-Wasm targets. |
| `wasm-prover` | Convenience feature that enables `prover` and `wasm-msm` together. |

Example `Cargo.toml` entries:

```toml
# Verifier-only build (smallest WASM output).
soroban-zk-core = "0.1.0"

# Prover build for Wasm.
soroban-zk-core = { version = "0.1.0", features = ["wasm-prover"] }
```

## `no_std` and Wasm usage

The crate starts with `#![no_std]` and uses `core::` throughout.
Some paths (such as `elgamal::decrypt_u32` and
`zeroize::sensitive_vec::SensitiveVec`) use the `alloc` crate.
The crate is built for the Soroban target `wasm32v1-none`:

```sh
# Check that the crate builds for the Soroban Wasm target.
cargo build --target wasm32v1-none --release -p soroban-zk-core

# Build with the Wasm prover features enabled.
cargo build --target wasm32v1-none --release -p soroban-zk-core --features wasm-prover
```

For Soroban contracts, add the crate as a dependency with `default-features = false`.
The workspace uses the pinned toolchain in `rust-toolchain.toml`.
Keep Soroban's 64 KB WASM limit in mind when you enable prover features.

## Documentation

- Docs site: <https://soroban-zk-std.neslabs.io>
- Architecture and crate boundaries: [ARCHITECTURE.md](../../ARCHITECTURE.md)
- API docs: `cargo doc -p soroban-zk-core --no-deps --open`

## License

See the repository [LICENSE](../../LICENSE).
