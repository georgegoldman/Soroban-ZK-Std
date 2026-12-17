# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Complete crates.io package metadata for `soroban-zk-core` and `soroban-zk-std` (authors, homepage, documentation, keywords, categories, rust-version, include)
- `crates/soroban-zk-core/README.md` with comprehensive documentation
- Root `CHANGELOG.md` in Keep a Changelog format
- `cargo package --workspace --no-verify` check in CI workflow

### Removed
- Unnecessary `[patch."https://github.com/rust-num/num-traits"]` from root `Cargo.toml` (crates.io version 0.2.19 is used directly)

### Changed
- Updated `soroban-zk-core` and `soroban-zk-std` Cargo.toml with complete publish metadata

## [0.1.4] - 2026-03-15

### Added
- `soroban-zk-std` v0.1.4 release with nullifier support and anti-replay protection
- Groth16 verifier with native `bn254_multi_pairing_check` host function (4-pairing check)
- SnarkJS verifying key embedding via `include_snarkjs_vk!` macro
- `#[zk_verifier]` attribute macro for zero-boilerplate verifier contracts
- Poseidon2 permutation host function integration (CAP-0075)
- Merkle tree and nullifier primitives for shielded asset designs
- Halo2 range lookup table caching for gas optimization

### Changed
- Minimum Rust version pinned to 1.100.0
- WASM size optimizations keeping verifier-sample under 64 KB

### Fixed
- G2 curve parameter `β` corrected to match BN254 twist (previously rejected all valid G2 points)
- Fr validation now correctly uses scalar field modulus `r` instead of base field modulus `q`

## [0.1.3] - 2026-02-20

### Added
- Bulletproofs range proofs with `prover` feature gate
- Halo2 IPA verifier primitives (custom gates, permutation argument)
- Plonk/KZG polynomial commitment scheme
- ElGamal encryption over BN254 G1 for shielded balances
- SHA-256 padding and word-packing utilities (FIPS-180-4 compliant)
- Cryptographic memory hygiene via `zeroize` re-exports

### Changed
- Workspace resolver upgraded to v2
- `ethnum` upgraded to 1.5.3 for assembly-optimized arithmetic

## [0.1.2] - 2026-01-10

### Added
- `soroban-zk-core` as standalone crate for pure math primitives
- BN254 field arithmetic (Montgomery multiplication, constant-time inversion)
- G1/G2 projective and affine point operations
- Poseidon2 and Rescue Prime hash implementations
- KZG evaluation proofs for Plonk

### Fixed
- Scalar field modulus (`FR_MODULUS`) and base field modulus (`FQ_MODULUS`) distinctness enforced by tests

## [0.1.1] - 2025-12-01

### Added
- Initial Groth16 verifier using Soroban Protocol 25 host functions
- Basic BN254 curve operations
- Soroban SDK integration traits

## [0.1.0] - 2025-11-01

### Added
- Initial workspace setup with `soroban-zk-core`, `soroban-zk-std`, `soroban-zk-macros`
- CI pipeline (fmt, clippy, tests, WASM size check, Miri)
- Contributor guard automation