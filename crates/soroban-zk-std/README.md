# soroban-zk-std

Soroban-facing ZK standard library for [Soroban-ZK-Std](https://github.com/georgegoldman/Soroban-ZK-Std).

It provides high-level, `no_std` helpers for verifying and composing zero-knowledge artifacts in Stellar Soroban contracts, built on top of `soroban-zk-core` and Protocol 25 BN254 host functions.

## Module map

- `host` — host-function integration and Soroban-specific adapters.
- `vk` — verifying-key storage/loading, serialization, and proof context helpers.
- `verifier` / `groth16` / `plonk_kzg` / `bls12_381_kzg` — proof verification APIs.
- `nullifier` — nullifier set/store primitives for anti-replay protection.
- `merkle_tree` — Merkle tree state/proof utilities for commitment-style flows.
- `events` — structured verification events and failure telemetry payloads.
- `telemetry` — telemetry helpers for verification instrumentation.
- `gadgets` — reusable circuit/gadget helpers (hashing, range/utility gadgets).
- `stark` — STARK/Fri-related verifier support.
- `halo2`, `pairing`, `poseidon2`, `cache` — supporting primitives and integrations used by the higher-level verifiers.

See [`src/lib.rs`](./src/lib.rs) for the full public export surface.

## Minimal Groth16 verifier example

```rust
#![no_std]
use ethnum::u256;
use soroban_sdk::{contract, contractimpl, Bytes, Env};
use soroban_zk_std::groth16::{groth16_verify, Groth16Proof, Groth16VerifyingKey};

#[contract]
pub struct Verifier;

#[contractimpl]
impl Verifier {
    pub fn verify(env: Env, vk: Groth16VerifyingKey<'static>, proof_bytes: Bytes, public_input: Bytes) -> bool {
        let mut proof_buf = [0u8; 256];
        proof_bytes.copy_into_slice(&mut proof_buf);
        let proof = Groth16Proof::from_bytes(&proof_buf).expect("invalid proof");

        let mut pi = [0u8; 32];
        public_input.copy_into_slice(&mut pi);
        let public_input = u256::from_be_bytes(pi);

        groth16_verify(&env, &vk, &proof, &[public_input]).unwrap_or(false)
    }
}
```

For a complete, deployable example, see [`contracts/verifier-sample`](../../contracts/verifier-sample).

## Docs

- Repository: <https://github.com/georgegoldman/Soroban-ZK-Std>
- Workspace README: <https://github.com/georgegoldman/Soroban-ZK-Std#readme>

## License

Apache-2.0. See the repository [LICENSE](https://github.com/georgegoldman/Soroban-ZK-Std/blob/main/LICENSE).
