# soroban-zk-macros

Compile-time proc macros for [soroban-zk-std](https://crates.io/crates/soroban-zk-std).

This crate provides:

- `include_snarkjs_vk!` to embed and validate a SnarkJS `verification_key.json` at compile time.
- `snarkjs_vk!` to build a verifying key from an inline JSON string.
- `#[zk_verifier]` to generate a Soroban Groth16 verifier contract from a static verifying key.

## Example

```rust
#![no_std]
use soroban_sdk::contract;
use soroban_zk_std::{include_snarkjs_vk, zk_verifier, Groth16VerifyingKey};

const VK: Groth16VerifyingKey<'static> = include_snarkjs_vk!("circuits/verification_key.json");

#[contract]
pub struct Verifier;

#[zk_verifier(protocol = "groth16", vk = VK)]
impl Verifier {}
```

The macros validate BN254 points during macro expansion, so malformed keys fail compilation instead of reaching contract runtime.

## Documentation

- Main crate: <https://crates.io/crates/soroban-zk-std>
- Repository: <https://github.com/georgegoldman/Soroban-ZK-Std>

## License

Apache-2.0. See the repository [LICENSE](https://github.com/georgegoldman/Soroban-ZK-Std/blob/main/LICENSE).
