# soroban-zk-core

Core `no_std` cryptographic primitives for [Soroban-ZK-Std](https://github.com/georgegoldman/Soroban-ZK-Std).

This crate contains pure math used by the Soroban-facing crates: BN254 field/curve arithmetic, pairing-friendly primitives, hash and proof building blocks, and shared error types. It has no Soroban SDK dependency and is intended to stay small and portable for WASM-constrained environments.

## Use

Most contract developers should depend on `soroban-zk-std`. Use `soroban-zk-core` directly when you need the low-level primitives:

```toml
[dependencies]
soroban-zk-core = "0.1.0"
```

## Documentation

- Workspace docs: <https://github.com/georgegoldman/Soroban-ZK-Std#readme>
- Architecture: <https://github.com/georgegoldman/Soroban-ZK-Std/blob/main/ARCHITECTURE.md>

## License

Apache-2.0. See the repository [LICENSE](https://github.com/georgegoldman/Soroban-ZK-Std/blob/main/LICENSE).
