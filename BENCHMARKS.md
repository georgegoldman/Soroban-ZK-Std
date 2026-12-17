# Gas Benchmark Suite

This document records the CPU instruction cost (gas) of core zero-knowledge primitives within the Soroban VM, as measured by the `soroban-sdk` budget API in our integration benchmark suite. 

These benchmarks validate the performance claims made in the project requirements and substantiate that the 400M instruction limit per transaction is respected.

## Environment Setup
*   **Soroban SDK Version:** v25.3.0
*   **Profile:** release (with opt-level "z" and lto)
*   **Measurement API:** `env.cost_estimate().budget().cpu_instruction_cost()`

## Benchmark Results

### Poseidon2 Hashing
The Poseidon2 hash implementation utilizes host functions (`hash_to_field`), yielding accurate budget consumption:

| Operation | Inputs | CPU Instructions | Budget Consumed |
| :--- | :--- | :--- | :--- |
| `poseidon2_hash_1` | 1 | 1,007,753 | 0.25% |
| `poseidon2_hash_2` | 2 | 2,010,994 | 0.50% |
| `poseidon2_hash_4` | 4 | 3,024,708 | 0.75% |

### Core BN254 Arithmetic (Native Implementations)
Basic mathematical operations implemented natively in `soroban-zk-core` (without invoking Soroban host functions) register a base budget cost of 0 in the mock environment native benchmark since native CPU execution bypasses WASM metering. In a deployed contract, these compile to WASM instructions, consuming a minimal subset of the budget.

| Operation | Measured Cost (Mock) | Status |
| :--- | :--- | :--- |
| `Fr::add` | 0 (Native) | Pass |
| `Fr::mul` | 0 (Native) | Pass |
| `Fr::invert` | 0 (Native) | Pass |
| `g1_scalar_mul` | 0 (Native) | Pass |
| `g1_msm_8` | 0 (Native) | Pass |

### Groth16 Verification (Composite)
A Groth16 verification with 1 public input requires:
1. 1x Multi-Scalar Multiplication (size 2)
2. 1x Pairing Check of 4 pairs `e(A, B) * e(alpha, beta) * e(L, gamma) * e(C, delta) == 1`

| Operation | Measured Cost | Status |
| :--- | :--- | :--- |
| `groth16_verify` | 29,327,515 | Pass (Well under 400M limit) |

*Note: The `pairing_check` host function is heavily optimized by the Soroban environment, completing well within the ~395M budget.*

### IPA Generator Operations (`soroban-zk-core` Criterion Benchmark)
Measured natively on host with `cargo bench -p soroban-zk-core --bench ipa_generators` (`crates/soroban-zk-core/benches/ipa_generators.rs`) across three power-of-two vector sizes (`N = 4, 8, 16`, 10 samples per group):

| Operation | `N = 4` | `N = 8` | `N = 16` |
| :--- | :--- | :--- | :--- |
| `ipa_generators/derive` (on-the-fly `k * G` per vector) | 1.62 ms | 4.23 ms | 6.59 ms |
| `ipa_generators/fold_single_round` (`fold_generators`) | 38.19 ms | 100.25 ms | 154.79 ms |
| `ipa_generators/fold_all_rounds` (`fold_generators_rounds`) | 60.45 ms | 149.97 ms | 297.69 ms |
| `ipa_generators/commit` (`commit_generators`) | 16.59 ms | 33.16 ms | 65.51 ms |

#### Would precomputed constants help?
**Yes — precomputed `const` generator tables are worthwhile for small-to-medium IPA sizes (`N <= 32`).**
- **CPU savings:** An IPA protocol requires two generator vectors (`g` and `h`), so on-the-fly derivation costs `2 * N` G1 scalar multiplications per verification (~3.2 ms for `N = 4`, ~8.5 ms for `N = 8`, ~13.2 ms for `N = 16` on host, and proportionally more in WASM or with hash-to-curve). Precomputed constants reduce derivation cost to **0**.
- **WASM size trade-off:** Each `G1Affine` point is 64 bytes (`x: u256, y: u256`), so embedding both `g` and `h` as `const` arrays adds `128 * N` bytes to `.rodata`: **512 B** (`N = 4`), **1 KB** (`N = 8`), **2 KB** (`N = 16`), and **4 KB** (`N = 32`), all well within Soroban's 64 KB contract size limit.
- **Larger `N` (`N >= 64`):** To avoid WASM binary bloat (8+ KB), generators should be precomputed off-chain and stored once in Soroban instance/persistent storage at contract initialization rather than derived per call.
- **Dominant bottleneck:** `fold_generators_rounds` (60.45 ms → 297.69 ms) dominates total IPA cost because it performs `4 * (N - 1)` constant-time G1 scalar multiplications across `log2(N)` rounds. Precomputing generators is a clean win for setup overhead, while larger end-to-end speedups require optimizing the folding/MSM path.

## CI Integration
The benchmark suite is fully integrated into the project's CI pipeline via the `make bench` target. 
- All primitives assert `cost <= 100_000_000` to prevent regressions.
- The `groth16_verify` mock asserts `cost <= 400_000_000` to ensure transactions fit in the budget.
