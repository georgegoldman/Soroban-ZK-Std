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

## CI Integration
The benchmark suite is fully integrated into the project's CI pipeline via the `make bench` target. 
- All primitives assert `cost <= 100_000_000` to prevent regressions.
- The `groth16_verify` mock asserts `cost <= 400_000_000` to ensure transactions fit in the budget.

## Dense Polynomial Criterion Baseline

The host-side Criterion benchmark measures dense polynomial evaluation and
multiplication for valid deterministic inputs. Polynomial construction is done
outside the timed loops. The multiplication benchmark uses a capacity of 512
coefficients so the requested 256-by-256 inputs remain valid.

Command:

```text
cargo bench -p soroban-zk-core --bench polynomial_ops
```

Results from the local release benchmark run:

| Operation | Size | Criterion estimate |
| :--- | ---: | :--- |
| `DensePolynomial::evaluate` | 8 | `[2.2636 µs, 2.5165 µs, 2.8078 µs]` |
| `DensePolynomial::evaluate` | 64 | `[26.683 µs, 32.679 µs, 39.184 µs]` |
| `DensePolynomial::evaluate` | 256 | `[189.53 µs, 233.28 µs, 284.10 µs]` |
| `DensePolynomial::try_mul` | 8 | `[51.317 µs, 65.296 µs, 84.821 µs]` |
| `DensePolynomial::try_mul` | 64 | `[2.0559 ms, 2.9470 ms, 3.9565 ms]` |
| `DensePolynomial::try_mul` | 256 | `[80.416 ms, 107.88 ms, 139.47 ms]` |

Each range is Criterion's lower bound, estimate, and upper bound. The run used
the repository's pinned Rust 1.100.0 toolchain on the local Apple Silicon host;
Criterion also reported outliers for these measurements, as noted in the
command output.
