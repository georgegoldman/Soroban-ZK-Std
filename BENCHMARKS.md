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

### Bulletproofs Per-Bit-Width Verification Cost
Measured via Criterion (`cargo bench -p soroban-zk-core --features prover --bench bulletproofs_vs_groth16`) reporting wall-clock time per verification (`Throughput::Elements(1)`):

#### Full Verifier (`BP/Verify/bit_width/*`)
`soroban_zk_core::bulletproofs::verify` currently uses a fixed 64-bit circuit (`NBITS = 64`), so 8-, 16-, 32-, and 64-bit range-proof values all exercise the full 64-bit verifier:

| Bit Width | Representative Value | Time per Verification (median) | Throughput |
| :--- | :--- | :--- | :--- |
| 8-bit | `0xFF` (`u8::MAX`) | 1.18 s | 0.85 verif/s |
| 16-bit | `0xFFFF` (`u16::MAX`) | 621.28 ms | 1.61 verif/s |
| 32-bit | `0xFFFF_FFFF` (`u32::MAX`) | 521.83 ms | 1.92 verif/s |
| 64-bit | `0xFFFF_FFFF_FFFF_FFFF` (`u64::MAX`) | 513.08 ms | 1.95 verif/s |

#### Per-Bit-Width Verification Kernel Scaling (`BP/BitWidthKernel/*`)
Isolates the bit-width-dependent verification core (`2n`-point generator MSM + Montgomery batch inversion of `log2(n)` IPA challenges + `2*log2(n)` L/R folding terms):

| Bit Width (`n`) | IPA Rounds (`log2(n)`) | Generator Points (`2n`) | Time per Verification (median) | Throughput |
| :--- | :--- | :--- | :--- | :--- |
| 8-bit | 3 | 16 | 21.70 ms | 46.08 verif/s |
| 16-bit | 4 | 32 | 40.16 ms | 24.90 verif/s |
| 32-bit | 5 | 64 | 61.39 ms | 16.29 verif/s |
| 64-bit | 6 | 128 | 104.48 ms | 9.57 verif/s |

## CI Integration
The benchmark suite is fully integrated into the project's CI pipeline via the `make bench` target. 
- All primitives assert `cost <= 100_000_000` to prevent regressions.
- The `groth16_verify` mock asserts `cost <= 400_000_000` to ensure transactions fit in the budget.
