# Soroban-ZK-Std Gas Benchmarks

This document records the CPU instruction cost (gas) of core zero-knowledge
primitives within the Soroban VM, as measured by the `soroban-sdk` budget API
in our integration benchmark suite.

These benchmarks validate the performance claims made in the project requirements
and confirm that the 400,000,000 instruction limit per transaction is respected.

> For the full cost reference including wall-clock Criterion data and transaction
> planning tables, see [GAS.md](./GAS.md).

---

## Environment

### Soroban Budget API (host-measured — category A)

| Property            | Value                                                       |
|---------------------|-------------------------------------------------------------|
| Soroban SDK version | 25.3.0                                                      |
| Stellar Protocol    | 25                                                          |
| Target              | `wasm32-unknown-unknown`                                    |
| Measurement API     | `env.cost_estimate().budget().cpu_instruction_cost()`       |
| Profile             | `release` (`opt-level = z`, `lto = true`)                  |

### Criterion (category B — WASM guest wall-clock estimate)

| Property            | Value                            |
|---------------------|----------------------------------|
| CPU                 | x86-64 (developer workstation)   |
| Rust toolchain      | stable (edition 2021)            |
| Optimization level  | `opt-level = 3` (bench profile)  |
| Criterion version   | 0.5                              |
| Sample count        | 100 samples per benchmark        |
| Warm-up duration    | 3 s                              |
| Measurement window  | ≥ 5 s (auto-adjusted)            |

Two cost categories exist: **(A) Host-function costs** — measured directly via the
Soroban budget API in the test environment; and **(B) WASM guest costs** — estimated
from Criterion wall-clock benchmarks using **3,000 instructions/µs** (conservative
x86-64 → WASM conversion factor). Category A numbers are production-accurate;
category B are useful for relative comparisons and budget planning.

---

## Benchmark Results

### Poseidon2 Hashing (host-measured — category A)

`hash_to_field` delegates to `env.crypto_hazmat().poseidon2_permutation()`.

| Operation          | Inputs | CPU Instructions | % of 400 M budget |
|--------------------|-------:|-----------------:|:-----------------:|
| `poseidon2_hash`   | 1      | 1,007,753        | 0.25%             |
| `poseidon2_hash`   | 2      | 2,010,994        | 0.50%             |
| `poseidon2_hash`   | 4      | 3,024,708        | 0.75%             |

Each additional rate-block (~2 inputs) adds approximately **1,007,000 instructions**.

### BN254 Field & Curve Arithmetic (WASM guest — category B)

Operations implemented natively in `soroban-zk-core` run as WASM guest code.
The Soroban SDK mock environment does not meter guest WASM instructions, so
these figures use Criterion wall-clock timings × 3,000 instructions/µs.

| Operation          | Est. CPU Instructions | % of 100 M budget |
|--------------------|----------------------:|:-----------------:|
| `Fr::add`          | ~300                  | < 0.001%          |
| `Fr::mul`          | ~669                  | < 0.001%          |
| `Fr::invert`       | ~5,550,000            | 5.55%             |
| `Fq::mul`          | ~4,620                | 0.005%            |
| `Fq::invert`       | ~5,790,000            | 5.79%             |
| `G1::scalar_mul`   | ~69,000,000           | 69.0%             |
| `G1::msm` (n=2)    | ~138,140,000          | 138% †            |
| `G1::msm` (n=4)    | ~276,210,000          | 276% †            |
| `G1::msm` (n=8)    | ~552,350,000          | 552% †            |

† Exceeds the per-operation 100 M limit; split across multiple transactions or
use Pippenger/Strauss when available.

The original SDK mock measurements show 0 for native operations (no WASM metering
in the mock host). In a deployed contract these compile to WASM instructions and
consume a portion of the budget consistent with the Criterion estimates above.

### Groth16 Verification (composite — 1 public input)

Combines an MSM(2) WASM guest cost with a 4-pair native pairing check.

| Component            | CPU Instructions | Source      |
|----------------------|-----------------:|:-----------:|
| MSM(2) accumulator   | ~138,140,000     | B           |
| 4-pair pairing check | ~29,327,515      | A           |
| **Total estimate**   | **~167,467,515** |             |
| % of 400 M budget    | **~41.9 %**      |             |

The pairing-only cost is verified by CI assertion (`cost <= 400,000,000`).

---

## CI Integration

The benchmark suite is fully integrated into the project's CI pipeline via the
`make bench` target.

```bash
# Prints measured instruction counts and asserts budget limits:
cargo test -p soroban-zk-std --release -- --nocapture

# Or via Makefile:
make bench
```

- All single-primitive asserts enforce `cost ≤ 100,000,000`.
- `groth16_verify` asserts `cost ≤ 400,000,000`.

---

## How to Regenerate These Numbers

### Host-measured benchmarks (category A)

Run the Soroban instruction-cost tests from the repository root:

```bash
# Full benchmark suite with live output:
cargo test -p soroban-zk-std --release -- --nocapture

# Or via Makefile:
make bench
```

Look for lines such as:

```
poseidon2_hash_1: 1007753 instructions
groth16_verify:   29327515 instructions
```

Update the tables in this file if the numbers change materially (> 5%).

### Criterion wall-clock benchmarks (category B)

```bash
# From repository root:
cargo bench -p soroban-zk-core

# Run a single benchmark group:
cargo bench -p soroban-zk-core -- G1ScalarMul

# Open HTML report:
open target/criterion/G1Add/report/index.html
```

Convert wall-clock point estimates to instruction estimates using the
**3,000 instructions/µs** factor.

### Comparing against a baseline

```bash
git stash
cargo bench -p soroban-zk-core -- --save-baseline before
git stash pop
cargo bench -p soroban-zk-core -- --baseline before
```

After any change to `soroban-zk-core` field arithmetic, curve operations, or
Soroban host-function wrappers, re-run both suites and update this file.

---

*Last updated: 2026-06-01. Re-run benchmarks after any change to `soroban-zk-core`
field arithmetic, curve operations, or `soroban-zk-std` host-function wrappers.*
