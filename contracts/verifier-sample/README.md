# verifier-sample — walkthrough

`verifier-sample` is the smallest contract in this repository built on top of
`soroban-zk-std`, and it is the first thing most users copy when starting
their own Soroban zero-knowledge project. This README walks through every
file and function in the contract, shows how to swap in your own Groth16
verifying key, and explains how to run the tests and read the WASM size
output. The same walkthrough is embedded in the code as rustdoc — run
`cargo doc -p verifier-sample --open`, or read the commented `src/lib.rs`.

## Files

```text
contracts/verifier-sample/
├── Cargo.toml        # package manifest (cdylib for WASM, rlib so tests can link)
├── Makefile          # convenience targets (stellar CLI build / test / fmt)
├── README.md         # this walkthrough
└── src/
    ├── lib.rs        # the contract, documented function by function
    └── test.rs       # unit tests for the `check` entry point
```

The contract depends on two workspace crates:

- `soroban-sdk` — the Soroban contract SDK (`#[contract]`, `#[contractimpl]`,
  `Env`, `U256`).
- `soroban-zk-std` — this repository's ZK standard library, pulled in with
  `default-features = false` so the reference `ZkContract` entry points (and
  the whole proof-system stack they link) stay *out* of the sample's WASM.
  That is what keeps the compiled contract at a few KB instead of tens of KB.

## The contract, function by function

Everything lives in `src/lib.rs`:

### `#![no_std]`

Soroban contracts run in a `no_std` WebAssembly environment. This attribute
forbids the Rust standard library for the whole crate; only `core`/`alloc`
and the Soroban host API are available.

### `#[contract] pub struct Verifier;`

Marks `Verifier` as a Soroban contract. The macro generates the contract type
registration plus a `VerifierClient` (used by the tests). The contract has no
constructor and stores no state, so it is registered with
`env.register(Verifier, ())`.

### `#[contractimpl] impl Verifier { pub fn check(env: Env, input: U256) -> bool }`

The contract's only entry point. It validates that `input` is a BN254
**scalar field** element — a value in `[0, r)` where `r` is the BN254 scalar
field modulus:

```text
r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
```

`#[contractimpl]` exposes `check` as a callable contract function
(`check(input: U256) -> bool`). The body is a single call to
`soroban_zk_std::ZkEnv::is_bn254_scalar`, which reinterprets the
big-endian bytes of the `U256` as an `ethnum::u256` and range-checks them
against `r`. There is no host call, no allocation, and no panic path:
`input = 0` and every value `< r` return `true`; `input = r` and anything
larger (up to `2^256 - 1`) return `false`.

This range check is the first gate every ZK proof system applies to public
inputs — a value `>= r` cannot be interpreted as a field element — so the
sample demonstrates the smallest useful "is this a valid scalar?" verifier.

### `mod test;`

Pulls in `src/test.rs`. That file starts with `#![cfg(test)]`, so the tests
are compiled only for `cargo test` and never ship inside the WASM contract.

## Swapping in your own verifying key

The sample intentionally ships **without** a verification key and **without**
a `verify_proof` entry point: `check` only demonstrates the scalar-bounds
gate. `soroban-zk-std` offers two supported ways to verify real Groth16
proofs against your own key — the SnarkJS `verification_key.json` produced by
your trusted setup:

### Option A — compile-time embedding (recommended)

Embed the key as a compile-time constant: no storage read at runtime, and a
malformed key fails at *compile* time instead of on-chain.

1. Enable the `macros` feature in `Cargo.toml` (the workspace default is
   `default-features = false`):

   ```toml
   [dependencies]
   soroban-sdk = { workspace = true }
   soroban-zk-std = { workspace = true, features = ["macros"] }
   ```

2. Put your SnarkJS `verification_key.json` inside the crate and embed it:

   ```rust
   use soroban_sdk::{Env, U256, contract};
   use soroban_zk_std::{Groth16VerifyingKey, ZkEnv, include_snarkjs_vk, zk_verifier};

   /// Validated at compile time: every G1 point must be on BN254, and every
   /// G2 point must be on the twist *and* in the prime-order subgroup.
   const MY_VK: Groth16VerifyingKey<'static> = include_snarkjs_vk!("vk.json");

   #[contract]
   pub struct Verifier;

   /// Replaces `#[contractimpl]` (it applies `#[contractimpl]` itself) and
   /// generates `verify_proof(proof: BytesN<256>, public_inputs: Vec<U256>)
   /// -> Result<bool, ZkContractError>`, plus `is_proof_spent` when
   /// `anti_replay = true`. Methods you keep in the block stay exposed.
   #[zk_verifier(protocol = "groth16", vk = MY_VK, anti_replay = true)]
   impl Verifier {
       pub fn check(env: Env, input: U256) -> bool {
           env.is_bn254_scalar(input)
       }
   }
   ```

   The path passed to `include_snarkjs_vk!` is resolved relative to the crate
   root (`CARGO_MANIFEST_DIR`), like `include_str!`. If you prefer to keep
   plain `#[contractimpl]`, call
   `soroban_zk_std::verifier::verify_groth16(&env, &MY_VK, &proof,
   &public_inputs, false)` from your own entry point instead.

### Option B — runtime storage (upgradable keys)

Store the key on-chain so it can be rotated without redeploying. The
`soroban_zk_std::vk` module serializes a Groth16 key and **chunks** it across
persistent-storage entries (32 KiB each, `VK_CHUNK_SIZE`), so arbitrarily
large keys fit; `load_vk` reassembles and re-validates them. Mirror the
reference implementation in `crates/soroban-zk-std/src/lib.rs`
(`ZkContract::set_verifying_key` / `clear_verifying_key` / `verify_proof`):

```rust
use soroban_sdk::{Address, Bytes, Env, contractimpl};
use soroban_zk_std::{ZkContractError, vk};

#[contractimpl]
impl Verifier {
    /// Store a new verifying key. `admin.require_auth()` makes an
    /// unauthenticated key swap impossible — never drop that call.
    pub fn set_verifying_key(
        env: Env,
        admin: Address,
        vk_bytes: Bytes,
    ) -> Result<(), ZkContractError> {
        admin.require_auth();
        let owned = vk::vk_from_bytes(&env, &vk_bytes)
            .map_err(ZkContractError::from)?;
        vk::save_vk(&env, &owned.as_vk()).map_err(ZkContractError::from)
    }
}
```

`verify_proof` then loads the stored key with `vk::load_vk(&env)` and runs
`soroban_zk_std::groth16_verify`. The `vk` helpers are always available —
no extra feature flag is needed for this option.

## Running the tests

From the repository root:

```bash
cargo test -p verifier-sample
```

This compiles the contract natively — no WASM and no testnet needed, the
`soroban-sdk` test utilities provide a simulated host — and runs the four
boundary cases in `src/test.rs`:

| Test                                | Input             | Expected |
| ----------------------------------- | ----------------- | -------- |
| `test_valid_scalar_below_modulus`   | `42`              | `true`   |
| `test_zero_is_valid_scalar`         | `0`               | `true`   |
| `test_modulus_itself_is_invalid`    | `r` (BN254 modulus) | `false` |
| `test_invalid_scalar_above_modulus` | `2^256 - 1`       | `false`  |

A green run looks like this (the `finished in …` time varies by machine):

```text
running 4 tests
test test::test_invalid_scalar_above_modulus ... ok
test test::test_modulus_itself_is_invalid ... ok
test test::test_valid_scalar_below_modulus ... ok
test test::test_zero_is_valid_scalar ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s
```

The `test_snapshots/` directory holds the simulated-ledger dumps written by
the test run; they are committed to the repository, so a run that changes
contract behavior shows up as a diff there.

## Building and reading the size output

Soroban enforces a **64 KB (65,536 bytes) limit** on a compiled contract, and
CI fails `verifier-sample` if it grows past that. Build the release WASM and
check the size:

```bash
# From the repository root
cargo build --target wasm32v1-none --release -p verifier-sample

# …or run the exact CI gate (builds, then enforces the limit):
make wasm-size-check
```

The artifact lands in `target/wasm32v1-none/release/verifier_sample.wasm`.
`make wasm-size-check` prints:

```text
WASM size: 4560 bytes / 65536 bytes max
✅ SUCCESS: 4560 bytes — within limit
```

How to read it:

- `WASM size: N bytes / 65536 bytes max` — the compiled size versus the hard
  Soroban limit.
- `✅ SUCCESS … within limit` — the build is deployable. A
  `❌ CRITICAL: WASM exceeds 64KB limit` line means the contract is too big
  and CI will fail.

`make wasm-size` additionally lists every contract built in
`target/wasm32v1-none/release`, one line per `.wasm` file with a KB
conversion:

```text
=== WASM binary sizes ===
  4560 bytes (4.45 KB)  target/wasm32v1-none/release/verifier_sample.wasm
  …
Target: core math module < 12 KB
```

Because the sample links `soroban-zk-std` with `default-features = false`,
the reference `ZkContract` and its proof-system stack are excluded from the
binary. Keep it that way when adding dependencies, and re-run
`make wasm-size-check` after any change that could grow the contract.

## Testnet deploy & smoke test

`scripts/deploy_testnet.sh` deploys this contract to Stellar **testnet** and
checks it on the real network host. That catches problems the local
`soroban-sdk` test environment cannot, such as budget limits, XDR encoding and
protocol-version mismatches.

### What the script does

1. Generates a throwaway identity in a temporary `stellar` config directory
   and funds it with Friendbot. The key is deleted when the script exits, and
   no repository secrets are used.
2. Builds the contract with `stellar contract build --package verifier-sample`.
3. Deploys the WASM to testnet.
4. Calls `check(input: U256) -> bool` with the same vectors as `src/test.rs`,
   submitting each call as a real transaction (`--send=yes`):

   | Case | `input` | Expected |
   | --- | --- | --- |
   | known-good: small scalar | `42` | `true` |
   | known-good: zero scalar | `0` | `true` |
   | known-bad: BN254 modulus `r` | `21888…5617` | `false` |
   | known-bad: `U256::MAX` | `2^256 - 1` | `false` |

This contract has no verification key and no `verify_proof` entrypoint yet; it
only exposes `check`, so the smoke test exercises `check`. When a VK setter
and `verify_proof` land, add their cases to the `CASES` list in the script.

### Prerequisites

- Rust with the `wasm32v1-none` target (the pinned `rust-toolchain.toml`
  installs it automatically through `rustup`).
- [`stellar-cli`](https://github.com/stellar/stellar-cli) (tested with
  `30.0.1`) on `PATH`, or set `STELLAR_BIN=/path/to/stellar`.
- Network access to `https://friendbot.stellar.org` and the testnet RPC.

### Running it

```bash
# From the repository root
scripts/deploy_testnet.sh               # build, deploy, smoke-test
scripts/deploy_testnet.sh --dry-run     # print every command, send nothing
scripts/deploy_testnet.sh --wasm target/wasm32v1-none/release/verifier_sample.wasm
scripts/deploy_testnet.sh --help
```

In CI, run the **Testnet Smoke (verifier-sample)** workflow from the Actions
tab (`workflow_dispatch` only). It runs behind the same malware gate as the
main CI, uses a read-only token (`permissions: contents: read`), installs a
pinned, sha256-verified `stellar-cli` binary, shellchecks and dry-runs the
script, then runs it.

### Reading the output

Progress lines start with `==>` (stderr), along with the CLI's transaction
links on `stellar.expert`. Each check prints one line on stdout:

```text
PASS  known-good: 42 (small scalar)            got true
PASS  known-good: 0 (zero scalar)              got true
PASS  known-bad: r (BN254 modulus itself)      got false
PASS  known-bad: U256::MAX                     got false
----------------------------------------------------------------
network:  testnet
contract: CBQA…QG3S
result:   PASS (4/4 checks passed)
```

- `PASS`: the contract returned the expected value.
- `FAIL … expected X, got Y`: the contract returned the wrong value.
- `FAIL … invoke errored`: the call itself failed on the host (for example a
  budget or XDR error); the CLI error is printed just above it.

Exit codes: `0` all checks passed, `1` at least one check failed, `2` usage
or missing prerequisite. A failing CLI step (Friendbot, build, or deploy)
stops the script with that command's own non-zero exit code. A Friendbot or RPC outage shows up as a failed
first step, not as a contract failure; re-run later.
