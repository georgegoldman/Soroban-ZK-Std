# Shielded Asset Template

> **Status: UNAUDITED — Reference / Educational Template Only.**
> Do **not** deploy this contract to mainnet or use it to secure real funds. It has not undergone a security audit, embeds a development verifying key, and omits state management and replay protection required by a production shielded asset.

A minimal Soroban contract template demonstrating on-chain BN254 Groth16 proof verification and structured `ZkVerificationEvent` emission using `soroban-zk-std`.

## Architecture

```text
┌──────────────────────────────────────────────────────────┐
│  OFF-CHAIN: ZK Prover (snarkjs / Circom)                 │
│  • Circuit: shielded_transfer.circom (1 public input)    │
│  • Output:  256-byte BN254 Groth16 proof (EIP-197 order) │
│             + 32-byte big-endian public input            │
└──────────────────────────────────────────────────────────┘
                            │  transfer_shielded(sender, receiver,
                            │    proof_bytes, public_inputs_bytes)
                            ▼
┌──────────────────────────────────────────────────────────┐
│  ON-CHAIN: ShieldedAsset (Soroban)                       │
│  • Require sender authorization (`sender.require_auth`)  │
│  • Deserialize 256-byte Groth16 proof + 32-byte input    │
│  • Verify proof via `groth16_verify` against embedded VK │
│  • Emit `ZkVerificationEvent` (+ legacy transfer event)  │
└──────────────────────────────────────────────────────────┘
```

## What This Template Proves (and What It Does Not)

### What it proves and enforces on-chain

1. **Sender authorization**: `sender.require_auth()` ensures the transaction was authorized by `sender`.
2. **Groth16 proof validity**: `transfer_shielded` deserializes a 256-byte BN254 Groth16 proof (`π_A`, `π_B`, `π_C`) and a single 32-byte big-endian public input (`u256`), then verifies the pairing equation via `soroban_zk_std::groth16::groth16_verify` against the compile-time verifying key in `get_verifying_key()`.
3. **Structured observability**: Emits `soroban_zk_std::events::ZkVerificationEvent` on every failure stage (`ProofDeserialization`, `PairingCheck`) and on success, plus a legacy `(sender, receiver) -> "Shielded Transfer Verified"` event.

### What it does NOT prove or enforce

- **No on-chain balance storage or homomorphic updates**: `EncryptedBalance` is defined as a placeholder struct (`c1_x`, `c1_y`, `c2_x`, `c2_y`), but no balances are read from or written to Soroban storage. Homomorphic balance updates are explicitly omitted.
- **No Poseidon2 commitments or Merkle state**: The contract does not maintain a commitment tree or state root on-chain.
- **No nullifiers or replay protection**: There is no nullifier store; the same valid proof and public input can be replayed indefinitely.
- **No address binding in the proof**: `sender` and `receiver` are not included in the verifying key's public inputs (the embedded VK has only 1 public input). A valid proof is not cryptographically bound to a specific sender or receiver address.
- **No ElGamal viewing-key / compliance decryption**: No regulator viewing key is stored, and no encrypted amount ciphertext is verified or decrypted on-chain.
- **No production trusted setup**: The embedded verifying key was generated with `snarkjs` from a development `pot10_final.ptau` setup for the reference `shielded_transfer.circom` circuit.

## Wire Formats

### `proof_bytes` (256 bytes, big-endian)

| Byte Range | Element | Curve Group | Layout |
| :--- | :--- | :--- | :--- |
| `0..64` | `π_A` | G1 | `x` (32 B) ‖ `y` (32 B) |
| `64..192` | `π_B` | G2 | `x_c1` (32 B) ‖ `x_c0` (32 B) ‖ `y_c1` (32 B) ‖ `y_c0` (32 B) *(EIP-197 order: imaginary then real)* |
| `192..256` | `π_C` | G1 | `x` (32 B) ‖ `y` (32 B) |

### `public_inputs_bytes` (32 bytes, big-endian)

A single 256-bit BN254 scalar (`Fr`) encoded as 32 big-endian bytes (for example, `10_000_000` = `0x0000000000000000000000000000000000000000000000000000000000989680`).

## Build, Test, and Deployment

### Prerequisites

- Rust toolchain pinned by `rust-toolchain.toml` (includes the `wasm32v1-none` target)
- [`stellar-cli`](https://github.com/stellar/stellar-cli) (only required for deploying/invoking on a live network)

### 1. Run local tests

The test suite exercises the full `ShieldedAsset::transfer_shielded` path using a real `snarkjs`-generated Groth16 proof for public input `10_000_000`:

```bash
cargo test --release -p shielded-asset-template
```

### 2. Build the WASM contract

```bash
cargo build --target wasm32v1-none --release -p shielded-asset-template
# or, with stellar-cli:
stellar contract build --package shielded-asset-template
```

The compiled artifact is written to:

```text
target/wasm32v1-none/release/shielded_asset_template.wasm
```

### 3. Deploy to Stellar Testnet

> **Note on WASM size:** See [Known Limitations](#known-limitations--security-status) below — the current release WASM exceeds Soroban's 64 KiB contract size limit due to software subgroup checks in the library verifier, so live network upload will be rejected until the verifier's WASM footprint is reduced.

Once within the network WASM size limit, deploy with:

```bash
# Create and fund a testnet identity (once)
stellar keys generate --global alice --network testnet --fund
stellar keys generate --global bob --network testnet --fund

# Deploy the contract
CONTRACT_ID=$(stellar contract deploy \
  --wasm target/wasm32v1-none/release/shielded_asset_template.wasm \
  --source alice \
  --network testnet)
echo "Deployed contract: $CONTRACT_ID"
```

### 4. Example invocation

#### Via `stellar-cli`

Using the reference `snarkjs` proof and public input (`10_000_000` = `0x989680`) from `src/lib.rs`:

```bash
PROOF_HEX="\
2f77eb63c271e2cca4a295df9916b421e9fb41b3c694c102eadfa4e44ff79b58\
0fbe11e02a69703eae736e1a9fa648d373de8037b3641401f3f51ceab1917639\
2e87f692862f70c356b46ecde7c62919786b86ab7bc980c4e99307fac25a1fe0\
0681078624b043fd7ccf9ebcbba8887a1a7a7f55bee75f8febb3549374261cf9\
197af1d086d2551b4fced7d0ac49b68fbb8ce4adebf4c905789e5fc1169e53e7\
1f93fdab2366e92b799573ab11e503c1809063b6db9792458c330e92abd79093\
190fb0afd05020cd12f3299e660292615298e43a846cc7a3afacdc4db6a33c7e\
0d03086b1cad72d3e905abd8923124b130a2aeb0a0fb8b84e7869a66f1bff111"

PUBLIC_INPUT_HEX="0000000000000000000000000000000000000000000000000000000000989680"

stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source alice \
  --network testnet \
  -- transfer_shielded \
  --sender "$(stellar keys address alice)" \
  --receiver "$(stellar keys address bob)" \
  --proof_bytes "$PROOF_HEX" \
  --public_inputs_bytes "$PUBLIC_INPUT_HEX"
```

#### Via Rust (`soroban-sdk` test environment)

```rust
let env = Env::default();
env.mock_all_auths();
let contract_id = env.register(ShieldedAsset, ());
let client = ShieldedAssetClient::new(&env, &contract_id);

client.transfer_shielded(&sender, &receiver, &proof_bytes, &public_inputs_bytes);
```

## Known Limitations & Security Status

- **Unaudited**: Neither this template nor the underlying cryptographic verification path has been formally audited. Treat it strictly as a starting point for prototyping.
- **WASM size exceeds 64 KiB**: The release build of `shielded-asset-template` is currently ~110+ KiB (above Soroban's 64 KiB contract limit) because `soroban_zk_std::groth16::groth16_verify` performs software BN254 subgroup validation in `soroban_zk_core`.
- **Hardcoded development verifying key**: `get_verifying_key()` embeds a single 1-input VK from a local `snarkjs` setup (`pot10_final.ptau`). Production deployments must run a proper multi-party trusted setup and either embed or store a production VK with admin/governance controls.
- **No replay protection**: Because no nullifiers are recorded, a valid proof can be submitted multiple times.
- **No state updates**: `EncryptedBalance` is unused and no balances, commitments, or token transfers are persisted.
- **Unbound addresses**: `sender` and `receiver` are not part of the circuit's public inputs, so proofs are not tied to specific addresses.
- **Panics on error**: `transfer_shielded` panics on malformed proofs, invalid proofs, or `public_inputs_bytes.len() != 32` instead of returning a typed `Result<_, Error>` contract error.
- **No viewing-key / compliance implementation**: ElGamal encryption/decryption for regulatory auditing is not implemented in this template.
