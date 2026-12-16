# @soroban-zk/sdk

A TypeScript client for `soroban-zk-std` contracts, built on `@stellar/stellar-sdk` v16. It has no runtime dependencies besides the peer `@stellar/stellar-sdk` and ships ESM, CJS and strict type declarations.

It does three things:

- **Packing.** It turns SnarkJS Groth16 output into the exact big-endian bytes `soroban-zk-std` decodes, and checks the input locally first.
- **Fee simulation.** It simulates a call, reports CPU instructions, RAM, read/write bytes and fees in stroops, then assembles the transaction with a safety margin. Contract errors come back in plain words.
- **Event decoding.** It turns `ZkVerificationEvent`s from RPC `getEvents` into typed objects.

```sh
npm install @soroban-zk/sdk @stellar/stellar-sdk@^16
```

## Quick start: verify a proof on Testnet

```ts
import { Contract, Networks, rpc, TransactionBuilder, Keypair } from "@stellar/stellar-sdk";
import { buildVerifyProofArgs, simulateAndAssembleZkTx, ZkSimulationError } from "@soroban-zk/sdk";
import proof from "./proof.json";
import publicSignals from "./public.json";

const CONTRACT_ID = "C..."; // deployed soroban-zk-std contract
const SECRET = "S...";      // your Testnet secret key

const keypair = Keypair.fromSecret(SECRET);
const server = new rpc.Server("https://soroban-testnet.stellar.org");
const contract = new Contract(CONTRACT_ID);

const tx = new TransactionBuilder(await server.getAccount(keypair.publicKey()), {
  fee: "100",
  networkPassphrase: Networks.TESTNET,
})
  .addOperation(
    contract.call("verify_proof", ...buildVerifyProofArgs(proof, publicSignals, /* antiReplay */ true)),
  )
  .setTimeout(30)
  .build();

try {
  const { transaction, resources, fees } = await simulateAndAssembleZkTx(server, tx, 15);
  console.log("CPU:", resources.cpuInstructions, "RAM:", resources.memoryBytes, "Fee:", fees.totalFee);
  transaction.sign(keypair);
  const result = await server.sendTransaction(transaction);
  console.log("Submitted:", result.hash);
} catch (err) {
  if (err instanceof ZkSimulationError && err.contractError !== undefined) {
    console.error(err.message); // e.g. "contract returned ReplayDetected (#7): Proof has already been verified …"
  }
  throw err;
}
```

## Simulation API (`simulateAndAssembleZkTx`)

The main entry point for fee simulation and transaction assembly.

### Signature

```ts
interface ZkSimulationServer {
  simulateTransaction(tx: Transaction | FeeBumpTransaction): Promise<rpc.Api.SimulateTransactionResponse>;
  _simulateTransaction?(tx: Transaction | FeeBumpTransaction): Promise<rpc.Api.RawSimulateTransactionResponse>;
}

function simulateAndAssembleZkTx(
  server: ZkSimulationServer,
  tx: Transaction,
  safetyMarginPct?: number, // default 15, max 1000
): Promise<ZkAssembledTransaction>;
```

A real `rpc.Server` satisfies `ZkSimulationServer`. When `_simulateTransaction` is present (as on `rpc.Server`), it is preferred because the raw RPC response is the only place the server's `cost.memBytes` (RAM) figure appears.

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `server` | `ZkSimulationServer` | An RPC server (e.g. `new rpc.Server("https://soroban-testnet.stellar.org")`) |
| `tx` | `Transaction` | A **single** `invokeHostFunction` transaction calling a `soroban-zk-std` contract (typically `verify_proof`) |
| `safetyMarginPct` | `number` (optional) | Safety margin applied to simulated CPU instructions and resource fee. Default `15` (15%). Range `0..1000`. Rounded up. |

### Return type: `ZkAssembledTransaction`

| Field | Type | Description |
|-------|------|-------------|
| `transaction` | `Transaction` | The assembled transaction with footprint, auth, resources, and fee set. Sign and submit it. |
| `resources` | `ZkResourceUsage` | Detailed resource usage from simulation (see below). |
| `fees` | `ZkFeeBreakdown` | Fee breakdown in stroops (see below). |
| `safetyMarginPct` | `number` | The margin that was applied. |
| `returnValue` | `xdr.ScVal \| undefined` | The simulated return value (for `verify_proof`, `scvBool(true)` on success). |
| `latestLedger` | `number` | Latest ledger the RPC server knew when simulating. |

#### `ZkResourceUsage`

| Field | Type | Description |
|-------|------|-------------|
| `cpuInstructions` | `number` | CPU instructions the host metered during simulation. |
| `cpuInstructionsLimit` | `number` | CPU instruction limit written to the transaction (simulated value + safety margin). |
| `memoryBytes` | `number \| null` | Memory (RAM) bytes the host metered, from `cost.memBytes`. `null` when the server does not report it (recent Stellar RPC versions drop the field). |
| `readBytes` | `number` | Bytes read from disk-backed ledger entries (`diskReadBytes`). |
| `writeBytes` | `number` | Bytes written to ledger entries. |
| `readOnlyEntries` | `number` | Number of read-only ledger keys in the footprint. |
| `readWriteEntries` | `number` | Number of read-write ledger keys in the footprint. |

#### `ZkFeeBreakdown` (all values `bigint`, stroops)

| Field | Description |
|-------|-------------|
| `inclusionFee` | The classic inclusion fee carried over from the input transaction. |
| `minResourceFee` | `minResourceFee` reported by simulation. |
| `resourceFee` | Resource fee written to the transaction (`minResourceFee` + safety margin). |
| `totalFee` | Total fee of the assembled transaction (`inclusionFee + resourceFee`). |

### Errors

Throws `ZkSimulationError` (extends `ZkSdkError`):

| Code | When |
|------|------|
| `SIMULATION_FAILED` | Simulation returned an error. If the host reported a contract error (`Error(Contract, #1..=7)`), `contractError` holds the `ZkContractError` code and `message` has a human-readable description (e.g. `"contract returned ReplayDetected (#7): Proof has already been verified …"`). |
| `RESTORE_REQUIRED` | Archived ledger entries must be restored first. Submit a `RestoreFootprint` transaction before retrying. The error message includes the restore resource fee. |

Throws `ZkSdkError` `INVALID_ARGUMENT` if `safetyMarginPct` is not a finite number in `0..1000`.

### Usage notes

- The input transaction **must** contain exactly one `invokeHostFunction` operation targeting a `soroban-zk-std` contract. Other operations are not supported.
- The safety margin is applied to **both** CPU instructions and the resource fee, rounding up. Read/write bytes come from the footprint and are used as simulated (no margin).
- The returned `transaction` is ready to sign and submit. Do not modify its fee or resources afterward.

## Register a verifying key

```ts
import { nativeToScVal, Address } from "@stellar/stellar-sdk";
import { packVerifyingKey } from "@soroban-zk/sdk";
import vk from "./verification_key.json";

contract.call("set_verifying_key", new Address(admin).toScVal(), nativeToScVal(packVerifyingKey(vk)));
```

## Decode verification events

```ts
import { parseZkVerificationEvents } from "@soroban-zk/sdk";

const res = await server.getEvents({ startLedger, filters: [{ type: "contract", contractIds: [CONTRACT_ID] }] });
for (const ev of parseZkVerificationEvents(res)) {
  if (!ev.success) console.log(ev.failure?.stage, ev.failure?.errorType, ev.failure?.additionalInfo);
}
```

## Wire layouts

| Artefact | Bytes |
| --- | --- |
| G1 point | `x ‖ y`, 32-byte big-endian each (64) |
| G2 point | `x.c1 ‖ x.c0 ‖ y.c1 ‖ y.c0` (128). SnarkJS's `[c0, c1]` is swapped. |
| Groth16 proof | `A ‖ B ‖ C` (256) |
| Verifying key | `α ‖ β ‖ γ ‖ δ ‖ len(IC) u32 BE ‖ IC…` (452 + 64·len(IC)) |
| Public signals | `Vec<U256>`, each `< r` |

Client-side checks cover the following. Coordinates must be `< q` and signals `< r`. Points must be affine, and they must lie on the G1 curve or the G2 twist, which also rejects the `(0, 0)` identity encoding. The protocol and curve must be `groth16` / BN254. `nPublic` must equal `IC.length - 1`. Prime-order subgroup membership is still checked on-chain.

## Errors

The SDK throws `ZkSdkError` with a `code`: `INVALID_PROOF`, `INVALID_VERIFYING_KEY`, `INVALID_FIELD_ELEMENT`, `INVALID_ARGUMENT`, `INVALID_EVENT`, `SIMULATION_FAILED` or `RESTORE_REQUIRED`. On simulation failures, `ZkSimulationError.contractError` holds the `ZkContractError` (`1..=7`) when the host reported one.

## Exported symbols

All exports come from the package entry point (`"@soroban-zk/sdk"`).

| Category | Symbols |
|----------|---------|
| **Errors** | `ZkContractError`, `ZkContractErrorName`, `ZK_CONTRACT_ERROR_MESSAGES`, `zkContractErrorFromCode`, `zkContractErrorFromName`, `parseZkContractError`, `ZkSdkError`, `ZkSdkErrorCode`, `ZkSimulationError` |
| **Field arithmetic** | `BN254_FQ_MODULUS`, `BN254_FR_MODULUS`, `FieldElementLike`, `isOnG1Curve`, `isOnG2Curve` |
| **Packing (SnarkJS → wire)** | `G1_POINT_SIZE`, `G2_POINT_SIZE`, `GROTH16_PROOF_SIZE`, `VERIFYING_KEY_HEADER_SIZE`, `SnarkjsG1`, `SnarkjsG2`, `SnarkjsGroth16Proof`, `SnarkjsGroth16VerifyingKey`, `PackPublicSignalsOptions`, `packGroth16Proof`, `packVerifyingKey`, `packPublicSignals`, `packPublicSignalsVec`, `buildVerifyProofArgs` |
| **Simulation & assembly** | `ZkSimulationServer`, `ZkResourceUsage`, `ZkFeeBreakdown`, `ZkAssembledTransaction`, `DEFAULT_SAFETY_MARGIN_PCT`, `MAX_SAFETY_MARGIN_PCT`, `describeSimulationError`, `simulateAndAssembleZkTx` |
| **Event decoding** | `ZK_VERIFICATION_TOPIC`, `ZK_VERIFICATION_STAGES`, `ZkVerificationStage`, `ZkFailureContext`, `ZkVerificationFailure`, `ZkEventMeta`, `ZkVerificationEvent`, `RpcContractEvent`, `ParseZkEventsOptions`, `isZkVerificationEvent`, `parseZkVerificationEvent`, `parseZkVerificationEvents` |

## Development

```sh
npm install --ignore-scripts
npm test          # Vitest
npm run typecheck
npm run build     # dist/esm + dist/cjs
```

The fixtures in `test/fixtures` come from `soroban-zk-std` itself:

- `groth16.json` holds an arkworks proof and verifying key. Their packed bytes were accepted by `set_verifying_key` and `verify_proof` in a soroban-sdk test environment.
- `events.json` holds events published by `publish_verification_event`.
