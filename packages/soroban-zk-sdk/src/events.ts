/**
 * Decoding of `ZkVerificationEvent`s published by
 * `soroban_zk_std::events::publish_verification_event`.
 *
 * On-chain shape (schema version 1):
 * - topics: `(String("zk_verification"), String(protocol_tag), bool success)`
 * - value: a `Map<Symbol, Val>` with keys `anti_replay_enabled`, `anti_replay_hit`,
 *   `byte_offset`, `context`, `cycle_cost`, `error_code`, `failure_context`,
 *   `failure_description`, `failure_error_type`, `invalid_input_index`,
 *   `invalid_pair_index`, `invalid_point`, `pairing_count`, `proof_byte_length`,
 *   `protocol_tag`, `public_input_count`, `schema_version`, `stage`, and `success`.
 *   `Option::None` is encoded as `Void`.
 */

import { type rpc, xdr } from "@stellar/stellar-sdk";

import {
  ZkContractError,
  ZkSdkError,
  zkContractErrorFromCode,
  zkContractErrorFromName,
} from "./errors.js";

/** First topic of every `ZkVerificationEvent`. */
export const ZK_VERIFICATION_TOPIC = "zk_verification";

/** Supported `ZkVerificationEvent.schema_version`. */
export const ZK_VERIFICATION_EVENT_SCHEMA_VERSION = 1;

/** Stages of `soroban_zk_std::events::ZkVerificationStage`. */
export const ZK_VERIFICATION_STAGES = [
  "AntiReplayCheck",
  "VerifyingKeyLoad",
  "ProofDeserialization",
  "PublicInputsValidation",
  "CurveValidation",
  "PairingCheck",
  "NullifierRecording",
  "Unknown",
] as const;

export type ZkVerificationStage = (typeof ZK_VERIFICATION_STAGES)[number];

/** `soroban_zk_std::events::ZkFailureContext`. */
export interface ZkFailureContext {
  invalidInputIndex: number | null;
  byteOffset: number | null;
  invalidPoint: string | null;
  invalidPairIndex: number | null;
  contextInfo: string | null;
}

/** `soroban_zk_std::events::ZkVerificationFailure`. */
export interface ZkVerificationFailure {
  /** The error name, e.g. `"ReplayDetected"` or `"PairingCheckFailed"`. */
  errorType: string;
  /** The `ZkContractError` code for the failure, when it maps to one. */
  contractError?: ZkContractError;
  description: string;
  stage: ZkVerificationStage;
  additionalInfo: ZkFailureContext | null;
}

/** Where an event came from, copied from the RPC event when present. */
export interface ZkEventMeta {
  id?: string;
  ledger?: number;
  ledgerClosedAt?: string;
  txHash?: string;
  contractId?: string;
  inSuccessfulContractCall?: boolean;
}

/** A decoded `soroban_zk_std::events::ZkVerificationEvent` (schema version 1). */
export interface ZkVerificationEvent {
  schemaVersion: number;
  success: boolean;
  proofSystem: string;
  publicInputsCount: number;
  proofLength: number;
  antiReplay: boolean;
  antiReplayHit: boolean;
  stage: ZkVerificationStage | "None";
  errorCode: number | null;
  cycleCost: bigint;
  pairingCount: number;
  failure: ZkVerificationFailure | null;
  context: string | null;
  meta: ZkEventMeta;
}

/**
 * An event as Stellar RPC `getEvents` returns it: parsed (`rpc.Api.EventResponse`,
 * `xdr.ScVal` topics and value) or raw (`rpc.Api.RawEventResponse`, base64 XDR).
 */
export type RpcContractEvent =
  | rpc.Api.EventResponse
  | rpc.Api.RawEventResponse
  | {
      topic?: readonly (xdr.ScVal | string)[];
      value: xdr.ScVal | string;
      id?: string;
      ledger?: number;
      ledgerClosedAt?: string;
      txHash?: string;
      contractId?: unknown;
      inSuccessfulContractCall?: boolean;
    };

/** Options for {@link parseZkVerificationEvents}. */
export interface ParseZkEventsOptions {
  /**
   * When `true` (default), an event whose topics mark it as a
   * `ZkVerificationEvent` but whose payload does not decode throws
   * `ZkSdkError` `INVALID_EVENT`. When `false`, such events are skipped.
   */
  strict?: boolean;
}

function fail(message: string): never {
  throw new ZkSdkError("INVALID_EVENT", `ZkVerificationEvent: ${message}`);
}

function toScVal(value: xdr.ScVal | string, what: string): xdr.ScVal {
  if (typeof value === "string") {
    try {
      return xdr.ScVal.fromXDR(value, "base64");
    } catch (err) {
      throw new ZkSdkError("INVALID_EVENT", `ZkVerificationEvent: ${what} is not base64 ScVal XDR`, {
        cause: err,
      });
    }
  }
  return value;
}

const T = xdr.ScValType;

function isString(v: xdr.ScVal, expected?: string): boolean {
  return v.switch() === T.scvString() && (expected === undefined || v.str().toString() === expected);
}

function str(v: xdr.ScVal | undefined, what: string): string {
  if (!v || v.switch() !== T.scvString()) fail(`${what} must be a String`);
  return v.str().toString();
}

function optStr(v: xdr.ScVal | undefined, what: string): string | null {
  if (!v || v.switch() === T.scvVoid()) return null;
  return str(v, what);
}

function bool(v: xdr.ScVal | undefined, what: string): boolean {
  if (!v || v.switch() !== T.scvBool()) fail(`${what} must be a bool`);
  return v.b();
}

function u32(v: xdr.ScVal | undefined, what: string): number {
  if (!v || v.switch() !== T.scvU32()) fail(`${what} must be a u32`);
  return v.u32();
}

function optU32(v: xdr.ScVal | undefined, what: string): number | null {
  if (!v || v.switch() === T.scvVoid()) return null;
  return u32(v, what);
}

function u64(v: xdr.ScVal | undefined, what: string): bigint {
  if (!v || v.switch() !== T.scvU64()) fail(`${what} must be a u64`);
  return BigInt(v.u64().toString());
}

/** Reads a `Map<Symbol, Val>` into a lookup by key name. */
function symbolMap(v: xdr.ScVal | undefined, what: string): Map<string, xdr.ScVal> {
  if (!v || v.switch() !== T.scvMap()) fail(`${what} must be a map`);
  const out = new Map<string, xdr.ScVal>();
  for (const entry of v.map() ?? []) {
    const key = entry.key();
    if (key.switch() !== T.scvSymbol()) fail(`${what} has a non-Symbol key`);
    out.set(key.sym().toString(), entry.val());
  }
  return out;
}

function stageTag(v: xdr.ScVal | undefined): ZkVerificationStage | "None" {
  const name = str(v, "stage");
  if (name === "None" || (ZK_VERIFICATION_STAGES as readonly string[]).includes(name)) {
    return name as ZkVerificationStage | "None";
  }
  fail(`unknown stage "${name}"`);
}

function meta(event: RpcContractEvent): ZkEventMeta {
  const out: ZkEventMeta = {};
  if (typeof event.id === "string") out.id = event.id;
  if (typeof event.ledger === "number") out.ledger = event.ledger;
  if (typeof event.ledgerClosedAt === "string") out.ledgerClosedAt = event.ledgerClosedAt;
  if (typeof event.txHash === "string") out.txHash = event.txHash;
  if (typeof event.inSuccessfulContractCall === "boolean") {
    out.inSuccessfulContractCall = event.inSuccessfulContractCall;
  }
  const cid = (event as { contractId?: unknown }).contractId;
  if (typeof cid === "string") {
    out.contractId = cid;
  } else if (cid && typeof (cid as { contractId?: unknown }).contractId === "function") {
    out.contractId = (cid as { contractId(): string }).contractId();
  }
  return out;
}

function topicsOf(event: RpcContractEvent): xdr.ScVal[] {
  const topic = (event as { topic?: readonly (xdr.ScVal | string)[] }).topic ?? [];
  return topic.map((t, i) => toScVal(t, `topic[${i}]`));
}

/** `true` when the event's topics mark it as a `ZkVerificationEvent`. */
export function isZkVerificationEvent(event: RpcContractEvent): boolean {
  try {
    const topics = topicsOf(event);
    return topics.length === 3 && isString(topics[0] as xdr.ScVal, ZK_VERIFICATION_TOPIC);
  } catch {
    return false;
  }
}

/**
 * Decodes one RPC event into a {@link ZkVerificationEvent}.
 *
 * @throws ZkSdkError `INVALID_EVENT` if the event is not a `ZkVerificationEvent`,
 *   its `schema_version` is unsupported, or its payload does not match the on-chain
 *   shape (including topics that disagree with `protocol_tag` / `success`).
 */
export function parseZkVerificationEvent(event: RpcContractEvent): ZkVerificationEvent {
  if (event === null || typeof event !== "object") fail("expected an RPC event object");
  const topics = topicsOf(event);
  if (topics.length !== 3 || !isString(topics[0] as xdr.ScVal, ZK_VERIFICATION_TOPIC)) {
    fail(`topics must be ("${ZK_VERIFICATION_TOPIC}", protocol_tag, success)`);
  }
  const topicSystem = str(topics[1], "topic[1] (protocol_tag)");
  const topicSuccess = bool(topics[2], "topic[2] (success)");

  const m = symbolMap(toScVal(event.value, "value"), "value");

  const schemaVersion = u32(m.get("schema_version"), "schema_version");
  if (schemaVersion !== ZK_VERIFICATION_EVENT_SCHEMA_VERSION) {
    fail(
      `unsupported schema_version ${schemaVersion} (supported: ${ZK_VERIFICATION_EVENT_SCHEMA_VERSION})`,
    );
  }

  const success = bool(m.get("success"), "success");
  const proofSystem = str(m.get("protocol_tag"), "protocol_tag");
  const publicInputsCount = u32(m.get("public_input_count"), "public_input_count");
  const proofLength = u32(m.get("proof_byte_length"), "proof_byte_length");
  const antiReplay = bool(m.get("anti_replay_enabled"), "anti_replay_enabled");
  const antiReplayHit = bool(m.get("anti_replay_hit"), "anti_replay_hit");
  const stage = stageTag(m.get("stage"));
  const errorCode = optU32(m.get("error_code"), "error_code");
  const cycleCost = u64(m.get("cycle_cost"), "cycle_cost");
  const pairingCount = u32(m.get("pairing_count"), "pairing_count");
  const failureErrorType = optStr(m.get("failure_error_type"), "failure_error_type");
  const failureDescription = optStr(m.get("failure_description"), "failure_description");
  const invalidInputIndex = optU32(m.get("invalid_input_index"), "invalid_input_index");
  const byteOffset = optU32(m.get("byte_offset"), "byte_offset");
  const invalidPoint = optStr(m.get("invalid_point"), "invalid_point");
  const invalidPairIndex = optU32(m.get("invalid_pair_index"), "invalid_pair_index");
  const failureContext = optStr(m.get("failure_context"), "failure_context");
  const context = optStr(m.get("context"), "context");

  const hasAdditionalInfo =
    invalidInputIndex !== null ||
    byteOffset !== null ||
    invalidPoint !== null ||
    invalidPairIndex !== null ||
    failureContext !== null;

  let failure: ZkVerificationFailure | null = null;
  if (success) {
    if (
      stage !== "None" ||
      errorCode !== null ||
      failureErrorType !== null ||
      failureDescription !== null ||
      hasAdditionalInfo
    ) {
      fail("success must be true only when failure fields are None");
    }
  } else {
    if (stage === "None") {
      fail('failure event must have a verification stage other than "None"');
    }
    if (failureErrorType === null) {
      fail("failure_error_type must be a String when success is false");
    }
    if (failureDescription === null) {
      fail("failure_description must be a String when success is false");
    }
    failure = {
      errorType: failureErrorType,
      description: failureDescription,
      stage,
      additionalInfo: hasAdditionalInfo
        ? {
            invalidInputIndex,
            byteOffset,
            invalidPoint,
            invalidPairIndex,
            contextInfo: failureContext,
          }
        : null,
    };
    const contractError =
      zkContractErrorFromName(failureErrorType) ??
      (errorCode !== null ? zkContractErrorFromCode(errorCode) : undefined);
    if (contractError !== undefined) {
      failure.contractError = contractError;
    }
  }

  const decoded: ZkVerificationEvent = {
    schemaVersion,
    success,
    proofSystem,
    publicInputsCount,
    proofLength,
    antiReplay,
    antiReplayHit,
    stage,
    errorCode,
    cycleCost,
    pairingCount,
    failure,
    context,
    meta: meta(event),
  };

  if (decoded.proofSystem !== topicSystem || decoded.success !== topicSuccess) {
    fail("topics disagree with the payload's protocol_tag/success");
  }
  return decoded;
}

/**
 * Decodes every `ZkVerificationEvent` in an RPC `getEvents` result (the
 * response object or its `events` array, parsed or raw). Events from other
 * topics are skipped.
 */
export function parseZkVerificationEvents(
  rpcEvents: readonly RpcContractEvent[] | { events: readonly RpcContractEvent[] },
  options: ParseZkEventsOptions = {},
): ZkVerificationEvent[] {
  const strict = options.strict ?? true;
  const list = Array.isArray(rpcEvents)
    ? rpcEvents
    : (rpcEvents as { events?: readonly RpcContractEvent[] } | null)?.events;
  if (!Array.isArray(list)) {
    throw new ZkSdkError("INVALID_ARGUMENT", "expected an array of RPC events or a getEvents response");
  }
  const out: ZkVerificationEvent[] = [];
  for (const event of list) {
    if (!isZkVerificationEvent(event)) continue;
    try {
      out.push(parseZkVerificationEvent(event));
    } catch (err) {
      if (strict) throw err;
    }
  }
  return out;
}
