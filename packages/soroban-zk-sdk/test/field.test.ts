import { describe, expect, it } from "vitest";

import { BN254_FQ_MODULUS, BN254_FR_MODULUS } from "../src/index.js";
import { ZkSdkError } from "../src/index.js";
import { parseFieldElement } from "../src/field.js";

function expectFieldError(fn: () => unknown, code: string, message?: RegExp): void {
  let thrown: unknown;
  try {
    fn();
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(ZkSdkError);
  const error = thrown as ZkSdkError;
  expect(error.name).toBe("ZkSdkError");
  expect(error.code).toBe(code);
  if (message) expect(error.message).toMatch(message);
}

describe("parseFieldElement", () => {
  it("accepts boundary values 0, 1, and modulus - 1", () => {
    for (const modulus of [BN254_FQ_MODULUS, BN254_FR_MODULUS]) {
      expect(parseFieldElement(0n, modulus, "x")).toBe(0n);
      expect(parseFieldElement(1n, modulus, "x")).toBe(1n);
      expect(parseFieldElement(modulus - 1n, modulus, "x")).toBe(modulus - 1n);
    }
  });

  it("rejects modulus and 2^256", () => {
    for (const modulus of [BN254_FQ_MODULUS, BN254_FR_MODULUS]) {
      expectFieldError(
        () => parseFieldElement(modulus, modulus, "x"),
        "INVALID_FIELD_ELEMENT",
        /not below the field modulus/,
      );
      expectFieldError(
        () => parseFieldElement(2n ** 256n, modulus, "x"),
        "INVALID_FIELD_ELEMENT",
        /not below the field modulus/,
      );
    }
  });

  it("accepts decimal and hex string inputs", () => {
    const modulus = BN254_FR_MODULUS;
    expect(parseFieldElement("0", modulus, "x")).toBe(0n);
    expect(parseFieldElement("1", modulus, "x")).toBe(1n);
    expect(parseFieldElement("12345678901234567890", modulus, "x")).toBe(12345678901234567890n);
    expect(parseFieldElement((modulus - 1n).toString(), modulus, "x")).toBe(modulus - 1n);

    expect(parseFieldElement("0x0", modulus, "x")).toBe(0n);
    expect(parseFieldElement("0x1", modulus, "x")).toBe(1n);
    expect(parseFieldElement("0xff", modulus, "x")).toBe(255n);
    expect(parseFieldElement("0xFF", modulus, "x")).toBe(255n);
    expect(parseFieldElement(`0x${(modulus - 1n).toString(16)}`, modulus, "x")).toBe(modulus - 1n);
  });

  it("accepts bigint and safe integer number inputs", () => {
    const modulus = BN254_FQ_MODULUS;
    expect(parseFieldElement(0, modulus, "x")).toBe(0n);
    expect(parseFieldElement(1, modulus, "x")).toBe(1n);
    expect(parseFieldElement(42n, modulus, "x")).toBe(42n);
  });

  it("throws ZkSdkError with the requested code for invalid values", () => {
    const modulus = BN254_FR_MODULUS;

    expectFieldError(() => parseFieldElement(-1n, modulus, "signal"), "INVALID_FIELD_ELEMENT", /must not be negative/);
    expectFieldError(() => parseFieldElement("not-a-number", modulus, "signal"), "INVALID_FIELD_ELEMENT", /not a decimal or 0x-hex integer/);
    expectFieldError(() => parseFieldElement(1.5, modulus, "signal"), "INVALID_FIELD_ELEMENT", /not a safe integer/);
    expectFieldError(
      () => parseFieldElement({} as unknown as string, modulus, "signal"),
      "INVALID_FIELD_ELEMENT",
      /expected a string, bigint or number/,
    );

    // parseFieldElement allows callers to pick the error code (pack uses INVALID_PROOF/INVALID_VERIFYING_KEY)
    expectFieldError(() => parseFieldElement(modulus, modulus, "pi_a.x", "INVALID_PROOF"), "INVALID_PROOF");
  });
});
