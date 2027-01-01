import { describe, expect, it } from "vitest";

import { normalizeAbortTimeoutMs } from "./abortTimeout.js";

describe("normalizeAbortTimeoutMs", () => {
  it("floors a fractional delay", () => {
    expect(normalizeAbortTimeoutMs(1500.5, 10000)).toBe(1500);
  });

  it("turns a negative delay into an immediate timeout", () => {
    expect(normalizeAbortTimeoutMs(-5, 10000)).toBe(0);
  });

  it("uses the fallback when the delay is NaN", () => {
    expect(normalizeAbortTimeoutMs(Number.NaN, 10000)).toBe(10000);
  });

  it("caps Infinity at the largest timer delay", () => {
    expect(normalizeAbortTimeoutMs(Infinity, 10000)).toBe(2_147_483_647);
  });

  it("keeps an ordinary integer delay", () => {
    expect(normalizeAbortTimeoutMs(125, 10000)).toBe(125);
  });
});
