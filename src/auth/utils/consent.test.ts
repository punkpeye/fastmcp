import { describe, expect, it, vi } from "vitest";

import type { ConsentData } from "../types.js";

import { ConsentManager } from "./consent.js";

describe("ConsentManager.validateConsentCookie", () => {
  const manager = new ConsentManager("test-secret-key");
  const data: ConsentData = {
    clientName: "MCP Client",
    provider: "github",
    scope: ["read"],
    timestamp: Date.now(),
    transactionId: "txn-1",
  };

  it("round-trips a validly signed cookie", () => {
    const cookie = manager.signConsentCookie(data);
    const result = manager.validateConsentCookie(cookie);

    expect(result?.transactionId).toBe("txn-1");
    expect(result?.provider).toBe("github");
  });

  // Regression test for CWE-208: the cookie's HMAC signature is compared with
  // crypto.timingSafeEqual behind a length guard.
  it("rejects a same-length forged signature", () => {
    const cookie = manager.signConsentCookie(data);
    const [payloadB64, signature] = cookie.split(".");
    // Flip one hex char while preserving length → exercises timingSafeEqual.
    const forged = (signature[0] === "a" ? "b" : "a") + signature.slice(1);
    expect(forged).toHaveLength(signature.length);
    expect(forged).not.toBe(signature);

    expect(manager.validateConsentCookie(`${payloadB64}.${forged}`)).toBeNull();
  });

  it("rejects a different-length signature", () => {
    const cookie = manager.signConsentCookie(data);
    const [payloadB64, signature] = cookie.split(".");

    expect(
      manager.validateConsentCookie(`${payloadB64}.${signature}extra`),
    ).toBeNull();
  });

  it("rejects a valid cookie with extra dot-separated segments", () => {
    const cookie = manager.signConsentCookie(data);

    expect(manager.validateConsentCookie(`${cookie}.extra`)).toBeNull();
  });

  it("rejects a signed cookie with a missing or non-numeric timestamp", () => {
    const cookie = manager.signConsentCookie({
      ...data,
      timestamp: undefined as unknown as number,
    });

    expect(manager.validateConsentCookie(cookie)).toBeNull();
  });

  it("does not derive its default signing key from Date.now() and Math.random()", () => {
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_000);
    const randomSpy = vi.spyOn(Math, "random").mockReturnValue(0.5);

    try {
      const first = new ConsentManager("");
      const second = new ConsentManager("");
      const cookie = first.signConsentCookie(data);

      expect(second.validateConsentCookie(cookie)).toBeNull();
    } finally {
      randomSpy.mockRestore();
      nowSpy.mockRestore();
    }
  });
});

describe("ConsentManager.generateConsentScreen", () => {
  const manager = new ConsentManager("test-secret-key");

  it.each([
    ["__proto__", "  proto  "],
    ["constructor", "constructor"],
    ["hasOwnProperty", "hasOwnProperty"],
    ["toString", "toString"],
    ["valueOf", "valueOf"],
  ])(
    "renders Object.prototype member %s as an ordinary scope name",
    (scopeName, expectedText) => {
      const html = manager.generateConsentScreen({
        clientName: "MCP Client",
        provider: "github",
        scope: ["email", scopeName],
        timestamp: Date.now(),
        transactionId: "txn-proto",
      });

      expect(html).toContain("<li>Access your email address</li>");
      expect(html).toContain(`<li>${expectedText}</li>`);
    },
  );
});
