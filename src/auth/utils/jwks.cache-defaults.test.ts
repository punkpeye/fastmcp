import { beforeEach, describe, expect, it, vi } from "vitest";

import { JWKSVerifier } from "./jwks.js";

const { createRemoteJWKSet } = vi.hoisted(() => ({
  createRemoteJWKSet: vi.fn(() => async () => undefined),
}));

vi.mock("jose", () => ({
  createRemoteJWKSet,
  jwtVerify: async () => ({ payload: { sub: "user-1" } }),
}));

describe("JWKSVerifier cache configuration", () => {
  beforeEach(() => {
    createRemoteJWKSet.mockClear();
  });

  it.each(["initial verification", "refresh"])(
    "uses default durations when optional values are undefined on %s",
    async (mode) => {
      const jwksUri = "https://example.com/.well-known/jwks.json";
      const verifier = new JWKSVerifier({
        cacheDuration: undefined,
        cooldownDuration: undefined,
        jwksUri,
      });

      if (mode === "refresh") {
        await verifier.refreshKeys();
      } else {
        expect((await verifier.verify("token")).valid).toBe(true);
      }

      expect(createRemoteJWKSet).toHaveBeenCalledWith(new URL(jwksUri), {
        cacheMaxAge: 3600000,
        cooldownDuration: 30000,
      });
    },
  );

  it.each(["initial verification", "refresh"])(
    "preserves explicit durations, including zero, on %s",
    async (mode) => {
      const jwksUri = "https://example.com/.well-known/jwks.json";
      const verifier = new JWKSVerifier({
        cacheDuration: 0,
        cooldownDuration: 5000,
        jwksUri,
      });

      if (mode === "refresh") {
        await verifier.refreshKeys();
      } else {
        expect((await verifier.verify("token")).valid).toBe(true);
      }

      expect(createRemoteJWKSet).toHaveBeenCalledWith(new URL(jwksUri), {
        cacheMaxAge: 0,
        cooldownDuration: 5000,
      });
    },
  );
});
