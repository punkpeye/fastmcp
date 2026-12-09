/**
 * A CIMD document names the token endpoint authentication method its client
 * uses. The proxy only serves CIMD clients as public clients ("none"), so a
 * document that rules "none" out describes a client it cannot authenticate.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { resolveCimdClient } from "./cimd.js";

const CLIENT_ID = "https://client.example.com/oauth/client-metadata.json";
const REDIRECT_URI = "http://127.0.0.1:33418/";

const alwaysAllow = () => true;

function resolveDocument(overrides: Record<string, unknown>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            client_id: CLIENT_ID,
            redirect_uris: [REDIRECT_URI],
            ...overrides,
          }),
          { headers: { "Content-Type": "application/json" }, status: 200 },
        ),
    ),
  );

  return resolveCimdClient(CLIENT_ID, REDIRECT_URI, alwaysAllow);
}

describe("resolveCimdClient token endpoint auth method", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("accepts a document that names no method, which means none", async () => {
    expect(await resolveDocument({})).not.toBeNull();
  });

  it('accepts a document whose method is "none"', async () => {
    expect(
      await resolveDocument({ token_endpoint_auth_method: "none" }),
    ).not.toBeNull();
  });

  it('accepts a supported-methods list that includes "none"', async () => {
    expect(
      await resolveDocument({
        token_endpoint_auth_methods_supported: ["private_key_jwt", "none"],
      }),
    ).not.toBeNull();
  });

  it("rejects a document whose only method is private_key_jwt", async () => {
    expect(
      await resolveDocument({
        jwks_uri: "https://client.example.com/jwks.json",
        token_endpoint_auth_method: "private_key_jwt",
      }),
    ).toBeNull();
  });

  it('rejects a supported-methods list without "none"', async () => {
    expect(
      await resolveDocument({
        jwks_uri: "https://client.example.com/jwks.json",
        token_endpoint_auth_method: "none",
        token_endpoint_auth_methods_supported: ["private_key_jwt"],
      }),
    ).toBeNull();
  });
});
