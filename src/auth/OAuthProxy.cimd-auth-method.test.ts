/**
 * A Client ID Metadata Document names the token endpoint authentication
 * method its client uses. The proxy serves CIMD clients only as public
 * clients ("none"), so a document that rules "none" out describes a client it
 * cannot authenticate, and the CIMD draft (section 5) has the authorization
 * and token requests of such a client aborted with invalid_client.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { OAuthProxy } from "./OAuthProxy.js";
import { resolveCimdClient } from "./utils/cimd.js";
import { PKCEUtils } from "./utils/pkce.js";

const CLIENT_METADATA_URL = "https://client.example.com/client-metadata.json";
const REDIRECT_URI = "http://127.0.0.1:33418/";
const PKCE = PKCEUtils.generatePair("S256");

const PRIVATE_KEY_JWT_ONLY = {
  jwks_uri: "https://client.example.com/jwks.json",
  token_endpoint_auth_method: "private_key_jwt",
};

const proxyConfig = {
  allowedRedirectUriPatterns: ["http://127.0.0.1:*"],
  baseUrl: "http://localhost:4200",
  consentRequired: false,
  enableCimd: true,
  enableTokenSwap: false,
  encryptionKey: false as const,
  redirectPath: "/oauth/callback",
  upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
  upstreamClientId: "upstream-client-id",
  upstreamClientSecret: "upstream-client-secret",
  upstreamTokenEndpoint: "https://provider.com/oauth/token",
};

/** The document was fetched, so the refusal comes from its content. */
function expectMetadataFetched(
  fetchMock: ReturnType<typeof mockClientMetadata>,
) {
  expect(fetchMock.mock.calls.map(([input]) => String(input))).toContain(
    CLIENT_METADATA_URL,
  );
}

/** Serves the metadata document; any other URL is a test failure. */
function mockClientMetadata(overrides: Record<string, unknown>) {
  const fetchMock = vi.fn(async (input: Request | string | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url !== CLIENT_METADATA_URL) {
      throw new Error(`unexpected fetch: ${url}`);
    }
    return new Response(
      JSON.stringify({
        client_id: CLIENT_METADATA_URL,
        redirect_uris: [REDIRECT_URI],
        ...overrides,
      }),
      { headers: { "Content-Type": "application/json" }, status: 200 },
    );
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function resolveDocument(overrides: Record<string, unknown>) {
  mockClientMetadata(overrides);
  return resolveCimdClient(CLIENT_METADATA_URL, REDIRECT_URI, () => true);
}

describe("CIMD token endpoint auth method", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("accepts a document that names no method, which means none", async () => {
    expect(await resolveDocument({})).not.toBeNull();
  });

  it("accepts a document whose method fields are null, as if absent", async () => {
    expect(
      await resolveDocument({
        token_endpoint_auth_method: null,
        token_endpoint_auth_methods_supported: null,
      }),
    ).not.toBeNull();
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
    expect(await resolveDocument(PRIVATE_KEY_JWT_ONLY)).toBeNull();
  });

  it("the supported list takes precedence over the singular field", async () => {
    expect(
      await resolveDocument({
        jwks_uri: "https://client.example.com/jwks.json",
        token_endpoint_auth_method: "none",
        token_endpoint_auth_methods_supported: ["private_key_jwt"],
      }),
    ).toBeNull();
  });

  it("authorize() answers invalid_client for a private_key_jwt-only client", async () => {
    const proxy = new OAuthProxy(proxyConfig);
    const fetchMock = mockClientMetadata(PRIVATE_KEY_JWT_ONLY);

    try {
      await expect(
        proxy.authorize({
          client_id: CLIENT_METADATA_URL,
          code_challenge: PKCE.challenge,
          code_challenge_method: "S256",
          redirect_uri: REDIRECT_URI,
          response_type: "code",
          state: "test-state",
        }),
      ).rejects.toMatchObject({ code: "invalid_client" });
      expectMetadataFetched(fetchMock);
    } finally {
      proxy.destroy();
    }
  });

  it("the token exchange answers invalid_client for a private_key_jwt-only client", async () => {
    // A fresh proxy has not resolved the client yet, so the token endpoint
    // reads the document itself.
    const proxy = new OAuthProxy(proxyConfig);
    const fetchMock = mockClientMetadata(PRIVATE_KEY_JWT_ONLY);

    try {
      await expect(
        proxy.exchangeAuthorizationCode({
          client_id: CLIENT_METADATA_URL,
          code: "any-code",
          code_verifier: PKCE.verifier,
          grant_type: "authorization_code",
          redirect_uri: REDIRECT_URI,
        }),
      ).rejects.toMatchObject({ code: "invalid_client" });
      expectMetadataFetched(fetchMock);
    } finally {
      proxy.destroy();
    }
  });
});
