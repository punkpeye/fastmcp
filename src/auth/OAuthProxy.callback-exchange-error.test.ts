import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";

describe("OAuthProxy - code exchange failure in the callback", () => {
  const redirectUri = "https://client.example.com/callback";
  const baseUrl = "https://proxy.example.com";

  let fetchSpy: ReturnType<typeof vi.spyOn>;
  let proxy: OAuthProxy;

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, "fetch");
    proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl,
      consentRequired: false,
      upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
      upstreamClientId: "upstream-client-id",
      upstreamClientSecret: "upstream-client-secret",
      upstreamTokenEndpoint: "https://provider.com/oauth/token",
    });
  });

  afterEach(() => {
    proxy.destroy();
    fetchSpy.mockRestore();
  });

  async function startAuthorization() {
    const client = await proxy.registerClient({
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
    });
    const authorization = await proxy.authorize({
      client_id: client.client_id,
      code_challenge: PKCEUtils.generatePair("S256").challenge,
      code_challenge_method: "S256",
      redirect_uri: redirectUri,
      response_type: "code",
      state: "client-state",
    });
    const state = new URL(
      authorization.headers.get("Location")!,
    ).searchParams.get("state")!;
    return new Request(
      `${baseUrl}/oauth/callback?code=upstream-code&state=${encodeURIComponent(state)}`,
    );
  }

  // RFC 6749 section 4.1.2.1
  it.each([
    {
      description: "invalid_grant: Code expired",
      name: "a token endpoint error",
      upstream: async () =>
        Response.json(
          { error: "invalid_grant", error_description: "Code expired" },
          { status: 400 },
        ),
    },
    {
      description: "Upstream returned HTTP 503 Service Unavailable",
      name: "a response that isn't an OAuth error",
      upstream: async () =>
        new Response("down", {
          status: 503,
          statusText: "Service Unavailable",
        }),
    },
    {
      description: "This authorization code has expired.",
      name: "an error object such as Facebook's",
      upstream: async () =>
        Response.json(
          {
            error: {
              code: 100,
              message: "This authorization code has expired.",
              type: "OAuthException",
            },
          },
          { status: 400 },
        ),
    },
    {
      description: "Upstream returned HTTP 503 Service Unavailable",
      name: "a null body",
      upstream: async () =>
        Response.json(null, {
          status: 503,
          statusText: "Service Unavailable",
        }),
    },
    {
      description: null,
      name: "a description with characters the RFC doesn't allow",
      upstream: async () =>
        Response.json(
          { error: "invalid_grant", error_description: "Código expirado" },
          { status: 400 },
        ),
    },
    {
      description: null,
      name: "a network error",
      upstream: async () => {
        throw new TypeError("fetch failed");
      },
    },
  ])(
    "returns server_error to the client after $name",
    async ({ description, upstream }) => {
      const callback = await startAuthorization();
      fetchSpy.mockImplementation(upstream);

      const response = await proxy.handleCallback(callback);

      const location = new URL(response.headers.get("Location")!);
      expect(response.status).toBe(302);
      expect(location.origin + location.pathname).toBe(redirectUri);
      expect(location.searchParams.get("error")).toBe("server_error");
      expect(location.searchParams.get("error_description")).toBe(description);
      expect(location.searchParams.get("state")).toBe("client-state");
      expect(location.searchParams.has("code")).toBe(false);
    },
  );
});
