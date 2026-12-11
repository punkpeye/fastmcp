import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";

/**
 * Keycloak answers a request for `offline_access` with
 * `"refresh_expires_in": 0`: the offline token has no fixed lifetime. Parsing
 * that as an error failed the whole code exchange, so a client asking for
 * offline access could never sign in. Zero means the upstream gives no
 * lifetime, so the proxy uses its own refresh token lifetime.
 */
const REFRESH_TOKEN_TTL = 86_400;

describe("OAuthProxy - offline refresh token without a lifetime", () => {
  const baseUrl = "https://proxy.example.com";
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, "fetch");
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  const exchangeCode = async (proxy: OAuthProxy) => {
    const redirectUri = "https://client.example.com/callback";
    const client = await proxy.registerClient({
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
    });
    const pkce = PKCEUtils.generatePair("S256");
    const authorization = await proxy.authorize({
      client_id: client.client_id,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid offline_access",
    });
    const state = new URL(
      authorization.headers.get("Location")!,
    ).searchParams.get("state")!;
    const callback = await proxy.handleCallback(
      new Request(
        `${baseUrl}/oauth/callback?code=upstream-code&state=${encodeURIComponent(state)}`,
      ),
    );
    const code = new URL(callback.headers.get("Location")!).searchParams.get(
      "code",
    );
    expect(code).not.toBeNull();

    return proxy.exchangeAuthorizationCode({
      client_id: client.client_id,
      code: code!,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: redirectUri,
    });
  };

  it("accepts refresh_expires_in of 0 and uses the configured lifetime", async () => {
    const proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl,
      consentRequired: false,
      enableTokenSwap: true,
      jwtSigningKey: "test-signing-key-for-offline-refresh-ttl",
      refreshTokenTtl: REFRESH_TOKEN_TTL,
      scopes: ["openid", "offline_access"],
      upstreamAuthorizationEndpoint:
        "https://keycloak.example.com/realms/demo/protocol/openid-connect/auth",
      upstreamClientId: "upstream-client-id",
      upstreamClientSecret: "upstream-client-secret",
      upstreamTokenEndpoint:
        "https://keycloak.example.com/realms/demo/protocol/openid-connect/token",
    });

    // The shape of a Keycloak token response for an offline token.
    fetchSpy.mockResolvedValueOnce(
      Response.json({
        access_token: "upstream-access-token",
        expires_in: 300,
        refresh_expires_in: 0,
        refresh_token: "upstream-offline-token",
        scope: "openid offline_access",
        token_type: "Bearer",
      }),
    );

    try {
      const tokens = await exchangeCode(proxy);
      const claims = JSON.parse(
        Buffer.from(
          tokens.refresh_token!.split(".")[1],
          "base64url",
        ).toString(),
      ) as { exp: number; iat: number };

      expect(claims.exp - claims.iat).toBe(REFRESH_TOKEN_TTL);
    } finally {
      proxy.destroy();
    }
  });
});
