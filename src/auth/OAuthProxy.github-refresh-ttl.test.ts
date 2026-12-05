import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";

/**
 * GitHub reports how long its refresh token lasts as
 * `refresh_token_expires_in`; Keycloak and Azure call the same thing
 * `refresh_expires_in`. Reading only the second name made a GitHub refresh
 * token look like it expired in the proxy's 30-day default, months before
 * GitHub would stop honouring it.
 */
const GITHUB_REFRESH_TTL = 15_897_600; // Six months, as GitHub documents it.

describe("OAuthProxy - GitHub refresh token lifetime", () => {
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
    )!;

    return proxy.exchangeAuthorizationCode({
      client_id: client.client_id,
      code,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: redirectUri,
    });
  };

  it("keeps the issued refresh token for the lifetime GitHub reports", async () => {
    const proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl,
      consentRequired: false,
      enableTokenSwap: true,
      jwtSigningKey: "test-signing-key-for-github-refresh-ttl",
      upstreamAuthorizationEndpoint: "https://github.com/login/oauth/authorize",
      upstreamClientId: "upstream-client-id",
      upstreamClientSecret: "upstream-client-secret",
      upstreamTokenEndpoint: "https://github.com/login/oauth/access_token",
    });

    fetchSpy.mockResolvedValueOnce(
      new Response(
        new URLSearchParams({
          access_token: "ghu_access_token",
          expires_in: "28800",
          refresh_token: "ghr_refresh_token",
          refresh_token_expires_in: String(GITHUB_REFRESH_TTL),
          scope: "",
          token_type: "bearer",
        }).toString(),
        {
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
        },
      ),
    );

    try {
      const tokens = await exchangeCode(proxy);
      const claims = JSON.parse(
        Buffer.from(
          tokens.refresh_token!.split(".")[1],
          "base64url",
        ).toString(),
      ) as { exp: number; iat: number };

      expect(claims.exp - claims.iat).toBe(GITHUB_REFRESH_TTL);
    } finally {
      proxy.destroy();
    }
  });
});
