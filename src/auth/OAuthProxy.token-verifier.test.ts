import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { TokenVerifier } from "./types.js";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";

describe("OAuthProxy - tokenVerifier", () => {
  const redirectUri = "https://client.example.com/callback";
  const baseConfig = {
    allowedRedirectUriPatterns: ["https://client.example.com/*"],
    baseUrl: "https://proxy.example.com",
    consentRequired: false,
    upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
    upstreamClientId: "upstream-client-id",
    upstreamClientSecret: "upstream-client-secret",
    upstreamTokenEndpoint: "https://provider.com/oauth/token",
  };

  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, "fetch");
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  function mockUpstreamResponse(tokens: Record<string, number | string>) {
    fetchSpy.mockResolvedValueOnce(Response.json(tokens));
  }

  function recordingVerifier(rejectedToken?: string) {
    const verified: string[] = [];
    const verifier: TokenVerifier = {
      verify: async (token) => {
        verified.push(token);
        return token === rejectedToken
          ? { error: "unexpected audience", valid: false }
          : { valid: true };
      },
    };
    return { verified, verifier };
  }

  async function startAuthorization(proxy: OAuthProxy) {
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
    const callback = new Request(
      `${baseConfig.baseUrl}/oauth/callback?code=upstream-code&state=${encodeURIComponent(state)}`,
    );
    return { callback, client, pkce };
  }

  async function exchangeCode(proxy: OAuthProxy) {
    const { callback, client, pkce } = await startAuthorization(proxy);
    const redirect = await proxy.handleCallback(callback);
    const code = new URL(redirect.headers.get("Location")!).searchParams.get(
      "code",
    )!;
    const tokens = await proxy.exchangeAuthorizationCode({
      client_id: client.client_id,
      code,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: redirectUri,
    });
    return { client, tokens };
  }

  it.each([true, false])(
    "verifies the upstream access token on code exchange, enableTokenSwap=%s",
    async (enableTokenSwap) => {
      const { verified, verifier } = recordingVerifier();
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap,
        tokenVerifier: verifier,
      });
      mockUpstreamResponse({
        access_token: "upstream-access-token",
        token_type: "Bearer",
      });

      try {
        await exchangeCode(proxy);
        expect(verified).toEqual(["upstream-access-token"]);
      } finally {
        proxy.destroy();
      }
    },
  );

  it("returns access_denied to the client when the verifier rejects the upstream access token", async () => {
    const { verifier } = recordingVerifier("upstream-access-token");
    const proxy = new OAuthProxy({ ...baseConfig, tokenVerifier: verifier });
    mockUpstreamResponse({
      access_token: "upstream-access-token",
      token_type: "Bearer",
    });

    try {
      const { callback } = await startAuthorization(proxy);
      const response = await proxy.handleCallback(callback);
      const location = new URL(response.headers.get("Location")!);
      expect(response.status).toBe(302);
      expect(location.origin + location.pathname).toBe(redirectUri);
      expect(location.searchParams.has("code")).toBe(false);
      expect(location.searchParams.get("error")).toBe("access_denied");
      expect(location.searchParams.get("error_description")).toBe(
        "Upstream access token failed verification",
      );
    } finally {
      proxy.destroy();
    }
  });

  it.each([true, false])(
    "verifies the refreshed upstream access token, enableTokenSwap=%s",
    async (enableTokenSwap) => {
      const { verified, verifier } = recordingVerifier();
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap,
        tokenVerifier: verifier,
      });
      mockUpstreamResponse({
        access_token: "upstream-access-token",
        expires_in: 3600,
        refresh_token: "upstream-refresh-token",
        token_type: "Bearer",
      });
      mockUpstreamResponse({
        access_token: "refreshed-upstream-access-token",
        expires_in: 3600,
        token_type: "Bearer",
      });

      try {
        const { client, tokens } = await exchangeCode(proxy);
        await proxy.exchangeRefreshToken({
          client_id: client.client_id,
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token!,
        });
        expect(verified).toEqual([
          "upstream-access-token",
          "refreshed-upstream-access-token",
        ]);
      } finally {
        proxy.destroy();
      }
    },
  );

  it.each([true, false])(
    "refuses a refresh when the verifier rejects the refreshed upstream access token, enableTokenSwap=%s",
    async (enableTokenSwap) => {
      const { verifier } = recordingVerifier("refreshed-upstream-access-token");
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap,
        tokenVerifier: verifier,
      });
      mockUpstreamResponse({
        access_token: "upstream-access-token",
        expires_in: 3600,
        refresh_token: "upstream-refresh-token",
        token_type: "Bearer",
      });
      mockUpstreamResponse({
        access_token: "refreshed-upstream-access-token",
        expires_in: 3600,
        token_type: "Bearer",
      });

      try {
        const { client, tokens } = await exchangeCode(proxy);
        await expect(
          proxy.exchangeRefreshToken({
            client_id: client.client_id,
            grant_type: "refresh_token",
            refresh_token: tokens.refresh_token!,
          }),
        ).rejects.toMatchObject({
          code: "invalid_grant",
          description: "Upstream access token failed verification",
        });
      } finally {
        proxy.destroy();
      }
    },
  );
});
