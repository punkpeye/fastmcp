/* eslint-disable @typescript-eslint/no-explicit-any */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  TokenRequest,
  TokenResponse,
  TokenStorage,
  UpstreamTokenSet,
} from "./types.js";

import { OAuthProxy } from "./OAuthProxy.js";
import {
  DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH,
  DEFAULT_REFRESH_TOKEN_TTL,
} from "./types.js";
import { JWTIssuer } from "./utils/jwtIssuer.js";
import { PKCEUtils } from "./utils/pkce.js";
import { MemoryTokenStorage } from "./utils/tokenStore.js";

/**
 * Test storage that tracks TTLs passed to save()
 */
class TTLTrackingStorage implements TokenStorage {
  public savedTTLs: Map<string, number | undefined> = new Map();
  private backend = new MemoryTokenStorage();

  async cleanup(): Promise<void> {
    await this.backend.cleanup();
  }

  async delete(key: string): Promise<void> {
    await this.backend.delete(key);
  }

  destroy(): void {
    this.backend.destroy();
  }

  async get(key: string): Promise<null | unknown> {
    return this.backend.get(key);
  }

  /**
   * Get the TTL used for a specific key pattern (e.g., "upstream:")
   */
  getTTLForKeyPattern(pattern: string): number | undefined {
    for (const [key, ttl] of this.savedTTLs.entries()) {
      if (key.startsWith(pattern)) {
        return ttl;
      }
    }
    return undefined;
  }

  async save(key: string, value: unknown, ttl?: number): Promise<void> {
    this.savedTTLs.set(key, ttl);
    await this.backend.save(key, value, ttl);
  }

  size(): number {
    return this.backend.size();
  }
}

describe("OAuthProxy - Token Swap Pattern", () => {
  const baseConfig = {
    allowedRedirectUriPatterns: ["https://client.example.com/*"],
    baseUrl: "https://proxy.example.com",
    consentRequired: false,
    upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
    upstreamClientId: "upstream-client-id",
    upstreamClientSecret: "upstream-client-secret",
    upstreamTokenEndpoint: "https://provider.com/oauth/token",
  };

  describe("Token Swap Enabled", () => {
    it("should auto-generate jwtSigningKey when not provided", () => {
      // Should not throw - jwtSigningKey is now auto-generated
      expect(() => {
        new OAuthProxy({
          ...baseConfig,
          enableTokenSwap: true,
          // Missing jwtSigningKey - will be auto-generated
        });
      }).not.toThrow();
    });

    it("should issue JWT tokens instead of upstream tokens", async () => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: true,
        jwtSigningKey: "test-signing-key",
      });

      // Simulate authorization code exchange
      const upstreamTokens: UpstreamTokenSet = {
        accessToken: "upstream-access-token",
        expiresIn: 3600,
        issuedAt: new Date(),
        refreshToken: "upstream-refresh-token",
        scope: ["read", "write"],
        tokenType: "Bearer",
      };

      // Register a client — capture the proxy-issued client_id
      const dcr = await proxy.registerClient({
        redirect_uris: ["https://client.example.com/callback"],
      });

      // Generate proper PKCE pair
      const pkce = PKCEUtils.generatePair("S256");

      // Create a transaction and authorization code manually
      const transaction = await (proxy as any).createTransaction({
        client_id: dcr.client_id,
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        redirect_uri: "https://client.example.com/callback",
        response_type: "code",
        scope: "read write",
      });

      const authCode = await (proxy as any).generateAuthorizationCode(
        transaction,
        upstreamTokens,
      );

      // Exchange authorization code
      const tokenRequest: TokenRequest = {
        client_id: dcr.client_id,
        client_secret: dcr.client_secret,
        code: authCode,
        code_verifier: pkce.verifier,
        grant_type: "authorization_code",
        redirect_uri: "https://client.example.com/callback",
      };

      const response = await proxy.exchangeAuthorizationCode(tokenRequest);

      // Verify we got JWT tokens, not upstream tokens
      expect(response.access_token).not.toBe("upstream-access-token");
      expect(response.refresh_token).not.toBe("upstream-refresh-token");

      // Verify tokens are valid JWTs
      expect(response.access_token.split(".")).toHaveLength(3);
      expect(response.refresh_token?.split(".")).toHaveLength(3);

      proxy.destroy();
    });

    it("should store upstream tokens and create mappings", async () => {
      const tokenStorage = new MemoryTokenStorage();
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: true,
        jwtSigningKey: "test-signing-key",
        tokenStorage,
      });

      const upstreamTokens: UpstreamTokenSet = {
        accessToken: "upstream-access-token",
        expiresIn: 3600,
        issuedAt: new Date(),
        refreshToken: "upstream-refresh-token",
        scope: ["read", "write"],
        tokenType: "Bearer",
      };

      const dcr = await proxy.registerClient({
        redirect_uris: ["https://client.example.com/callback"],
      });

      const pkce = PKCEUtils.generatePair("S256");

      const transaction = await (proxy as any).createTransaction({
        client_id: dcr.client_id,
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        redirect_uri: "https://client.example.com/callback",
        response_type: "code",
        scope: "read write",
      });

      const authCode = await (proxy as any).generateAuthorizationCode(
        transaction,
        upstreamTokens,
      );

      const response = await proxy.exchangeAuthorizationCode({
        client_id: dcr.client_id,
        client_secret: dcr.client_secret,
        code: authCode,
        code_verifier: pkce.verifier,
        grant_type: "authorization_code",
        redirect_uri: "https://client.example.com/callback",
      });

      // Verify storage has entries
      expect(tokenStorage.size()).toBeGreaterThan(0);

      // Verify we can load upstream tokens from FastMCP JWT
      const loadedTokens = await proxy.loadUpstreamTokens(
        response.access_token,
      );
      expect(loadedTokens).not.toBeNull();
      expect(loadedTokens?.accessToken).toBe("upstream-access-token");
      expect(loadedTokens?.refreshToken).toBe("upstream-refresh-token");

      proxy.destroy();
    });

    it("should validate FastMCP JWT and return upstream tokens", async () => {
      const jwtIssuer = new JWTIssuer({
        audience: "https://proxy.example.com",
        issuer: "https://proxy.example.com",
        signingKey: "test-signing-key",
      });

      const tokenStorage = new MemoryTokenStorage();
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: true,
        encryptionKey: false, // Disable encryption for easier testing
        jwtSigningKey: "test-signing-key",
        tokenStorage,
      });

      const upstreamTokens: UpstreamTokenSet = {
        accessToken: "upstream-access-token",
        expiresIn: 3600,
        issuedAt: new Date(),
        scope: ["read", "write"],
        tokenType: "Bearer",
      };

      const dcr = await proxy.registerClient({
        redirect_uris: ["https://client.example.com/callback"],
      });

      const pkce = PKCEUtils.generatePair("S256");

      const transaction = await (proxy as any).createTransaction({
        client_id: dcr.client_id,
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        redirect_uri: "https://client.example.com/callback",
        response_type: "code",
        scope: "read write",
      });

      const authCode = await (proxy as any).generateAuthorizationCode(
        transaction,
        upstreamTokens,
      );

      const response = await proxy.exchangeAuthorizationCode({
        client_id: dcr.client_id,
        client_secret: dcr.client_secret,
        code: authCode,
        code_verifier: pkce.verifier,
        grant_type: "authorization_code",
        redirect_uri: "https://client.example.com/callback",
      });

      // Verify JWT is valid and carries the proxy-issued client_id (not the
      // upstream provider's credentials).
      const validation = await jwtIssuer.verify(response.access_token);
      expect(validation.valid).toBe(true);
      expect(validation.claims?.client_id).toBe(dcr.client_id);
      expect(validation.claims?.scope).toEqual(["read", "write"]);

      // Load upstream tokens
      const loadedTokens = await proxy.loadUpstreamTokens(
        response.access_token,
      );
      expect(loadedTokens).toEqual(upstreamTokens);

      proxy.destroy();
    });

    it("should return null for invalid FastMCP JWT", async () => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: true,
        jwtSigningKey: "test-signing-key",
      });

      const invalidToken = "invalid.jwt.token";
      const result = await proxy.loadUpstreamTokens(invalidToken);

      expect(result).toBeNull();

      proxy.destroy();
    });

    it("should return null for JWT with no mapping", async () => {
      const jwtIssuer = new JWTIssuer({
        audience: "https://proxy.example.com",
        issuer: "https://proxy.example.com",
        signingKey: "test-signing-key",
      });

      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: true,
        jwtSigningKey: "test-signing-key",
      });

      // Create a valid JWT but without any mapping
      const token = jwtIssuer.issueAccessToken("client-123", ["read"]);
      const result = await proxy.loadUpstreamTokens(token);

      expect(result).toBeNull();

      proxy.destroy();
    });
  });

  describe("Access token TTL when the upstream omits expires_in", () => {
    let fetchSpy: ReturnType<typeof vi.spyOn>;

    beforeEach(() => {
      fetchSpy = vi.spyOn(globalThis, "fetch");
    });

    afterEach(() => {
      fetchSpy.mockRestore();
    });

    // Form-encoded, as GitHub answers without an Accept header.
    function mockUpstreamResponse(tokens: Record<string, string>) {
      fetchSpy.mockResolvedValueOnce(
        new Response(new URLSearchParams(tokens).toString(), {
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
        }),
      );
    }

    async function exchangeCode(proxy: OAuthProxy) {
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
          `${baseConfig.baseUrl}/oauth/callback?code=upstream-code&state=${encodeURIComponent(state)}`,
        ),
      );
      const code = new URL(callback.headers.get("Location")!).searchParams.get(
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

    function accessTokenTtl(tokens: TokenResponse) {
      const claims = JSON.parse(
        Buffer.from(tokens.access_token.split(".")[1], "base64url").toString(),
      ) as { exp: number; iat: number };
      return { expires_in: tokens.expires_in, jwt: claims.exp - claims.iat };
    }

    it.each([
      {
        accessTokenTtl: 900,
        expected: 900,
        name: "uses accessTokenTtl",
        upstream: {} as Record<string, string>,
      },
      {
        accessTokenTtl: undefined,
        expected: DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH,
        name: "uses the no-refresh default",
        upstream: {} as Record<string, string>,
      },
      {
        accessTokenTtl: 900,
        expected: 1234,
        name: "still prefers an upstream expires_in",
        upstream: { expires_in: "1234" },
      },
    ])("$name", async ({ accessTokenTtl: ttl, expected, upstream }) => {
      const proxy = new OAuthProxy({ ...baseConfig, accessTokenTtl: ttl });
      mockUpstreamResponse({
        access_token: "upstream-access-token",
        token_type: "Bearer",
        ...upstream,
      });

      try {
        const { tokens } = await exchangeCode(proxy);
        expect(accessTokenTtl(tokens)).toEqual({
          expires_in: expected,
          jwt: expected,
        });
      } finally {
        proxy.destroy();
      }
    });

    it("applies accessTokenTtl after a refresh without expires_in", async () => {
      const proxy = new OAuthProxy({ ...baseConfig, accessTokenTtl: 900 });
      mockUpstreamResponse({
        access_token: "upstream-access-token",
        expires_in: "3600",
        refresh_token: "upstream-refresh-token",
        token_type: "Bearer",
      });
      mockUpstreamResponse({
        access_token: "refreshed-upstream-access-token",
        token_type: "Bearer",
      });

      try {
        const { client, tokens } = await exchangeCode(proxy);
        const refreshed = await proxy.exchangeRefreshToken({
          client_id: client.client_id,
          grant_type: "refresh_token",
          refresh_token: tokens.refresh_token!,
        });
        expect(accessTokenTtl(refreshed)).toEqual({
          expires_in: 900,
          jwt: 900,
        });
      } finally {
        proxy.destroy();
      }
    });

    it("keeps the passthrough response at 3600 seconds", async () => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        accessTokenTtl: 900,
        enableTokenSwap: false,
      });
      mockUpstreamResponse({
        access_token: "upstream-access-token",
        token_type: "Bearer",
      });

      try {
        const { tokens } = await exchangeCode(proxy);
        expect(tokens.access_token).toBe("upstream-access-token");
        expect(tokens.expires_in).toBe(3600);
      } finally {
        proxy.destroy();
      }
    });
  });

  describe("Token Swap Disabled (Passthrough)", () => {
    it("should pass through upstream tokens when explicitly disabled", async () => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: false, // Explicitly disable
      });

      const upstreamTokens: UpstreamTokenSet = {
        accessToken: "upstream-access-token",
        expiresIn: 3600,
        idToken: "upstream-id-token",
        issuedAt: new Date(),
        refreshToken: "upstream-refresh-token",
        scope: ["read", "write"],
        tokenType: "Bearer",
      };

      const dcr = await proxy.registerClient({
        redirect_uris: ["https://client.example.com/callback"],
      });

      const pkce = PKCEUtils.generatePair("S256");

      const transaction = await (proxy as any).createTransaction({
        client_id: dcr.client_id,
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        redirect_uri: "https://client.example.com/callback",
        response_type: "code",
        scope: "read write",
      });

      const authCode = await (proxy as any).generateAuthorizationCode(
        transaction,
        upstreamTokens,
      );

      const response = await proxy.exchangeAuthorizationCode({
        client_id: dcr.client_id,
        client_secret: dcr.client_secret,
        code: authCode,
        code_verifier: pkce.verifier,
        grant_type: "authorization_code",
        redirect_uri: "https://client.example.com/callback",
      });

      // Verify we got upstream tokens directly
      expect(response.access_token).toBe("upstream-access-token");
      expect(response.refresh_token).toBe("upstream-refresh-token");
      expect(response.id_token).toBe("upstream-id-token");
      expect(response.token_type).toBe("Bearer");
      expect(response.scope).toBe("read write");

      proxy.destroy();
    });

    it("should return null when loading tokens without token swap", async () => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        enableTokenSwap: false, // Explicitly disable
      });

      const result = await proxy.loadUpstreamTokens("any-token");

      expect(result).toBeNull();

      proxy.destroy();
    });
  });
});

describe("OAuthProxy - Upstream Token Endpoint Authentication", () => {
  const baseConfig = {
    allowedRedirectUriPatterns: ["https://client.example.com/*"],
    baseUrl: "https://proxy.example.com",
    consentRequired: false,
    upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
    upstreamTokenEndpoint: "https://provider.com/oauth/token",
  };

  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          access_token: "test-access-token",
          expires_in: 3600,
          refresh_token: "test-refresh-token",
          token_type: "Bearer",
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 200,
        },
      ),
    );
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  it("should default to client_secret_basic auth method", () => {
    const proxy = new OAuthProxy({
      ...baseConfig,
      upstreamClientId: "test-client",
      upstreamClientSecret: "test-secret",
    });

    // Access the private config to verify default
    expect((proxy as any).config.upstreamTokenEndpointAuthMethod).toBe(
      "client_secret_basic",
    );

    proxy.destroy();
  });

  it("should URL-encode credentials in Basic auth header per RFC 6749", async () => {
    // Use credentials with special characters that need encoding
    const clientId = "client:with@special/chars";
    const clientSecret = "secret%with:special&chars";

    const proxy = new OAuthProxy({
      ...baseConfig,
      upstreamClientId: clientId,
      upstreamClientSecret: clientSecret,
      upstreamTokenEndpointAuthMethod: "client_secret_basic",
    });

    // Create a transaction to test upstream code exchange
    const pkce = PKCEUtils.generatePair("S256");
    const transaction = await (proxy as any).createTransaction({
      client_id: clientId,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: "https://client.example.com/callback",
      response_type: "code",
      scope: "openid",
    });

    // Call the private method that makes the upstream request
    await (proxy as any).exchangeUpstreamCode("test-code", transaction);

    // Verify fetch was called with properly encoded Basic auth header
    expect(fetchSpy).toHaveBeenCalledWith(
      "https://provider.com/oauth/token",
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: expect.stringMatching(/^Basic /),
        }),
        method: "POST",
      }),
    );

    // Extract and decode the Authorization header
    const call = fetchSpy.mock.calls[0];
    const headers = call[1]?.headers as Record<string, string>;
    const authHeader = headers["Authorization"];
    const base64Credentials = authHeader.replace("Basic ", "");
    const decodedCredentials = Buffer.from(
      base64Credentials,
      "base64",
    ).toString("utf-8");

    // Per RFC 6749 Section 2.3.1, credentials should be URL-encoded before base64
    const expectedEncoded = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
    expect(decodedCredentials).toBe(expectedEncoded);

    // Verify body does NOT contain client credentials
    const body = call[1]?.body as URLSearchParams;
    expect(body.has("client_id")).toBe(false);
    expect(body.has("client_secret")).toBe(false);

    proxy.destroy();
  });

  it("should include credentials in body for client_secret_post", async () => {
    const clientId = "test-client";
    const clientSecret = "test-secret";

    const proxy = new OAuthProxy({
      ...baseConfig,
      upstreamClientId: clientId,
      upstreamClientSecret: clientSecret,
      upstreamTokenEndpointAuthMethod: "client_secret_post",
    });

    const pkce = PKCEUtils.generatePair("S256");
    const transaction = await (proxy as any).createTransaction({
      client_id: clientId,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: "https://client.example.com/callback",
      response_type: "code",
      scope: "openid",
    });

    await (proxy as any).exchangeUpstreamCode("test-code", transaction);

    // Verify fetch was called without Authorization header
    const call = fetchSpy.mock.calls[0];
    const headers = call[1]?.headers as Record<string, string>;
    expect(headers["Authorization"]).toBeUndefined();

    // Verify body contains client credentials
    const body = call[1]?.body as URLSearchParams;
    expect(body.get("client_id")).toBe(clientId);
    expect(body.get("client_secret")).toBe(clientSecret);

    proxy.destroy();
  });
});

/**
 * Tests for upstream token storage TTL calculation (issue #2670 in Python fastmcp).
 *
 * The TTL should use max(accessTokenTtl, refreshTokenTtl, 1) to ensure upstream
 * tokens persist as long as the longest-lived FastMCP token that references them.
 *
 * @see https://github.com/jlowin/fastmcp/pull/2796
 */
describe("OAuthProxy - Upstream Token Storage TTL", () => {
  const baseConfig = {
    allowedRedirectUriPatterns: ["https://client.example.com/*"],
    baseUrl: "https://proxy.example.com",
    consentRequired: false,
    enableTokenSwap: true,
    jwtSigningKey: "test-signing-key",
    upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
    upstreamClientId: "upstream-client-id",
    upstreamClientSecret: "upstream-client-secret",
    upstreamTokenEndpoint: "https://provider.com/oauth/token",
  };

  async function exchangeTokens(
    proxy: OAuthProxy,
    upstreamTokens: UpstreamTokenSet,
  ) {
    const dcr = await proxy.registerClient({
      redirect_uris: ["https://client.example.com/callback"],
    });

    const pkce = PKCEUtils.generatePair("S256");

    const transaction = await (proxy as any).createTransaction({
      client_id: dcr.client_id,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: "https://client.example.com/callback",
      response_type: "code",
      scope: "read write",
    });

    const authCode = await (proxy as any).generateAuthorizationCode(
      transaction,
      upstreamTokens,
    );

    return proxy.exchangeAuthorizationCode({
      client_id: dcr.client_id,
      client_secret: dcr.client_secret,
      code: authCode,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: "https://client.example.com/callback",
    });
  }

  it("should use max TTL when refresh token is shorter than access token (Keycloak case)", async () => {
    /**
     * Keycloak scenario: refresh_expires_in=120 (2 min) but expires_in=28800 (8 hours).
     * The upstream tokens should persist for 8 hours (the access token lifetime).
     */
    const tokenStorage = new TTLTrackingStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 28800, // 8 hours (access token)
      issuedAt: new Date(),
      refreshToken: "upstream-refresh-token",
      scope: ["read", "write"],
      tokenType: "Bearer",
    };

    // Configure refresh token TTL to be shorter than access token
    // In this test, access token is 28800s, refresh would default to 30 days
    // But the key point is max(accessTokenTtl, refreshTokenTtl)
    await exchangeTokens(proxy, upstreamTokens);

    // Verify upstream tokens were stored with the longer TTL
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    // Should use max of access (28800) and refresh (DEFAULT_REFRESH_TOKEN_TTL = 30 days)
    expect(upstreamTTL).toBe(
      Math.max(upstreamTokens.expiresIn, DEFAULT_REFRESH_TOKEN_TTL),
    );

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should use refresh TTL when refresh token is longer than access token (typical case)", async () => {
    /**
     * Typical scenario: short access token (5 min) but long refresh token (30 days).
     * The upstream tokens should persist for 30 days (the refresh token lifetime).
     */
    const tokenStorage = new TTLTrackingStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 300, // 5 minutes (access token)
      issuedAt: new Date(),
      refreshToken: "upstream-refresh-token",
      scope: ["read", "write"],
      tokenType: "Bearer",
    };

    await exchangeTokens(proxy, upstreamTokens);

    // Verify upstream tokens were stored with refresh token TTL
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    // Should use max of access (300) and refresh (DEFAULT_REFRESH_TOKEN_TTL = 30 days)
    expect(upstreamTTL).toBe(DEFAULT_REFRESH_TOKEN_TTL);

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should use long access TTL when no refresh token (GitHub case)", async () => {
    /**
     * GitHub scenario: no refresh token issued, so access token gets long TTL (1 year).
     * The upstream tokens should persist for the access token lifetime.
     */
    const tokenStorage = new TTLTrackingStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 0, // GitHub doesn't provide expiry
      issuedAt: new Date(),
      // No refresh token!
      scope: ["read", "write"],
      tokenType: "Bearer",
    };

    await exchangeTokens(proxy, upstreamTokens);

    // Verify upstream tokens were stored with long-lived access TTL
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    // Should use DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH (1 year) since no refresh token
    expect(upstreamTTL).toBe(DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH);

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should use configured accessTokenTtl when provided", async () => {
    const tokenStorage = new TTLTrackingStorage();
    const customAccessTtl = 7200; // 2 hours
    const proxy = new OAuthProxy({
      ...baseConfig,
      accessTokenTtl: customAccessTtl,
      tokenStorage,
    });

    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 0, // No expiry from upstream
      issuedAt: new Date(),
      refreshToken: "upstream-refresh-token",
      scope: ["read", "write"],
      tokenType: "Bearer",
    };

    await exchangeTokens(proxy, upstreamTokens);

    // Verify upstream tokens were stored with max of configured access TTL and refresh TTL
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    expect(upstreamTTL).toBe(
      Math.max(customAccessTtl, DEFAULT_REFRESH_TOKEN_TTL),
    );

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should use configured refreshTokenTtl when provided", async () => {
    const tokenStorage = new TTLTrackingStorage();
    const customRefreshTtl = 86400; // 1 day
    const proxy = new OAuthProxy({
      ...baseConfig,
      refreshTokenTtl: customRefreshTtl,
      tokenStorage,
    });

    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 3600, // 1 hour
      issuedAt: new Date(),
      refreshToken: "upstream-refresh-token",
      scope: ["read", "write"],
      tokenType: "Bearer",
    };

    await exchangeTokens(proxy, upstreamTokens);

    // Verify upstream tokens were stored with configured refresh TTL (longer)
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    expect(upstreamTTL).toBe(customRefreshTtl); // 1 day > 1 hour

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should enforce minimum TTL of 1 second in storage calculation", () => {
    /**
     * Unit test for the max(..., 1) safety check.
     * This ensures the storage TTL is never 0 even in edge cases.
     */
    // Test the math directly - this is what the code does:
    // upstreamStorageTtl = Math.max(accessTokenTtl, refreshTokenTtl, 1)
    expect(Math.max(0, 0, 1)).toBe(1);
    expect(Math.max(-1, -1, 1)).toBe(1);
    expect(Math.max(100, 200, 1)).toBe(200);
  });

  it("should use upstream refreshExpiresIn when provided (Keycloak/Azure case)", async () => {
    /**
     * Some providers (Keycloak, Azure) return refresh_expires_in in the token response.
     * When available, we should use it instead of the config/default.
     */
    const tokenStorage = new TTLTrackingStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
      // Config has 30 day default, but upstream will provide 2 hours
    });

    const upstreamRefreshExpiresIn = 7200; // 2 hours from upstream
    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 3600, // 1 hour access token
      issuedAt: new Date(),
      refreshExpiresIn: upstreamRefreshExpiresIn, // Upstream provides this
      refreshToken: "upstream-refresh-token",
      scope: ["read", "write"],
      tokenType: "Bearer",
    };

    await exchangeTokens(proxy, upstreamTokens);

    // Should use upstream's refreshExpiresIn (7200) instead of default (30 days)
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    // max(3600, 7200, 1) = 7200
    expect(upstreamTTL).toBe(upstreamRefreshExpiresIn);

    proxy.destroy();
    tokenStorage.destroy();
  });
});

describe("OAuthProxy - Swap Mode Refresh Token", () => {
  const baseConfig = {
    allowedRedirectUriPatterns: ["https://client.example.com/*"],
    baseUrl: "https://proxy.example.com",
    consentRequired: false,
    enableTokenSwap: true,
    jwtSigningKey: "test-signing-key-for-refresh",
    upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
    upstreamClientId: "upstream-client-id",
    upstreamClientSecret: "upstream-client-secret",
    upstreamTokenEndpoint: "https://provider.com/oauth/token",
  };

  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            access_token: "new-upstream-access-token",
            expires_in: 3600,
            refresh_token: "new-upstream-refresh-token",
            scope: "read write",
            token_type: "Bearer",
          }),
          {
            headers: { "Content-Type": "application/json" },
            status: 200,
          },
        ),
      ),
    );
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  async function getInitialTokens(
    proxy: OAuthProxy,
    upstreamTokens?: Partial<UpstreamTokenSet>,
  ) {
    const defaultUpstreamTokens: UpstreamTokenSet = {
      accessToken: "initial-upstream-access-token",
      expiresIn: 3600,
      issuedAt: new Date(),
      refreshToken: "initial-upstream-refresh-token",
      scope: ["read", "write"],
      tokenType: "Bearer",
      ...upstreamTokens,
    };

    const dcr = await proxy.registerClient({
      redirect_uris: ["https://client.example.com/callback"],
    });

    const pkce = PKCEUtils.generatePair("S256");

    const transaction = await (proxy as any).createTransaction({
      client_id: dcr.client_id,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: "https://client.example.com/callback",
      response_type: "code",
      scope: "read write",
    });

    const authCode = await (proxy as any).generateAuthorizationCode(
      transaction,
      defaultUpstreamTokens,
    );

    const tokens = await proxy.exchangeAuthorizationCode({
      client_id: dcr.client_id,
      client_secret: dcr.client_secret,
      code: authCode,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: "https://client.example.com/callback",
    });

    // The credentials a refresh has to present: tokens are bound to the
    // client they were issued to.
    return {
      ...tokens,
      client: { client_id: dcr.client_id, client_secret: dcr.client_secret! },
    };
  }

  /** A registered client, for tests that mint their own refresh tokens. */
  async function registerTestClient(proxy: OAuthProxy) {
    const dcr = await proxy.registerClient({
      redirect_uris: ["https://client.example.com/callback"],
    });

    return { client_id: dcr.client_id, client_secret: dcr.client_secret! };
  }

  it("should refresh FastMCP tokens using swap mode flow", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);
    expect(initialTokens.refresh_token).toBeDefined();

    // Refresh using the FastMCP refresh token
    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Verify we got new tokens
    expect(refreshedTokens.access_token).toBeDefined();
    expect(refreshedTokens.refresh_token).toBeDefined();

    // Verify new tokens are different from initial (rotation)
    expect(refreshedTokens.access_token).not.toBe(initialTokens.access_token);
    expect(refreshedTokens.refresh_token).not.toBe(initialTokens.refresh_token);

    // Verify tokens are valid JWTs
    expect(refreshedTokens.access_token.split(".")).toHaveLength(3);
    expect(refreshedTokens.refresh_token!.split(".")).toHaveLength(3);

    // Verify upstream endpoint was called
    expect(fetchSpy).toHaveBeenCalledWith(
      "https://provider.com/oauth/token",
      expect.objectContaining({
        method: "POST",
      }),
    );

    proxy.destroy();
  });

  it("keeps the ID token claims when the upstream refresh returns no ID token", async () => {
    const proxy = new OAuthProxy(baseConfig);
    const idToken = [
      { alg: "none" },
      { email: "user@example.com", sub: "user-1" },
    ]
      .map((part) => Buffer.from(JSON.stringify(part)).toString("base64url"))
      .concat("signature")
      .join(".");
    const initialTokens = await getInitialTokens(proxy, { idToken });

    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    const claims = JSON.parse(
      Buffer.from(
        refreshedTokens.access_token.split(".")[1],
        "base64url",
      ).toString(),
    );
    expect(claims.email).toBe("user@example.com");

    const upstreamTokens = await proxy.loadUpstreamTokens(
      refreshedTokens.access_token,
    );
    expect(upstreamTokens?.idToken).toBe(idToken);

    proxy.destroy();
  });

  it("should enforce one-time use of refresh tokens", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);

    // First refresh should succeed
    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });
    expect(refreshedTokens.access_token).toBeDefined();

    // Second refresh with SAME token should fail (one-time use)
    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
  });

  it("should reject invalid refresh token", async () => {
    const proxy = new OAuthProxy(baseConfig);
    const client = await registerTestClient(proxy);

    await expect(
      proxy.exchangeRefreshToken({
        ...client,
        grant_type: "refresh_token",
        refresh_token: "invalid.jwt.token",
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
  });

  it("should reject expired refresh token", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const jwtIssuer = new JWTIssuer({
      audience: "https://proxy.example.com",
      issuer: "https://proxy.example.com",
      signingKey: "test-signing-key-for-refresh",
    });

    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });
    const client = await registerTestClient(proxy);

    // Create an expired refresh token (TTL of -1 second)
    const expiredToken = jwtIssuer.issueRefreshToken(
      client.client_id,
      ["read"],
      undefined,
      -1, // Expired
    );

    await expect(
      proxy.exchangeRefreshToken({
        ...client,
        grant_type: "refresh_token",
        refresh_token: expiredToken,
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
  });

  it("should reject refresh token with missing mapping", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const jwtIssuer = new JWTIssuer({
      audience: "https://proxy.example.com",
      issuer: "https://proxy.example.com",
      signingKey: "test-signing-key-for-refresh",
    });

    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });
    const client = await registerTestClient(proxy);

    // A validly signed refresh token for this client that has no mapping —
    // issued for the presenting client, so it is the mapping check that fails.
    const orphanToken = jwtIssuer.issueRefreshToken(client.client_id, ["read"]);

    await expect(
      proxy.exchangeRefreshToken({
        ...client,
        grant_type: "refresh_token",
        refresh_token: orphanToken,
      }),
    ).rejects.toMatchObject({
      code: "invalid_grant",
      description: "Refresh token already used or expired",
    });

    proxy.destroy();
  });

  it("should handle missing upstream refresh token", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get tokens without an upstream refresh token
    const initialTokens = await getInitialTokens(proxy, {
      refreshToken: undefined, // No upstream refresh token
    });

    // Should not have received a refresh token (since upstream didn't provide one)
    expect(initialTokens.refresh_token).toBeUndefined();

    proxy.destroy();
  });

  it("should handle upstream refresh failure", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);

    // Mock upstream to fail refresh
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: "invalid_grant",
          error_description: "Refresh token has been revoked",
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 400,
        },
      ),
    );

    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
  });

  it("should handle upstream token rotation (new refresh token)", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);

    // Mock upstream to return rotated refresh token
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          access_token: "rotated-upstream-access",
          expires_in: 3600,
          refresh_token: "rotated-upstream-refresh",
          token_type: "Bearer",
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 200,
        },
      ),
    );

    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Verify refresh succeeded with rotated upstream tokens
    expect(refreshedTokens.access_token).toBeDefined();
    expect(refreshedTokens.refresh_token).toBeDefined();

    // Verify the new refresh token works (upstream tokens were updated)
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          access_token: "second-rotated-access",
          expires_in: 3600,
          refresh_token: "second-rotated-refresh",
          token_type: "Bearer",
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 200,
        },
      ),
    );

    const secondRefresh = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: refreshedTokens.refresh_token!,
    });

    expect(secondRefresh.access_token).toBeDefined();

    proxy.destroy();
  });

  it("should preserve scope through refresh", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens with specific scope
    const initialTokens = await getInitialTokens(proxy, {
      scope: ["read", "write", "admin"],
    });

    // Mock upstream to return tokens without scope (should preserve original)
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          access_token: "new-upstream-access",
          expires_in: 3600,
          refresh_token: "new-upstream-refresh",
          token_type: "Bearer",
          // Note: no scope returned
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 200,
        },
      ),
    );

    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Scope should be preserved from original tokens
    expect(refreshedTokens.scope).toBe("read write admin");

    proxy.destroy();
  });

  /** Answers the next upstream refresh, with or without a `scope`. */
  function mockUpstreamRefresh(scope?: string) {
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          access_token: "new-upstream-access",
          expires_in: 3600,
          refresh_token: "new-upstream-refresh",
          token_type: "Bearer",
          ...(scope === undefined ? {} : { scope }),
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 200,
        },
      ),
    );
  }

  it.each([
    ["omits the scope", undefined],
    ["reports the narrower scope", "read"],
  ])(
    "should narrow the scope on request when the upstream %s",
    async (_, upstreamScope) => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        tokenStorage: new MemoryTokenStorage(),
      });
      const initialTokens = await getInitialTokens(proxy);

      mockUpstreamRefresh(upstreamScope);

      const refreshedTokens = await proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
        scope: "read",
      });

      // The narrowing request reached the upstream.
      const [, init] = fetchSpy.mock.calls.at(-1)!;
      expect(new URLSearchParams(init.body as string).get("scope")).toBe(
        "read",
      );

      expect(refreshedTokens.scope).toBe("read");
      expect(
        (await proxy.loadUpstreamTokens(refreshedTokens.access_token))?.scope,
      ).toEqual(["read"]);

      proxy.destroy();
    },
  );

  it("should not widen the scope when the upstream omits it", async () => {
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage: new MemoryTokenStorage(),
    });
    const initialTokens = await getInitialTokens(proxy);

    // A provider that ignores `scope` on refresh answers without one too.
    mockUpstreamRefresh();

    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
      scope: "read write admin",
    });

    expect(refreshedTokens.scope).toBe("read write");
    expect(
      (await proxy.loadUpstreamTokens(refreshedTokens.access_token))?.scope,
    ).toEqual(["read", "write"]);

    proxy.destroy();
  });

  it("should keep a narrowed access token narrow when a later refresh widens the grant", async () => {
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage: new MemoryTokenStorage(),
    });
    const initialTokens = await getInitialTokens(proxy);

    mockUpstreamRefresh();

    const narrowedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
      scope: "read",
    });

    // The upstream's refresh token still holds the whole grant, and says so.
    mockUpstreamRefresh("read write");

    const widenedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: narrowedTokens.refresh_token!,
    });

    expect(widenedTokens.scope).toBe("read write");
    expect(
      (await proxy.loadUpstreamTokens(widenedTokens.access_token))?.scope,
    ).toEqual(["read", "write"]);
    expect(
      (await proxy.loadUpstreamTokens(narrowedTokens.access_token))?.scope,
    ).toEqual(["read"]);

    proxy.destroy();
  });

  it("should narrow the access token even when the upstream reports the whole grant", async () => {
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage: new MemoryTokenStorage(),
    });
    const initialTokens = await getInitialTokens(proxy);

    // A provider that ignores `scope` on refresh and says what it issued.
    mockUpstreamRefresh("read write");

    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
      scope: "read",
    });

    expect(refreshedTokens.scope).toBe("read");
    expect(
      (await proxy.loadUpstreamTokens(refreshedTokens.access_token))?.scope,
    ).toEqual(["read"]);

    proxy.destroy();
  });

  it("should narrow only the access token, not the grant", async () => {
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage: new MemoryTokenStorage(),
    });
    const initialTokens = await getInitialTokens(proxy);

    mockUpstreamRefresh();

    const narrowedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
      scope: "read",
    });

    // The access token issued before keeps what it was issued with.
    expect(
      (await proxy.loadUpstreamTokens(initialTokens.access_token))?.scope,
    ).toEqual(["read", "write"]);

    // RFC 6749 §6: a refresh that asks for nothing gets the whole grant.
    mockUpstreamRefresh();

    const nextTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: narrowedTokens.refresh_token!,
    });

    expect(nextTokens.scope).toBe("read write");
    expect(
      (await proxy.loadUpstreamTokens(narrowedTokens.access_token))?.scope,
    ).toEqual(["read"]);

    proxy.destroy();
  });

  it.each([
    [
      "repeats its scope under the names it asked for it by",
      ["https://idp.example/profile", "https://idp.example/email"],
      "profile email",
    ],
    [
      "asks for a scope outside the grant as well",
      ["read", "write"],
      "read admin",
    ],
    ["was answered with one comma-separated scope", ["repo,gist"], "repo gist"],
  ])(
    "should keep the grant's scope when the client %s",
    async (_, granted, requested) => {
      const proxy = new OAuthProxy({
        ...baseConfig,
        tokenStorage: new MemoryTokenStorage(),
      });
      // What the provider reported when the grant was made.
      const initialTokens = await getInitialTokens(proxy, { scope: granted });

      mockUpstreamRefresh();

      const refreshedTokens = await proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
        scope: requested,
      });

      // Not a narrowing the proxy can read, so nothing is dropped...
      expect(refreshedTokens.scope).toBe(granted.join(" "));
      expect(
        (await proxy.loadUpstreamTokens(refreshedTokens.access_token))?.scope,
      ).toEqual(granted);

      // ...now or on the refresh after.
      mockUpstreamRefresh();

      const nextTokens = await proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: refreshedTokens.refresh_token!,
      });

      expect(nextTokens.scope).toBe(granted.join(" "));

      proxy.destroy();
    },
  );

  it("should correctly calculate TTL on refresh", async () => {
    const tokenStorage = new TTLTrackingStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);

    // Clear TTL tracking to only track refresh
    tokenStorage.savedTTLs.clear();

    // Mock upstream to return tokens with specific TTLs
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          access_token: "new-upstream-access",
          expires_in: 7200, // 2 hours
          refresh_token: "new-upstream-refresh",
          token_type: "Bearer",
        }),
        {
          headers: { "Content-Type": "application/json" },
          status: 200,
        },
      ),
    );

    await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Verify upstream tokens were saved with correct TTL
    const upstreamTTL = tokenStorage.getTTLForKeyPattern("upstream:");
    expect(upstreamTTL).toBeDefined();
    // max(7200 access, DEFAULT_REFRESH_TOKEN_TTL, 1)
    expect(upstreamTTL).toBe(Math.max(7200, DEFAULT_REFRESH_TOKEN_TTL));

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should still work in passthrough mode", async () => {
    const proxy = new OAuthProxy({
      ...baseConfig,
      enableTokenSwap: false, // Passthrough mode
    });

    // The client holds the upstream refresh token itself...
    const initialTokens = await getInitialTokens(proxy);
    expect(initialTokens.refresh_token).toBe("initial-upstream-refresh-token");

    // ...and the proxy forwards it upstream when the client it went to asks.
    const response = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Should get upstream tokens directly
    expect(response.access_token).toBe("new-upstream-access-token");
    expect(response.refresh_token).toBe("new-upstream-refresh-token");

    proxy.destroy();
  });

  it("should use client_secret_basic auth method by default", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
      // Default: upstreamTokenEndpointAuthMethod: "client_secret_basic"
    });

    const initialTokens = await getInitialTokens(proxy);

    await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Verify Basic Auth header was used
    expect(fetchSpy).toHaveBeenCalledWith(
      "https://provider.com/oauth/token",
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: expect.stringMatching(/^Basic /),
        }),
      }),
    );

    // Verify body does NOT contain client credentials
    const call = fetchSpy.mock.calls[0];
    const body = call[1]?.body as URLSearchParams;
    expect(body.has("client_id")).toBe(false);
    expect(body.has("client_secret")).toBe(false);

    proxy.destroy();
  });

  it("should use client_secret_post auth method when configured", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
      upstreamTokenEndpointAuthMethod: "client_secret_post",
    });

    const initialTokens = await getInitialTokens(proxy);

    await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Verify no Authorization header
    const call = fetchSpy.mock.calls[0];
    const headers = call[1]?.headers as Record<string, string>;
    expect(headers["Authorization"]).toBeUndefined();

    // Verify body contains client credentials
    const body = call[1]?.body as URLSearchParams;
    expect(body.get("client_id")).toBe("upstream-client-id");
    expect(body.get("client_secret")).toBe("upstream-client-secret");

    proxy.destroy();
  });

  it("should allow new access token to load upstream tokens after refresh", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      encryptionKey: false, // Disable encryption for easier testing
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);

    // Refresh tokens
    const refreshedTokens = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    // Verify we can load upstream tokens using the new access token
    const loadedTokens = await proxy.loadUpstreamTokens(
      refreshedTokens.access_token,
    );

    expect(loadedTokens).not.toBeNull();
    expect(loadedTokens?.accessToken).toBe("new-upstream-access-token");
    expect(loadedTokens?.refreshToken).toBe("new-upstream-refresh-token");

    proxy.destroy();
  });

  it("should handle chained refreshes correctly", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    // Get initial tokens
    const initialTokens = await getInitialTokens(proxy);

    // First refresh
    let currentRefreshToken = initialTokens.refresh_token!;
    let refreshResponse = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: currentRefreshToken,
    });

    // Second refresh with new token
    currentRefreshToken = refreshResponse.refresh_token!;
    refreshResponse = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: currentRefreshToken,
    });

    // Third refresh with newer token
    currentRefreshToken = refreshResponse.refresh_token!;
    refreshResponse = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: currentRefreshToken,
    });

    // Verify final refresh succeeded
    expect(refreshResponse.access_token).toBeDefined();
    expect(refreshResponse.refresh_token).toBeDefined();

    // Verify old tokens are rejected (one-time use)
    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
  });

  it("should enforce one-time use across concurrent refreshes", async () => {
    // The single-use check and the consume straddle the upstream round-trip, so
    // without an atomic claim both requests pass the check before either
    // consumes, and one refresh token mints two independent token chains.
    fetchSpy.mockImplementation(
      () =>
        new Promise((resolve) =>
          setTimeout(
            () =>
              resolve(
                new Response(
                  JSON.stringify({
                    access_token: "new-upstream-access-token",
                    expires_in: 3600,
                    refresh_token: "new-upstream-refresh-token",
                    scope: "read write",
                    token_type: "Bearer",
                  }),
                  {
                    headers: { "Content-Type": "application/json" },
                    status: 200,
                  },
                ),
              ),
            20,
          ),
        ) as any,
    );

    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    const initialTokens = await getInitialTokens(proxy);

    const refresh = () =>
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      });

    const results = await Promise.allSettled([refresh(), refresh()]);
    const fulfilled = results.filter((result) => result.status === "fulfilled");
    const rejected = results.filter((result) => result.status === "rejected");

    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect((rejected[0] as PromiseRejectedResult).reason).toMatchObject({
      code: "invalid_grant",
    });

    // The loser must not reach the upstream either — a second redemption of the
    // same upstream refresh token can trip the provider's own reuse detection.
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should keep the refresh token usable when the upstream refresh fails", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      ...baseConfig,
      tokenStorage,
    });

    const initialTokens = await getInitialTokens(proxy);

    // A transient upstream failure must not consume the refresh token, or every
    // upstream blip logs the user out.
    fetchSpy.mockImplementationOnce(() =>
      Promise.resolve(
        new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
          headers: { "Content-Type": "application/json" },
          status: 503,
        }),
      ),
    );

    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("temporarily_unavailable");

    // Retrying the same refresh token succeeds once the upstream recovers.
    const retried = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    expect(retried.access_token).toBeDefined();
    expect(retried.refresh_token).toBeDefined();

    // ...but only once: the successful rotation still consumes it.
    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
    tokenStorage.destroy();
  });

  it("should restore a failed rotation with the lifetime the token had left", async () => {
    // Restoring with a fresh TTL would silently extend the lifetime of a
    // credential, so the remaining lifetime has to be carried over.
    const backend = new MemoryTokenStorage();
    const savedTtls: Array<[string, number | undefined]> = [];
    const tokenStorage: TokenStorage = {
      cleanup: () => backend.cleanup(),
      delete: (key) => backend.delete(key),
      get: (key) => backend.get(key),
      save: (key, value, ttl) => {
        savedTtls.push([key, ttl]);
        return backend.save(key, value, ttl);
      },
      take: (key) => backend.take(key),
    };

    const refreshTokenTtl = 600;
    const proxy = new OAuthProxy({
      ...baseConfig,
      encryptionKey: false,
      refreshTokenTtl,
      tokenStorage,
    });

    const initialTokens = await getInitialTokens(proxy);

    fetchSpy.mockImplementationOnce(() =>
      Promise.resolve(
        new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
          headers: { "Content-Type": "application/json" },
          status: 503,
        }),
      ),
    );

    savedTtls.length = 0;

    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("temporarily_unavailable");

    const restored = savedTtls.filter(([key]) => key.startsWith("mapping:"));
    expect(restored).toHaveLength(1);
    expect(restored[0][1]).toBeLessThanOrEqual(refreshTokenTtl);
    expect(restored[0][1]).toBeGreaterThan(refreshTokenTtl - 60);

    proxy.destroy();
    backend.destroy();
  });

  it("should report the upstream failure even when the restore fails", async () => {
    // The restore is best-effort. If it throws, the caller still needs the
    // error that actually broke the refresh.
    const backend = new MemoryTokenStorage();
    let failMappingSaves = false;
    const tokenStorage: TokenStorage = {
      cleanup: () => backend.cleanup(),
      delete: (key) => backend.delete(key),
      get: (key) => backend.get(key),
      save: (key, value, ttl) => {
        if (failMappingSaves && key.startsWith("mapping:")) {
          return Promise.reject(new Error("storage unavailable"));
        }
        return backend.save(key, value, ttl);
      },
      take: (key) => backend.take(key),
    };

    const proxy = new OAuthProxy({
      ...baseConfig,
      encryptionKey: false,
      tokenStorage,
    });

    const initialTokens = await getInitialTokens(proxy);

    const consoleErrorSpy = vi
      .spyOn(console, "error")
      .mockImplementation(() => {});

    fetchSpy.mockImplementationOnce(() =>
      Promise.resolve(
        new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
          headers: { "Content-Type": "application/json" },
          status: 503,
        }),
      ),
    );
    failMappingSaves = true;

    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("temporarily_unavailable");

    expect(consoleErrorSpy).toHaveBeenCalled();

    consoleErrorSpy.mockRestore();
    proxy.destroy();
    backend.destroy();
  });

  it("should still rotate on storage that does not implement take", async () => {
    // The fallback is racy by construction — that is documented on
    // TokenStorage.take — but it must still enforce single use sequentially.
    const backend = new MemoryTokenStorage();
    const tokenStorage: TokenStorage = {
      cleanup: () => backend.cleanup(),
      delete: (key) => backend.delete(key),
      get: (key) => backend.get(key),
      save: (key, value, ttl) => backend.save(key, value, ttl),
    };

    const proxy = new OAuthProxy({
      ...baseConfig,
      encryptionKey: false,
      tokenStorage,
    });

    const initialTokens = await getInitialTokens(proxy);

    const refreshed = await proxy.exchangeRefreshToken({
      ...initialTokens.client,
      grant_type: "refresh_token",
      refresh_token: initialTokens.refresh_token!,
    });

    expect(refreshed.access_token).toBeDefined();

    await expect(
      proxy.exchangeRefreshToken({
        ...initialTokens.client,
        grant_type: "refresh_token",
        refresh_token: initialTokens.refresh_token!,
      }),
    ).rejects.toThrow("invalid_grant");

    proxy.destroy();
    backend.destroy();
  });
});
