/* eslint-disable @typescript-eslint/no-explicit-any */
import type { IncomingMessage } from "node:http";

import { afterEach, describe, expect, it, vi } from "vitest";

import type { OAuthProxy } from "../OAuthProxy.js";
import type { UpstreamTokenSet } from "../types.js";
import type {
  AuthProvider,
  AuthProviderConfig,
  OAuthSession,
} from "./AuthProvider.js";

import { PKCEUtils } from "../utils/pkce.js";
import { AzureProvider } from "./AzureProvider.js";
import { GitHubProvider } from "./GitHubProvider.js";
import { GoogleProvider } from "./GoogleProvider.js";
import { OAuthProvider } from "./OAuthProvider.js";

describe("OAuthProvider", () => {
  const baseConfig = {
    authorizationEndpoint: "https://auth.example.com/authorize",
    baseUrl: "http://localhost:8000",
    clientId: "test-client-id",
    clientSecret: "test-client-secret",
    tokenEndpoint: "https://auth.example.com/token",
  };

  it("should create a provider with getProxy returning an OAuthProxy", () => {
    const provider = new OAuthProvider(baseConfig);
    const proxy = provider.getProxy();

    expect(proxy).toBeDefined();
    expect(typeof proxy.loadUpstreamTokens).toBe("function");
    expect(typeof proxy.getAuthorizationServerMetadata).toBe("function");
  });

  it("should provide oauth config via getOAuthConfig", () => {
    const provider = new OAuthProvider({
      ...baseConfig,
      scopes: ["openid", "profile"],
    });
    const config = provider.getOAuthConfig();

    expect(config.enabled).toBe(true);
    expect(config.proxy).toBeDefined();
    expect(config.authorizationServer).toBeDefined();
    expect(config.authorizationServer.issuer).toBe("http://localhost:8000");
    expect(config.protectedResource).toEqual({
      authorizationServers: ["http://localhost:8000"],
      resource: "http://localhost:8000",
      scopesSupported: ["openid", "profile"],
    });
  });

  it("should default to openid scope in protected resource", () => {
    const provider = new OAuthProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual(["openid"]);
  });

  describe("authenticate", () => {
    it("should return undefined for undefined request (stdio)", async () => {
      const provider = new OAuthProvider(baseConfig);
      const result = await provider.authenticate(undefined);

      expect(result).toBeUndefined();
    });

    it("should return undefined for request without Authorization header", async () => {
      const provider = new OAuthProvider(baseConfig);
      const request = { headers: {} } as IncomingMessage;
      const result = await provider.authenticate(request);

      expect(result).toBeUndefined();
    });

    it("should return undefined for non-Bearer authorization", async () => {
      const provider = new OAuthProvider(baseConfig);
      const request = {
        headers: { authorization: "Basic dXNlcjpwYXNz" },
      } as IncomingMessage;
      const result = await provider.authenticate(request);

      expect(result).toBeUndefined();
    });

    it("should return undefined for invalid Bearer token", async () => {
      const provider = new OAuthProvider(baseConfig);
      const request = {
        headers: { authorization: "Bearer invalid-token" },
      } as IncomingMessage;
      const result = await provider.authenticate(request);

      // Without valid upstream tokens, should return undefined
      expect(result).toBeUndefined();
    });

    it("should accept a Bearer header with more than one space", async () => {
      const provider = new OAuthProvider(baseConfig);
      const proxy = provider.getProxy();
      const upstreamTokens: UpstreamTokenSet = {
        accessToken: "upstream-access-token",
        expiresIn: 3600,
        issuedAt: new Date(),
        scope: ["openid"],
        tokenType: "Bearer",
      };
      const loadUpstreamTokens = vi
        .spyOn(proxy, "loadUpstreamTokens")
        .mockResolvedValue(upstreamTokens);

      const request = {
        headers: { authorization: "Bearer   upstream-access-token" },
      } as IncomingMessage;
      const result = await provider.authenticate(request);

      expect(loadUpstreamTokens).toHaveBeenCalledWith("upstream-access-token");
      expect(result?.accessToken).toBe("upstream-access-token");

      loadUpstreamTokens.mockRestore();
      proxy.destroy();
    });

    it("should return undefined when Bearer has no credentials", async () => {
      const provider = new OAuthProvider(baseConfig);
      const request = {
        headers: { authorization: "Bearer    " },
      } as IncomingMessage;
      const result = await provider.authenticate(request);

      expect(result).toBeUndefined();
    });
  });
});

describe("GitHubProvider", () => {
  const baseConfig = {
    baseUrl: "http://localhost:8000",
    clientId: "github-client-id",
    clientSecret: "github-client-secret",
  };

  it("should create a provider with GitHub endpoints configured", () => {
    const provider = new GitHubProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.authorizationServer.authorizationEndpoint).toContain(
      "/oauth/authorize",
    );
    expect(config.authorizationServer.tokenEndpoint).toContain("/oauth/token");
  });

  it("should use GitHub default scopes in protected resource", () => {
    const provider = new GitHubProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual([
      "read:user",
      "user:email",
    ]);
  });

  it("should allow custom scopes", () => {
    const provider = new GitHubProvider({
      ...baseConfig,
      scopes: ["repo", "gist"],
    });
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual(["repo", "gist"]);
  });

  it("should expose getProxy method", () => {
    const provider = new GitHubProvider(baseConfig);
    expect(provider.getProxy()).toBeDefined();
  });
});

describe("GoogleProvider", () => {
  const baseConfig = {
    baseUrl: "http://localhost:8000",
    clientId: "google-client-id",
    clientSecret: "google-client-secret",
  };

  it("should create a provider with Google endpoints configured", () => {
    const provider = new GoogleProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.enabled).toBe(true);
    expect(config.authorizationServer).toBeDefined();
  });

  it("should use Google default scopes in protected resource", () => {
    const provider = new GoogleProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual([
      "openid",
      "profile",
      "email",
    ]);
  });

  it("requests offline access so Google issues a refresh token", async () => {
    const provider = new GoogleProvider({
      ...baseConfig,
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      consentRequired: false,
    });

    const url = await upstreamAuthorizationUrl(provider);

    expect(url.searchParams.get("access_type")).toBe("offline");
    provider.getProxy().destroy();
  });

  it("lets extraAuthorizationParams override and extend the offline default", async () => {
    const provider = new GoogleProvider({
      ...baseConfig,
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      consentRequired: false,
      extraAuthorizationParams: { access_type: "online", prompt: "consent" },
    });

    const url = await upstreamAuthorizationUrl(provider);

    expect(url.searchParams.get("access_type")).toBe("online");
    expect(url.searchParams.get("prompt")).toBe("consent");
    provider.getProxy().destroy();
  });

  it("should allow custom scopes", () => {
    const provider = new GoogleProvider({
      ...baseConfig,
      scopes: ["openid", "https://www.googleapis.com/auth/calendar"],
    });
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual([
      "openid",
      "https://www.googleapis.com/auth/calendar",
    ]);
  });
});

describe("AzureProvider", () => {
  const baseConfig = {
    baseUrl: "http://localhost:8000",
    clientId: "azure-client-id",
    clientSecret: "azure-client-secret",
  };

  it("should create a provider with Azure endpoints configured", () => {
    const provider = new AzureProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.enabled).toBe(true);
    expect(config.authorizationServer).toBeDefined();
  });

  it("should use Azure default scopes in protected resource", () => {
    const provider = new AzureProvider(baseConfig);
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual([
      "openid",
      "profile",
      "email",
    ]);
  });

  it("requests offline_access so Entra ID issues a refresh token", async () => {
    const provider = new AzureProvider({
      ...baseConfig,
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      consentRequired: false,
      scopes: ["openid", "User.Read"],
    });

    const url = await upstreamAuthorizationUrl(provider);

    expect(url.searchParams.get("scope")).toBe(
      "openid User.Read offline_access",
    );
    // It is between the proxy and Entra ID, so clients are not told about it.
    expect(provider.getOAuthConfig().protectedResource.scopesSupported).toEqual(
      ["openid", "User.Read"],
    );
    provider.getProxy().destroy();
  });

  it("requests offline_access once when it is also in scopes", async () => {
    const provider = new AzureProvider({
      ...baseConfig,
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      consentRequired: false,
      scopes: ["openid", "offline_access"],
    });

    const url = await upstreamAuthorizationUrl(provider);

    expect(url.searchParams.get("scope")).toBe("openid offline_access");
    provider.getProxy().destroy();
  });

  it("should allow custom tenant ID", () => {
    const provider = new AzureProvider({
      ...baseConfig,
      tenantId: "my-tenant-id",
    });
    const config = provider.getOAuthConfig();

    // Just verify it creates successfully with custom tenant
    expect(config.enabled).toBe(true);
    expect(config.protectedResource.resource).toBe("http://localhost:8000");
  });

  it("should allow custom scopes", () => {
    const provider = new AzureProvider({
      ...baseConfig,
      scopes: ["openid", "User.Read"],
    });
    const config = provider.getOAuthConfig();

    expect(config.protectedResource.scopesSupported).toEqual([
      "openid",
      "User.Read",
    ]);
  });
});

describe("AuthProvider common behavior", () => {
  it("all providers should implement authenticate method", async () => {
    const providers = [
      new OAuthProvider({
        authorizationEndpoint: "https://auth.example.com/authorize",
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
        tokenEndpoint: "https://auth.example.com/token",
      }),
      new GitHubProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
      new GoogleProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
      new AzureProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
    ];

    for (const provider of providers) {
      // All should return undefined for stdio (no request)
      const result = await provider.authenticate(undefined);
      expect(result).toBeUndefined();
    }
  });

  it("all providers should implement getOAuthConfig method", () => {
    const providers = [
      new OAuthProvider({
        authorizationEndpoint: "https://auth.example.com/authorize",
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
        tokenEndpoint: "https://auth.example.com/token",
      }),
      new GitHubProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
      new GoogleProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
      new AzureProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
    ];

    for (const provider of providers) {
      const config = provider.getOAuthConfig();
      expect(config.enabled).toBe(true);
      expect(config.proxy).toBeDefined();
      expect(config.authorizationServer).toBeDefined();
      expect(config.protectedResource).toBeDefined();
    }
  });

  it("all providers should implement getProxy method", () => {
    const providers = [
      new OAuthProvider({
        authorizationEndpoint: "https://auth.example.com/authorize",
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
        tokenEndpoint: "https://auth.example.com/token",
      }),
      new GitHubProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
      new GoogleProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
      new AzureProvider({
        baseUrl: "http://localhost:8000",
        clientId: "test",
        clientSecret: "test",
      }),
    ];

    for (const provider of providers) {
      const proxy = provider.getProxy();
      expect(proxy).toBeDefined();
      expect(typeof proxy.loadUpstreamTokens).toBe("function");
    }
  });
});

/**
 * Register a client, start an authorization, and return the upstream
 * authorization URL the proxy redirects to.
 */
async function upstreamAuthorizationUrl(provider: {
  getProxy(): OAuthProxy;
}): Promise<URL> {
  const redirectUri = "https://client.example.com/callback";
  const proxy = provider.getProxy();
  const client = await proxy.registerClient({ redirect_uris: [redirectUri] });
  const response = await proxy.authorize({
    client_id: client.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    state: "client-state",
  });
  expect(response.status).toBe(302);
  return new URL(response.headers.get("Location")!);
}

describe("forwarded proxy options", () => {
  const common = {
    baseUrl: "http://localhost:8000",
    clientId: "test",
    clientSecret: "test",
  };
  const generic = {
    authorizationEndpoint: "https://auth.example.com/authorize",
    tokenEndpoint: "https://auth.example.com/token",
  };
  const create = (options: Partial<AuthProviderConfig> = {}) => [
    new OAuthProvider({ ...common, ...generic, ...options }),
    new GitHubProvider({ ...common, ...options }),
    new GoogleProvider({ ...common, ...options }),
    new AzureProvider({ ...common, ...options }),
  ];

  it("reach the proxy from every provider", () => {
    for (const provider of create({
      allowPlainPkce: false,
      authorizationResponseIss: false,
      enableCimd: true,
    })) {
      const metadata = provider.getProxy().getAuthorizationServerMetadata();
      expect(metadata.clientIdMetadataDocumentSupported).toBe(true);
      expect(metadata.codeChallengeMethodsSupported).toEqual(["S256"]);
      expect(metadata).not.toHaveProperty(
        "authorizationResponseIssParameterSupported",
      );
      provider.getProxy().destroy();
    }
  });

  it("pass extraAuthorizationParams to the upstream authorization URL", async () => {
    for (const provider of create({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      consentRequired: false,
      extraAuthorizationParams: { prompt: "consent" },
    })) {
      const url = await upstreamAuthorizationUrl(provider);
      expect(url.searchParams.get("prompt")).toBe("consent");
      provider.getProxy().destroy();
    }
  });

  it("leave the proxy's defaults in place when not set", () => {
    for (const provider of create()) {
      const metadata = provider.getProxy().getAuthorizationServerMetadata();
      expect(metadata).not.toHaveProperty("clientIdMetadataDocumentSupported");
      expect(metadata.codeChallengeMethodsSupported).toEqual(["S256", "plain"]);
      expect(metadata.authorizationResponseIssParameterSupported).toBe(true);
      provider.getProxy().destroy();
    }
  });
});

describe("session expiresAt", () => {
  const baseConfig = {
    allowedRedirectUriPatterns: ["https://client.example.com/*"],
    authorizationEndpoint: "https://auth.example.com/authorize",
    baseUrl: "http://localhost:8000",
    clientId: "test-client-id",
    clientSecret: "test-client-secret",
    consentRequired: false,
    tokenEndpoint: "https://auth.example.com/token",
  };

  afterEach(() => {
    vi.useRealTimers();
  });

  it("counts from when the upstream token was issued, not from the request", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const issuedAt = new Date("2026-01-01T10:00:00Z");
    vi.setSystemTime(issuedAt);

    const provider = new OAuthProvider(baseConfig);
    const proxy = provider.getProxy();
    const upstreamTokens: UpstreamTokenSet = {
      accessToken: "upstream-access-token",
      expiresIn: 3600,
      issuedAt,
      scope: ["openid"],
      tokenType: "Bearer",
    };
    const client = await proxy.registerClient({
      redirect_uris: ["https://client.example.com/callback"],
    });
    const pkce = PKCEUtils.generatePair("S256");
    const transaction = await (proxy as any).createTransaction({
      client_id: client.client_id,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: "https://client.example.com/callback",
      response_type: "code",
      scope: "openid",
    });
    const code = await (proxy as any).generateAuthorizationCode(
      transaction,
      upstreamTokens,
    );
    const { access_token } = await proxy.exchangeAuthorizationCode({
      client_id: client.client_id,
      client_secret: client.client_secret,
      code,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: "https://client.example.com/callback",
    });

    // A request 50 minutes later: the upstream token has 10 minutes left
    vi.setSystemTime(new Date("2026-01-01T10:50:00Z"));
    const session = await provider.authenticate({
      headers: { authorization: `Bearer ${access_token}` },
    } as IncomingMessage);

    expect(session?.expiresAt).toBe(Date.parse("2026-01-01T11:00:00Z") / 1000);

    proxy.destroy();
  });

  it("falls back to the current time when issuedAt can't be read", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-01T10:50:00Z"));

    const provider = new OAuthProvider(baseConfig);
    const session = (provider as any).createSession({
      accessToken: "upstream-access-token",
      expiresIn: 3600,
      scope: ["openid"],
    });

    expect(session.expiresAt).toBe(Date.parse("2026-01-01T11:50:00Z") / 1000);
  });
});

describe("session claims", () => {
  const baseConfig = {
    authorizationEndpoint: "https://auth.example.com/authorize",
    baseUrl: "http://localhost:8000",
    clientId: "test-client-id",
    clientSecret: "test-client-secret",
    tokenEndpoint: "https://auth.example.com/token",
  };

  it("populates claims on the authenticated session and skips refresh/revoked tokens", async () => {
    const provider = new OAuthProvider(baseConfig);
    const proxy = provider.getProxy() as any;
    const header = Buffer.from(JSON.stringify({ alg: "none" })).toString(
      "base64url",
    );
    const payload = Buffer.from(
      JSON.stringify({ role: "admin", sub: "user-1" }),
    ).toString("base64url");
    const tokens = await proxy.issueSwappedTokens(
      "client-1",
      {
        accessToken: `${header}.${payload}.sig`,
        expiresIn: 3600,
        issuedAt: new Date(),
        refreshToken: "upstream-refresh",
        scope: ["openid"],
        tokenType: "Bearer",
      },
      true,
    );

    const session = await provider.authenticate({
      headers: { authorization: `Bearer ${tokens.access_token}` },
    } as IncomingMessage);
    expect(session?.claims).toEqual({ role: "admin", sub: "user-1" });
    expect(await proxy.loadTokenClaims(tokens.refresh_token)).toBeNull();

    const [, payloadB64] = tokens.access_token.split(".");
    const { jti } = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf-8"),
    );
    await proxy.tokenStorage.delete(`mapping:${jti}`);
    expect(await proxy.loadTokenClaims(tokens.access_token)).toBeNull();
    proxy.destroy();
  });

  it("omits session claims when the upstream token carries none", async () => {
    const provider = new OAuthProvider(baseConfig);
    const proxy = provider.getProxy() as any;
    const tokens = await proxy.issueSwappedTokens(
      "client-1",
      {
        accessToken: "opaque-upstream-token",
        expiresIn: 3600,
        issuedAt: new Date(),
        scope: ["openid"],
        tokenType: "Bearer",
      },
      true,
    );

    const session = await provider.authenticate({
      headers: { authorization: `Bearer ${tokens.access_token}` },
    } as IncomingMessage);
    expect(session).toBeDefined();
    expect(session).not.toHaveProperty("claims");
    proxy.destroy();
  });
});

describe("provider session fields", () => {
  const baseConfig = {
    baseUrl: "http://localhost:8000",
    clientId: "test-client-id",
    clientSecret: "test-client-secret",
  };

  const jwt = (claims: Record<string, unknown>) =>
    [
      Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url"),
      Buffer.from(JSON.stringify(claims)).toString("base64url"),
      "signature",
    ].join(".");

  const authenticate = async <TSession extends OAuthSession>(
    provider: AuthProvider<TSession>,
    idToken: string | undefined,
  ): Promise<TSession | undefined> => {
    const proxy = provider.getProxy() as any;
    const tokens = await proxy.issueSwappedTokens(
      "client-1",
      {
        accessToken: "opaque-upstream-token",
        expiresIn: 3600,
        idToken,
        issuedAt: new Date(),
        scope: ["openid", "profile", "email"],
        tokenType: "Bearer",
      },
      false,
    );
    try {
      return await provider.authenticate({
        headers: { authorization: `Bearer ${tokens.access_token}` },
      } as IncomingMessage);
    } finally {
      proxy.destroy();
    }
  };

  it("sets GoogleSession.email from the verified email of the ID token", async () => {
    const session = await authenticate(
      new GoogleProvider(baseConfig),
      jwt({ email: "ada@example.com", email_verified: true, sub: "1" }),
    );

    expect(session?.email).toBe("ada@example.com");
  });

  it.each([
    ["the email is not verified", { email: "ada@example.com" }],
    [
      "Google says it is not verified",
      { email: "ada@example.com", email_verified: false },
    ],
    ["the ID token has no email", { email_verified: true, sub: "1" }],
  ])("leaves GoogleSession.email unset when %s", async (_, claims) => {
    const session = await authenticate(
      new GoogleProvider(baseConfig),
      jwt(claims),
    );

    expect(session).toBeDefined();
    expect(session).not.toHaveProperty("email");
  });

  it.each([
    ["there is no ID token", undefined],
    ["the ID token is not a JWT", "opaque-id-token"],
    ["its payload is not JSON", "a.bm90IGpzb24.c"],
  ])("leaves GoogleSession.email unset when %s", async (_, idToken) => {
    const session = await authenticate(new GoogleProvider(baseConfig), idToken);

    expect(session).toBeDefined();
    expect(session).not.toHaveProperty("email");
  });

  it("sets AzureSession.upn from the upn claim of the ID token", async () => {
    const session = await authenticate(
      new AzureProvider(baseConfig),
      jwt({ preferred_username: "ada", upn: "ada@contoso.com" }),
    );

    expect(session?.upn).toBe("ada@contoso.com");
  });

  it("leaves AzureSession.upn unset when the ID token has no upn claim", async () => {
    const session = await authenticate(
      new AzureProvider(baseConfig),
      jwt({ preferred_username: "ada@outlook.com" }),
    );

    expect(session).toBeDefined();
    expect(session).not.toHaveProperty("upn");
  });
});
