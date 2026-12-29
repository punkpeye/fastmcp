import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  AuthorizationParams,
  OAuthProxyConfig,
  TokenRequest,
} from "./types.js";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";

describe("OAuthProxy - forwardPkce", () => {
  const redirectUri = "https://client.example.com/callback";
  const baseConfig = {
    allowedRedirectUriPatterns: [redirectUri],
    baseUrl: "https://proxy.example.com",
    consentRequired: false,
    upstreamAuthorizationEndpoint: "https://provider.example.com/authorize",
    upstreamClientId: "upstream-client",
    upstreamClientSecret: "upstream-secret",
    upstreamTokenEndpoint: "https://provider.example.com/token",
  };
  const callbackUrl = `${baseConfig.baseUrl}/oauth/callback`;
  // RFC 7636 Appendix B's client challenge and verifier.
  const s256 = {
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
  };
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const upstreamCode = "upstream-code";
  const proxies: OAuthProxy[] = [];
  const tokenRequests: URLSearchParams[] = [];

  beforeEach(() => {
    tokenRequests.length = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      tokenRequests.push(new URLSearchParams(init?.body as URLSearchParams));
      return Response.json({
        access_token: "upstream-access-token",
        expires_in: 3600,
        token_type: "Bearer",
      });
    });
  });

  afterEach(() => {
    for (const proxy of proxies.splice(0)) proxy.destroy();
    vi.restoreAllMocks();
  });

  async function authorize(
    config: Pick<OAuthProxyConfig, "forwardPkce" | "tokenVerifier">,
    pkce: Pick<
      AuthorizationParams,
      "code_challenge_method" | "code_challenge"
    > = s256,
  ) {
    const proxy = new OAuthProxy({ ...baseConfig, ...config });
    proxies.push(proxy);
    const client = await proxy.registerClient({
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "client_secret_post",
    });
    const response = await proxy.authorize({
      ...pkce,
      client_id: client.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "read",
    });
    const upstreamUrl = new URL(response.headers.get("Location")!);
    return { client, proxy, upstreamUrl };
  }

  async function finishAuthorization({
    client,
    proxy,
    upstreamUrl,
  }: Awaited<ReturnType<typeof authorize>>): Promise<TokenRequest> {
    const params = new URLSearchParams({
      code: upstreamCode,
      state: upstreamUrl.searchParams.get("state")!,
    });
    const response = await proxy.handleCallback(
      new Request(`${callbackUrl}?${params}`),
    );
    const redirect = new URL(response.headers.get("Location")!);
    return {
      client_id: client.client_id,
      client_secret: client.client_secret,
      code: redirect.searchParams.get("code")!,
      grant_type: "authorization_code",
      redirect_uri: redirectUri,
    };
  }

  it("forwards S256 and exchanges the upstream code with the client verifier at token time", async () => {
    const authorization = await authorize({ forwardPkce: true });
    expect(
      Object.fromEntries(authorization.upstreamUrl.searchParams),
    ).toMatchObject(s256);
    const request = await finishAuthorization(authorization);
    const requestsAtCallback = tokenRequests.length;
    const tokens = await authorization.proxy.exchangeAuthorizationCode({
      ...request,
      code_verifier: verifier,
    });
    const upstreamTokens = await authorization.proxy.loadUpstreamTokens(
      tokens.access_token,
    );

    expect({
      requestsAtCallback,
      scope: tokens.scope,
      tokenType: tokens.token_type,
      upstreamAccessToken: upstreamTokens?.accessToken,
      upstreamRequests: tokenRequests.map((params) =>
        Object.fromEntries(params),
      ),
    }).toEqual({
      requestsAtCallback: 0,
      scope: "read",
      tokenType: "Bearer",
      upstreamAccessToken: "upstream-access-token",
      upstreamRequests: [
        {
          code: upstreamCode,
          code_verifier: verifier,
          grant_type: "authorization_code",
          redirect_uri: callbackUrl,
        },
      ],
    });
  });

  it("spends the code when the upstream access token fails verification", async () => {
    const authorization = await authorize({
      forwardPkce: true,
      tokenVerifier: { verify: async () => ({ valid: false }) },
    });
    const request = {
      ...(await finishAuthorization(authorization)),
      code_verifier: verifier,
    };
    const redeem = () => authorization.proxy.exchangeAuthorizationCode(request);

    await expect(redeem()).rejects.toMatchObject({
      code: "invalid_grant",
      description: "Upstream access token failed verification",
    });
    await expect(redeem()).rejects.toMatchObject({
      code: "invalid_grant",
      description: "Authorization code already used",
    });
    expect(tokenRequests).toHaveLength(1);
  });

  it.each([401, 200])(
    "answers invalid_grant when upstream rejects the deferred exchange (HTTP %i)",
    async (status) => {
      const authorization = await authorize({ forwardPkce: true });
      const request = await finishAuthorization(authorization);
      vi.mocked(fetch).mockResolvedValueOnce(
        Response.json(
          { error: "invalid_client", error_description: "Bad credentials" },
          { status },
        ),
      );

      await expect(
        authorization.proxy.exchangeAuthorizationCode({
          ...request,
          code_verifier: verifier,
        }),
      ).rejects.toMatchObject({
        code: "invalid_grant",
        description:
          "Upstream token exchange failed (invalid_client: Bad credentials)",
      });
    },
  );

  it.each([
    { code: "invalid_grant", suppliedVerifier: "A".repeat(43) },
    { code: "invalid_request", suppliedVerifier: undefined },
  ])(
    "rejects a wrong or missing verifier before contacting upstream ($code)",
    async ({ code, suppliedVerifier }) => {
      const authorization = await authorize({ forwardPkce: true });
      const request = await finishAuthorization(authorization);
      await expect(
        authorization.proxy.exchangeAuthorizationCode({
          ...request,
          code_verifier: suppliedVerifier,
        }),
      ).rejects.toMatchObject({ code });
      expect(tokenRequests).toHaveLength(0);
    },
  );

  it("uses the proxy's S256 pair by default and when there is no S256 challenge to forward", async () => {
    const modes = [
      { config: {}, name: "default", pkce: s256, suppliedVerifier: verifier },
      {
        config: { forwardPkce: false },
        name: "disabled",
        pkce: s256,
        suppliedVerifier: verifier,
      },
      { config: { forwardPkce: true }, name: "no PKCE", pkce: {} },
      {
        config: { forwardPkce: true },
        name: "plain",
        pkce: { code_challenge: verifier, code_challenge_method: "plain" },
        suppliedVerifier: verifier,
      },
    ];
    const results = [];
    for (const { config, name, pkce, suppliedVerifier } of modes) {
      const authorization = await authorize(config, pkce);
      const { proxy, upstreamUrl } = authorization;
      const requestIndex = tokenRequests.length;
      const request = await finishAuthorization(authorization);
      const sentVerifier = tokenRequests[requestIndex]?.get("code_verifier");
      const tokens = await proxy.exchangeAuthorizationCode({
        ...request,
        code_verifier: suppliedVerifier,
      });
      results.push({
        matches:
          !!sentVerifier &&
          PKCEUtils.generateChallenge(sentVerifier) ===
            upstreamUrl.searchParams.get("code_challenge"),
        method: upstreamUrl.searchParams.get("code_challenge_method"),
        name,
        proxyVerifier: sentVerifier !== verifier,
        tokenType: tokens.token_type,
      });
    }

    expect(results).toEqual(
      modes.map(({ name }) => ({
        matches: true,
        method: "S256",
        name,
        proxyVerifier: true,
        tokenType: "Bearer",
      })),
    );
  });
});
