/* eslint-disable @typescript-eslint/no-explicit-any */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { DCRResponse, OAuthProxyConfig } from "./auth/types.js";

import { OAuthProxy } from "./auth/OAuthProxy.js";
import { JWTIssuer } from "./auth/utils/jwtIssuer.js";
import { PKCEUtils } from "./auth/utils/pkce.js";
import { MemoryTokenStorage } from "./auth/utils/tokenStore.js";
import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

/**
 * Client authentication at the token endpoint, and the binding of every grant
 * to the client it was issued to.
 *
 * Before this, the proxy issued each DCR client a secret and never checked it:
 * a wrong secret, or none at all, redeemed codes and refresh tokens alike. A
 * refresh token was not tied to any client, an access token could be redeemed
 * as a refresh token, and passthrough mode forwarded any upstream refresh
 * token with the proxy's own upstream credentials attached.
 *
 * Driven through the server's HTTP endpoints, so the status codes and headers
 * are the ones a client sees. Only the upstream provider endpoints are faked.
 */

const CALLBACK = "https://client.example.com/callback";
const OTHER_CALLBACK = "https://client.example.com/other";
const SIGNING_KEY = "client-authentication-test-signing-key";
const UPSTREAM_AUTHORIZATION_ENDPOINT =
  "https://provider.example.com/oauth/authorize";
const UPSTREAM_TOKEN_ENDPOINT = "https://provider.example.com/oauth/token";

const basic = (clientId: string, secret: string) =>
  `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`).toString("base64")}`;

const decodePayload = (jwt: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString("utf8"));

type TokenResult = {
  body: Record<string, string>;
  response: Response;
};

const expectInvalidClient = (result: TokenResult) => {
  expect(result.response.status).toBe(401);
  expect(result.body.error).toBe("invalid_client");
  expect(result.response.headers.get("www-authenticate")).toMatch(/^Basic /);
  expect(result.response.headers.get("cache-control")).toBe("no-store");
};

const expectInvalidGrant = (result: TokenResult) => {
  expect(result.response.status).toBe(400);
  expect(result.body.error).toBe("invalid_grant");
};

describe("OAuth proxy client authentication", () => {
  const servers: FastMCP[] = [];
  const proxies: OAuthProxy[] = [];
  const storages: MemoryTokenStorage[] = [];

  /**
   * Requests the proxy sent to the upstream token endpoint. Every exchange
   * and refresh is answered with fresh tokens, so upstream rotation is
   * observable.
   */
  let upstreamTokenRequests: URLSearchParams[];

  /** When set, the upstream token endpoint refuses with this error. */
  let upstreamRefusal: { error: string; error_description: string } | undefined;
  let upstreamRefusalStatus: number;

  /** When set, answers in place of the upstream token endpoint. */
  let upstreamAnswer: (() => Response) | undefined;

  const stubUpstream = () => {
    const realFetch = globalThis.fetch;
    let issued = 0;

    upstreamTokenRequests = [];
    upstreamRefusal = undefined;
    upstreamAnswer = undefined;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = input instanceof Request ? input.url : String(input);

      if (url.startsWith(`${UPSTREAM_AUTHORIZATION_ENDPOINT}?`)) {
        const params = new URL(url).searchParams;
        const callback = new URL(params.get("redirect_uri")!);
        callback.searchParams.set("code", "upstream-code");
        callback.searchParams.set("state", params.get("state")!);

        return new Response(null, {
          headers: { Location: callback.toString() },
          status: 302,
        });
      }

      if (url !== UPSTREAM_TOKEN_ENDPOINT) {
        return realFetch(input, init);
      }

      upstreamTokenRequests.push(
        new URLSearchParams(init?.body as URLSearchParams),
      );

      if (upstreamAnswer) {
        return upstreamAnswer();
      }

      if (upstreamRefusal) {
        return Response.json(upstreamRefusal, {
          status: upstreamRefusalStatus,
        });
      }

      issued++;

      return new Response(
        JSON.stringify({
          access_token: `upstream-access-${issued}`,
          expires_in: 3600,
          refresh_token: `upstream-refresh-${issued}`,
          scope: "read",
          token_type: "Bearer",
        }),
        { headers: { "Content-Type": "application/json" }, status: 200 },
      );
    });
  };

  const forwardedRefreshes = () =>
    upstreamTokenRequests.filter(
      (request) => request.get("grant_type") === "refresh_token",
    ).length;

  const sharedStorage = () => {
    const storage = new MemoryTokenStorage();
    storages.push(storage);
    return storage;
  };

  beforeEach(stubUpstream);

  afterEach(async () => {
    for (const server of servers.splice(0)) {
      await server.stop();
    }

    for (const proxy of proxies.splice(0)) {
      proxy.destroy();
    }

    for (const storage of storages.splice(0)) {
      storage.destroy();
    }

    vi.restoreAllMocks();
  });

  /** A proxy behind a running server, and its endpoints as a client sees them. */
  const serve = async (
    overrides: Partial<OAuthProxyConfig> = {},
    basePath?: `/${string}`,
  ) => {
    const port = await getTestPort();
    const base = `http://localhost:${port}${basePath ?? ""}`;
    const proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl: base,
      consentRequired: false,
      jwtSigningKey: SIGNING_KEY,
      upstreamAuthorizationEndpoint: UPSTREAM_AUTHORIZATION_ENDPOINT,
      upstreamClientId: "proxy-client-id",
      upstreamClientSecret: "proxy-client-secret",
      upstreamTokenEndpoint: UPSTREAM_TOKEN_ENDPOINT,
      ...overrides,
    });
    proxies.push(proxy);

    const server = new FastMCP({
      name: "Test Server",
      oauth: {
        authorizationServer: proxy.getAuthorizationServerMetadata(),
        enabled: true,
        proxy,
      },
      version: "1.0.0",
    });
    await server.start({
      httpStream: { ...(basePath && { basePath }), port },
      transportType: "httpStream",
    });
    servers.push(server);

    const register = async (metadata: Record<string, unknown> = {}) => {
      const response = await fetch(`${base}/oauth/register`, {
        body: JSON.stringify({ redirect_uris: [CALLBACK], ...metadata }),
        headers: { "Content-Type": "application/json" },
        method: "POST",
      });

      return {
        body: (await response.json()) as { error?: string } & DCRResponse,
        response,
      };
    };

    const authorize = (query: Record<string, string>) =>
      fetch(`${base}/oauth/authorize?${new URLSearchParams(query)}`, {
        redirect: "manual",
      });

    /** authorize -> upstream -> callback: the code the client is handed. */
    const authorizeCode = async (
      clientId: string,
      {
        pkce = true,
        redirectUri = CALLBACK,
      }: { pkce?: boolean; redirectUri?: string } = {},
    ) => {
      const pair = PKCEUtils.generatePair("S256");
      const response = await authorize({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "read",
        ...(pkce && {
          code_challenge: pair.challenge,
          code_challenge_method: "S256",
        }),
      });

      expect(response.status).toBe(302);

      const upstream = await fetch(response.headers.get("location")!, {
        redirect: "manual",
      });
      expect(upstream.status).toBe(302);

      const callback = await fetch(upstream.headers.get("location")!, {
        redirect: "manual",
      });
      expect(callback.status, callback.url).toBe(302);
      const code = new URL(callback.headers.get("location")!).searchParams.get(
        "code",
      )!;

      return { code, verifier: pkce ? pair.verifier : undefined };
    };

    const token = async (
      params: Record<string, string | undefined>,
      authorization?: string,
    ): Promise<TokenResult> => {
      const body = new URLSearchParams();

      for (const [key, value] of Object.entries(params)) {
        if (value !== undefined) {
          body.set(key, value);
        }
      }

      const response = await fetch(`${base}/oauth/token`, {
        body,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          ...(authorization && { Authorization: authorization }),
        },
        method: "POST",
      });

      return {
        body: (await response.json()) as Record<string, string>,
        response,
      };
    };

    type Credentials = {
      authorization?: string;
      body?: Record<string, string>;
    };

    const redeem = (
      issued: { code: string; verifier?: string },
      credentials: Credentials,
    ) =>
      token(
        {
          code: issued.code,
          code_verifier: issued.verifier,
          grant_type: "authorization_code",
          redirect_uri: CALLBACK,
          ...credentials.body,
        },
        credentials.authorization,
      );

    const refresh = (refreshToken: string, credentials: Credentials) =>
      token(
        {
          grant_type: "refresh_token",
          refresh_token: refreshToken,
          ...credentials.body,
        },
        credentials.authorization,
      );

    return {
      authorize,
      authorizeCode,
      base,
      proxy,
      redeem,
      refresh,
      register,
      token,
    };
  };

  it.each([undefined, "/issuer1"] as const)(
    "completes authorization with a custom callback path (base path: %s)",
    async (basePath) => {
      const http = await serve({ redirectPath: "/auth/cb" }, basePath);
      const { body: client } = await http.register();
      const issued = await http.authorizeCode(client.client_id);

      expect(upstreamTokenRequests[0].get("redirect_uri")).toBe(
        `${http.base}/auth/cb`,
      );

      const result = await http.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
      });
      expect(result.response.status).toBe(200);
      expect(result.body.access_token).toBeTruthy();
    },
  );

  describe("authorization code redirect binding", () => {
    const issueCode = async () => {
      const http = await serve();
      const { body: client } = await http.register({
        redirect_uris: [CALLBACK, OTHER_CALLBACK],
      });
      const issued = await http.authorizeCode(client.client_id, {
        redirectUri: OTHER_CALLBACK,
      });

      return { client, http, issued };
    };

    const redeem = async (redirectUri?: string) => {
      const { client, http, issued } = await issueCode();

      return http.token(
        {
          code: issued.code,
          code_verifier: issued.verifier,
          grant_type: "authorization_code",
          redirect_uri: redirectUri,
        },
        basic(client.client_id, client.client_secret!),
      );
    };

    it("redeems a code with the matching authorization redirect URI", async () => {
      const result = await redeem(OTHER_CALLBACK);

      expect(result.response.status).toBe(200);
      expect(result.body.access_token).toBeTruthy();
    });

    it("rejects a different registered redirect URI", async () => {
      const result = await redeem(CALLBACK);

      expectInvalidGrant(result);
      expect(result.body.error_description).toMatch(/redirect_uri/);
      expect(result.body.access_token).toBeUndefined();
      expect(result.response.headers.get("cache-control")).toBe("no-store");
    });

    // OAuth 2.1 §10.2: PKCE binds the code, so the client may leave it out.
    it("redeems a PKCE-bound code when redirect_uri is omitted", async () => {
      const result = await redeem(undefined);

      expect(result.response.status).toBe(200);
      expect(result.body.access_token).toBeTruthy();
    });

    it("needs redirect_uri to redeem a code issued without PKCE", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const issued = await http.authorizeCode(client.client_id, {
        pkce: false,
      });

      const result = await http.token(
        { code: issued.code, grant_type: "authorization_code" },
        basic(client.client_id, client.client_secret!),
      );

      expect(result.response.status).toBe(400);
      expect(result.body).toEqual({
        error: "invalid_request",
        error_description:
          "redirect_uri is required for a code issued without PKCE",
      });
    });
  });

  describe("upstream authorization errors", () => {
    const denial = {
      error: "access_denied",
      error_description: "The user denied access",
    };
    const clientState = "client +state";

    const denialCallback = async () => {
      const http = await serve({ transactionTtl: 60 });
      const { body: client } = await http.register();
      const response = await http.authorize({
        client_id: client.client_id,
        redirect_uri: CALLBACK,
        response_type: "code",
        state: clientState,
      });
      const upstream = new URL(response.headers.get("location")!);
      const callback = new URL(upstream.searchParams.get("redirect_uri")!);
      callback.search = new URLSearchParams({
        ...denial,
        state: upstream.searchParams.get("state")!,
      }).toString();
      return callback;
    };

    const expectJsonDenial = async (url: URL) => {
      const response = await fetch(url, { redirect: "manual" });
      expect(response.status).toBe(400);
      expect(response.headers.get("location")).toBeNull();
      expect(await response.json()).toEqual(denial);
    };

    it("delivers a denial once, for the exact upstream state", async () => {
      const callback = await denialCallback();
      const state = callback.searchParams.get("state")!;
      for (const states of [
        [],
        ["malformed!"],
        ["A".repeat(43)],
        [state, state],
      ]) {
        const invalid = new URL(callback);
        invalid.searchParams.delete("state");
        for (const value of states) invalid.searchParams.append("state", value);
        await expectJsonDenial(invalid);
      }

      const response = await fetch(callback, { redirect: "manual" });
      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location")!);
      expect(location.origin + location.pathname).toBe(CALLBACK);
      expect(Object.fromEntries(location.searchParams)).toEqual({
        ...denial,
        iss: callback.origin,
        state: clientState,
      });
      await expectJsonDenial(callback);
    });

    it("keeps a denial at the proxy once its transaction expires", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const callback = await denialCallback();
        vi.setSystemTime(Date.now() + 60_000);
        await expectJsonDenial(callback);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  describe("a confidential client", () => {
    it("redeems a code only with its own secret, by either secret method", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const asBasic = (secret: string) => ({
        authorization: basic(client.client_id, secret),
      });

      expectInvalidClient(
        await http.redeem(
          await http.authorizeCode(client.client_id),
          asBasic("wrong"),
        ),
      );
      expectInvalidClient(
        await http.redeem(await http.authorizeCode(client.client_id), {
          body: { client_id: client.client_id },
        }),
      );
      expectInvalidClient(
        await http.redeem(await http.authorizeCode(client.client_id), {
          body: { client_id: client.client_id, client_secret: "wrong" },
        }),
      );

      const viaBasic = await http.redeem(
        await http.authorizeCode(client.client_id),
        asBasic(client.client_secret!),
      );
      expect(viaBasic.response.status).toBe(200);
      expect(viaBasic.body.access_token).toBeTruthy();

      // Registered for client_secret_basic, but a client that sends the secret
      // in the body has still proved it holds it.
      const viaPost = await http.redeem(
        await http.authorizeCode(client.client_id),
        {
          body: {
            client_id: client.client_id,
            client_secret: client.client_secret!,
          },
        },
      );
      expect(viaPost.response.status).toBe(200);
    });

    it("rejects a code_verifier when no code_challenge was sent", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const issued = await http.authorizeCode(client.client_id, {
        pkce: false,
      });

      const redeemed = await http.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
        body: { code_verifier: PKCEUtils.generateVerifier() },
      });

      expect(redeemed.response.status).toBe(400);
      expect(redeemed.body).toEqual({
        error: "invalid_request",
        error_description: "code_verifier provided without a code_challenge",
      });
      expect(redeemed.response.headers.get("cache-control")).toBe("no-store");
      expect(redeemed.response.headers.get("pragma")).toBe("no-cache");
      expect(redeemed.response.headers.get("content-type")).toContain(
        "application/json",
      );
    });

    it("redeems a code without a code_challenge or code_verifier", async () => {
      const http = await serve();
      const { body: client } = await http.register();

      const redeemed = await http.redeem(
        await http.authorizeCode(client.client_id, { pkce: false }),
        { authorization: basic(client.client_id, client.client_secret!) },
      );

      expect(redeemed.response.status).toBe(200);
      expect(redeemed.body.access_token).toBeTruthy();
      expect(redeemed.body.token_type).toBe("Bearer");
    });

    it("redeems a code with its matching S256 code_verifier", async () => {
      const http = await serve();
      const { body: client } = await http.register();

      const redeemed = await http.redeem(
        await http.authorizeCode(client.client_id),
        { authorization: basic(client.client_id, client.client_secret!) },
      );

      expect(redeemed.response.status).toBe(200);
      expect(redeemed.body.access_token).toBeTruthy();
      expect(redeemed.body.token_type).toBe("Bearer");
    });

    it("cannot have a code redeemed without the secret even when it skipped PKCE", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const issued = await http.authorizeCode(client.client_id, {
        pkce: false,
      });

      // The code and the public client_id are all an interceptor holds.
      expectInvalidClient(
        await http.redeem(issued, { body: { client_id: client.client_id } }),
      );
    });

    it("keeps its code redeemable after a caller fails to authenticate", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const issued = await http.authorizeCode(client.client_id);

      expectInvalidClient(
        await http.redeem(issued, {
          authorization: basic(client.client_id, "wrong"),
        }),
      );

      const legitimate = await http.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
      });
      expect(legitimate.response.status).toBe(200);
    });

    it("cannot have its code redeemed by another client, and the code is spent", async () => {
      const http = await serve();
      const { body: victim } = await http.register();
      const { body: attacker } = await http.register();
      const issued = await http.authorizeCode(victim.client_id);

      const stolen = await http.redeem(issued, {
        authorization: basic(attacker.client_id, attacker.client_secret!),
      });
      expectInvalidGrant(stolen);
      expect(stolen.body.error_description).toMatch(/another client/);

      // Presented by the wrong client, the code has leaked: it stays spent.
      expectInvalidGrant(
        await http.redeem(issued, {
          authorization: basic(victim.client_id, victim.client_secret!),
        }),
      );
    });

    it("refreshes only with its own secret, and a failed attempt does not spend the token", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const credentials = {
        authorization: basic(client.client_id, client.client_secret!),
      };
      const { body: tokens } = await http.redeem(
        await http.authorizeCode(client.client_id),
        credentials,
      );

      expectInvalidClient(
        await http.refresh(tokens.refresh_token, {
          authorization: basic(client.client_id, "wrong"),
        }),
      );
      expectInvalidClient(await http.refresh(tokens.refresh_token, {}));
      expectInvalidClient(
        await http.refresh(tokens.refresh_token, {
          body: { client_id: client.client_id },
        }),
      );

      const refreshed = await http.refresh(tokens.refresh_token, credentials);
      expect(refreshed.response.status).toBe(200);
      expect(refreshed.body.refresh_token).toBeTruthy();
    });

    it("cannot have its refresh token redeemed by another client, which does not spend it", async () => {
      const http = await serve();
      const { body: victim } = await http.register();
      const { body: attacker } = await http.register();
      const victimCredentials = {
        authorization: basic(victim.client_id, victim.client_secret!),
      };
      const { body: tokens } = await http.redeem(
        await http.authorizeCode(victim.client_id),
        victimCredentials,
      );

      // Anyone can register a client, so a valid secret proves nothing about
      // whose token this is.
      const stolen = await http.refresh(tokens.refresh_token, {
        authorization: basic(attacker.client_id, attacker.client_secret!),
      });
      expectInvalidGrant(stolen);
      expect(stolen.body.error_description).toMatch(/another client/);

      const legitimate = await http.refresh(
        tokens.refresh_token,
        victimCredentials,
      );
      expect(legitimate.response.status).toBe(200);
    });

    it("keeps requiring its secret after the proxy instance that registered it is gone", async () => {
      // The auth method has to survive a round trip through storage, or every
      // client loaded by another instance would be treated as one that may
      // leave its secret out.
      const tokenStorage = sharedStorage();
      const registrar = await serve({ encryptionKey: false, tokenStorage });
      const { body: client } = await registrar.register();

      const other = await serve({ encryptionKey: false, tokenStorage });
      const issued = await other.authorizeCode(client.client_id);

      expectInvalidClient(
        await other.redeem(issued, { body: { client_id: client.client_id } }),
      );

      const redeemed = await other.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
      });
      expect(redeemed.response.status).toBe(200);
    });
  });

  describe("access and refresh tokens", () => {
    const issueTokens = async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const credentials = {
        authorization: basic(client.client_id, client.client_secret!),
      };
      const { body: tokens } = await http.redeem(
        await http.authorizeCode(client.client_id),
        credentials,
      );

      return { credentials, http, tokens };
    };

    it("will not redeem an access token as a refresh token", async () => {
      const { credentials, http, tokens } = await issueTokens();

      const result = await http.refresh(tokens.access_token, credentials);

      expectInvalidGrant(result);
      expect(result.body.error_description).toBe("Not a refresh token");
    });

    it("will not accept a refresh token as a bearer credential", async () => {
      const { http, tokens } = await issueTokens();

      expect(
        await http.proxy.loadUpstreamTokens(tokens.access_token),
      ).not.toBeNull();
      expect(
        await http.proxy.loadUpstreamTokens(tokens.refresh_token),
      ).toBeNull();
    });

    it("refuses tokens issued before they were typed", async () => {
      const { credentials, http, tokens } = await issueTokens();
      const issuer = new JWTIssuer({
        audience: http.base,
        issuer: http.base,
        signingKey: SIGNING_KEY,
      });

      // Same jti, so the mapping exists: the missing type is the only defect.
      const untyped = (jwt: string) => {
        const claims = decodePayload(jwt);
        delete claims.token_use;
        return (issuer as any).signToken(claims) as string;
      };

      expectInvalidGrant(
        await http.refresh(untyped(tokens.refresh_token), credentials),
      );
      expect(
        await http.proxy.loadUpstreamTokens(untyped(tokens.access_token)),
      ).toBeNull();
    });

    it("cannot have the token type overridden by an additional claim", () => {
      const issuer = new JWTIssuer({
        audience: "https://proxy.example.com",
        issuer: "https://proxy.example.com",
        signingKey: SIGNING_KEY,
      });

      const access = issuer.issueAccessToken("client", [], {
        token_use: "refresh",
      });
      const refresh = issuer.issueRefreshToken("client", [], {
        token_use: "access",
      });

      expect(decodePayload(access).token_use).toBe("access");
      expect(decodePayload(refresh).token_use).toBe("refresh");
    });
  });

  describe('a public client (token_endpoint_auth_method "none")', () => {
    it("is issued no secret", async () => {
      const http = await serve();
      const { body: client, response } = await http.register({
        token_endpoint_auth_method: "none",
      });

      expect(response.status).toBe(201);
      expect(client.token_endpoint_auth_method).toBe("none");
      expect(client).not.toHaveProperty("client_secret");
      expect(client).not.toHaveProperty("client_secret_expires_at");
    });

    it("must use S256 PKCE at /oauth/authorize", async () => {
      const http = await serve({ allowPlainPkce: true });
      const { body: client } = await http.register({
        token_endpoint_auth_method: "none",
      });
      const base = {
        client_id: client.client_id,
        redirect_uri: CALLBACK,
        response_type: "code",
      };

      const withoutPkce = await http.authorize(base);
      expect(withoutPkce.status).toBe(400);
      expect(await withoutPkce.json()).toMatchObject({
        error: "invalid_request",
      });

      const plain = await http.authorize({
        ...base,
        code_challenge: "a".repeat(43),
        code_challenge_method: "plain",
      });
      expect(plain.status).toBe(400);
    });

    it("redeems and refreshes with its client_id alone, bound to that client", async () => {
      const http = await serve();
      const { body: client } = await http.register({
        token_endpoint_auth_method: "none",
      });
      const { body: other } = await http.register({
        token_endpoint_auth_method: "none",
      });
      const identify = { body: { client_id: client.client_id } };

      const redeemed = await http.redeem(
        await http.authorizeCode(client.client_id),
        identify,
      );
      expect(redeemed.response.status).toBe(200);

      expectInvalidGrant(
        await http.refresh(redeemed.body.refresh_token, {
          body: { client_id: other.client_id },
        }),
      );

      const refreshed = await http.refresh(
        redeemed.body.refresh_token,
        identify,
      );
      expect(refreshed.response.status).toBe(200);
    });

    it("cannot authenticate with a secret it was never issued", async () => {
      const http = await serve();
      const { body: client } = await http.register({
        token_endpoint_auth_method: "none",
      });

      expectInvalidClient(
        await http.redeem(await http.authorizeCode(client.client_id), {
          authorization: basic(client.client_id, "made-up"),
        }),
      );
    });

    it("may send HTTP Basic with an empty secret to identify itself", async () => {
      const http = await serve();
      const { body: client } = await http.register({
        token_endpoint_auth_method: "none",
      });

      const redeemed = await http.redeem(
        await http.authorizeCode(client.client_id),
        { authorization: basic(client.client_id, "") },
      );

      expect(redeemed.response.status).toBe(200);
    });
  });

  describe("a registration that predates recorded auth methods", () => {
    /**
     * Registered before the proxy recorded the auth method: it was issued a
     * secret whatever it asked for, and nothing says whether it uses it.
     */
    const legacyClient = async () => {
      const tokenStorage = sharedStorage();
      const registrar = await serve({ encryptionKey: false, tokenStorage });
      const { body: client } = await registrar.register();

      const key = `client:${client.client_id}`;
      const { tokenEndpointAuthMethod, ...record } = (await tokenStorage.get(
        key,
      )) as Record<string, unknown>;
      expect(tokenEndpointAuthMethod).toBe("client_secret_basic");
      await tokenStorage.save(key, record);

      // A fresh instance, so the registration is read back from storage.
      return {
        client,
        http: await serve({ encryptionKey: false, tokenStorage }),
      };
    };

    it("is authenticated by its secret when it sends one, PKCE or not", async () => {
      const { client, http } = await legacyClient();

      expectInvalidClient(
        await http.redeem(await http.authorizeCode(client.client_id), {
          authorization: basic(client.client_id, "wrong"),
        }),
      );

      const redeemed = await http.redeem(
        await http.authorizeCode(client.client_id, { pkce: false }),
        { authorization: basic(client.client_id, client.client_secret!) },
      );
      expect(redeemed.response.status).toBe(200);
    });

    it("may leave its secret out only for a code bound by S256 PKCE", async () => {
      const { client, http } = await legacyClient();
      const identify = { body: { client_id: client.client_id } };

      const unbound = await http.redeem(
        await http.authorizeCode(client.client_id, { pkce: false }),
        identify,
      );
      expectInvalidGrant(unbound);
      expect(unbound.body.error_description).toMatch(/S256 PKCE is required/);

      const bound = await http.redeem(
        await http.authorizeCode(client.client_id),
        identify,
      );
      expect(bound.response.status).toBe(200);

      // Its tokens were issued without authentication, so refreshing them
      // needs none.
      const refreshed = await http.refresh(bound.body.refresh_token, identify);
      expect(refreshed.response.status).toBe(200);
    });

    it("must keep authenticating to refresh tokens it obtained by authenticating", async () => {
      const { client, http } = await legacyClient();
      const credentials = {
        authorization: basic(client.client_id, client.client_secret!),
      };
      const { body: tokens } = await http.redeem(
        await http.authorizeCode(client.client_id),
        credentials,
      );

      // Leaving the secret out would otherwise turn the token back into a
      // bearer credential.
      expectInvalidClient(
        await http.refresh(tokens.refresh_token, {
          body: { client_id: client.client_id },
        }),
      );

      // ...and the failed attempt handed the token back rather than spending it.
      const refreshed = await http.refresh(tokens.refresh_token, credentials);
      expect(refreshed.response.status).toBe(200);

      expectInvalidClient(
        await http.refresh(refreshed.body.refresh_token, {
          body: { client_id: client.client_id },
        }),
      );
    });
  });

  describe("passthrough mode", () => {
    const passthrough = async () => {
      const http = await serve({ enableTokenSwap: false });
      const { body: client } = await http.register();
      const credentials = {
        authorization: basic(client.client_id, client.client_secret!),
      };
      const { body: tokens } = await http.redeem(
        await http.authorizeCode(client.client_id),
        credentials,
      );

      return { credentials, http, tokens };
    };

    it("forwards a refresh only for the client the upstream token went to", async () => {
      const { credentials, http, tokens } = await passthrough();
      const { body: attacker } = await http.register();

      expectInvalidClient(await http.refresh(tokens.refresh_token, {}));
      expectInvalidGrant(
        await http.refresh(tokens.refresh_token, {
          authorization: basic(attacker.client_id, attacker.client_secret!),
        }),
      );

      // Neither reached the upstream with the proxy's credentials attached.
      expect(forwardedRefreshes()).toBe(0);

      const refreshed = await http.refresh(tokens.refresh_token, credentials);
      expect(refreshed.response.status).toBe(200);
      expect(forwardedRefreshes()).toBe(1);
    });

    it("refuses an upstream refresh token it never handed out", async () => {
      const { credentials, http } = await passthrough();

      expectInvalidGrant(await http.refresh("never-issued", credentials));
      expect(forwardedRefreshes()).toBe(0);
    });

    it("follows the upstream's rotation", async () => {
      const { credentials, http, tokens } = await passthrough();

      const rotated = await http.refresh(tokens.refresh_token, credentials);
      expect(rotated.body.refresh_token).toBeTruthy();
      expect(rotated.body.refresh_token).not.toBe(tokens.refresh_token);

      // The replaced token is refused here, before the upstream sees it.
      const requestsBefore = upstreamTokenRequests.length;
      expectInvalidGrant(await http.refresh(tokens.refresh_token, credentials));
      expect(upstreamTokenRequests.length).toBe(requestsBefore);

      const next = await http.refresh(rotated.body.refresh_token, credentials);
      expect(next.response.status).toBe(200);
    });
  });

  describe("an upstream that refuses the proxy's own credentials", () => {
    it.each([
      { enableTokenSwap: true, error: "invalid_client", status: 401 },
      { enableTokenSwap: true, error: "invalid_client", status: 200 },
      { enableTokenSwap: true, error: "unauthorized_client", status: 401 },
      { enableTokenSwap: false, error: "invalid_client", status: 401 },
      { enableTokenSwap: false, error: "invalid_client", status: 200 },
      { enableTokenSwap: false, error: "unauthorized_client", status: 401 },
    ])(
      "does not refuse the refreshing client with $error (token swap: $enableTokenSwap, HTTP $status)",
      async ({ enableTokenSwap, error, status }) => {
        const http = await serve({ enableTokenSwap });
        const { body: client } = await http.register();
        const credentials = {
          authorization: basic(client.client_id, client.client_secret!),
        };
        const { body: tokens } = await http.redeem(
          await http.authorizeCode(client.client_id),
          credentials,
        );

        upstreamRefusal = { error, error_description: "Secret expired" };
        upstreamRefusalStatus = status;
        const refused = await http.refresh(tokens.refresh_token, credentials);

        expect(refused.response.status).toBe(400);
        expect(refused.response.headers.has("www-authenticate")).toBe(false);
        expect(refused.body).toEqual({
          error: "server_error",
          error_description: `Upstream token refresh failed (${error}: Secret expired)`,
        });

        // The same refresh token works once the upstream accepts the proxy.
        upstreamRefusal = undefined;
        const retried = await http.refresh(tokens.refresh_token, credentials);
        expect(retried.response.status).toBe(200);
      },
    );
  });

  describe("an upstream that fails", () => {
    const failures = [
      {
        answer: () => {
          throw new TypeError("fetch failed");
        },
        failure: "cannot be reached",
      },
      {
        answer: () => new Response("<h1>Maintenance</h1>"),
        failure: "answers with a page that is not JSON",
      },
    ];

    it.each(
      failures.flatMap((failure) => [
        { ...failure, enableTokenSwap: true },
        { ...failure, enableTokenSwap: false },
      ]),
    )(
      "answers a refresh with server_error when it $failure (token swap: $enableTokenSwap)",
      async ({ answer, enableTokenSwap }) => {
        const http = await serve({ enableTokenSwap });
        const { body: client } = await http.register();
        const credentials = {
          authorization: basic(client.client_id, client.client_secret!),
        };
        const { body: tokens } = await http.redeem(
          await http.authorizeCode(client.client_id),
          credentials,
        );

        upstreamAnswer = answer;
        const failed = await http.refresh(tokens.refresh_token, credentials);

        expect(failed.response.status).toBe(400);
        expect(failed.body).toEqual({ error: "server_error" });

        // The same refresh token works once the upstream is back.
        upstreamAnswer = undefined;
        const retried = await http.refresh(tokens.refresh_token, credentials);
        expect(retried.response.status).toBe(200);
      },
    );
  });

  describe("registration", () => {
    it("records and echoes the requested secret method", async () => {
      const http = await serve();
      const { body: client } = await http.register({
        token_endpoint_auth_method: "client_secret_post",
      });

      expect(client.token_endpoint_auth_method).toBe("client_secret_post");
      expect(client.client_secret).toBeTruthy();
      expect(client.client_secret_expires_at).toBe(0);
    });

    it("refuses an auth method the token endpoint cannot verify", async () => {
      const http = await serve();
      const { body, response } = await http.register({
        token_endpoint_auth_method: "private_key_jwt",
      });

      expect(response.status).toBe(400);
      expect(body.error).toBe("invalid_client_metadata");
    });
  });

  describe("the token endpoint", () => {
    it("refuses credentials sent both in the header and in the body", async () => {
      const http = await serve();
      const { body: client } = await http.register();
      const issued = await http.authorizeCode(client.client_id);

      const both = await http.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
        body: { client_secret: client.client_secret! },
      });
      expect(both.response.status).toBe(400);
      expect(both.body.error).toBe("invalid_request");

      const { body: other } = await http.register();
      const conflicting = await http.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
        body: { client_id: other.client_id },
      });
      expect(conflicting.response.status).toBe(400);
      expect(conflicting.body.error).toBe("invalid_request");

      // Neither touched the code.
      const redeemed = await http.redeem(issued, {
        authorization: basic(client.client_id, client.client_secret!),
        body: { client_id: client.client_id },
      });
      expect(redeemed.response.status).toBe(200);
    });

    it("reads the Basic scheme case-insensitively", async () => {
      const http = await serve();
      const { body: client } = await http.register();

      const redeemed = await http.redeem(
        await http.authorizeCode(client.client_id),
        {
          authorization: basic(client.client_id, client.client_secret!).replace(
            /^Basic/,
            "basic",
          ),
        },
      );

      expect(redeemed.response.status).toBe(200);
    });

    it("answers a malformed Basic header with 401", async () => {
      const http = await serve();

      expectInvalidClient(
        await http.token(
          { code: "x", grant_type: "authorization_code" },
          `Basic ${Buffer.from("no-separator").toString("base64")}`,
        ),
      );
      expectInvalidClient(
        await http.token(
          { code: "x", grant_type: "authorization_code" },
          `Basic ${Buffer.from("%E0%A4%A:secret").toString("base64")}`,
        ),
      );
    });

    it("answers an unknown client with 401", async () => {
      const http = await serve();

      expectInvalidClient(
        await http.token(
          { code: "x", grant_type: "authorization_code" },
          basic("never-registered", "secret"),
        ),
      );
    });
  });
});
