import { afterEach, describe, expect, it, vi } from "vitest";

import type { OAuthProxyConfig } from "./types.js";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";

/**
 * A caller that passes an option along may pass `undefined`, as in
 * `enableTokenSwap: settings.tokenSwap`. That leaves the option unset, so its
 * default applies.
 */
describe("OAuthProxy - options passed as undefined", () => {
  const callback = "http://localhost:3000/callback";
  let proxy: OAuthProxy;

  afterEach(() => {
    proxy.destroy();
    vi.restoreAllMocks();
  });

  /** Signs a client in, and returns what each step answered. */
  async function signIn(options: Partial<OAuthProxyConfig>) {
    proxy = new OAuthProxy({
      baseUrl: "https://proxy.example.com",
      consentRequired: false,
      upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
      upstreamClientId: "upstream-client-id",
      upstreamClientSecret: "upstream-client-secret",
      upstreamTokenEndpoint: "https://provider.com/oauth/token",
      ...options,
    });
    const upstream = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({
        access_token: "upstream-access-token",
        token_type: "Bearer",
      }),
    );
    const client = await proxy.registerClient({
      redirect_uris: [callback],
      token_endpoint_auth_method: "none",
    });
    const pkce = PKCEUtils.generatePair("S256");
    const authorization = await proxy.authorize({
      client_id: client.client_id,
      code_challenge: pkce.challenge,
      code_challenge_method: "S256",
      redirect_uri: callback,
      response_type: "code",
    });
    const upstreamUrl = new URL(authorization.headers.get("Location")!);
    const answer = await proxy.handleCallback(
      new Request(
        `https://proxy.example.com/oauth/callback?code=upstream-code&state=${upstreamUrl.searchParams.get("state")}`,
      ),
    );
    const clientUrl = new URL(answer.headers.get("Location")!);
    const tokens = await proxy.exchangeAuthorizationCode({
      client_id: client.client_id,
      code: clientUrl.searchParams.get("code")!,
      code_verifier: pkce.verifier,
      grant_type: "authorization_code",
      redirect_uri: callback,
    });

    return {
      clientUrl,
      tokens,
      upstreamRequest: upstream.mock.calls[0][1]!,
      upstreamUrl,
    };
  }

  it("keeps the upstream token from the client", async () => {
    const { tokens } = await signIn({ enableTokenSwap: undefined });

    expect(tokens.access_token).not.toBe("upstream-access-token");
  });

  it("keeps the default callback path", async () => {
    const { upstreamUrl } = await signIn({ redirectPath: undefined });

    expect(upstreamUrl.searchParams.get("redirect_uri")).toBe(
      "https://proxy.example.com/oauth/callback",
    );
  });

  it("keeps the default upstream authentication method", async () => {
    const { upstreamRequest } = await signIn({
      upstreamTokenEndpointAuthMethod: undefined,
    });

    expect(new Headers(upstreamRequest.headers).get("Authorization")).toMatch(
      /^Basic /,
    );
  });

  it("keeps the iss authorization response parameter", async () => {
    const { clientUrl } = await signIn({ authorizationResponseIss: undefined });

    expect(clientUrl.searchParams.get("iss")).toBe("https://proxy.example.com");
  });
});
