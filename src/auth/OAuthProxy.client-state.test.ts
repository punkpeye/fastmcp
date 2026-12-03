/**
 * RFC 6749 sections 4.1.2 and 4.1.2.1: the redirect back to the client carries
 * `state` exactly when the authorization request did.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { OAuthProxy } from "./OAuthProxy.js";
import { PKCEUtils } from "./utils/pkce.js";
import { MemoryTokenStorage } from "./utils/tokenStore.js";

const BASE_URL = "https://proxy.example.com";
const CALLBACK_URL = "https://client.example.com/callback";

const location = (response: Response) =>
  new URL(response.headers.get("Location")!);

describe("OAuthProxy client state", () => {
  const proxies: OAuthProxy[] = [];

  afterEach(() => {
    for (const proxy of proxies) proxy.destroy();
    proxies.length = 0;
    vi.unstubAllGlobals();
  });

  const authorize = async (state?: string, consentRequired = false) => {
    const proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl: BASE_URL,
      consentRequired,
      enableTokenSwap: false,
      tokenStorage: new MemoryTokenStorage(),
      upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
      upstreamClientId: "upstream-client-id",
      upstreamClientSecret: "upstream-client-secret",
      upstreamTokenEndpoint: "https://provider.com/oauth/token",
    });
    proxies.push(proxy);

    const { client_id } = await proxy.registerClient({
      redirect_uris: [CALLBACK_URL],
    });
    const response = await proxy.authorize({
      client_id,
      code_challenge: PKCEUtils.generateChallenge(
        PKCEUtils.generateVerifier(),
        "S256",
      ),
      code_challenge_method: "S256",
      redirect_uri: CALLBACK_URL,
      response_type: "code",
      ...(state !== undefined && { state }),
    });
    return { proxy, response };
  };

  /** Completes /oauth/callback with the given upstream result. */
  const callback = async (upstreamResult: string, state?: string) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({ access_token: "upstream", token_type: "Bearer" }),
      ),
    );
    const { proxy, response } = await authorize(state);
    const transactionId = location(response).searchParams.get("state")!;
    return location(
      await proxy.handleCallback(
        new Request(
          `${BASE_URL}/oauth/callback?${upstreamResult}&state=${transactionId}`,
        ),
      ),
    ).searchParams;
  };

  const denyConsent = async (state?: string) => {
    const { proxy, response } = await authorize(state, true);
    const transactionId = /name="transaction_id" value="([^"]+)"/.exec(
      await response.text(),
    )![1];
    return location(
      await proxy.handleConsent(
        new Request(`${BASE_URL}/oauth/consent`, {
          body: new URLSearchParams({
            action: "deny",
            transaction_id: transactionId,
          }),
          headers: {
            Cookie: response.headers.get("Set-Cookie")?.split(";")[0] ?? "",
          },
          method: "POST",
        }),
      ),
    ).searchParams;
  };

  const redirects = [
    { name: "success", run: (s?: string) => callback("code=upstream-code", s) },
    {
      name: "upstream error",
      run: (s?: string) => callback("error=access_denied", s),
    },
    { name: "denied consent", run: denyConsent },
  ];

  describe.each(redirects)("$name redirect", ({ name, run }) => {
    it.each([
      { label: "missing", state: undefined },
      { label: "empty", state: "" },
    ])("omits state when the request's is $label", async ({ state }) => {
      const params = await run(state);

      expect(params.has(name === "success" ? "code" : "error")).toBe(true);
      expect(params.has("state")).toBe(false);
    });

    it("returns the client's state unchanged", async () => {
      expect((await run("client-state&=")).get("state")).toBe("client-state&=");
    });
  });
});
