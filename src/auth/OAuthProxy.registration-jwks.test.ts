/**
 * RFC 7591 §2: the "jwks_uri" and "jwks" client metadata parameters MUST NOT
 * both be present in the same registration request or response.
 */

import { afterEach, describe, expect, it } from "vitest";

import { OAuthProxy } from "./OAuthProxy.js";
import { MemoryTokenStorage } from "./utils/tokenStore.js";

const CALLBACK_URL = "https://client.example.com/callback";

describe("OAuthProxy client registration key set", () => {
  const proxies: OAuthProxy[] = [];

  afterEach(() => {
    for (const proxy of proxies.splice(0)) proxy.destroy();
  });

  const createProxy = () => {
    const tokenStorage = new MemoryTokenStorage();
    const proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl: "https://proxy.example.com",
      encryptionKey: false,
      tokenStorage,
      upstreamAuthorizationEndpoint: "https://provider.example.com/authorize",
      upstreamClientId: "upstream-client",
      upstreamClientSecret: "upstream-secret",
      upstreamTokenEndpoint: "https://provider.example.com/token",
    });

    proxies.push(proxy);

    return { proxy, tokenStorage };
  };

  it("refuses a registration that sends both jwks and jwks_uri", async () => {
    const { proxy, tokenStorage } = createProxy();

    await expect(
      proxy.registerClient({
        jwks: { keys: [] },
        jwks_uri: "https://client.example.com/jwks.json",
        redirect_uris: [CALLBACK_URL],
      }),
    ).rejects.toMatchObject({
      code: "invalid_client_metadata",
      description: "jwks and jwks_uri must not both be present",
    });

    expect(tokenStorage.size()).toBe(0);
  });

  it.each([
    ["jwks", { jwks: { keys: [] } }],
    ["jwks_uri", { jwks_uri: "https://client.example.com/jwks.json" }],
  ])("still registers a client that sends only %s", async (_, metadata) => {
    const { proxy } = createProxy();

    const response = await proxy.registerClient({
      ...metadata,
      redirect_uris: [CALLBACK_URL],
    });

    expect(response).toMatchObject(metadata);
  });

  it("still registers a client that sends null for both", async () => {
    const { proxy, tokenStorage } = createProxy();

    // A JSON request body can carry null for an absent field.
    await proxy.registerClient(
      JSON.parse(
        JSON.stringify({
          jwks: null,
          jwks_uri: null,
          redirect_uris: [CALLBACK_URL],
        }),
      ),
    );

    expect(tokenStorage.size()).toBe(1);
  });
});
