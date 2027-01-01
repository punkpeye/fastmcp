import { OAuthClientInformationFullSchema } from "@modelcontextprotocol/sdk/shared/auth.js";
import { afterEach, describe, expect, it } from "vitest";

import type { DCRRequest, TokenStorage } from "./types.js";

import { OAuthProxy } from "./OAuthProxy.js";
import { MemoryTokenStorage } from "./utils/tokenStore.js";

const CALLBACK_URL = "https://client.example.com/callback";

/** A client that writes null for every field it has no value for. */
const REGISTRATION = {
  client_name: "Example Client",
  client_uri: null,
  contacts: null,
  grant_types: null,
  jwks: null,
  jwks_uri: null,
  logo_uri: null,
  policy_uri: null,
  redirect_uris: [CALLBACK_URL],
  response_types: null,
  scope: null,
  software_id: null,
  software_version: null,
  token_endpoint_auth_method: null,
  tos_uri: null,
} as unknown as DCRRequest;

describe("OAuthProxy client registration with null metadata", () => {
  const proxies: OAuthProxy[] = [];

  afterEach(() => {
    for (const proxy of proxies.splice(0)) proxy.destroy();
  });

  const createProxy = (tokenStorage: TokenStorage) => {
    const proxy = new OAuthProxy({
      allowedRedirectUriPatterns: ["https://client.example.com/*"],
      baseUrl: "https://proxy.example.com",
      consentRequired: false,
      encryptionKey: "shared-encryption-key",
      tokenStorage,
      upstreamAuthorizationEndpoint: "https://provider.example.com/authorize",
      upstreamClientId: "upstream-client",
      upstreamClientSecret: "upstream-secret",
      upstreamTokenEndpoint: "https://provider.example.com/token",
    });

    proxies.push(proxy);

    return proxy;
  };

  it("still knows the client after a restart", async () => {
    const tokenStorage = new MemoryTokenStorage();
    const { client_id } =
      await createProxy(tokenStorage).registerClient(REGISTRATION);

    // A new proxy on the same storage, as after a restart or on another host.
    const response = await createProxy(tokenStorage).authorize({
      client_id,
      redirect_uri: CALLBACK_URL,
      response_type: "code",
    });

    expect(response.status).toBe(302);
  });

  it("leaves the fields out of the response", async () => {
    const response = await createProxy(new MemoryTokenStorage()).registerClient(
      REGISTRATION,
    );
    const body: unknown = JSON.parse(JSON.stringify(response));

    expect(Object.values(body as object)).not.toContain(null);
    // What the MCP SDK's client reads the response with.
    expect(OAuthClientInformationFullSchema.parse(body)).toMatchObject({
      client_id: response.client_id,
      client_name: "Example Client",
      grant_types: ["authorization_code", "refresh_token"],
      redirect_uris: [CALLBACK_URL],
      token_endpoint_auth_method: "client_secret_basic",
    });
  });
});
