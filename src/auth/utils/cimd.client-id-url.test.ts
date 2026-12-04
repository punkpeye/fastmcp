/**
 * draft-ietf-oauth-client-id-metadata-document §3: a client identifier URL
 * MUST NOT contain a userinfo component, single-dot or double-dot path
 * components, or a fragment component, and MUST contain a path component
 * other than "/".
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { resolveCimdClient } from "./cimd.js";

const REDIRECT_URI = "http://127.0.0.1:33418/";

/** Serves a document that names the requested URL as its own client_id. */
function serveSelfConsistentDocument() {
  const fetchSpy = vi.fn(
    async (input: unknown) =>
      new Response(
        JSON.stringify({
          client_id: String(input),
          redirect_uris: [REDIRECT_URI],
        }),
        { headers: { "Content-Type": "application/json" }, status: 200 },
      ),
  );
  vi.stubGlobal("fetch", fetchSpy);
  return fetchSpy;
}

describe("resolveCimdClient client_id URL rules", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it.each([
    "https://client.example.com/client.json#frag",
    "https://client.example.com/client.json#",
  ])("rejects a client_id with a fragment (%s)", async (clientId) => {
    const fetchSpy = serveSelfConsistentDocument();

    const client = await resolveCimdClient(clientId, REDIRECT_URI, () => true);

    expect(client).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each([
    "https://client.example.com/./client.json",
    "https://client.example.com/oauth/../client.json",
    "https://client.example.com/oauth/%2e%2e/client.json",
    "https://client.example.com/oauth/.%2E/client.json",
    "https://client.example.com/oauth/..",
    "https://client.example.com/oauth\\..\\client.json",
    "https://client.example.com/oauth/b/..?",
    "https://client.example.com/oauth/.\t./client.json",
    "https://client.example.com/oauth/.\n./client.json",
    "https://client.example.com/oauth/b/.. ",
  ])("rejects a client_id with a dot path segment (%j)", async (clientId) => {
    const fetchSpy = serveSelfConsistentDocument();

    const client = await resolveCimdClient(clientId, REDIRECT_URI, () => true);

    expect(client).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each([
    "https://client.example.com/client.json?",
    "https:client.example.com/client.json",
    "https:/client.example.com/client.json",
    "https:\\\\client.example.com/client.json",
  ])(
    "rejects a client_id the URL parser would rewrite (%s)",
    async (clientId) => {
      const fetchSpy = serveSelfConsistentDocument();

      const client = await resolveCimdClient(
        clientId,
        REDIRECT_URI,
        () => true,
      );

      expect(client).toBeNull();
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it.each([
    "https://user:pass@client.example.com/client.json",
    "https://user@client.example.com/client.json",
    "https://@client.example.com/client.json",
  ])("rejects a client_id with userinfo (%s)", async (clientId) => {
    const fetchSpy = serveSelfConsistentDocument();

    const client = await resolveCimdClient(clientId, REDIRECT_URI, () => true);

    expect(client).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each(["https://client.example.com/", "https://client.example.com"])(
    "rejects a client_id whose path is only / (%s)",
    async (clientId) => {
      const fetchSpy = serveSelfConsistentDocument();

      const client = await resolveCimdClient(
        clientId,
        REDIRECT_URI,
        () => true,
      );

      expect(client).toBeNull();
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it.each([
    "https://client.example.com/client.json",
    "https://client.example.com/.well-known/client.json",
    "https://client.example.com/users/@me/client.json",
    "https://client.example.com/v1.2/client..json",
  ])(
    "still resolves a client_id that follows these rules (%s)",
    async (clientId) => {
      serveSelfConsistentDocument();

      const client = await resolveCimdClient(
        clientId,
        REDIRECT_URI,
        () => true,
      );

      expect(client?.clientId).toBe(clientId);
    },
  );
});
