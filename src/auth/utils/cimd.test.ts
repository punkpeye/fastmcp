/**
 * Client ID Metadata Document (CIMD) resolver tests
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { resolveCimdClient } from "./cimd.js";

const CLIENT_ID = "https://client.example.com/oauth/client-metadata.json";
const REDIRECT_URI = "http://127.0.0.1:33418/";

const alwaysAllow = () => true;
const alwaysDeny = () => false;

function mockFetchOnce(body: unknown, init: ResponseInit = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(typeof body === "string" ? body : JSON.stringify(body), {
          headers: { "Content-Type": "application/json" },
          status: 200,
          ...init,
        }),
    ),
  );
}

function validDocument(overrides: Record<string, unknown> = {}) {
  return {
    client_id: CLIENT_ID,
    client_name: "Example Client",
    redirect_uris: [REDIRECT_URI],
    ...overrides,
  };
}

describe("resolveCimdClient", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("resolves a valid document into a ProxyDCRClient", async () => {
    mockFetchOnce(validDocument());

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );

    expect(client).not.toBeNull();
    expect(client?.clientId).toBe(CLIENT_ID);
    expect(client?.callbackUrl).toBe(REDIRECT_URI);
    expect(client?.redirectUris).toEqual([REDIRECT_URI]);
    expect(client?.clientSecret).toBeUndefined();
    expect(client?.metadata?.client_name).toBe("Example Client");
    // Marks it as a public client, which the proxy holds to S256 PKCE.
    expect(client?.source).toBe("cimd");
    expect(client?.expiresAt).toBeInstanceOf(Date);
  });

  it("only reads recognised metadata fields, ignoring unknown ones", async () => {
    mockFetchOnce(
      validDocument({
        application_type: "native",
        token_endpoint_auth_method: "none",
      }),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );

    expect(client?.metadata).not.toHaveProperty("application_type");
    expect(client?.metadata).not.toHaveProperty("token_endpoint_auth_method");
  });

  it("rejects a client_id that is not a URL at all", async () => {
    const client = await resolveCimdClient(
      "not-a-url",
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("rejects a non-HTTPS client_id", async () => {
    const client = await resolveCimdClient(
      "http://client.example.com/client-metadata.json",
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("rejects a client_id with a query string", async () => {
    const client = await resolveCimdClient(
      `${CLIENT_ID}?x=1`,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it.each([
    "https://localhost/client.json",
    "https://127.0.0.1/client.json",
    "https://169.254.169.254/client.json",
    "https://10.0.0.5/client.json",
    "https://192.168.1.5/client.json",
    "https://172.16.0.5/client.json",
    "https://[::1]/client.json",
    "https://[::]/client.json",
    "https://[fe80::1]/client.json",
    "https://[fc00::1]/client.json",
    "https://[fd12:3456::1]/client.json",
    "https://[::ffff:127.0.0.1]/client.json",
    "https://[::ffff:169.254.169.254]/client.json",
    "https://127.0.0.2/client.json",
    "https://127.255.255.254/client.json",
    "https://[::ffff:127.1.2.3]/client.json",
    "https://localhost./client.json",
    "https://client.localhost/client.json",
    "https://0.1.2.3/client.json",
    "https://100.64.0.1/client.json",
    "https://100.100.100.200/client.json",
    "https://100.127.255.254/client.json",
    "https://[64:ff9b::169.254.169.254]/client.json",
    "https://[64:ff9b::127.0.0.1]/client.json",
    "https://[64:ff9b::10.0.0.1]/client.json",
    "https://[64:ff9b:1::1]/client.json",
    "https://[::ffff:0:127.0.0.1]/client.json",
    "https://[::ffff:0:169.254.169.254]/client.json",
    "https://[2002:a9fe:a9fe::1]/client.json",
    "https://[2002:7f00:0001::1]/client.json",
    "https://[2001:0000:4136:e378:8000:63bf:5601:5601]/client.json",
    "https://[2001:0000:7f00:0001:8000:63bf:f7f7:f7f7]/client.json",
  ])(
    "rejects a loopback or private-range host without fetching it (%s)",
    async (loopbackClientId) => {
      const fetchSpy = vi.fn();
      vi.stubGlobal("fetch", fetchSpy);

      const client = await resolveCimdClient(
        loopbackClientId,
        REDIRECT_URI,
        alwaysAllow,
      );

      expect(client).toBeNull();
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it.each([
    "https://100.63.255.255/client.json",
    "https://100.128.0.1/client.json",
    "https://[64:ff9b::8.8.8.8]/client.json",
    "https://[::ffff:0:8.8.8.8]/client.json",
    "https://[2002:0808:0808::1]/client.json",
    "https://[2001:0000:4136:e378:8000:63bf:f7f7:f7f7]/client.json",
  ])("fetches a public host outside private ranges (%s)", async (clientId) => {
    const fetchSpy = vi.fn(async () => new Response(null, { status: 404 }));
    vi.stubGlobal("fetch", fetchSpy);

    await resolveCimdClient(clientId, REDIRECT_URI, alwaysAllow);

    expect(fetchSpy).toHaveBeenCalledOnce();
  });

  it("throws when the fetch fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("network error");
      }),
    );

    await expect(
      resolveCimdClient(CLIENT_ID, REDIRECT_URI, alwaysAllow),
    ).rejects.toThrow("network error");
  });

  it("throws when the body fails to arrive", async () => {
    const body = new ReadableStream({
      pull() {
        throw new Error("connection reset");
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body)),
    );

    await expect(
      resolveCimdClient(CLIENT_ID, REDIRECT_URI, alwaysAllow),
    ).rejects.toThrow("connection reset");
  });

  it.each([408, 429, 500, 503])("throws on a %s response", async (status) => {
    mockFetchOnce(validDocument(), { status });

    await expect(
      resolveCimdClient(CLIENT_ID, REDIRECT_URI, alwaysAllow),
    ).rejects.toThrow(`HTTP ${status}`);
  });

  it("rejects a redirect without following it", async () => {
    mockFetchOnce("", {
      headers: { location: "https://elsewhere.example.com/client.json" },
      status: 302,
    });

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );

    expect(client).toBeNull();
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      CLIENT_ID,
      expect.objectContaining({ redirect: "manual" }),
    );
  });

  it("rejects a non-2xx response", async () => {
    mockFetchOnce(validDocument(), { status: 404 });

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("cancels the response body on a non-2xx response", async () => {
    let cancelled = false;
    const body = new ReadableStream({
      cancel() {
        cancelled = true;
      },
      pull(controller) {
        controller.enqueue(new TextEncoder().encode("ignored"));
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body, { status: 404 })),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );

    expect(client).toBeNull();
    // Node will not free the socket until the unread body is cancelled.
    expect(cancelled).toBe(true);
  });

  it("cancels the response body when rejecting via Content-Length", async () => {
    let cancelled = false;
    const body = new ReadableStream({
      cancel() {
        cancelled = true;
      },
      pull() {
        throw new Error("body should not be read");
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(body, {
            headers: { "content-length": "999999" },
            status: 200,
          }),
      ),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );

    expect(client).toBeNull();
    expect(cancelled).toBe(true);
  });

  it("rejects a response body that is not valid JSON", async () => {
    mockFetchOnce("not json");

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("rejects a response larger than the size cap", async () => {
    mockFetchOnce(validDocument({ client_name: "x".repeat(100_000) }));

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("rejects via the Content-Length header without reading the body", async () => {
    const body = new ReadableStream({
      pull() {
        throw new Error("body should not be read");
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(body, {
            headers: { "content-length": "999999" },
            status: 200,
          }),
      ),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("cancels the stream once the size cap is exceeded, instead of buffering the full body", async () => {
    const chunk = new TextEncoder().encode("x".repeat(40_000));
    let pullCount = 0;
    let cancelled = false;
    const body = new ReadableStream({
      cancel() {
        cancelled = true;
      },
      pull(controller) {
        pullCount += 1;
        controller.enqueue(chunk);
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(body, { status: 200 })),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );

    expect(client).toBeNull();
    expect(cancelled).toBe(true);
    // 40_000 then 80_000 > CIMD_MAX_RESPONSE_BYTES: stops within a couple of
    // chunks rather than continuing to buffer an effectively unbounded body.
    expect(pullCount).toBeLessThanOrEqual(3);
  });

  it("rejects a document whose client_id does not match the fetch URL", async () => {
    mockFetchOnce(
      validDocument({ client_id: "https://attacker.example.com/client.json" }),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("rejects a document with no redirect_uris", async () => {
    mockFetchOnce(validDocument({ redirect_uris: [] }));

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("rejects a document whose redirect_uris does not include the requested redirect_uri", async () => {
    mockFetchOnce(
      validDocument({ redirect_uris: ["http://127.0.0.1:33418/elsewhere"] }),
    );

    const client = await resolveCimdClient(
      CLIENT_ID,
      REDIRECT_URI,
      alwaysAllow,
    );
    expect(client).toBeNull();
  });

  it("accepts a document when requestedRedirectUri is omitted (token-exchange call sites)", async () => {
    mockFetchOnce(validDocument());

    const client = await resolveCimdClient(CLIENT_ID, undefined, alwaysAllow);
    expect(client).not.toBeNull();
  });

  it("rejects every redirect_uri that fails the caller's allow-list check", async () => {
    mockFetchOnce(validDocument());

    const client = await resolveCimdClient(CLIENT_ID, REDIRECT_URI, alwaysDeny);
    expect(client).toBeNull();
  });

  it("resolves to null even for a malformed URL constructor edge case", async () => {
    await expect(
      resolveCimdClient("https://", REDIRECT_URI, alwaysAllow),
    ).resolves.toBeNull();
  });
});
