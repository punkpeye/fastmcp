import type { AddressInfo } from "net";

import { createServer } from "http";
import { setTimeout as delay } from "timers/promises";
import { expect, test, vi } from "vitest";

import { DiscoveryDocumentCache } from "./DiscoveryDocumentCache.js";

test("caches discovery documents", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = {
    issuer: "https://auth.example.com",
    jwks_uri: "https://auth.example.com/.well-known/jwks.json",
  };
  // mock fetch
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    json: async () => mockResponse,
    ok: true,
  } as Response);
  // first call should fetch
  const result1 = await cache.get(testUrl);

  expect(result1).toEqual(mockResponse);
  expect(fetchSpy).toHaveBeenCalledTimes(1);

  // second call should use cache
  const result2 = await cache.get(testUrl);

  expect(result2).toEqual(mockResponse);
  expect(fetchSpy).toHaveBeenCalledTimes(1); // still 1, not 2

  fetchSpy.mockRestore();
});

test("respects TTL and refetches after expiration", async () => {
  const cache = new DiscoveryDocumentCache({ ttl: 100 }); // 100ms TTL
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse1 = {
    issuer: "https://auth.example.com",
    version: 1,
  };
  const mockResponse2 = {
    issuer: "https://auth.example.com",
    version: 2,
  };
  const fetchSpy = vi
    .spyOn(global, "fetch")
    .mockResolvedValueOnce({
      json: async () => mockResponse1,
      ok: true,
    } as Response)
    .mockResolvedValueOnce({
      json: async () => mockResponse2,
      ok: true,
    } as Response);
  // first call
  const result1 = await cache.get(testUrl);

  expect(result1).toEqual(mockResponse1);
  expect(fetchSpy).toHaveBeenCalledTimes(1);

  // wait for TTL to expire
  await delay(150);

  // second call should refetch
  const result2 = await cache.get(testUrl);

  expect(result2).toEqual(mockResponse2);
  expect(fetchSpy).toHaveBeenCalledTimes(2);

  fetchSpy.mockRestore();
});

test("throws error on failed fetch", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    ok: false,
    status: 404,
    statusText: "Not Found",
  } as Response);

  await expect(cache.get(testUrl)).rejects.toThrow(
    "Failed to fetch discovery document from https://auth.example.com/.well-known/openid-configuration: 404 Not Found",
  );

  fetchSpy.mockRestore();
});

test("clears specific URL from cache", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };
  const fetchSpy = vi
    .spyOn(global, "fetch")
    .mockResolvedValueOnce({
      json: async () => mockResponse,
      ok: true,
    } as Response)
    .mockResolvedValueOnce({
      json: async () => mockResponse,
      ok: true,
    } as Response);

  // fetch and cache
  await cache.get(testUrl);

  expect(cache.has(testUrl)).toBe(true);
  expect(cache.size).toBe(1);

  // clear the specific URL
  cache.clear(testUrl);

  expect(cache.has(testUrl)).toBe(false);
  expect(cache.size).toBe(0);

  // next fetch should hit the network again
  await cache.get(testUrl);

  expect(fetchSpy).toHaveBeenCalledTimes(2);

  fetchSpy.mockRestore();
});

test("clears all cached documents", async () => {
  const cache = new DiscoveryDocumentCache();
  const url1 = "https://auth1.example.com/.well-known/openid-configuration";
  const url2 = "https://auth2.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValue({
    json: async () => mockResponse,
    ok: true,
  } as Response);

  // fetch and cache both URLs
  await cache.get(url1);
  await cache.get(url2);

  expect(cache.size).toBe(2);

  // clear all
  cache.clear();

  expect(cache.size).toBe(0);
  expect(cache.has(url1)).toBe(false);
  expect(cache.has(url2)).toBe(false);

  fetchSpy.mockRestore();
});

test("clear(url) prevents an in-flight fetch from repopulating the cache", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const staleDocument = { issuer: "https://stale.example.com" };
  const freshDocument = { issuer: "https://fresh.example.com" };
  let resolveFirstFetch!: (response: Response) => void;
  let resolveSecondFetch!: (response: Response) => void;
  const firstFetch = new Promise<Response>((resolve) => {
    resolveFirstFetch = resolve;
  });
  const secondFetch = new Promise<Response>((resolve) => {
    resolveSecondFetch = resolve;
  });
  const fetchSpy = vi
    .spyOn(global, "fetch")
    .mockReturnValueOnce(firstFetch)
    .mockReturnValueOnce(secondFetch);

  const staleRequest = cache.get(testUrl);

  cache.clear(testUrl);
  const freshRequest = cache.get(testUrl);
  resolveFirstFetch({
    json: async () => staleDocument,
    ok: true,
  } as Response);

  await expect(staleRequest).resolves.toEqual(staleDocument);
  const coalescedRequest = cache.get(testUrl);

  expect(fetchSpy).toHaveBeenCalledTimes(2);
  resolveSecondFetch({
    json: async () => freshDocument,
    ok: true,
  } as Response);
  await expect(freshRequest).resolves.toEqual(freshDocument);
  await expect(coalescedRequest).resolves.toEqual(freshDocument);
  expect(await cache.get(testUrl)).toEqual(freshDocument);
  expect(fetchSpy).toHaveBeenCalledTimes(2);

  fetchSpy.mockRestore();
});

test("clear() prevents in-flight fetches from repopulating the cache", async () => {
  const cache = new DiscoveryDocumentCache();
  const url1 = "https://auth1.example.com/.well-known/openid-configuration";
  const url2 = "https://auth2.example.com/.well-known/openid-configuration";
  const resolvers = new Map<string, Array<(response: Response) => void>>();
  const fetchSpy = vi.spyOn(global, "fetch").mockImplementation(
    (input) =>
      new Promise<Response>((resolve) => {
        const url = String(input);
        resolvers.set(url, [...(resolvers.get(url) ?? []), resolve]);
      }),
  );

  const staleRequest1 = cache.get(url1);
  const staleRequest2 = cache.get(url2);

  cache.clear();
  const freshRequest1 = cache.get(url1);
  const freshRequest2 = cache.get(url2);
  resolvers.get(url1)?.[0]?.({
    json: async () => ({ issuer: "https://auth1.example.com" }),
    ok: true,
  } as Response);
  resolvers.get(url2)?.[0]?.({
    json: async () => ({ issuer: "https://auth2.example.com" }),
    ok: true,
  } as Response);
  resolvers.get(url1)?.[1]?.({
    json: async () => ({ issuer: "https://fresh-auth1.example.com" }),
    ok: true,
  } as Response);
  resolvers.get(url2)?.[1]?.({
    json: async () => ({ issuer: "https://fresh-auth2.example.com" }),
    ok: true,
  } as Response);

  await Promise.all([staleRequest1, staleRequest2]);
  await expect(freshRequest1).resolves.toEqual({
    issuer: "https://fresh-auth1.example.com",
  });
  await expect(freshRequest2).resolves.toEqual({
    issuer: "https://fresh-auth2.example.com",
  });
  expect(fetchSpy).toHaveBeenCalledTimes(4);
  expect(cache.size).toBe(2);

  fetchSpy.mockRestore();
});

test("has() returns false for expired entries", async () => {
  const cache = new DiscoveryDocumentCache({ ttl: 100 }); // 100ms TTL
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    json: async () => mockResponse,
    ok: true,
  } as Response);

  // fetch and cache
  await cache.get(testUrl);

  expect(cache.has(testUrl)).toBe(true);

  // wait for expiration
  await delay(150);

  // has() should return false and clean up expired entry
  expect(cache.has(testUrl)).toBe(false);
  expect(cache.size).toBe(0);

  fetchSpy.mockRestore();
});

test("uses default TTL of 1 hour", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    json: async () => mockResponse,
    ok: true,
  } as Response);

  await cache.get(testUrl);
  await delay(100); // the cache should still be valid for a long time

  expect(cache.has(testUrl)).toBe(true);

  fetchSpy.mockRestore();
});

test("supports custom TTL values", async () => {
  const cache = new DiscoveryDocumentCache({ ttl: 50 }); // 50ms
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    json: async () => mockResponse,
    ok: true,
  } as Response);

  await cache.get(testUrl);
  await delay(25); // before TTL expires

  expect(cache.has(testUrl)).toBe(true);

  await delay(50); // after TTL expires

  expect(cache.has(testUrl)).toBe(false);

  fetchSpy.mockRestore();
});

test("caches multiple different URLs independently", async () => {
  const cache = new DiscoveryDocumentCache();
  const url1 = "https://auth1.example.com/.well-known/openid-configuration";
  const url2 = "https://auth2.example.com/.well-known/openid-configuration";
  const mockResponse1 = { issuer: "https://auth1.example.com" };
  const mockResponse2 = { issuer: "https://auth2.example.com" };
  const fetchSpy = vi
    .spyOn(global, "fetch")
    .mockResolvedValueOnce({
      json: async () => mockResponse1,
      ok: true,
    } as Response)
    .mockResolvedValueOnce({
      json: async () => mockResponse2,
      ok: true,
    } as Response);
  const result1 = await cache.get(url1);
  const result2 = await cache.get(url2);

  expect(result1).toEqual(mockResponse1);
  expect(result2).toEqual(mockResponse2);
  expect(cache.size).toBe(2);
  expect(fetchSpy).toHaveBeenCalledTimes(2);

  fetchSpy.mockRestore();
});

test("coalesces concurrent requests to prevent duplicate fetches", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };

  let fetchCallCount = 0;

  const fetchSpy = vi.spyOn(global, "fetch").mockImplementation(async () => {
    fetchCallCount++;

    await delay(100); // simulate network delay
    return {
      json: async () => mockResponse,
      ok: true,
    } as Response;
  });

  // make 5 concurrent requests
  const promises = Array.from({ length: 5 }, () => cache.get(testUrl));
  const results = await Promise.all(promises);

  // all should return the same data
  results.forEach((result) => {
    expect(result).toEqual(mockResponse);
  });

  // but fetch should only be called once
  expect(fetchCallCount).toBe(1);
  expect(cache.size).toBe(1);

  fetchSpy.mockRestore();
});

test("calculates TTL after fetch completes, not before", async () => {
  const cache = new DiscoveryDocumentCache({ ttl: 1000 }); // 1 second TTL
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };
  const fetchSpy = vi.spyOn(global, "fetch").mockImplementation(async () => {
    await delay(500); // simulate slow network - 500ms

    return {
      json: async () => mockResponse,
      ok: true,
    } as Response;
  });

  const startTime = Date.now();

  await cache.get(testUrl);

  const fetchDuration = Date.now() - startTime;

  // verify fetch took around 500ms
  expect(fetchDuration).toBeGreaterThanOrEqual(450);

  // wait 600ms (less than TTL of 1000ms)
  await delay(600);

  // should still be cached (TTL is 1000ms from when fetch completed, not started)
  expect(cache.has(testUrl)).toBe(true);

  // should use cache, not fetch again
  await cache.get(testUrl);

  expect(fetchSpy).toHaveBeenCalledTimes(1);

  fetchSpy.mockRestore();
});

test("handles concurrent requests with slow fetch correctly", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const mockResponse = { issuer: "https://auth.example.com" };

  let fetchCallCount = 0;

  const fetchSpy = vi.spyOn(global, "fetch").mockImplementation(async () => {
    fetchCallCount++;

    await delay(200); // slow fetch

    return {
      json: async () => mockResponse,
      ok: true,
    } as Response;
  });

  // start first request
  const promise1 = cache.get(testUrl);

  // start second request after 50ms
  // (while first is still in flight)

  await delay(50);

  const promise2 = cache.get(testUrl);
  // both should resolve with the same data
  const [result1, result2] = await Promise.all([promise1, promise2]);

  expect(result1).toEqual(mockResponse);
  expect(result2).toEqual(mockResponse);
  expect(fetchCallCount).toBe(1); // should only fetch once

  fetchSpy.mockRestore();
});

test("times out when the upstream discovery endpoint hangs", async () => {
  const cache = new DiscoveryDocumentCache({ timeoutMs: 50 });
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  // simulate an upstream that never answers: the promise only rejects when
  // the caller's AbortSignal fires, mirroring an in-flight fetch abort
  const fetchSpy = vi.spyOn(global, "fetch").mockImplementation(
    (_input, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("The operation timed out.", "TimeoutError"));
        });
      }),
  );

  await expect(cache.get(testUrl)).rejects.toThrow(
    `Failed to fetch discovery document from ${testUrl}: timed out after 50ms`,
  );

  fetchSpy.mockRestore();
});

test.each([Infinity, 2 ** 31])(
  "waits for a slow discovery endpoint with timeoutMs %s",
  async (timeoutMs) => {
    const cache = new DiscoveryDocumentCache({ timeoutMs });
    const testUrl = "https://auth.example.com/.well-known/openid-configuration";
    // the endpoint answers after 50 ms unless the fetch is aborted first
    const fetchSpy = vi.spyOn(global, "fetch").mockImplementation(
      (_input, init) =>
        new Promise<Response>((resolve, reject) => {
          const timer = setTimeout(
            () =>
              resolve({
                json: async () => ({ issuer: "https://auth.example.com" }),
                ok: true,
              } as Response),
            50,
          );

          init?.signal?.addEventListener("abort", () => {
            clearTimeout(timer);
            reject(init?.signal?.reason);
          });
        }),
    );

    await expect(cache.get(testUrl)).resolves.toEqual({
      issuer: "https://auth.example.com",
    });

    fetchSpy.mockRestore();
  },
);

test("passes an AbortSignal to the discovery fetch", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    json: async () => ({}),
    ok: true,
  } as Response);

  await cache.get(testUrl);

  const init = fetchSpy.mock.calls[0]?.[1];

  expect(init?.signal).toBeInstanceOf(AbortSignal);

  fetchSpy.mockRestore();
});

test("cancels the unread body of a failed discovery fetch", async () => {
  const cache = new DiscoveryDocumentCache();
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  // Throwing on a non-2xx response without reading the body strands the
  // socket behind it until GC, so the body has to be cancelled first.
  const cancel = vi.fn(async () => undefined);
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    body: { cancel },
    ok: false,
    status: 503,
    statusText: "Service Unavailable",
  } as unknown as Response);

  await expect(cache.get(testUrl)).rejects.toThrow(
    `Failed to fetch discovery document from ${testUrl}: 503 Service Unavailable`,
  );

  expect(cancel).toHaveBeenCalledOnce();

  fetchSpy.mockRestore();
});

test("times out with a normalized message when the response body stalls after headers", async () => {
  let sentHeaders = false;
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"issuer":');
    sentHeaders = true;
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });

  try {
    const { port } = server.address() as AddressInfo;
    const url = `http://127.0.0.1:${port}/.well-known/openid-configuration`;
    const cache = new DiscoveryDocumentCache({ timeoutMs: 250 });

    await expect(cache.get(url)).rejects.toThrow(
      `Failed to fetch discovery document from ${url}: timed out after 250ms`,
    );
    expect(sentHeaders).toBe(true);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }
});

test("does not mask non-timeout JSON parse errors as timeouts", async () => {
  const cache = new DiscoveryDocumentCache({ timeoutMs: 500 });
  const testUrl = "https://auth.example.com/.well-known/openid-configuration";
  const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValueOnce({
    json: async () => {
      throw new SyntaxError("Unexpected token < in JSON");
    },
    ok: true,
  } as unknown as Response);

  await expect(cache.get(testUrl)).rejects.toThrow(SyntaxError);

  fetchSpy.mockRestore();
});

test.each([
  [1500.5, 1500],
  [-5, 0],
  [Number.NaN, 10000],
])(
  "normalizes discovery timeoutMs %s to %s before AbortSignal.timeout",
  async (timeoutMs, expected) => {
    const cache = new DiscoveryDocumentCache({ timeoutMs });
    const testUrl = "https://auth.example.com/.well-known/openid-configuration";
    const timeoutSpy = vi.spyOn(AbortSignal, "timeout");
    const fetchSpy = vi.spyOn(global, "fetch").mockResolvedValue({
      json: async () => ({ issuer: "https://auth.example.com" }),
      ok: true,
    } as Response);

    await cache.get(testUrl);

    expect(timeoutSpy).toHaveBeenCalledWith(expected);
    timeoutSpy.mockRestore();
    fetchSpy.mockRestore();
  },
);
