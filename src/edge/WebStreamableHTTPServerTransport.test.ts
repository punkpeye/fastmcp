import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  LATEST_PROTOCOL_VERSION,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";

import { WebStreamableHTTPServerTransport } from "./WebStreamableHTTPServerTransport.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type JsonResponse = any;

type TransportInternals = {
  _jsonResponseCollectors: Map<string, unknown>;
  _replaysInFlight: { size: number };
  _requestToStreamMapping: Map<number | string, string>;
  _standaloneStreamOpened: boolean;
  _streamMapping: Map<string, { terminate: () => Promise<void> }>;
};

/** Let a settled `writer.closed` run its cleanup before asserting on it. */
const flushMicrotasks = () => new Promise((resolve) => setTimeout(resolve, 0));

const createGetRequest = (lastEventId?: string, sessionId = "test-session") =>
  new Request("http://localhost/mcp", {
    headers: {
      Accept: "text/event-stream",
      "mcp-session-id": sessionId,
      ...(lastEventId ? { "last-event-id": lastEventId } : {}),
    },
  });

const createDeleteRequest = (sessionId = "test-session") =>
  new Request("http://localhost/mcp", {
    headers: { "mcp-session-id": sessionId },
    method: "DELETE",
  });

const createPostRequest = (body: unknown, accept: string, sessionId?: string) =>
  new Request("http://localhost/mcp", {
    body: JSON.stringify(body),
    headers: {
      Accept: accept,
      "Content-Type": "application/json",
      ...(sessionId ? { "mcp-session-id": sessionId } : {}),
    },
    method: "POST",
  });

const createInitializeRequest = (accept: string, sessionId?: string) =>
  createPostRequest(
    {
      id: 1,
      jsonrpc: "2.0",
      method: "initialize",
      params: {
        capabilities: {},
        clientInfo: { name: "test-client", version: "1.0.0" },
        protocolVersion: LATEST_PROTOCOL_VERSION,
      },
    },
    accept,
    sessionId,
  );

const createServer = () =>
  new Server({ name: "TestServer", version: "1.0.0" }, { capabilities: {} });

/**
 * Server whose only tool answers after `delayMs`, i.e. well after the tick that
 * dispatching the request runs on.
 */
const createSlowToolServer = (delayMs: number) => {
  const server = new Server(
    { name: "TestServer", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    return { content: [{ text: `done:${request.params.name}`, type: "text" }] };
  });
  return server;
};

/**
 * Server whose only tool never answers on its own: the request stays open until
 * something aborts it, which is what a client cancellation or a terminated
 * session does.
 */
const createHangingToolServer = () => {
  const server = new Server(
    { name: "TestServer", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(CallToolRequestSchema, (_request, extra) => {
    return new Promise<never>((_resolve, reject) => {
      extra.signal.addEventListener("abort", () =>
        reject(extra.signal.reason ?? new Error("aborted")),
      );
    });
  });
  return server;
};

const createCancelledNotification = (requestId: number) => ({
  jsonrpc: "2.0",
  method: "notifications/cancelled",
  params: { reason: "client gave up", requestId },
});

const createToolCall = (id: number, name: string) => ({
  id,
  jsonrpc: "2.0",
  method: "tools/call",
  params: { arguments: {}, name },
});

const logEvent = (data: string) =>
  ({
    jsonrpc: "2.0",
    method: "notifications/message",
    params: { data, level: "info" },
  }) as const;

const withinDeadline = async <T>(operation: Promise<T>): Promise<T> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error("SSE deadline exceeded")),
          2000,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};

/**
 * Reads an SSE body to completion, resolving to null if the stream never
 * finishes, so a routing regression fails the test rather than hanging it.
 */
const readSSEBody = async (response: Response, timeoutMs = 2000) => {
  const stream = response.body;
  if (!stream) {
    throw new Error("Expected an SSE stream body");
  }

  const readBody = async (): Promise<string> => {
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let text = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      text += decoder.decode(value, { stream: true });
    }
    return text;
  };

  return Promise.race([
    readBody(),
    new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs)),
  ]);
};

/**
 * Reads an SSE body that stays open, so `readSSEBody` (which waits for the
 * stream to end) would only ever time out on it.
 */
const readSSEUntil = async (
  response: Response,
  matches: (text: string) => boolean,
  timeoutMs = 2000,
) => {
  const stream = response.body;
  if (!stream) {
    throw new Error("Expected an SSE stream body");
  }

  const reader = stream.getReader();
  const decoder = new TextDecoder();
  const timeout = new Promise<null>((resolve) =>
    setTimeout(() => resolve(null), timeoutMs),
  );
  let text = "";

  while (!matches(text)) {
    const chunk = await Promise.race([reader.read(), timeout]);
    if (chunk === null || chunk.done) {
      break;
    }
    text += decoder.decode(chunk.value, { stream: true });
  }

  await reader.cancel();
  return text;
};

describe("WebStreamableHTTPServerTransport", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("should deliver the response on the SSE stream", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);

    const response = await transport.handleRequest(
      createInitializeRequest("application/json, text/event-stream"),
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/event-stream");

    // The SDK produces the response asynchronously; the stream must deliver
    // it and then close instead of hanging forever.
    const body = await readSSEBody(response);

    expect(body).not.toBeNull();
    expect(body).toContain("data: ");
    expect(body).toContain('"serverInfo"');
    expect(body).toContain("TestServer");
  });

  it.each([
    ["notifications/cancelled", 202],
    ["DELETE", 204],
    ["close()", undefined],
  ] as const)("settles %s with an unread write", async (action, status) => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    const server = createHangingToolServer();
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    try {
      await server.connect(transport);
      await transport.handleRequest(
        createInitializeRequest("application/json"),
      );
      const cancelling = action === "notifications/cancelled";
      const response = await transport.handleRequest(
        cancelling
          ? createPostRequest(
              createToolCall(2, "one"),
              "text/event-stream",
              "test-session",
            )
          : createGetRequest(),
      );
      expect(response.status).toBe(200);
      reader = response.body!.getReader();
      const write = vi.spyOn(WritableStreamDefaultWriter.prototype, "write");
      const onerror = vi.fn();
      transport.onerror = onerror;
      const sending = transport.send(
        logEvent("unread"),
        cancelling ? { relatedRequestId: 2 } : undefined,
      );
      await vi.waitFor(() => {
        const [writer] = write.mock.contexts;
        expect(
          writer instanceof WritableStreamDefaultWriter && writer.desiredSize,
        ).toBe(0);
      });

      const stopping =
        action === "close()"
          ? transport.close()
          : transport.handleRequest(
              cancelling
                ? createPostRequest(
                    createCancelledNotification(2),
                    "application/json",
                    "test-session",
                  )
                : createDeleteRequest(),
            );
      const [result] = await withinDeadline(Promise.all([stopping, sending]));
      expect(result?.status).toBe(status);
      expect(onerror).toHaveBeenCalledWith(expect.any(Error));
      expect((await withinDeadline(reader.read())).done).toBe(true);
    } finally {
      await reader?.cancel();
      reader?.releaseLock();
      await server.close();
    }
  });

  it("drains queued events and the final POST response in order", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });
    const response = await transport.handleRequest(
      createPostRequest(
        [createToolCall(2, "one"), createToolCall(3, "two")],
        "text/event-stream",
      ),
    );
    const reader = response.body!.getReader();
    try {
      const messages = [
        logEvent("first"),
        logEvent("second"),
        { id: 2, jsonrpc: "2.0", result: {} },
      ] as const;
      const delivered = vi.fn();
      const sending = Promise.all(
        messages.map((message) =>
          transport.send(message, { relatedRequestId: 2 }).then(delivered),
        ),
      );
      const cancelled = await withinDeadline(
        transport.handleRequest(
          createPostRequest(createCancelledNotification(3), "application/json"),
        ),
      );
      expect(cancelled.status).toBe(202);
      expect(delivered).not.toHaveBeenCalled();

      for (const message of messages) {
        const { value } = await withinDeadline(reader.read());
        expect(new TextDecoder().decode(value)).toBe(
          `data: ${JSON.stringify(message)}\n\n`,
        );
      }
      expect((await withinDeadline(reader.read())).done).toBe(true);
      await withinDeadline(sending);
    } finally {
      await reader.cancel();
      reader.releaseLock();
      await transport.close();
    }
  });

  it("should respond with JSON when enableJsonResponse is set", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);

    const response = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );

    expect(response.status).toBe(200);
    const body: JsonResponse = await response.json();
    expect(body.jsonrpc).toBe("2.0");
    expect(body.id).toBe(1);
    expect(body.result.serverInfo.name).toBe("TestServer");
  });

  it("should respond with JSON to a client that accepts only JSON", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });
    await createServer().connect(transport);

    const response = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    const body: JsonResponse = await response.json();
    expect(body.result.serverInfo.name).toBe("TestServer");
  });

  it.each([false, true])(
    "passes each POST's headers to SDK request handlers (JSON mode: %s)",
    async (enableJsonResponse) => {
      const transport = new WebStreamableHTTPServerTransport({
        enableJsonResponse,
        sessionIdGenerator: undefined,
      });
      const server = new Server(
        { name: "TestServer", version: "1.0.0" },
        { capabilities: { tools: {} } },
      );
      server.setRequestHandler(
        CallToolRequestSchema,
        async (_request, extra) => ({
          content: [
            {
              text: extra.requestInfo?.headers["x-tenant-id"] ?? "missing",
              type: "text",
            },
          ],
        }),
      );
      await server.connect(transport);

      try {
        await Promise.all(
          ["tenant-a", "tenant-b"].map(async (tenant, id) => {
            const request = createPostRequest(
              createToolCall(id, "tenant"),
              "application/json, text/event-stream",
            );
            request.headers.set("X-Tenant-Id", tenant);
            const response = await transport.handleRequest(request);
            expect(response.status).toBe(200);
            const text = await readSSEBody(response);
            expect(text).not.toBeNull();
            const body: JsonResponse = JSON.parse(
              enableJsonResponse ? text! : text!.split("data: ")[1].trim(),
            );
            expect(body).toEqual({
              id,
              jsonrpc: "2.0",
              result: { content: [{ text: tenant, type: "text" }] },
            });
          }),
        );
      } finally {
        await server.close();
      }
    },
  );

  it("answers 400 for an unsupported MCP-Protocol-Version header", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);

    const initialized = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(initialized.status).toBe(200);
    await initialized.json();

    const withVersion = (request: Request, version: string) => {
      request.headers.set("mcp-protocol-version", version);
      return request;
    };
    const ping = (version: string) =>
      transport.handleRequest(
        withVersion(
          createPostRequest(
            { id: 2, jsonrpc: "2.0", method: "ping" },
            "application/json",
            "test-session",
          ),
          version,
        ),
      );

    const rejected = await ping("1999-01-01");
    expect(rejected.status).toBe(400);
    const error: JsonResponse = await rejected.json();
    expect(error.error.code).toBe(-32000);
    expect(error.error.message).toContain(
      "Unsupported protocol version: 1999-01-01",
    );
    expect((await ping(LATEST_PROTOCOL_VERSION)).status).toBe(200);

    const get = await transport.handleRequest(
      withVersion(createGetRequest(), "1999-01-01"),
    );
    expect(get.status).toBe(400);
    const deleted = await transport.handleRequest(
      withVersion(createDeleteRequest(), "1999-01-01"),
    );
    expect(deleted.status).toBe(400);
    expect(transport.sessionId).toBe("test-session");
  });

  it("rejects reinitializing an active session", async () => {
    const sessionIdGenerator = vi
      .fn<() => string>()
      .mockReturnValueOnce("first-session")
      .mockReturnValueOnce("second-session");
    const onsessioninitialized = vi.fn();
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      onsessioninitialized,
      sessionIdGenerator,
    });
    await createServer().connect(transport);

    const first = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(first.status).toBe(200);
    await first.json();
    expect(transport.sessionId).toBe("first-session");

    const second = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    const error: JsonResponse = await second.json();

    expect(second.status).toBe(400);
    expect(second.headers.get("mcp-session-id")).toBeNull();
    expect(error.error).toEqual({
      code: -32600,
      message: "Invalid Request: Server already initialized",
    });
    expect(transport.sessionId).toBe("first-session");
    expect(sessionIdGenerator).toHaveBeenCalledTimes(1);
    expect(onsessioninitialized).toHaveBeenCalledTimes(1);

    const withHeader = await transport.handleRequest(
      createInitializeRequest("application/json", "attacker-session"),
    );

    expect(withHeader.status).toBe(400);
    expect(withHeader.headers.get("mcp-session-id")).toBeNull();
    expect(transport.sessionId).toBe("first-session");
    expect(sessionIdGenerator).toHaveBeenCalledTimes(1);
    expect(onsessioninitialized).toHaveBeenCalledTimes(1);
  });

  it("allows initialization to retry when onsessioninitialized rejects", async () => {
    const sessionIdGenerator = vi
      .fn<() => string>()
      .mockReturnValueOnce("failed-session")
      .mockReturnValueOnce("retry-session");
    const onsessioninitialized = vi
      .fn<(sessionId: string) => Promise<void>>()
      .mockRejectedValueOnce(new Error("session registry unavailable"))
      .mockResolvedValueOnce();
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      onsessioninitialized,
      sessionIdGenerator,
    });
    await createServer().connect(transport);

    await expect(
      transport.handleRequest(createInitializeRequest("application/json")),
    ).rejects.toThrow("session registry unavailable");
    expect(transport.sessionId).toBeUndefined();

    const retry = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(retry.status).toBe(200);
    await retry.json();
    expect(transport.sessionId).toBe("retry-session");
    expect(sessionIdGenerator).toHaveBeenCalledTimes(2);
    expect(onsessioninitialized).toHaveBeenNthCalledWith(1, "failed-session");
    expect(onsessioninitialized).toHaveBeenNthCalledWith(2, "retry-session");
  });

  it("does not let a late initialization failure clear a newer reused session id", async () => {
    let rejectFirstInitialization: ((reason: Error) => void) | undefined;
    let markFirstInitializationStarted: (() => void) | undefined;
    const firstInitializationStarted = new Promise<void>((resolve) => {
      markFirstInitializationStarted = resolve;
    });
    const firstInitialization = new Promise<void>((_resolve, reject) => {
      rejectFirstInitialization = reject;
    });
    const onsessioninitialized = vi
      .fn<(sessionId: string) => Promise<void>>()
      .mockImplementationOnce(async () => {
        markFirstInitializationStarted?.();
        await firstInitialization;
      })
      .mockResolvedValueOnce();
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      onsessioninitialized,
      sessionIdGenerator: () => "reused-session",
    });
    await createServer().connect(transport);

    const staleInitialization = transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    await firstInitializationStarted;
    const deleted = await transport.handleRequest(
      createDeleteRequest("reused-session"),
    );
    expect(deleted.status).toBe(204);

    const currentInitialization = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(currentInitialization.status).toBe(200);
    await currentInitialization.json();
    expect(transport.sessionId).toBe("reused-session");

    rejectFirstInitialization?.(new Error("stale registry failure"));
    await expect(staleInitialization).rejects.toThrow("stale registry failure");
    expect(transport.sessionId).toBe("reused-session");
  });

  it("never echoes the active session id on a rejected request", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "secret-session",
    });
    await createServer().connect(transport);
    const initialized = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    await initialized.json();
    expect(initialized.headers.get("mcp-session-id")).toBe("secret-session");

    // Every path that turns an unusable session id away. Each one is reachable
    // by a caller holding nothing but a guess, so none of them may answer with
    // the real id.
    const rejected = [
      await transport.handleRequest(
        createPostRequest(
          { jsonrpc: "2.0", method: "notifications/initialized" },
          "application/json",
          "guessed-session",
        ),
      ),
      await transport.handleRequest(
        createGetRequest(undefined, "guessed-session"),
      ),
      await transport.handleRequest(createDeleteRequest("guessed-session")),
      await transport.handleRequest(
        createInitializeRequest("application/json", "guessed-session"),
      ),
      await transport.handleRequest(
        createInitializeRequest("application/json"),
      ),
    ];

    for (const response of rejected) {
      expect(response.ok).toBe(false);
      expect(response.headers.get("mcp-session-id")).toBeNull();
    }

    // The rejections left the session itself untouched.
    expect(transport.sessionId).toBe("secret-session");
  });

  it("stops resolving its session once closed", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    let sessionIdSeenByOnclose: string | undefined;
    transport.onclose = () => {
      sessionIdSeenByOnclose = transport.sessionId;
    };
    await createServer().connect(transport);
    await (
      await transport.handleRequest(createInitializeRequest("application/json"))
    ).json();

    await transport.close();

    // `onclose` is the only close notification this path emits, so it has to
    // still be able to say which session it was for.
    expect(sessionIdSeenByOnclose).toBe("test-session");
    expect(transport.sessionId).toBeUndefined();

    const afterClose = await transport.handleRequest(createGetRequest());
    expect(afterClose.status).toBe(404);
    const internals = transport as unknown as TransportInternals;
    expect(internals._streamMapping.size).toBe(0);
    expect(internals._standaloneStreamOpened).toBe(false);
  });

  it("refuses to attach a stream while close is tearing down", async () => {
    let releaseStreamClose: (() => void) | undefined;
    let markStreamCloseStarted: (() => void) | undefined;
    const streamCloseStarted = new Promise<void>((resolve) => {
      markStreamCloseStarted = resolve;
    });
    const streamCloseGate = new Promise<void>((resolve) => {
      releaseStreamClose = resolve;
    });

    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await (
      await transport.handleRequest(createInitializeRequest("application/json"))
    ).json();

    const internals = transport as unknown as TransportInternals;
    internals._streamMapping.set("old-stream", {
      terminate: vi.fn(async () => {
        markStreamCloseStarted?.();
        await streamCloseGate;
      }),
    });

    const closing = transport.close();
    await streamCloseStarted;

    // `sessionId` still reads as set for `onclose`, so the guard — not the id —
    // is what has to turn these away.
    expect(transport.sessionId).toBe("test-session");
    const duringClose = await transport.handleRequest(createGetRequest());
    expect(duringClose.status).toBe(404);
    const initializeDuringClose = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(initializeDuringClose.status).toBe(400);

    releaseStreamClose?.();
    await closing;

    // Nothing attached during the window, so teardown left nothing behind.
    expect(internals._streamMapping.size).toBe(0);
    expect(internals._standaloneStreamOpened).toBe(false);
    expect(transport.sessionId).toBeUndefined();
  });

  it("should release the standalone SSE stream when the client cancels", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const first = await transport.handleRequest(createGetRequest());
    expect(first.status).toBe(200);

    const whileActive = await transport.handleRequest(createGetRequest());
    expect(whileActive.status).toBe(409);

    await first.body?.cancel("client disconnected");

    const afterCancel = await transport.handleRequest(createGetRequest());
    expect(afterCancel.status).toBe(200);
    await afterCancel.body?.cancel();
  });

  it("should release a resumed SSE stream when the client cancels", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      eventStore: {
        replayEventsAfter: async () => "_GET_stream",
        storeEvent: async () => "evt-1",
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const resumed = await transport.handleRequest(createGetRequest("evt-0"));
    expect(resumed.status).toBe(200);
    await resumed.body?.cancel("client disconnected");

    const afterCancel = await transport.handleRequest(createGetRequest());
    expect(afterCancel.status).toBe(200);
    await afterCancel.body?.cancel();
  });

  it("should reject a replayed stream that collides with one already live", async () => {
    // Two reconnects with Last-Event-Id can resolve to the same streamId (the
    // event store groups events by stream, not by connection). The second one
    // must not silently overwrite the first writer in `_streamMapping` — that
    // orphans the first connection's stream forever and hands its future
    // events to the second writer instead. `getStreamIdForEventId` exists
    // precisely so this can be checked before the swap happens.
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      eventStore: {
        getStreamIdForEventId: async () => "resumed-stream",
        replayEventsAfter: async () => "resumed-stream",
        storeEvent: async () => "evt-1",
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const internals = transport as unknown as TransportInternals;

    const first = await transport.handleRequest(createGetRequest("evt-0"));
    expect(first.status).toBe(200);
    const firstWriter = internals._streamMapping.get("resumed-stream");
    expect(firstWriter).toBeDefined();

    const second = await transport.handleRequest(createGetRequest("evt-0"));
    expect(second.status).toBe(409);
    // The first writer must still be the one tracked for this streamId.
    expect(internals._streamMapping.get("resumed-stream")).toBe(firstWriter);

    await first.body?.cancel("test cleanup");
  });

  it("should end a colliding replay from a store without getStreamIdForEventId", async () => {
    // `getStreamIdForEventId` is optional and most stores do not implement it,
    // so a guard that only runs when it exists would leave the majority of
    // stores overwriting live writers exactly as before. The id
    // `replayEventsAfter` returns is the one the writer is registered under,
    // and checking that one needs no cooperation from the store at all. It
    // lands too late for a 409 — the replay streams, so the headers are gone
    // by then — but the live writer keeps its slot and the loser is closed
    // instead of silently taking it over.
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      eventStore: {
        replayEventsAfter: async () => "resumed-stream",
        storeEvent: async () => "evt-1",
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const internals = transport as unknown as TransportInternals;

    const first = await transport.handleRequest(createGetRequest("evt-0"));
    expect(first.status).toBe(200);
    await flushMicrotasks();
    const firstWriter = internals._streamMapping.get("resumed-stream");
    expect(firstWriter).toBeDefined();

    const second = await transport.handleRequest(createGetRequest("evt-0"));
    await flushMicrotasks();
    expect(internals._streamMapping.get("resumed-stream")).toBe(firstWriter);
    // The loser's stream is over, not left hanging open on the client.
    expect(await readSSEBody(second)).toBe("");

    await first.body?.cancel("test cleanup");
  });

  const resumePost = async (timing: string) => {
    const storing = Promise.withResolvers<void>();
    const commit = Promise.withResolvers<void>();
    const snapshot = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    const stored: {
      eventId: string;
      message: JsonResponse;
      streamId: string;
    }[] = [];
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      eventStore: {
        getStreamIdForEventId: async (id) =>
          stored.find((event) => event.eventId === id)?.streamId,
        replayEventsAfter: async (id, { send }) => {
          const index = stored.findIndex((event) => event.eventId === id);
          const streamId = stored[index].streamId;
          const events = stored.slice(index + 1);
          snapshot.resolve();
          await resume.promise;
          for (const event of events) {
            if (event.streamId === streamId) {
              await send(event.eventId, event.message);
            }
          }
          return streamId;
        },
        storeEvent: async (streamId, message) => {
          if (timing === "pending" && "result" in message) {
            storing.resolve();
            await commit.promise;
          }
          const eventId = `evt-${stored.length}`;
          stored.push({ eventId, message, streamId });
          return eventId;
        },
      },
      sessionIdGenerator: () => "test-session",
    });
    const server = createHangingToolServer();
    const finish = Promise.withResolvers<void>();
    server.setRequestHandler(CallToolRequestSchema, async () => {
      await finish.promise;
      return { content: [{ text: "done", type: "text" }] };
    });
    await server.connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));
    const standalone = await transport.handleRequest(createGetRequest());
    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "one"),
        "text/event-stream",
        "test-session",
      ),
    );
    const reader = response.body!.getReader();

    try {
      const first = reader.read();
      await transport.send(
        {
          jsonrpc: "2.0",
          method: "notifications/progress",
          params: { progress: 1, progressToken: "one" },
        },
        { relatedRequestId: 2 },
      );
      const firstText = new TextDecoder().decode((await first).value);
      const lastEventId = firstText.match(/^id: (.+)$/m)![1];
      await reader.cancel("connection dropped");
      // The replay must not repeat this frame when catching up.
      await transport.send(logEvent("working"), { relatedRequestId: 2 });
      if (timing === "before") {
        finish.resolve();
        await vi.waitFor(() => expect(stored).toHaveLength(3));
      }

      const resumed = await transport.handleRequest(
        createGetRequest(lastEventId),
      );
      await withinDeadline(snapshot.promise);
      if (timing !== "before") {
        finish.resolve();
        if (timing === "pending") await withinDeadline(storing.promise);
        else await vi.waitFor(() => expect(stored).toHaveLength(3));
      }
      resume.resolve();
      try {
        expect(resumed.status).toBe(200);
        const text = readSSEUntil(resumed, (body) => body.includes('"result"'));
        // Let replay finish its snapshot while the write is still in flight.
        await flushMicrotasks();
        commit.resolve();
        const body = await text;
        expect(stored).toHaveLength(3);
        expect(body).toBe(
          stored
            .slice(1)
            .map(
              ({ eventId, message }) =>
                `id: ${eventId}\ndata: ${JSON.stringify(message)}\n\n`,
            )
            .join(""),
        );
      } finally {
        if (!resumed.body?.locked) await resumed.body?.cancel();
      }

      const notification = {
        jsonrpc: "2.0",
        method: "notifications/message",
        params: { data: "still open", level: "info" },
      } as const;
      await Promise.all([
        readSSEUntil(standalone, (body) => body.includes("still open")).then(
          (body) => {
            expect(body).toContain("still open");
            expect(body).not.toContain('"result"');
          },
        ),
        transport.send(notification),
      ]);
    } finally {
      resume.resolve();
      commit.resolve();
      finish.resolve();
      await reader.cancel().catch(() => {});
      if (!standalone.body?.locked) await standalone.body?.cancel();
      await server.close();
    }
  };

  it.each(["before", "during", "pending"])(
    "resumes a POST alongside a live GET (result write: %s replay)",
    resumePost,
  );

  it("answers a reconnect whose replay actually has events to catch up on", async () => {
    // Every other store in this file replays nothing, which is the only reason
    // awaiting the replay before returning the Response ever looked healthy. A
    // TransformStream's readable side has a high-water mark of 0, so the first
    // `send()` parks until someone reads the body — and nobody can read it
    // until the Response is handed back. A reconnect with anything to catch up
    // on used to hang forever, never answering at all.
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      eventStore: {
        replayEventsAfter: async (_lastEventId, { send }) => {
          await send("evt-1", {
            jsonrpc: "2.0",
            method: "notifications/message",
            params: { data: "missed one", level: "info" },
          });
          await send("evt-2", {
            jsonrpc: "2.0",
            method: "notifications/message",
            params: { data: "missed two", level: "info" },
          });
          return "resumed-stream";
        },
        storeEvent: async () => "evt-3",
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await Promise.race([
      transport.handleRequest(createGetRequest("evt-0")),
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error("the reconnect was never answered")),
          1000,
        ),
      ),
    ]);
    expect(response.status).toBe(200);

    const body = await readSSEUntil(response, (text) =>
      text.includes("id: evt-2"),
    );
    expect(body).toContain("id: evt-1");
    expect(body).toContain("missed one");
    expect(body).toContain("id: evt-2");
    expect(body).toContain("missed two");
  });

  it("does not register a replay's stream once its session has been deleted", async () => {
    // The replay is detached from the request that started it, so a DELETE can
    // land before the store returns a stream id. A late result must never
    // register the replay into the next session.
    let releaseReplay: (() => void) | undefined;
    const replayGate = new Promise<void>((resolve) => {
      releaseReplay = resolve;
    });

    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      eventStore: {
        replayEventsAfter: async (_id, { send }) => {
          // Even a store that tolerates a disconnected reader can return late.
          await send("evt-1", logEvent("replay")).catch(() => {});
          await replayGate;
          return "_GET_stream";
        },
        storeEvent: async () => "evt-1",
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const internals = transport as unknown as TransportInternals;
    const resuming = await transport.handleRequest(createGetRequest("evt-0"));
    expect(resuming.status).toBe(200);

    const reader = resuming.body!.getReader();
    try {
      const deleted = await withinDeadline(
        transport.handleRequest(createDeleteRequest()),
      );
      expect(deleted.status).toBe(204);
      await withinDeadline(reader.closed);
    } finally {
      releaseReplay?.();
      await reader.cancel();
      reader.releaseLock();
    }
    await flushMicrotasks();

    expect(internals._streamMapping.size).toBe(0);
    expect(internals._standaloneStreamOpened).toBe(false);
  });

  it("should not remove a replacement stream when an old writer closes", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const first = await transport.handleRequest(createGetRequest());
    const streamMapping = (transport as unknown as TransportInternals)
      ._streamMapping;
    const replacement = { terminate: vi.fn() };
    streamMapping.set("_GET_stream", replacement);

    await first.body?.cancel("old client disconnected");
    await Promise.resolve();

    expect(streamMapping.get("_GET_stream")).toBe(replacement);
    streamMapping.delete("_GET_stream");
  });

  it("should release a POST SSE stream when the client cancels", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(50).connect(transport);
    // Read the initialize stream to completion so only the tool call below is
    // left in the mappings.
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const internals = transport as unknown as TransportInternals;
    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "one"),
        "text/event-stream",
        "test-session",
      ),
    );

    expect(response.status).toBe(200);
    expect(internals._streamMapping.size).toBe(1);
    expect(internals._requestToStreamMapping.size).toBe(1);

    await response.body?.cancel("client disconnected");
    await flushMicrotasks();

    expect(internals._streamMapping.size).toBe(0);
    expect(internals._requestToStreamMapping.size).toBe(0);
  });

  it("stores a response produced after the client disconnected, for later replay", async () => {
    const stored: {
      eventId: string;
      message: JsonResponse;
      streamId: string;
    }[] = [];
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "unused",
        storeEvent: async (streamId, message) => {
          const eventId = `evt-${stored.length + 1}`;
          stored.push({ eventId, message, streamId });
          return eventId;
        },
      },
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(50).connect(transport);
    // Consume initialize so only the tool call is left in the mappings.
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const before = stored.length;
    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "one"),
        "text/event-stream",
        "test-session",
      ),
    );
    expect(response.status).toBe(200);

    // The client gives up before the 50 ms tool answers.
    await response.body?.cancel("client disconnected");
    await new Promise((resolve) => setTimeout(resolve, 100));

    // The event store is the durable side of resumability: a reconnect with
    // Last-Event-Id replays from it. If the response never reaches storeEvent,
    // it is lost for good even though the socket is what actually failed.
    const toolResponse = stored
      .slice(before)
      .find((event) => event.message.id === 2 && "result" in event.message);
    expect(toolResponse).toBeDefined();
  });

  it("stores a notification produced after the client dropped the GET stream", async () => {
    // The POST-response arm above rides `_requestToStreamMapping`; this one rides
    // the standalone GET stream, whose id is a constant (`_GET_stream`) with no
    // routing entry. A refactor that gates persistence on "was this actually
    // requested" (e.g. `requestId !== undefined`) keeps every other test green
    // and silently drops server-initiated notifications after a GET disconnect —
    // which is the #322 regression on the path where Last-Event-Id replay of
    // server pushes matters most. This pins that arm on its own.
    const stored: {
      eventId: string;
      message: JsonResponse;
      streamId: string;
    }[] = [];
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "unused",
        storeEvent: async (streamId, message) => {
          const eventId = `evt-${stored.length + 1}`;
          stored.push({ eventId, message, streamId });
          return eventId;
        },
      },
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(10).connect(transport);
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const get = await transport.handleRequest(createGetRequest());
    expect(get.status).toBe(200);
    // The client opens the standalone stream and then drops it.
    await get.body?.cancel("client disconnected");
    await flushMicrotasks();

    // `send()` is awaited, so the store call has happened by the time it returns:
    // no sleep needed here, unlike the wall-clock POST-response arm.
    const before = stored.length;
    await transport.send({
      jsonrpc: "2.0",
      method: "notifications/message",
      params: { data: "after the disconnect", level: "info" },
    });

    const notification = stored
      .slice(before)
      .find((event) => event.message.method === "notifications/message");
    expect(notification).toBeDefined();
  });

  it("does not store standalone-stream events before any client opens one", async () => {
    // The counterpart to the test above. `_GET_stream` is a constant, so it
    // resolves even when no GET stream has ever existed, and persisting there
    // writes events nothing can ever read: replay is keyed off Last-Event-Id,
    // and a client that never held the stream was never handed an id to resume
    // from. The GET stream is optional in the spec, so a client that only ever
    // POSTs would otherwise grow the store for the life of the session.
    const stored: {
      message: JsonResponse;
      streamId: string;
    }[] = [];
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "unused",
        storeEvent: async (streamId, message) => {
          stored.push({ message, streamId });
          return `evt-${stored.length}`;
        },
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    // Guards against the assertion below passing because the store was never
    // wired up at all: the initialize response is persisted on its POST stream.
    expect(stored.length).toBeGreaterThan(0);

    // No GET stream is ever opened.
    await transport.send({
      jsonrpc: "2.0",
      method: "notifications/message",
      params: { data: "nobody is listening", level: "info" },
    });

    expect(stored.filter((event) => event.streamId === "_GET_stream")).toEqual(
      [],
    );
  });

  it("re-arms the standalone guard for the next session on the same instance", async () => {
    // A DELETE ends the session but leaves the instance usable, so it can serve
    // a fresh initialize. A latch that outlived the session would treat session
    // two as though it had already opened a GET stream, reopening the hole the
    // test above closes.
    const stored: { streamId: string }[] = [];
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "unused",
        storeEvent: async (streamId) => {
          stored.push({ streamId });
          return `evt-${stored.length}`;
        },
      },
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    // Session one opens the standalone stream, then drops it.
    const get = await transport.handleRequest(createGetRequest());
    await get.body?.cancel("client disconnected");
    await flushMicrotasks();

    const deleted = await transport.handleRequest(
      new Request("http://localhost/mcp", {
        headers: { "mcp-session-id": "test-session" },
        method: "DELETE",
      }),
    );
    expect(deleted.status).toBe(204);

    // Session two, on the same instance, never opens a GET stream.
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const before = stored.length;
    await transport.send({
      jsonrpc: "2.0",
      method: "notifications/message",
      params: { data: "session two, nobody listening", level: "info" },
    });

    expect(stored.slice(before)).toEqual([]);
  });

  it.each([
    [
      "throws",
      () => {
        throw new Error("session close failed");
      },
    ],
    [
      "rejects",
      async () => {
        throw new Error("session close failed");
      },
    ],
  ])(
    "clears the session when onsessionclosed %s",
    async (_mode, closeHandler) => {
      const onSessionClosed = vi.fn(closeHandler);
      const transport = new WebStreamableHTTPServerTransport({
        onsessionclosed: onSessionClosed,
        sessionIdGenerator: () => "test-session",
      });
      await createServer().connect(transport);
      await transport.handleRequest(
        createInitializeRequest("application/json"),
      );

      await expect(
        transport.handleRequest(createDeleteRequest()),
      ).rejects.toThrow("session close failed");
      expect(onSessionClosed).toHaveBeenCalledTimes(1);
      expect(onSessionClosed).toHaveBeenCalledWith("test-session");

      const staleSession = await transport.handleRequest(createGetRequest());
      expect(staleSession.status).toBe(404);

      const reinitialized = await transport.handleRequest(
        createInitializeRequest("application/json"),
      );
      expect(reinitialized.status).toBe(200);

      // A second DELETE belongs to the newly initialized session, proving the
      // failed callback did not leave the original session active.
      await expect(
        transport.handleRequest(createDeleteRequest()),
      ).rejects.toThrow("session close failed");
      expect(onSessionClosed).toHaveBeenCalledTimes(2);
    },
  );

  it("rejects initialization until session teardown finishes", async () => {
    let releaseStreamClose: (() => void) | undefined;
    let markStreamCloseStarted: (() => void) | undefined;
    const streamCloseStarted = new Promise<void>((resolve) => {
      markStreamCloseStarted = resolve;
    });
    const streamCloseGate = new Promise<void>((resolve) => {
      releaseStreamClose = resolve;
    });
    let rejectClose: ((reason: Error) => void) | undefined;
    let markCloseStarted: (() => void) | undefined;
    const closeStarted = new Promise<void>((resolve) => {
      markCloseStarted = resolve;
    });
    const closeGate = new Promise<void>((_resolve, reject) => {
      rejectClose = reject;
    });

    const onSessionClosed = vi.fn(async () => {
      markCloseStarted?.();
      await closeGate;
    });
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      onsessionclosed: onSessionClosed,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    const initialized = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(initialized.status).toBe(200);

    const internals = transport as unknown as TransportInternals;
    internals._streamMapping.set("old-stream", {
      terminate: vi.fn(async () => {
        markStreamCloseStarted?.();
        await streamCloseGate;
      }),
    });

    const deleting = transport.handleRequest(createDeleteRequest());
    await streamCloseStarted;

    const staleSession = await transport.handleRequest(createGetRequest());
    expect(staleSession.status).toBe(404);
    const initializeDuringTeardown = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );

    releaseStreamClose?.();
    await closeStarted;
    const initializeDuringCallback = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );

    rejectClose?.(new Error("session close failed"));
    await expect(deleting).rejects.toThrow("session close failed");
    expect(onSessionClosed).toHaveBeenCalledOnce();
    expect(onSessionClosed).toHaveBeenCalledWith("test-session");
    expect(initializeDuringTeardown.status).toBe(400);
    expect(initializeDuringCallback.status).toBe(400);
    expect(internals._streamMapping.size).toBe(0);

    const reinitialized = await transport.handleRequest(
      createInitializeRequest("application/json"),
    );
    expect(reinitialized.status).toBe(200);
    expect(internals._streamMapping.size).toBe(0);
  });

  it("releases a cancelled replay while a store write is still pending", async () => {
    const commit = Promise.withResolvers<string>();
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "_GET_stream",
        storeEvent: () => commit.promise,
      },
      sessionIdGenerator: undefined,
    });
    await createServer().connect(transport);
    const first = await transport.handleRequest(createGetRequest());
    await first.body?.cancel();
    await flushMicrotasks();
    const write = transport.send(logEvent("pending"));
    try {
      const resumed = await transport.handleRequest(createGetRequest("evt-0"));
      await flushMicrotasks();
      const internals = transport as unknown as TransportInternals;
      expect(internals._replaysInFlight.size).toBe(1);
      await resumed.body?.cancel();
      await flushMicrotasks();
      expect(internals._replaysInFlight.size).toBe(0);
    } finally {
      commit.resolve("evt-1");
      await write;
      await transport.close();
    }
  });

  it("stores a standalone event sent while a replay is still resolving", async () => {
    // `replayEventsAfter` only reveals which stream it replayed once it
    // settles, so during the await the stream is neither in `_streamMapping`
    // nor latched. Dropping the event there would lose it outright: it is not
    // written live either, because the writer is not yet reachable.
    const stored: { streamId: string }[] = [];
    let releaseReplay: (() => void) | undefined;
    const replayGate = new Promise<void>((resolve) => {
      releaseReplay = resolve;
    });

    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => {
          await replayGate;
          return "_GET_stream";
        },
        storeEvent: async (streamId) => {
          stored.push({ streamId });
          return `evt-${stored.length}`;
        },
      },
      // Stateless: handleGetRequest skips the session check, so a resume can
      // land on an instance that never served the original GET.
      sessionIdGenerator: undefined,
    });
    await createServer().connect(transport);

    const resuming = transport.handleRequest(createGetRequest("evt-0"));
    await flushMicrotasks();

    const before = stored.length;
    await transport.send({
      jsonrpc: "2.0",
      method: "notifications/message",
      params: { data: "sent mid-replay", level: "info" },
    });
    expect(stored.slice(before)).toHaveLength(1);

    releaseReplay?.();
    await (await resuming).body?.cancel("done");
  });

  it("releases the routing entry of a request the client cancelled", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "unused",
        storeEvent: async () => "evt-1",
      },
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(50).connect(transport);
    // Consume initialize so only the tool call is left in the mappings.
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const internals = transport as unknown as TransportInternals;
    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "one"),
        "text/event-stream",
        "test-session",
      ),
    );
    expect(response.status).toBe(200);
    expect(internals._requestToStreamMapping.size).toBe(1);

    // Cancel, then drop the stream — what a client does on a user abort. The
    // SDK suppresses the response of a cancelled request, so send() never runs
    // for this id and nothing else would ever drop its routing entry.
    const cancelled = await transport.handleRequest(
      createPostRequest(
        {
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { reason: "user aborted", requestId: 2 },
        },
        "application/json, text/event-stream",
        "test-session",
      ),
    );
    expect(cancelled.status).toBe(202);
    await response.body?.cancel("client disconnected");
    await new Promise((resolve) => setTimeout(resolve, 100));

    expect(internals._requestToStreamMapping.size).toBe(0);
    expect(internals._streamMapping.size).toBe(0);
  });

  it("closes a POST stream whose only request was cancelled", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(50).connect(transport);
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "one"),
        "text/event-stream",
        "test-session",
      ),
    );
    expect(response.status).toBe(200);

    // The client cancels but keeps reading. No response will ever be written
    // to this stream, so it must end rather than hang until the client
    // gives up.
    await transport.handleRequest(
      createPostRequest(
        {
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { reason: "user aborted", requestId: 2 },
        },
        "application/json, text/event-stream",
        "test-session",
      ),
    );

    const body = await readSSEBody(response);
    expect(body).not.toBeNull();
    expect(body).toBe("");
  });

  it("releases the routing entry even when the event store rejects", async () => {
    // A store that throws must not strand the routing entry: with an event
    // store configured `trackStream` deliberately leaves those entries alone
    // on disconnect, so `send()` is the only thing that ever reclaims them.
    const transport = new WebStreamableHTTPServerTransport({
      eventStore: {
        replayEventsAfter: async () => "unused",
        storeEvent: async () => {
          throw new Error("store is down");
        },
      },
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(50).connect(transport);
    await readSSEBody(
      await transport.handleRequest(
        createInitializeRequest("application/json, text/event-stream"),
      ),
    );

    const internals = transport as unknown as TransportInternals;
    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "one"),
        "text/event-stream",
        "test-session",
      ),
    );
    expect(response.status).toBe(200);
    // Only the tool call is outstanding: the initialize response drained on its
    // way through the same rejecting store, rather than leaving its id behind.
    expect(internals._requestToStreamMapping.size).toBe(1);

    await response.body?.cancel("client disconnected");
    // Long enough for the 50 ms tool to answer into the failing store.
    await new Promise((resolve) => setTimeout(resolve, 100));

    expect(internals._requestToStreamMapping.size).toBe(0);
    expect(internals._streamMapping.size).toBe(0);
  });

  it("should wait for a slow handler in JSON response mode", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(25).connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await transport.handleRequest(
      createPostRequest(
        createToolCall(2, "slow"),
        "application/json",
        "test-session",
      ),
    );

    // Answering on the next tick would serialise an empty result set here.
    const body: JsonResponse = await response.json();
    expect(body.id).toBe(2);
    expect(body.result.content[0].text).toBe("done:slow");
  });

  it("should answer a batch once every request in it resolves", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(20).connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await transport.handleRequest(
      createPostRequest(
        [createToolCall(2, "one"), createToolCall(3, "two")],
        "application/json",
        "test-session",
      ),
    );

    const body: JsonResponse = await response.json();
    expect(body).toHaveLength(2);
    expect(body[0].result.content[0].text).toBe("done:one");
    expect(body[1].result.content[0].text).toBe("done:two");
  });

  it("should preserve the array envelope for a one-request batch", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(0).connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await transport.handleRequest(
      createPostRequest(
        [createToolCall(2, "one")],
        "application/json",
        "test-session",
      ),
    );

    expect(response.status).toBe(200);
    const body: JsonResponse = await response.json();
    expect(Array.isArray(body)).toBe(true);
    expect(body).toHaveLength(1);
    expect(body[0].result.content[0].text).toBe("done:one");
  });

  it("should answer a JSON-mode POST with an error when the session ends first", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createHangingToolServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const pending = transport.handleRequest(
      createPostRequest(
        createToolCall(2, "never"),
        "application/json",
        "test-session",
      ),
    );
    await flushMicrotasks();

    const deleted = await transport.handleRequest(createDeleteRequest());
    expect(deleted.status).toBe(204);

    // The tool call can no longer be answered, but the POST still owes the
    // client a JSON-RPC message: an empty body under a 200 with a JSON content
    // type is unparseable, and `response.json()` throws on it.
    const response = await pending;
    expect(response.status).toBe(200);
    const body: JsonResponse = await response.json();
    expect(body.id).toBe(2);
    expect(body.error.code).toBe(-32000);
  });

  it("should keep the array envelope when a batch loses its session", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createHangingToolServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const pending = transport.handleRequest(
      createPostRequest(
        [createToolCall(2, "never")],
        "application/json",
        "test-session",
      ),
    );
    await flushMicrotasks();
    await transport.handleRequest(createDeleteRequest());

    // JSON-RPC forbids answering a batch with an empty array, which is what
    // dropping the unanswered response leaves behind.
    const body: JsonResponse = await (await pending).json();
    expect(Array.isArray(body)).toBe(true);
    expect(body).toHaveLength(1);
    expect(body[0].id).toBe(2);
    expect(body[0].error.code).toBe(-32000);
  });

  it("should release a JSON-mode POST whose request the client cancels", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createHangingToolServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const internals = transport as unknown as TransportInternals;
    const pending = transport.handleRequest(
      createPostRequest(
        createToolCall(2, "never"),
        "application/json",
        "test-session",
      ),
    );
    await flushMicrotasks();
    expect(internals._jsonResponseCollectors.size).toBe(1);

    const cancelled = await transport.handleRequest(
      createPostRequest(
        createCancelledNotification(2),
        "application/json",
        "test-session",
      ),
    );
    expect(cancelled.status).toBe(202);

    // A cancelled request is never answered, so this POST carries nothing back
    // — but it must still end, and leave no routing state behind. Without the
    // release it waits on a response that is never coming.
    const response = await Promise.race([
      pending,
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
    ]);
    expect(response).not.toBeNull();
    expect(response?.status).toBe(202);
    expect(await response?.text()).toBe("");
    expect(internals._jsonResponseCollectors.size).toBe(0);
    expect(internals._requestToStreamMapping.size).toBe(0);
  });

  it("should answer the rest of a batch when one of its requests is cancelled", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    const server = new Server(
      { name: "TestServer", version: "1.0.0" },
      { capabilities: { tools: {} } },
    );
    server.setRequestHandler(CallToolRequestSchema, (request, extra) => {
      if (request.params.name === "never") {
        return new Promise<never>((_resolve, reject) => {
          extra.signal.addEventListener("abort", () =>
            reject(extra.signal.reason ?? new Error("aborted")),
          );
        });
      }
      return Promise.resolve({
        content: [{ text: `done:${request.params.name}`, type: "text" }],
      });
    });
    await server.connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const pending = transport.handleRequest(
      createPostRequest(
        [createToolCall(2, "never"), createToolCall(3, "one")],
        "application/json",
        "test-session",
      ),
    );
    await flushMicrotasks();

    await transport.handleRequest(
      createPostRequest(
        createCancelledNotification(2),
        "application/json",
        "test-session",
      ),
    );

    // Dropping the cancelled id must not take the batch's other answer with it.
    const response = await Promise.race([
      pending,
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
    ]);
    expect(response?.status).toBe(200);
    const body: JsonResponse = await response?.json();
    expect(body).toHaveLength(1);
    expect(body[0].id).toBe(3);
    expect(body[0].result.content[0].text).toBe("done:one");
  });

  it("should reject an empty JSON-RPC batch with one Invalid Request object", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await transport.handleRequest(
      createPostRequest([], "application/json", "test-session"),
    );

    // MCP requires an HTTP error status for input the server cannot accept;
    // JSON-RPC only dictates the body shape (a single -32600 object, id null).
    expect(response.status).toBe(400);
    const body: JsonResponse = await response.json();
    expect(Array.isArray(body)).toBe(false);
    expect(body).toMatchObject({
      error: { code: -32600 },
      id: null,
      jsonrpc: "2.0",
    });
  });

  it.each([1, "text", null, true])(
    "should answer -32600 for the JSON value %s that is not a request object",
    async (value) => {
      const transport = new WebStreamableHTTPServerTransport({
        enableJsonResponse: true,
        sessionIdGenerator: () => "test-session",
      });
      await createServer().connect(transport);
      await transport.handleRequest(
        createInitializeRequest("application/json"),
      );

      const response = await transport.handleRequest(
        createPostRequest(value, "application/json", "test-session"),
      );

      // The body parsed as JSON, so JSON-RPC calls this an Invalid Request,
      // not a Parse error.
      expect(response.status).toBe(400);
      const body: JsonResponse = await response.json();
      expect(body).toMatchObject({
        error: { code: -32600 },
        id: null,
        jsonrpc: "2.0",
      });
    },
  );

  it("should answer -32600 for a non-object entry in a batch", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await transport.handleRequest(
      createPostRequest([1], "application/json", "test-session"),
    );

    expect(response.status).toBe(400);
    const body: JsonResponse = await response.json();
    expect(body).toMatchObject({
      error: { code: -32600 },
      id: null,
      jsonrpc: "2.0",
    });
  });

  it("should answer -32600 for a message whose method is missing or not a string", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createServer().connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    for (const message of [
      { id: 1, jsonrpc: "2.0" },
      { id: 2, jsonrpc: "2.0", method: 5 },
    ]) {
      const response = await transport.handleRequest(
        createPostRequest(message, "application/json", "test-session"),
      );

      // The body parsed as JSON, so JSON-RPC calls this an Invalid Request,
      // not a Parse error.
      expect(response.status).toBe(400);
      const body: JsonResponse = await response.json();
      expect(body).toMatchObject({
        error: { code: -32600 },
        id: null,
        jsonrpc: "2.0",
      });
    }
  });

  it("should not cross-deliver responses between concurrent POSTs", async () => {
    // Pinning the clock collides any wall-clock derived stream id, which would
    // route both responses onto whichever POST registered last.
    vi.spyOn(Date, "now").mockReturnValue(1700000000000);

    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(30).connect(transport);
    const accept = "application/json, text/event-stream";
    await readSSEBody(
      await transport.handleRequest(createInitializeRequest(accept)),
    );

    const [first, second] = await Promise.all([
      transport.handleRequest(
        createPostRequest(createToolCall(2, "one"), accept, "test-session"),
      ),
      transport.handleRequest(
        createPostRequest(createToolCall(3, "two"), accept, "test-session"),
      ),
    ]);

    const [firstBody, secondBody] = await Promise.all([
      readSSEBody(first),
      readSSEBody(second),
    ]);

    expect(firstBody).toContain("done:one");
    expect(firstBody).not.toContain("done:two");
    expect(secondBody).toContain("done:two");
    expect(secondBody).not.toContain("done:one");
  });

  it("should release a pending JSON response when the transport closes", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(50).connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const pending = transport.handleRequest(
      createPostRequest(
        createToolCall(2, "slow"),
        "application/json",
        "test-session",
      ),
    );

    await new Promise((resolve) => setTimeout(resolve, 5));
    await transport.close();

    const settled = await Promise.race([
      pending.then(() => "settled"),
      new Promise<string>((resolve) => setTimeout(() => resolve("hung"), 1500)),
    ]);
    expect(settled).toBe("settled");
  });

  it("should reject a batch with duplicate request IDs", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(10).connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const response = await transport.handleRequest(
      createPostRequest(
        [createToolCall(1, "first"), createToolCall(1, "second")],
        "application/json",
        "test-session",
      ),
    );

    expect(response.status).toBe(400);
    const body: JsonResponse = await response.json();
    expect(body).toMatchObject({
      error: { code: -32600 },
      id: null,
      jsonrpc: "2.0",
    });
  });

  it("should reject a concurrent POST reusing an in-flight request ID without disrupting the first", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await createSlowToolServer(40).connect(transport);
    await transport.handleRequest(createInitializeRequest("application/json"));

    const firstPending = transport.handleRequest(
      createPostRequest(
        createToolCall(7, "first"),
        "application/json",
        "test-session",
      ),
    );

    await new Promise((resolve) => setTimeout(resolve, 5));

    const duplicateResponse = await transport.handleRequest(
      createPostRequest(
        createToolCall(7, "second"),
        "application/json",
        "test-session",
      ),
    );

    expect(duplicateResponse.status).toBe(400);
    const duplicateBody: JsonResponse = await duplicateResponse.json();
    expect(duplicateBody).toMatchObject({
      error: { code: -32600 },
      id: null,
      jsonrpc: "2.0",
    });

    const firstResponse = await firstPending;
    expect(firstResponse.status).toBe(200);
    const firstBody = await firstResponse.text();
    expect(firstBody).toContain("done:first");
    expect(firstBody).not.toContain("done:second");

    // Reusing the same ID after the first request finishes should succeed
    const subsequentResponse = await transport.handleRequest(
      createPostRequest(
        createToolCall(7, "third"),
        "application/json",
        "test-session",
      ),
    );
    expect(subsequentResponse.status).toBe(200);
    expect(await subsequentResponse.text()).toContain("done:third");
  });

  it.each([
    ["JSON", "application/json"],
    ["SSE", "application/json, text/event-stream"],
  ])(
    "should release request IDs when dispatching a %s POST throws",
    async (_mode, accept) => {
      const transport = new WebStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      await createSlowToolServer(5).connect(transport);

      const dispatch = transport.onmessage;
      transport.onmessage = () => {
        throw new Error("dispatch failed");
      };
      await expect(
        transport.handleRequest(
          createPostRequest(
            [createToolCall(1, "first"), createToolCall(2, "second")],
            accept,
          ),
        ),
      ).rejects.toThrow("dispatch failed");

      transport.onmessage = dispatch;
      const retry = await transport.handleRequest(
        createPostRequest(
          [createToolCall(1, "retry-one"), createToolCall(2, "retry-two")],
          accept,
        ),
      );
      expect(retry.status).toBe(200);
      const body = await retry.text();
      expect(body).toContain("done:retry-one");
      expect(body).toContain("done:retry-two");
    },
  );
});
