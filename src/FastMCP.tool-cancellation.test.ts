import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { getEventListeners } from "node:events";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const runWithTestServer = async ({
  run,
  server: createServer,
  stateless = false,
}: {
  run: ({
    client,
    server,
  }: {
    client: Client;
    server: FastMCP;
  }) => Promise<void>;
  server: () => Promise<FastMCP>;
  stateless?: boolean;
}) => {
  const port = await getTestPort();
  const server = await createServer();

  await server.start({
    httpStream: { port, stateless },
    transportType: "httpStream",
  });

  const client = new Client(
    { name: "test-client", version: "1.0.0" },
    { capabilities: {} },
  );

  const transport = new StreamableHTTPClientTransport(
    new URL(`http://localhost:${port}/mcp`),
  );

  await client.connect(transport);

  try {
    await client.listTools();
    await run({ client, server });
  } finally {
    await client.close().catch(() => {});
    await server.stop();
  }
};

/**
 * Resolves once `signal` aborts, or rejects if it stays live past `timeoutMs`.
 * Lets a test wait on the abort itself instead of sleeping long enough to
 * assume it happened.
 */
const abortReason = (signal: AbortSignal, timeoutMs = 2000) =>
  new Promise<unknown>((resolve, reject) => {
    if (signal.aborted) {
      resolve(signal.reason);
      return;
    }

    const timer = setTimeout(
      () => reject(new Error(`signal did not abort within ${timeoutMs}ms`)),
      timeoutMs,
    );

    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        resolve(signal.reason);
      },
      { once: true },
    );
  });

const bearerAuthenticate =
  (...tokens: string[]) =>
  async (request: { headers: { authorization?: string } }) => {
    const header = request.headers.authorization;
    const token = header?.startsWith("Bearer ")
      ? header.slice("Bearer ".length)
      : undefined;

    return token && tokens.includes(token) ? { token } : undefined;
  };

const startStatelessServer = async (server: { start: FastMCP["start"] }) => {
  const port = await getTestPort();
  await server.start({
    httpStream: { port, stateless: true },
    transportType: "httpStream",
  });
  return port;
};

const postMcp = (
  port: number,
  body: unknown,
  token?: string,
  signal?: AbortSignal,
) =>
  fetch(`http://localhost:${port}/mcp`, {
    body: JSON.stringify(body),
    headers: {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    method: "POST",
    signal,
  });

describe("Tool Execution AbortSignal and Cancellation", () => {
  it("keeps a completed call's signal active after close", async () => {
    let capturedSignal: AbortSignal | undefined;
    let notifyAfterClose: (() => Promise<void>) | undefined;
    const logger = { ...console, error: vi.fn(), warn: vi.fn() };

    await runWithTestServer({
      run: async ({ client, server }) => {
        const result = await client.callTool({
          _meta: { progressToken: "test-progress" },
          arguments: {},
          name: "checkSignal",
        });

        expect(result).toEqual({
          content: [{ text: "ok", type: "text" }],
        });
        expect(capturedSignal).toBeDefined();
        expect(capturedSignal?.aborted).toBe(false);

        // Attaching cleanup to the signal has to stay safe for tools that
        // finish normally, so a completed call must not abort retroactively
        // once its timeout would have elapsed.
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(capturedSignal?.aborted).toBe(false);

        await server.stop();
        expect(capturedSignal?.aborted).toBe(false);

        logger.warn.mockClear();
        logger.error.mockClear();
        expect(notifyAfterClose).toBeDefined();
        await notifyAfterClose!();
        await new Promise((resolve) => setImmediate(resolve));
        expect(logger.warn).not.toHaveBeenCalled();
        expect(logger.error).not.toHaveBeenCalled();
      },
      server: async () => {
        const server = new FastMCP({ logger, name: "Test", version: "1.0.0" });
        server.addTool({
          description: "Checks signal in context",
          execute: async (_args, context) => {
            capturedSignal = context.signal;
            notifyAfterClose = async () => {
              await context.reportProgress({ progress: 1, total: 2 });
              await context.streamContent({ text: "late", type: "text" });
              context.log.info("after close");
            };
            return "ok";
          },
          name: "checkSignal",
          parameters: z.object({}),
          timeoutMs: 20,
        });
        return server;
      },
    });
  });

  it("keeps a completed stateless HTTP call's signal active after the response", async () => {
    let capturedSignal: AbortSignal | undefined;

    await runWithTestServer({
      run: async ({ client }) => {
        await expect(
          client.callTool({ arguments: {}, name: "work" }),
        ).resolves.toEqual({
          content: [{ text: "ok", type: "text" }],
        });

        // Allow the per-request stateless session to finish closing.
        await new Promise((resolve) => setImmediate(resolve));
        expect(capturedSignal?.aborted).toBe(false);
      },
      server: async () => {
        const server = new FastMCP({ name: "Test", version: "1.0.0" });
        server.addTool({
          execute: async (_args, context) => {
            capturedSignal = context.signal;
            return "ok";
          },
          name: "work",
          parameters: z.object({}),
        });
        return server;
      },
      stateless: true,
    });
  });

  it("does not let one stateless client cancel another client's call with the same request id", async () => {
    const started = {
      alice: Promise.withResolvers<AbortSignal>(),
      bob: Promise.withResolvers<AbortSignal>(),
    };
    const server = new FastMCP<{ token: string }>({
      authenticate: bearerAuthenticate("alice", "bob"),
      name: "Test",
      ping: { enabled: false },
      version: "1.0.0",
    });
    server.addTool({
      execute: async (_args, context) => {
        const token = context.session?.token;
        if (token === "alice" || token === "bob") {
          started[token].resolve(context.signal);
        }
        await new Promise((resolve) => setTimeout(resolve, 4000));
        return "done";
      },
      name: "slowTool",
      parameters: z.object({}),
    });

    const port = await startStatelessServer(server);
    const call = {
      id: 1,
      jsonrpc: "2.0",
      method: "tools/call",
      params: { arguments: {}, name: "slowTool" },
    };

    try {
      const aliceCall = postMcp(port, call, "alice");
      const bobCall = postMcp(port, call, "bob");
      const aliceSignal = await started.alice.promise;
      const bobSignal = await started.bob.promise;

      await postMcp(
        port,
        {
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { requestId: 1 },
        },
        "bob",
      );

      await expect(abortReason(bobSignal, 1500)).resolves.toBeDefined();
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(aliceSignal.aborted).toBe(false);

      await aliceCall.catch(() => {});
      await bobCall.catch(() => {});
    } finally {
      await server.stop();
    }
  });

  it("aborts the signal when the authenticated client cancels a stateless HTTP call", async () => {
    let observed: Promise<unknown> | undefined;
    const started = Promise.withResolvers<void>();
    const server = new FastMCP<{ token: string }>({
      authenticate: bearerAuthenticate("alice"),
      name: "Test",
      ping: { enabled: false },
      version: "1.0.0",
    });
    server.addTool({
      execute: async (_args, context) => {
        observed = abortReason(context.signal);
        started.resolve();
        await new Promise((resolve) => setTimeout(resolve, 5000));
        return "done";
      },
      name: "slowTool",
      parameters: z.object({}),
    });

    const port = await startStatelessServer(server);
    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: {} },
    );
    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
      { requestInit: { headers: { Authorization: "Bearer alice" } } },
    );

    try {
      await client.connect(transport);
      const cancel = new AbortController();
      const call = client
        .callTool({ arguments: {}, name: "slowTool" }, undefined, {
          signal: cancel.signal,
        })
        .catch(() => "cancelled");

      await started.promise;
      cancel.abort();

      await expect(call).resolves.toBe("cancelled");
      await expect(observed).resolves.toBeDefined();
      expect(server.statelessInflightCount()).toBe(0);
    } finally {
      await client.close().catch(() => {});
      await server.stop();
    }
  });

  it("does not store the raw bearer token in the cancellation registry", async () => {
    const token = "super-secret-token-xyz";
    const started = Promise.withResolvers<void>();
    const server = new FastMCP<{ token: string }>({
      authenticate: bearerAuthenticate(token),
      name: "Test",
      ping: { enabled: false },
      version: "1.0.0",
    });
    server.addTool({
      execute: async () => {
        started.resolve();
        await new Promise((resolve) => setTimeout(resolve, 4000));
        return "done";
      },
      name: "slowTool",
      parameters: z.object({}),
    });

    const port = await startStatelessServer(server);
    const cancel = new AbortController();

    try {
      const call = postMcp(
        port,
        {
          id: 1,
          jsonrpc: "2.0",
          method: "tools/call",
          params: { arguments: {}, name: "slowTool" },
        },
        token,
        cancel.signal,
      ).catch(() => "aborted");

      await started.promise;
      await expect
        .poll(() => server.statelessInflightCount(), { timeout: 1500 })
        .toBe(1);

      const keys = server.statelessInflightKeys();
      expect(keys).toHaveLength(1);
      expect(keys[0]).not.toContain(token);
      expect(keys[0]).not.toContain("Bearer");
      expect(keys[0]).toMatch(/^authorization:[0-9a-f]{64}\0number:1$/);

      cancel.abort();
      await call;
    } finally {
      await server.stop();
    }
  });

  it("does not route an unauthenticated stateless cancel, which has no caller identity", async () => {
    let observed: Promise<unknown> | undefined;
    const started = Promise.withResolvers<void>();
    const server = new FastMCP({
      name: "Test",
      ping: { enabled: false },
      version: "1.0.0",
    });
    server.addTool({
      execute: async (_args, context) => {
        observed = abortReason(context.signal, 400);
        started.resolve();
        await new Promise((resolve) => setTimeout(resolve, 800));
        return "done";
      },
      name: "slowTool",
      parameters: z.object({}),
    });

    const port = await startStatelessServer(server);
    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: {} },
    );
    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    try {
      await client.connect(transport);
      const cancel = new AbortController();
      const call = client
        .callTool({ arguments: {}, name: "slowTool" }, undefined, {
          signal: cancel.signal,
        })
        .catch(() => "cancelled");

      await started.promise;
      expect(server.statelessInflightCount()).toBe(0);
      cancel.abort();
      await expect(call).resolves.toBe("cancelled");
      await expect(observed).rejects.toThrow("signal did not abort");
    } finally {
      await client.close().catch(() => {});
      await server.stop();
    }
  });

  it("drops a stateless cancellation entry when the call finishes, fails, is cancelled, or disconnects", async () => {
    const started = Promise.withResolvers<void>();
    const promptStarted = Promise.withResolvers<void>();
    const server = new FastMCP<{ token: string }>({
      authenticate: bearerAuthenticate("alice"),
      name: "Test",
      ping: { enabled: false },
      version: "1.0.0",
    });
    server.addTool({
      execute: async ({ mode }) => {
        if (mode === "fail") {
          throw new Error("boom");
        }
        if (mode === "hang") {
          started.resolve();
          await new Promise(() => {});
        }
        if (mode === "slow") {
          started.resolve();
          await new Promise((resolve) => setTimeout(resolve, 4000));
        }
        return "done";
      },
      name: "work",
      parameters: z.object({ mode: z.string() }),
    });
    server.addPrompt({
      load: async () => {
        promptStarted.resolve();
        await new Promise(() => {});
        return "never";
      },
      name: "hangPrompt",
    });

    const port = await startStatelessServer(server);
    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: {} },
    );
    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
      { requestInit: { headers: { Authorization: "Bearer alice" } } },
    );

    try {
      await client.connect(transport);
      expect(server.statelessInflightCount()).toBe(0);

      await expect(
        client.callTool({ arguments: { mode: "ok" }, name: "work" }),
      ).resolves.toMatchObject({ content: [{ text: "done", type: "text" }] });
      expect(server.statelessInflightCount()).toBe(0);

      await expect(
        client.callTool({ arguments: { mode: "fail" }, name: "work" }),
      ).resolves.toMatchObject({ isError: true });
      expect(server.statelessInflightCount()).toBe(0);

      const cancel = new AbortController();
      const slow = client
        .callTool({ arguments: { mode: "slow" }, name: "work" }, undefined, {
          signal: cancel.signal,
        })
        .catch(() => "cancelled");
      await started.promise;
      expect(server.statelessInflightCount()).toBe(1);
      cancel.abort();
      await expect(slow).resolves.toBe("cancelled");
      await expect
        .poll(() => server.statelessInflightCount(), { timeout: 1500 })
        .toBe(0);

      const disconnect = new AbortController();
      const hung = postMcp(
        port,
        {
          id: 7,
          jsonrpc: "2.0",
          method: "tools/call",
          params: { arguments: { mode: "hang" }, name: "work" },
        },
        "alice",
        disconnect.signal,
      ).catch(() => "aborted");
      await expect
        .poll(() => server.statelessInflightCount(), { timeout: 1500 })
        .toBe(1);
      disconnect.abort();
      await hung;
      await expect
        .poll(() => server.statelessInflightCount(), { timeout: 1500 })
        .toBe(0);

      const promptDisconnect = new AbortController();
      const hungPrompt = postMcp(
        port,
        {
          id: 8,
          jsonrpc: "2.0",
          method: "prompts/get",
          params: { name: "hangPrompt" },
        },
        "alice",
        promptDisconnect.signal,
      ).catch(() => "aborted");
      await promptStarted.promise;
      expect(server.statelessInflightCount()).toBe(1);
      promptDisconnect.abort();
      await hungPrompt;
      await expect
        .poll(() => server.statelessInflightCount(), { timeout: 1500 })
        .toBe(0);

      const leftoverAbort = new AbortController();
      const leftover = postMcp(
        port,
        {
          id: 9,
          jsonrpc: "2.0",
          method: "prompts/get",
          params: { name: "hangPrompt" },
        },
        "alice",
        leftoverAbort.signal,
      ).catch(() => "stopped");
      await expect
        .poll(() => server.statelessInflightCount(), { timeout: 1500 })
        .toBe(1);
      await server.stop();
      leftoverAbort.abort();
      await leftover;
      expect(server.statelessInflightCount()).toBe(0);
    } finally {
      await client.close().catch(() => {});
      await server.stop();
    }
  });

  it("aborts the signal when the client cancels the call", async () => {
    let observed: Promise<unknown> | undefined;
    let started: (() => void) | undefined;
    const toolStarted = new Promise<void>((resolve) => {
      started = resolve;
    });

    await runWithTestServer({
      run: async ({ client }) => {
        const cancel = new AbortController();

        const call = client
          .callTool({ arguments: {}, name: "slowTool" }, undefined, {
            signal: cancel.signal,
          })
          .catch(() => "cancelled");

        await toolStarted;
        cancel.abort();

        await expect(call).resolves.toBe("cancelled");

        // The SDK turns the caller's abort into `notifications/cancelled`,
        // which is the one path where the request's own signal fires.
        await expect(observed).resolves.toBeDefined();
      },
      server: async () => {
        const server = new FastMCP({ name: "Test", version: "1.0.0" });
        server.addTool({
          description: "Runs until cancelled",
          execute: async (_args, context) => {
            observed = abortReason(context.signal);
            started?.();
            await new Promise((resolve) => setTimeout(resolve, 5000));
            return "done";
          },
          name: "slowTool",
          parameters: z.object({}),
        });
        return server;
      },
    });
  });

  it("aborts the signal when the transport drops mid-call", async () => {
    let observed: Promise<unknown> | undefined;
    let started: (() => void) | undefined;
    const toolStarted = new Promise<void>((resolve) => {
      started = resolve;
    });

    const server = new FastMCP({ name: "Test", version: "1.0.0" });

    server.addTool({
      description: "Runs until the connection drops",
      execute: async (_args, context) => {
        observed = abortReason(context.signal);
        started?.();
        await new Promise((resolve) => setTimeout(resolve, 5000));
        return "done";
      },
      name: "slowTool",
      parameters: z.object({}),
    });

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: {} },
    );

    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    await client.listTools();
    const call = client
      .callTool({ arguments: {}, name: "slowTool" })
      .catch(() => "dropped");

    await toolStarted;

    // A connection that just goes away carries no `notifications/cancelled`,
    // so the request's own signal never fires. The session-scoped one is what
    // reaches the tool here.
    await clientTransport.close();

    await expect(observed).resolves.toBeInstanceOf(Error);
    await expect(call).resolves.toBe("dropped");
  });

  it("aborts the signal when tool execution times out", async () => {
    let observed: Promise<unknown> | undefined;

    await runWithTestServer({
      run: async ({ client }) => {
        const result = await client.callTool({
          arguments: {},
          name: "slowTool",
        });

        expect(result).toMatchObject({
          content: [
            {
              text: expect.stringContaining("timed out after 50ms"),
              type: "text",
            },
          ],
          isError: true,
        });

        // The tool is handed the same error the caller sees, so it can tell a
        // timeout apart from a cancellation without guessing.
        await expect(observed).resolves.toMatchObject({
          message: expect.stringContaining("timed out after 50ms"),
        });
      },
      server: async () => {
        const server = new FastMCP({ name: "Test", version: "1.0.0" });
        server.addTool({
          description: "Tool that runs longer than timeoutMs",
          execute: async (_args, context) => {
            observed = abortReason(context.signal);
            await new Promise((resolve) => setTimeout(resolve, 200));
            return "done";
          },
          name: "slowTool",
          parameters: z.object({}),
          timeoutMs: 50,
        });
        return server;
      },
    });
  });

  it("executes standard tools without timeout normally", async () => {
    await runWithTestServer({
      run: async ({ client }) => {
        const result = await client.callTool({
          arguments: { a: 2, b: 3 },
          name: "add",
        });

        expect(result).toEqual({
          content: [{ text: "5", type: "text" }],
        });
      },
      server: async () => {
        const server = new FastMCP({ name: "Test", version: "1.0.0" });
        server.addTool({
          execute: async ({ a, b }, context) => {
            expect(context.signal).toBeDefined();
            expect(context.signal.aborted).toBe(false);
            return String(a + b);
          },
          name: "add",
          parameters: z.object({ a: z.number(), b: z.number() }),
        });
        return server;
      },
    });
  });

  it.each([Infinity, 2 ** 31])(
    "does not time out a tool whose timeoutMs is beyond the timer range (%s)",
    async (timeoutMs) => {
      let aborted: boolean | undefined;

      await runWithTestServer({
        run: async ({ client }) => {
          const result = await client.callTool({ arguments: {}, name: "slow" });

          expect(result).toEqual({
            content: [{ text: "done", type: "text" }],
          });
          expect(aborted).toBe(false);
        },
        server: async () => {
          const server = new FastMCP({ name: "Test", version: "1.0.0" });

          server.addTool({
            execute: async (_args, context) => {
              await new Promise((resolve) => setTimeout(resolve, 50));
              aborted = context.signal.aborted;
              return "done";
            },
            name: "slow",
            parameters: z.object({}),
            timeoutMs,
          });

          return server;
        },
      });
    },
  );

  it("detaches the abort listener when a tool throws synchronously", async () => {
    let sourceSignal: AbortSignal | undefined;
    const compose = vi.spyOn(AbortSignal, "any");

    try {
      await runWithTestServer({
        run: async ({ client }) => {
          const result = await client.callTool({
            arguments: {},
            name: "throwsSync",
          });

          expect(result).toMatchObject({ isError: true });
          expect(sourceSignal).toBeDefined();
          expect(getEventListeners(sourceSignal!, "abort")).toEqual([]);
        },
        server: async () => {
          const server = new FastMCP({ name: "Test", version: "1.0.0" });
          server.addTool({
            description: "Throws before returning a promise",
            // Not `async`: this throws during the call itself, before FastMCP
            // ever has a promise to hang cleanup off.
            execute: () => {
              sourceSignal = compose.mock.results.at(-1)?.value;
              throw new Error("boom");
            },
            name: "throwsSync",
            parameters: z.object({}),
            timeoutMs: 50,
          });
          return server;
        },
      });
    } finally {
      compose.mockRestore();
    }
  });
});
