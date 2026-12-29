import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  ElicitRequestSchema,
  type ElicitResult,
  ErrorCode,
} from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const question = {
  message: "Are you sure?",
  requestedSchema: { properties: {}, type: "object" as const },
};

const logger = {
  debug: vi.fn(),
  error: vi.fn(),
  info: vi.fn(),
  log: vi.fn(),
  warn: vi.fn(),
};

const createServer = () =>
  new FastMCP({
    logger,
    name: "Test",
    ping: { enabled: false },
    version: "1.0.0",
  });

/**
 * A client whose user leaves every question open. `asked` resolves once one is
 * shown, and `dismissed` once the server withdraws it.
 */
const createUndecidedClient = () => {
  const client = new Client(
    { name: "test-client", version: "1.0.0" },
    { capabilities: { elicitation: { form: {} } } },
  );
  const asked = Promise.withResolvers<void>();
  const dismissed = Promise.withResolvers<unknown>();

  client.setRequestHandler(ElicitRequestSchema, (_request, { signal }) => {
    asked.resolve();

    return new Promise<ElicitResult>((_, reject) => {
      signal.addEventListener("abort", () => {
        dismissed.resolve(signal.reason);
        reject(new Error("dismissed"));
      });
    });
  });

  return { asked: asked.promise, client, dismissed: dismissed.promise };
};

const connectInMemory = async (server: FastMCP, client: Client) => {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const [session] = await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  // The SDK's client ignores the cancellation of request ID 0, the first one a
  // server sends, so spend that ID on something else.
  await session.server.ping();

  return { clientTransport, session };
};

describe("elicitation of a call that ends early", () => {
  it.each(["timeout", "cancel"] as const)(
    "is withdrawn from an HTTP client on %s",
    async (cause) => {
      const elicited = Promise.withResolvers<unknown>();
      const server = createServer();

      server.addTool({
        description: "Asks before it acts",
        execute: async (_args, { elicit }) => {
          const answer = elicit(question);
          answer.then(elicited.resolve, elicited.resolve);
          await answer;
          return "done";
        },
        name: "ask",
        ...(cause === "timeout" ? { timeoutMs: 300 } : {}),
      });

      const port = await getTestPort();
      await server.start({ httpStream: { port }, transportType: "httpStream" });

      const { asked, client, dismissed } = createUndecidedClient();

      try {
        await client.connect(
          new StreamableHTTPClientTransport(
            new URL(`http://localhost:${port}/mcp`),
          ),
        );
        await vi.waitFor(() => expect(server.sessions).toHaveLength(1));
        // See connectInMemory(). Not awaited: the client may not have opened the
        // stream that carries it yet, and the ID is spent either way.
        server.sessions[0].server.ping().catch(() => {});

        const cancel = new AbortController();
        const call = client
          .callTool({ arguments: {}, name: "ask" }, undefined, {
            signal: cancel.signal,
          })
          .catch(() => "cancelled");

        await asked;

        if (cause === "cancel") {
          cancel.abort("user pressed stop");
          await expect(call).resolves.toBe("cancelled");
        } else {
          await expect(call).resolves.toMatchObject({ isError: true });
        }

        const reason = cause === "cancel" ? "user pressed stop" : "timed out";
        await expect(dismissed).resolves.toContain(reason);
        await expect(elicited.promise).resolves.toMatchObject({
          message: expect.stringContaining(reason),
        });
      } finally {
        await client.close();
        await server.stop();
      }
    },
  );

  it("is withdrawn when the client cancels a resource read", async () => {
    const server = createServer();

    server.addResource({
      load: async (_auth, context) => {
        await context!.elicit(question);
        return { text: "secret" };
      },
      name: "Guarded",
      uri: "file:///guarded",
    });

    const { asked, client, dismissed } = createUndecidedClient();
    const { session } = await connectInMemory(server, client);

    try {
      const cancel = new AbortController();
      const read = client
        .readResource({ uri: "file:///guarded" }, { signal: cancel.signal })
        .catch(() => "cancelled");

      await asked;
      cancel.abort("user pressed stop");

      await expect(read).resolves.toBe("cancelled");
      await expect(dismissed).resolves.toBe("user pressed stop");
    } finally {
      await client.close();
      await session.close();
    }
  });

  it("is not sent once the call has timed out", async () => {
    const elicited = Promise.withResolvers<unknown>();
    const server = createServer();

    server.addTool({
      description: "Asks too late",
      execute: async (_args, { elicit, signal }) => {
        await new Promise((resolve) =>
          signal.addEventListener("abort", resolve),
        );
        elicit(question).then(elicited.resolve, elicited.resolve);
        return "done";
      },
      name: "askLate",
      timeoutMs: 20,
    });

    const { asked, client } = createUndecidedClient();
    const onAsked = vi.fn();
    asked.then(onAsked);
    const { session } = await connectInMemory(server, client);

    try {
      await expect(
        client.callTool({ arguments: {}, name: "askLate" }),
      ).resolves.toMatchObject({ isError: true });
      await expect(elicited.promise).resolves.toMatchObject({
        message: expect.stringContaining("timed out"),
      });

      await client.ping();
      expect(onAsked).not.toHaveBeenCalled();
    } finally {
      await client.close();
      await session.close();
    }
  });

  it("still follows the signal passed to elicit()", async () => {
    const giveUp = new AbortController();
    const server = createServer();

    server.addTool({
      description: "Asks, and goes on without an answer",
      execute: async (_args, { elicit }) =>
        elicit(question, { signal: giveUp.signal }).then(
          () => "answered",
          () => "went on",
        ),
      name: "ask",
    });

    const { asked, client, dismissed } = createUndecidedClient();
    const { session } = await connectInMemory(server, client);

    try {
      const call = client.callTool({ arguments: {}, name: "ask" });

      await asked;
      giveUp.abort("asked long enough");

      await expect(dismissed).resolves.toBe("asked long enough");
      await expect(call).resolves.toEqual({
        content: [{ text: "went on", type: "text" }],
      });
    } finally {
      await client.close();
      await session.close();
    }
  });

  it("is not cancelled after it was answered", async () => {
    const server = createServer();

    server.addTool({
      description: "Hangs once it has its answer",
      execute: async (_args, { elicit }) => {
        await elicit(question);
        await new Promise(() => {});
      },
      name: "ask",
      timeoutMs: 100,
    });

    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: { elicitation: { form: {} } } },
    );
    client.setRequestHandler(ElicitRequestSchema, () => ({
      action: "accept",
      content: {},
    }));
    const { clientTransport, session } = await connectInMemory(server, client);
    const methods: unknown[] = [];
    const onmessage = clientTransport.onmessage!;
    clientTransport.onmessage = (message, extra) => {
      methods.push("method" in message ? message.method : "response");
      onmessage(message, extra);
    };

    try {
      await expect(
        client.callTool({ arguments: {}, name: "ask" }),
      ).resolves.toMatchObject({ isError: true });
      expect(methods).toEqual(["elicitation/create", "response"]);
    } finally {
      await client.close();
      await session.close();
    }
  });

  it.each(["client", "session"] as const)(
    "fails with the closed connection when the %s closes",
    async (closing) => {
      const elicited = Promise.withResolvers<unknown>();
      const server = createServer();

      server.addTool({
        description: "Asks before it acts",
        execute: async (_args, { elicit }) => {
          const answer = elicit(question);
          answer.then(elicited.resolve, elicited.resolve);
          await answer;
          return "done";
        },
        name: "ask",
      });

      const { asked, client } = createUndecidedClient();
      const { session } = await connectInMemory(server, client);
      logger.error.mockClear();

      try {
        const call = client
          .callTool({ arguments: {}, name: "ask" })
          .catch(() => "dropped");

        await asked;
        await (closing === "client" ? client : session).close();

        await expect(call).resolves.toBe("dropped");
        await expect(elicited.promise).resolves.toMatchObject({
          code: ErrorCode.ConnectionClosed,
        });
        // Nor is a cancellation attempted, which would be logged as failed.
        expect(logger.error).not.toHaveBeenCalled();
      } finally {
        await client.close();
        await session.close();
      }
    },
  );
});
