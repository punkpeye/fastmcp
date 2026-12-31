import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  CreateMessageRequestSchema,
  type CreateMessageResult,
} from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { FastMCP, type FastMCPSession } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const sampleParams = {
  maxTokens: 16,
  messages: [
    {
      content: { text: "Summarize this.", type: "text" as const },
      role: "user" as const,
    },
  ],
};

/**
 * A client that never answers a sampling request. `asked` resolves once the
 * request arrives, and `dismissed` once the server withdraws it.
 */
const createUndecidedClient = () => {
  const client = new Client(
    { name: "test-client", version: "1.0.0" },
    { capabilities: { sampling: {} } },
  );
  const asked = Promise.withResolvers<void>();
  const dismissed = Promise.withResolvers<unknown>();

  client.setRequestHandler(
    CreateMessageRequestSchema,
    (_request, { signal }) => {
      asked.resolve();

      return new Promise<CreateMessageResult>((_, reject) => {
        signal.addEventListener("abort", () => {
          dismissed.resolve(signal.reason);
          reject(new Error("dismissed"));
        });
      });
    },
  );

  return { asked: asked.promise, client, dismissed: dismissed.promise };
};

const withdrawn = (dismissed: Promise<unknown>) =>
  Promise.race([
    dismissed,
    new Promise((_, reject) => {
      setTimeout(
        () => reject(new Error("sampling request was not withdrawn")),
        1000,
      );
    }),
  ]);

describe("sampling of a call that ends early", () => {
  it.each(["timeout", "cancel"] as const)(
    "is withdrawn from an HTTP client on %s",
    async (cause) => {
      const sampled = Promise.withResolvers<unknown>();
      const server = new FastMCP({
        name: "Test",
        ping: { enabled: false },
        version: "1.0.0",
      });
      let session: FastMCPSession | undefined;
      server.on("connect", (event) => {
        session = event.session;
      });

      server.addTool({
        execute: async () => {
          const answer = session!.requestSampling(sampleParams);
          answer.then(sampled.resolve, sampled.resolve);
          await answer;
          return "done";
        },
        name: "sample",
        ...(cause === "timeout" ? { timeoutMs: 300 } : {}),
      });

      const port = await getTestPort();
      await server.start({
        httpStream: { port },
        transportType: "httpStream",
      });

      const { asked, client, dismissed } = createUndecidedClient();

      try {
        await client.connect(
          new StreamableHTTPClientTransport(
            new URL(`http://localhost:${port}/mcp`),
          ),
        );
        await vi.waitFor(() => expect(session).toBeDefined());
        // The SDK client ignores cancellation of request ID 0.
        session!.server.ping().catch(() => {});

        const cancel = new AbortController();
        const call = client
          .callTool({ arguments: {}, name: "sample" }, undefined, {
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
        await expect(withdrawn(dismissed)).resolves.toSatisfy((value) =>
          String(value).includes(reason),
        );
        await expect(sampled.promise).resolves.toMatchObject({
          message: expect.stringContaining(reason),
        });
      } finally {
        await client.close();
        await server.stop();
      }
    },
  );
});
