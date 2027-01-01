import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  ElicitRequestSchema,
  type ElicitResult,
} from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { FastMCP, type FastMCPSession } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const elicitParams = {
  message: "Are you sure?",
  requestedSchema: { properties: {}, type: "object" as const },
};

/**
 * A client that never answers an elicitation. `asked` resolves once the
 * request arrives, and `dismissed` once the server withdraws it.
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

const withdrawn = (dismissed: Promise<unknown>) =>
  Promise.race([
    dismissed,
    new Promise((_, reject) => {
      setTimeout(
        () => reject(new Error("elicitation request was not withdrawn")),
        1000,
      );
    }),
  ]);

describe("session elicitation of a call that ends early", () => {
  it.each(["timeout", "cancel"] as const)(
    "is withdrawn from an HTTP client on %s",
    async (cause) => {
      const elicited = Promise.withResolvers<unknown>();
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
          const answer = session!.requestElicitation(elicitParams);
          answer.then(elicited.resolve, elicited.resolve);
          await answer;
          return "done";
        },
        name: "ask",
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
        await expect(withdrawn(dismissed)).resolves.toSatisfy((value) =>
          String(value).includes(reason),
        );
        await expect(elicited.promise).resolves.toMatchObject({
          message: expect.stringContaining(reason),
        });
      } finally {
        await client.close();
        await server.stop();
      }
    },
  );
});
