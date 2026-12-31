import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { FastMCP, type FastMCPSession } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const elicitParams = {
  message: "What is your name?",
  requestedSchema: {
    properties: { name: { type: "string" as const } },
    required: ["name"],
    type: "object" as const,
  },
};

const elicitResult = {
  action: "accept" as const,
  content: { name: "Alice" },
};

describe("httpStream elicitation during a tool call", () => {
  it("returns the client answer when the client never opens the standalone GET stream", async () => {
    const port = await getTestPort();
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
        const response = await session!.requestElicitation(elicitParams, {
          timeout: 1000,
        });
        return JSON.stringify(response);
      },
      name: "ask",
    });

    await server.start({
      httpStream: { enableJsonResponse: false, port },
      transportType: "httpStream",
    });

    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: { elicitation: { form: {} } } },
    );
    const onElicit = vi.fn(() => elicitResult);
    client.setRequestHandler(ElicitRequestSchema, onElicit);

    // GET is optional in Streamable HTTP. A client that skips it still has
    // the tools/call POST stream, which is where a related elicitation
    // request has to travel.
    const clientFetch: typeof fetch = async (input, init) => {
      if (init?.method === "GET") {
        return new Response(null, { status: 405 });
      }

      return fetch(input, init);
    };

    try {
      await client.connect(
        new StreamableHTTPClientTransport(
          new URL(`http://localhost:${port}/mcp`),
          { fetch: clientFetch },
        ),
      );
      await vi.waitFor(() => expect(session).toBeDefined());

      const result = await client.callTool({ arguments: {}, name: "ask" });

      expect(onElicit).toHaveBeenCalledTimes(1);
      expect(result.content).toEqual([
        { text: expect.any(String), type: "text" },
      ]);
      expect(
        JSON.parse((result.content as { text: string }[])[0].text),
      ).toEqual(elicitResult);
    } finally {
      await client.close();
      await server.stop();
    }
  });
});
