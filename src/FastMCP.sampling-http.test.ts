import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { CreateMessageRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { FastMCP, type FastMCPSession } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const sampleParams = {
  maxTokens: 10,
  messages: [
    {
      content: { text: "hi", type: "text" as const },
      role: "user" as const,
    },
  ],
};

const sampleResult = {
  content: { text: "sampled", type: "text" as const },
  model: "m",
  role: "assistant" as const,
};

describe("httpStream sampling during a tool call", () => {
  it("returns the client sample when the client never opens the standalone GET stream", async () => {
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
        const response = await session!.requestSampling(sampleParams, {
          timeout: 1000,
        });
        return JSON.stringify(response);
      },
      name: "sample",
    });

    await server.start({
      httpStream: { enableJsonResponse: false, port },
      transportType: "httpStream",
    });

    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: { sampling: {} } },
    );
    const onSample = vi.fn(() => sampleResult);
    client.setRequestHandler(CreateMessageRequestSchema, onSample);

    // GET is optional in Streamable HTTP. A client that skips it still has
    // the tools/call POST stream, which is where a related sampling request
    // has to travel.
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

      const result = await client.callTool({ arguments: {}, name: "sample" });

      expect(onSample).toHaveBeenCalledTimes(1);
      expect(result.content).toEqual([
        { text: expect.any(String), type: "text" },
      ]);
      expect(
        JSON.parse((result.content as { text: string }[])[0].text),
      ).toEqual(sampleResult);
    } finally {
      await client.close();
      await server.stop();
    }
  });
});
