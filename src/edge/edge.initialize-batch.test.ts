import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";

type JsonRpcReply = {
  error?: { code: number };
  id: null | number | string;
  result?: unknown;
};

const post = (server: EdgeFastMCP, body: unknown) =>
  server.fetch(
    new Request("http://localhost/mcp", {
      body: JSON.stringify(body),
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );

const initialize = {
  id: 1,
  jsonrpc: "2.0",
  method: "initialize",
  params: {
    capabilities: {},
    clientInfo: { name: "test-client", version: "1.0.0" },
    protocolVersion: "2025-06-18",
  },
};

const ping = { id: 2, jsonrpc: "2.0", method: "ping" };

describe("initialize in a JSON-RPC batch", () => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

  it("is refused when the batch carries other messages", async () => {
    for (const body of [
      [initialize, ping],
      // The position in the array does not matter.
      [ping, initialize],
    ]) {
      const response = await post(server, body);

      expect(response.status).toBe(400);
      expect((await response.json()) as JsonRpcReply).toMatchObject({
        error: { code: -32600 },
        id: null,
      });
    }
  });

  it("is still answered when the batch holds nothing else", async () => {
    const response = await post(server, [initialize]);

    expect(response.status).toBe(200);
    const replies = (await response.json()) as JsonRpcReply[];
    expect(replies).toHaveLength(1);
    expect(replies[0]).toMatchObject({
      id: 1,
      result: { protocolVersion: "2025-06-18" },
    });
  });
});
