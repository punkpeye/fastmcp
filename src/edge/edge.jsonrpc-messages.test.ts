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

describe("EdgeFastMCP JSON-RPC message kinds", () => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

  it("accepts a client response with 202 and no body", async () => {
    const response = await post(server, {
      id: 7,
      jsonrpc: "2.0",
      result: {},
    });

    expect(response.status).toBe(202);
    expect(await response.text()).toBe("");
  });

  it("accepts a client error response with 202 and no body", async () => {
    const response = await post(server, {
      error: { code: -32601, message: "Method not found" },
      id: 7,
      jsonrpc: "2.0",
    });

    expect(response.status).toBe(202);
    expect(await response.text()).toBe("");
  });

  it.each([{ id: null }, { id: true }, { id: {} }, { id: [] }])(
    "rejects a request whose id is $id",
    async ({ id }) => {
      const response = await post(server, {
        id,
        jsonrpc: "2.0",
        method: "ping",
      });

      expect(response.status).toBe(200);
      const body = (await response.json()) as JsonRpcReply;
      expect(body.id).toBeNull();
      expect(body.error?.code).toBe(-32600);
    },
  );

  it("still answers a request with a numeric id", async () => {
    const response = await post(server, {
      id: 1,
      jsonrpc: "2.0",
      method: "ping",
    });

    expect(response.status).toBe(200);
    expect(((await response.json()) as JsonRpcReply).result).toEqual({});
  });
});
