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

  // JSONRPCMessageSchema lets an error response leave out its id.
  it.each([{ id: 7 }, {}])(
    "accepts a client error response with 202 and no body (%j)",
    async (id) => {
      const response = await post(server, {
        error: { code: -32601, message: "Method not found" },
        ...id,
        jsonrpc: "2.0",
      });

      expect(response.status).toBe(202);
      expect(await response.text()).toBe("");
    },
  );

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

  it("rejects an empty jsonrpc object without method or id", async () => {
    const response = await post(server, { jsonrpc: "2.0" });

    expect(response.status).toBe(200);
    const body = (await response.json()) as JsonRpcReply;
    expect(body.id).toBeNull();
    expect(body.error?.code).toBe(-32600);
  });

  it.each([
    { method: 123 },
    { method: null },
    { method: true },
    { method: {} },
    { method: [] },
  ])("rejects a notification whose method is $method", async ({ method }) => {
    const response = await post(server, { jsonrpc: "2.0", method });

    expect(response.status).toBe(200);
    const body = (await response.json()) as JsonRpcReply;
    expect(body.id).toBeNull();
    expect(body.error?.code).toBe(-32600);
  });

  it.each([
    { params: "bad" },
    { params: 1 },
    { params: true },
    { params: null },
    { params: [] },
  ])("rejects a notification whose params is $params", async ({ params }) => {
    const response = await post(server, {
      jsonrpc: "2.0",
      method: "notifications/initialized",
      params,
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as JsonRpcReply;
    expect(body.id).toBeNull();
    expect(body.error?.code).toBe(-32600);
  });

  it("still accepts a valid notification with object params", async () => {
    const response = await post(server, {
      jsonrpc: "2.0",
      method: "notifications/initialized",
      params: { ready: true },
    });

    expect(response.status).toBe(202);
    expect(await response.text()).toBe("");
  });

  it.each([
    { jsonrpc: "2.0", result: {} },
    { id: null, jsonrpc: "2.0", result: {} },
    { id: true, jsonrpc: "2.0", result: {} },
    { id: 7, jsonrpc: "2.0", result: "not-an-object" },
    {
      error: { code: -32600, message: "Bad" },
      id: 7,
      jsonrpc: "2.0",
      result: {},
    },
    { error: { code: -32600, message: "Bad" }, id: null, jsonrpc: "2.0" },
    { error: "not-an-object", id: 7, jsonrpc: "2.0" },
    { error: { code: "bad", message: "Bad" }, id: 7, jsonrpc: "2.0" },
    { error: { code: 1.5, message: "Bad" }, id: 7, jsonrpc: "2.0" },
    { error: { code: -32600 }, id: 7, jsonrpc: "2.0" },
  ])("rejects a malformed client response %j", async (payload) => {
    const response = await post(server, payload);

    expect(response.status).toBe(200);
    const body = (await response.json()) as JsonRpcReply;
    expect(body.error?.code).toBe(-32600);
  });

  it("uses id null when jsonrpc is invalid and id is not a string or number", async () => {
    const response = await post(server, {
      id: { bad: true },
      jsonrpc: "1.0",
      method: "ping",
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as JsonRpcReply;
    expect(body.id).toBeNull();
    expect(body.error?.code).toBe(-32600);
  });
});
