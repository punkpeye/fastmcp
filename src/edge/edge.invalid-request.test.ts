import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";

type JsonRpcError = { error: { code: number }; id: null };

const post = (server: EdgeFastMCP, rawBody: string) =>
  server.fetch(
    new Request("http://localhost/mcp", {
      body: rawBody,
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );

describe("EdgeFastMCP invalid request objects", () => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

  it.each(["1", '"text"', "null", "true"])(
    "answers -32600 for the non-object JSON value %s",
    async (rawBody) => {
      const response = await post(server, rawBody);
      const body = (await response.json()) as JsonRpcError;

      expect(body.id).toBeNull();
      expect(body.error.code).toBe(-32600);
    },
  );

  it("answers -32600 for a non-object entry in a batch", async () => {
    const response = await post(server, "[1]");
    const body = (await response.json()) as JsonRpcError[];

    expect(body).toHaveLength(1);
    expect(body[0].error.code).toBe(-32600);
  });

  it("keeps -32700 for a body that is not JSON", async () => {
    const response = await post(server, "{not json");
    const body = (await response.json()) as JsonRpcError;

    expect(response.status).toBe(400);
    expect(body.error.code).toBe(-32700);
  });

  it("answers -32600 for a batch larger than the SDK's limit", async () => {
    const batch = Array.from({ length: 101 }, (_, index) => ({
      id: index + 1,
      jsonrpc: "2.0",
      method: "ping",
    }));
    const response = await post(server, JSON.stringify(batch));
    const body = (await response.json()) as JsonRpcError;

    expect(response.status).toBe(400);
    expect(body.id).toBeNull();
    expect(body.error.code).toBe(-32600);
  });

  it("still accepts a batch at the limit", async () => {
    const batch = Array.from({ length: 100 }, (_, index) => ({
      id: index + 1,
      jsonrpc: "2.0",
      method: "ping",
    }));
    const response = await post(server, JSON.stringify(batch));
    const body = (await response.json()) as { id: number }[];

    expect(response.status).toBe(200);
    expect(body).toHaveLength(100);
  });
});
