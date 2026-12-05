import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";

type JsonRpcReply = {
  error?: { code: number; data?: unknown; message: string };
  id: null | number | string;
  result?: unknown;
};

describe("EdgeFastMCP resources/read for an unknown URI", () => {
  it("answers -32602 with the requested URI in error data", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    server.addResource({
      load: async () => "Test content",
      mimeType: "text/plain",
      name: "Test Resource",
      uri: "test://resource",
    });

    const uri = "test://nonexistent-resource";
    const response = await server.fetch(
      new Request("http://localhost/mcp", {
        body: JSON.stringify({
          id: 1,
          jsonrpc: "2.0",
          method: "resources/read",
          params: { uri },
        }),
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        method: "POST",
      }),
    );

    expect(response.status).toBe(200);
    const body = (await response.json()) as JsonRpcReply;
    expect(body.result).toBeUndefined();
    expect(body.error?.code).toBe(-32602);
    expect(body.error?.data).toEqual({ uri });
  });

  it("leaves out error data when the request has no string uri", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    const response = await server.fetch(
      new Request("http://localhost/mcp", {
        body: JSON.stringify({
          id: 1,
          jsonrpc: "2.0",
          method: "resources/read",
          params: {},
        }),
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        method: "POST",
      }),
    );

    const body = (await response.json()) as JsonRpcReply;
    expect(body.error?.code).toBe(-32602);
    expect(body.error?.data).toBeUndefined();
  });
});
