import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";
import { WebStreamableHTTPServerTransport } from "./WebStreamableHTTPServerTransport.js";

// RFC 9110 compares media types case-insensitively: `Application/JSON` names
// the same type as `application/json`.
const ping = { id: 1, jsonrpc: "2.0", method: "ping" };

describe("media types are matched case-insensitively", () => {
  it("EdgeFastMCP answers a POST that spells the types in another case", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    const response = await server.fetch(
      new Request("http://localhost/mcp", {
        body: JSON.stringify(ping),
        headers: {
          Accept: "Application/JSON",
          "Content-Type": "Application/JSON; Charset=UTF-8",
        },
        method: "POST",
      }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ id: 1, result: {} });
  });

  it("EdgeFastMCP does not answer 406 to an uppercase event-stream accept", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    const response = await server.fetch(
      new Request("http://localhost/mcp", {
        headers: { Accept: "TEXT/EVENT-STREAM" },
        method: "GET",
      }),
    );

    // The GET itself is answered with 405 in stateless mode; the point is
    // that the type in the header was recognized rather than refused with 406.
    expect(response.status).toBe(405);
  });

  it("the transport accepts and answers with an uppercase media type", async () => {
    const server = new Server(
      { name: "TestServer", version: "1.0.0" },
      { capabilities: {} },
    );
    const transport = new WebStreamableHTTPServerTransport({
      enableJsonResponse: true,
      sessionIdGenerator: () => "test-session",
    });
    await server.connect(transport);

    const initialize = await transport.handleRequest(
      new Request("http://localhost/mcp", {
        body: JSON.stringify({
          id: 1,
          jsonrpc: "2.0",
          method: "initialize",
          params: {
            capabilities: {},
            clientInfo: { name: "test-client", version: "1.0.0" },
            protocolVersion: "2025-06-18",
          },
        }),
        headers: {
          Accept: "Application/JSON",
          "Content-Type": "Application/JSON",
        },
        method: "POST",
      }),
    );
    expect(initialize.status).toBe(200);

    const response = await transport.handleRequest(
      new Request("http://localhost/mcp", {
        body: JSON.stringify({ ...ping, id: 2 }),
        headers: {
          Accept: "APPLICATION/JSON",
          "Content-Type": "application/json",
          "mcp-session-id": "test-session",
        },
        method: "POST",
      }),
    );

    expect(response.status).toBe(200);
    // The Accept header picked JSON mode, so the reply is not a stream.
    expect(response.headers.get("content-type")).toBe("application/json");
    expect(await response.json()).toMatchObject({ id: 2, result: {} });
  });
});
