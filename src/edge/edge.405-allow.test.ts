import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";
import { WebStreamableHTTPServerTransport } from "./WebStreamableHTTPServerTransport.js";

// RFC 9110 (15.5.6): a 405 response MUST carry an Allow header.
describe("405 responses list the allowed methods", () => {
  it("EdgeFastMCP answers a GET in stateless mode with Allow: POST, DELETE", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    const response = await server.fetch(
      new Request("http://localhost/mcp", {
        headers: { Accept: "text/event-stream" },
        method: "GET",
      }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("POST, DELETE");

    // DELETE is listed because the endpoint serves it.
    const deleted = await server.fetch(
      new Request("http://localhost/mcp", { method: "DELETE" }),
    );
    expect(deleted.status).toBe(204);
  });

  it("EdgeFastMCP answers an unsupported method with Allow", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    // The path exists and only the method does not, so this is a 405 rather
    // than Hono's 404.
    for (const method of ["PUT", "PATCH", "OPTIONS"]) {
      const response = await server.fetch(
        new Request("http://localhost/mcp", {
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
          },
          method,
        }),
      );

      expect(response.status).toBe(405);
      expect(response.headers.get("allow")).toBe("GET, POST, DELETE");
    }

    // Other paths still get Hono's 404.
    const elsewhere = await server.fetch(
      new Request("http://localhost/other", { method: "PUT" }),
    );
    expect(elsewhere.status).toBe(404);
  });

  it("EdgeFastMCP leaves another method to a route the app adds for it", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    // A hand-written CORS preflight, and a custom route on the MCP path.
    server.getApp().options("*", (c) => c.body(null, 204));
    server.getApp().put("/mcp", (c) => c.text("custom"));

    const preflight = await server.fetch(
      new Request("http://localhost/mcp", { method: "OPTIONS" }),
    );
    expect(preflight.status).toBe(204);

    const put = await server.fetch(
      new Request("http://localhost/mcp", { method: "PUT" }),
    );
    expect(put.status).toBe(200);
    expect(await put.text()).toBe("custom");
  });

  it("WebStreamableHTTPServerTransport answers an unsupported method with Allow", async () => {
    const transport = new WebStreamableHTTPServerTransport({
      sessionIdGenerator: () => "test-session",
    });
    await new Server(
      { name: "TestServer", version: "1.0.0" },
      { capabilities: {} },
    ).connect(transport);

    const response = await transport.handleRequest(
      new Request("http://localhost/mcp", { method: "PUT" }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("GET, POST, DELETE");
  });
});
