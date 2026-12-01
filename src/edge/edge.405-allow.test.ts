import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";
import { WebStreamableHTTPServerTransport } from "./WebStreamableHTTPServerTransport.js";

// RFC 9110 (15.5.6): a 405 response MUST carry an Allow header.
describe("405 responses list the allowed methods", () => {
  it("EdgeFastMCP answers a GET in stateless mode with Allow: POST", async () => {
    const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

    const response = await server.fetch(
      new Request("http://localhost/mcp", {
        headers: { Accept: "text/event-stream" },
        method: "GET",
      }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("POST");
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
