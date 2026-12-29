import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { type } from "arktype";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { z as z3 } from "zod/v3";

import { EdgeFastMCP } from "./index.js";

const createServer = () => {
  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };
  const server = new EdgeFastMCP({
    logger,
    name: "TestServer",
    version: "1.0.0",
  });

  return { logger, server };
};

const request = async (
  server: EdgeFastMCP,
  method: string,
  params?: Record<string, unknown>,
) => {
  const response = await server.fetch(
    new Request("http://localhost/mcp", {
      body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return ((await response.json()) as any).result;
};

const call = (server: EdgeFastMCP, name = "weather") =>
  request(server, "tools/call", { arguments: {}, name });

const weather = z.object({ temperature: z.number() });

const escapedTime = new RegExp(String.raw`^\d{2}\:\d{2}$`);

describe("EdgeFastMCP tool outputSchema", () => {
  it.each([
    ["Zod 4", weather],
    ["Zod 3", z3.object({ temperature: z3.number() })],
    ["ArkType", type({ temperature: "number" })],
  ])("advertises a %s outputSchema", async (_, outputSchema) => {
    const { server } = createServer();
    server.addTool({
      description: "Get the weather",
      execute: async () => ({ temperature: 21 }),
      name: "weather",
      outputSchema,
    });

    const { tools } = await request(server, "tools/list");

    expect(tools[0].outputSchema).toMatchObject({
      properties: { temperature: { type: "number" } },
      required: ["temperature"],
      type: "object",
    });
  });

  it.each([
    ["Zod 4", z.object({ time: z.string().regex(escapedTime) })],
    ["Zod 3", z3.object({ time: z3.string().regex(escapedTime) })],
    ["ArkType", type({ time: escapedTime })],
  ])(
    "advertises a %s regex without the escapes that clients reject",
    async (_, outputSchema) => {
      const { server } = createServer();
      server.addTool({
        description: "Get the time",
        execute: async () => ({ time: "09:30" }),
        name: "clock",
        outputSchema,
      });

      const { tools } = await request(server, "tools/list");

      expect(tools[0].outputSchema.properties.time.pattern).toBe(
        String.raw`^\d{2}:\d{2}$`,
      );
    },
  );

  it("lists a tool without an outputSchema as before", async () => {
    const { server } = createServer();
    server.addTool({
      description: "Say hello",
      execute: async () => "Hello",
      name: "hello",
    });

    const { tools } = await request(server, "tools/list");

    expect(tools[0]).not.toHaveProperty("outputSchema");
  });

  it("omits a tool whose outputSchema does not describe an object", async () => {
    const { logger, server } = createServer();
    server.addTool({
      description: "Get a list",
      execute: async () => "",
      name: "list",
      outputSchema: z.array(z.string()),
    });

    expect((await request(server, "tools/list")).tools).toEqual([]);
    expect(logger.warn).toHaveBeenCalledOnce();
  });

  it("lists a tool whose outputSchema has no JSON Schema without it", async () => {
    const { logger, server } = createServer();
    server.addTool({
      description: "Get the time",
      execute: async () => ({ now: new Date(0) }),
      name: "time",
      outputSchema: z.object({ now: z.date() }),
    });

    const { tools } = await request(server, "tools/list");

    expect(tools).toHaveLength(1);
    expect(tools[0]).not.toHaveProperty("outputSchema");
    expect(logger.warn).toHaveBeenCalledOnce();
  });

  it("returns a payload as structuredContent with a text copy", async () => {
    const { server } = createServer();
    server.addTool({
      description: "Get the weather",
      execute: async () => ({ temperature: 21 }),
      name: "weather",
      outputSchema: weather,
    });

    expect(await call(server)).toEqual({
      content: [{ text: '{"temperature":21}', type: "text" }],
      structuredContent: { temperature: 21 },
    });
  });

  it("keeps the content of an explicit result", async () => {
    const { server } = createServer();
    const result = {
      _meta: { source: "station" },
      content: [{ text: "21 degrees", type: "text" }],
      structuredContent: { temperature: 21 },
    };
    server.addTool({
      description: "Get the weather",
      execute: async () => result,
      name: "weather",
      outputSchema: weather,
    });

    expect(await call(server)).toEqual(result);
  });

  it.each([[[]], [["a", "b"]], [[{ type: 1 }]]])(
    "does not mistake a payload with content %j for a tool result",
    async (content) => {
      const { server } = createServer();
      server.addTool({
        description: "Get a page",
        execute: async () => ({ content }),
        name: "page",
        outputSchema: z.object({ content: z.array(z.unknown()) }),
      });

      expect((await call(server, "page")).structuredContent).toEqual({
        content,
      });
    },
  );

  it("reads a payload whose own list is not MCP content, as FastMCP does", async () => {
    const { server } = createServer();
    const page = {
      content: [{ text: "Hello", type: "paragraph" }],
      title: "Doc",
    };
    server.addTool({
      description: "Get a page",
      execute: async () => page,
      name: "page",
      outputSchema: z.object({
        content: z.array(z.object({ text: z.string(), type: z.string() })),
        title: z.string(),
      }),
    });

    expect((await call(server, "page")).structuredContent).toEqual(page);
  });

  it("reads MCP text blocks as the payload when the schema keeps them", async () => {
    const { server } = createServer();
    const page = { content: [{ text: "Chapter 1", type: "text" }] };
    server.addTool({
      description: "Get a page",
      execute: async () => page,
      name: "page",
      outputSchema: z.object({
        content: z.array(
          z.object({ text: z.string(), type: z.literal("text") }),
        ),
      }),
    });

    expect(await call(server, "page")).toEqual({
      content: [{ text: JSON.stringify(page), type: "text" }],
      structuredContent: page,
    });
  });

  it("does not read MCP blocks as the payload when the schema drops them", async () => {
    const { server } = createServer();
    server.addTool({
      description: "Get the weather",
      execute: async () => ({ content: [{ text: "hot", type: "text" }] }),
      name: "weather",
      outputSchema: z.object({ temperature: z.number().optional() }),
    });

    const result = await call(server);

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toMatch(/returned no structured content/);
  });

  it.each([
    ["does not match", { structuredContent: { temperature: "hot" } }],
    ["is missing", {}],
  ])("reports structured content that %s as a tool error", async (_, extra) => {
    const { server } = createServer();
    server.addTool({
      description: "Get the weather",
      execute: async () => ({
        content: [{ text: "hot", type: "text" }],
        ...extra,
      }),
      name: "weather",
      outputSchema: weather,
    });

    const result = await call(server);

    expect(result.isError).toBe(true);
    expect(result.content[0].text).toMatch(
      /structured output validation failed: temperature: |returned no structured content/,
    );
    expect(result).not.toHaveProperty("structuredContent");
  });

  it("lets a tool report its own error without structured content", async () => {
    const { server } = createServer();
    const result = {
      content: [{ text: "Station offline", type: "text" }],
      isError: true,
    };
    server.addTool({
      description: "Get the weather",
      execute: async () => result,
      name: "weather",
      outputSchema: weather,
    });

    expect(await call(server)).toEqual(result);
  });

  it("satisfies the SDK client, which checks the advertised schema", async () => {
    const { server } = createServer();
    server.addTool({
      description: "Get the weather",
      execute: async () => ({ extra: "dropped", temperature: 21 }),
      name: "weather",
      outputSchema: weather,
    });
    const client = new Client({ name: "client", version: "1.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL("http://localhost/mcp"), {
        fetch: (url, init) => server.fetch(new Request(url, init)),
      }),
    );

    await client.listTools();
    const result = await client.callTool({ arguments: {}, name: "weather" });

    expect(result.structuredContent).toEqual({ temperature: 21 });
    await client.close();
  });
});
