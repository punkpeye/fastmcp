import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

// start({ transportType: "stdio" }) constructs its own StdioServerTransport;
// handing it one end of an in-memory pair lets a real client talk to the
// session that start() builds. Module-level so the hoisted factory can reach it.
let stdioTransport: Transport;

// Must use a regular function (not arrow) so `new StdioServerTransport()` works.
vi.mock("@modelcontextprotocol/sdk/server/stdio.js", () => ({
  StdioServerTransport: vi.fn(function () {
    return stdioTransport;
  }),
}));

const connectInMemory = async (server: FastMCP) => {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  const client = new Client({ name: "test-client", version: "0.0.0" });

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return client;
};

const silentLogger = () => ({
  debug: vi.fn(),
  error: vi.fn(),
  info: vi.fn(),
  log: vi.fn(),
  warn: vi.fn(),
});

/**
 * A server with one tool and nothing else, so the session it hands out
 * advertises `tools` and neither `resources` nor `prompts`.
 */
const serverWithOnlyATool = (logger: ReturnType<typeof silentLogger>) => {
  const server = new FastMCP({ logger, name: "Test", version: "1.0.0" });

  server.addTool({
    description: "Echo",
    execute: async (args) => args.value,
    name: "echo",
    parameters: z.object({ value: z.string() }),
  });

  return server;
};

describe("runtime registration on a session without the capability", () => {
  it("does not throw out of addResource", async () => {
    const logger = silentLogger();
    const server = serverWithOnlyATool(logger);
    const client = await connectInMemory(server);

    expect(() =>
      server.addResource({
        load: async () => ({ text: "late" }),
        mimeType: "text/plain",
        name: "Late",
        uri: "file:///late",
      }),
    ).not.toThrow();

    expect(logger.warn).toHaveBeenCalledWith(
      expect.stringContaining("advertised no 'resources' capability"),
    );

    await client.close();
  });

  it("does not throw out of addResourceTemplate", async () => {
    const logger = silentLogger();
    const server = serverWithOnlyATool(logger);
    const client = await connectInMemory(server);

    expect(() =>
      server.addResourceTemplate({
        arguments: [{ name: "id" }],
        load: async () => ({ text: "late" }),
        mimeType: "text/plain",
        name: "LateTemplate",
        uriTemplate: "file:///late/{id}",
      }),
    ).not.toThrow();

    await client.close();
  });

  it("does not throw out of addPrompt", async () => {
    const logger = silentLogger();
    const server = serverWithOnlyATool(logger);
    const client = await connectInMemory(server);

    expect(() =>
      server.addPrompt({ load: async () => "late", name: "late" }),
    ).not.toThrow();

    expect(logger.warn).toHaveBeenCalledWith(
      expect.stringContaining("advertised no 'prompts' capability"),
    );

    await client.close();
  });

  it("does not throw out of addTool on a server that started with none", async () => {
    const logger = silentLogger();
    const server = new FastMCP({ logger, name: "Test", version: "1.0.0" });
    const client = await connectInMemory(server);

    expect(client.getServerCapabilities()?.tools).toBeUndefined();

    expect(() =>
      server.addTool({
        description: "Late",
        execute: async () => "late",
        name: "late-tool",
        parameters: z.object({}),
      }),
    ).not.toThrow();

    expect(logger.warn).toHaveBeenCalledWith(
      expect.stringContaining("advertised no 'tools' capability"),
    );

    await client.close();
  });

  it("warns once per capability however many are registered", async () => {
    const logger = silentLogger();
    const server = serverWithOnlyATool(logger);
    const client = await connectInMemory(server);

    for (const index of [1, 2, 3]) {
      server.addResource({
        load: async () => ({ text: "late" }),
        mimeType: "text/plain",
        name: `Late ${index}`,
        uri: `file:///late/${index}`,
      });
    }

    expect(
      logger.warn.mock.calls.filter((call) =>
        String(call[0]).includes("'resources' capability"),
      ),
    ).toHaveLength(1);

    await client.close();
  });

  it("keeps serving the sessions that did negotiate the capability", async () => {
    const logger = silentLogger();
    const server = new FastMCP({ logger, name: "Test", version: "1.0.0" });

    server.addResource({
      load: async () => ({ text: "first" }),
      mimeType: "text/plain",
      name: "First",
      uri: "file:///first",
    });

    // The first session advertises `resources` but not `prompts`, so the
    // prompt registration below has to skip it and carry on.
    const withResources = await connectInMemory(server);

    server.addPrompt({ load: async () => "late", name: "late" });

    server.addResource({
      load: async () => ({ text: "second" }),
      mimeType: "text/plain",
      name: "Second",
      uri: "file:///second",
    });

    expect(
      (await withResources.listResources()).resources.map(
        (resource) => resource.uri,
      ),
    ).toEqual(["file:///first", "file:///second"]);

    await withResources.close();
  });

  it("serves the late registrations to a session that connects afterwards", async () => {
    const logger = silentLogger();
    const server = serverWithOnlyATool(logger);
    const early = await connectInMemory(server);

    server.addResource({
      load: async () => ({ text: "late" }),
      mimeType: "text/plain",
      name: "Late",
      uri: "file:///late",
    });
    server.addPrompt({ load: async () => "late", name: "late" });

    const late = await connectInMemory(server);

    expect((await late.listResources()).resources.map((r) => r.uri)).toEqual([
      "file:///late",
    ]);
    expect((await late.listPrompts()).prompts.map((p) => p.name)).toEqual([
      "late",
    ]);

    await early.close();
    await late.close();
  });
});

describe("registration while a session is connecting", () => {
  /**
   * `server.connect()` resolves only once the session has finished its setup,
   * which waits for the client to initialize. `register` runs in between: the
   * client is connected and the session is not yet listed in `sessions`.
   */
  const connectWhileRegistering = async (
    server: FastMCP,
    register: () => void,
  ) => {
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-client", version: "0.0.0" });
    const notifications: string[] = [];

    client.fallbackNotificationHandler = async (notification) => {
      notifications.push(notification.method);
    };

    const connecting = server.connect(serverTransport);

    await client.connect(clientTransport);
    register();
    await connecting;

    return { client, notifications };
  };

  it("serves and announces a tool registered in the meantime", async () => {
    const server = serverWithOnlyATool(silentLogger());

    const { client, notifications } = await connectWhileRegistering(
      server,
      () => {
        server.addTool({ execute: async () => "late", name: "late" });
      },
    );

    expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual([
      "echo",
      "late",
    ]);
    expect(await client.callTool({ name: "late" })).toEqual({
      content: [{ text: "late", type: "text" }],
    });
    expect(notifications).toEqual(["notifications/tools/list_changed"]);

    await client.close();
  });

  it("serves a resource, a resource template and a prompt registered in the meantime", async () => {
    const server = new FastMCP({
      logger: silentLogger(),
      name: "Test",
      version: "1.0.0",
    });

    server.addResource({
      load: async () => ({ text: "first" }),
      name: "First",
      uri: "file:///first",
    });
    server.addPrompt({ load: async () => "first", name: "first" });

    const { client } = await connectWhileRegistering(server, () => {
      server.addResource({
        load: async () => ({ text: "late" }),
        name: "Late",
        uri: "file:///late",
      });
      server.addResourceTemplate({
        arguments: [{ name: "id" }],
        load: async ({ id }) => ({ text: id }),
        name: "Late template",
        uriTemplate: "late://{id}",
      });
      server.addPrompt({ load: async () => "late", name: "late" });
    });

    expect((await client.listResources()).resources.map((r) => r.uri)).toEqual([
      "file:///first",
      "file:///late",
    ]);
    expect(
      (await client.listResourceTemplates()).resourceTemplates.map(
        (template) => template.uriTemplate,
      ),
    ).toEqual(["late://{id}"]);
    expect((await client.listPrompts()).prompts.map((p) => p.name)).toEqual([
      "first",
      "late",
    ]);

    await client.close();
  });

  it("announces nothing when nothing was registered in the meantime", async () => {
    const server = serverWithOnlyATool(silentLogger());

    const { client, notifications } = await connectWhileRegistering(
      server,
      () => {},
    );

    expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual([
      "echo",
    ]);
    expect(notifications).toEqual([]);

    await client.close();
  });

  it("serves a tool registered right after start() on stdio", async () => {
    // start() watches process.stdin for the client going away; keep the test
    // worker's own stdin out of it.
    vi.spyOn(process.stdin, "on").mockReturnValue(process.stdin);
    vi.spyOn(process.stdin, "off").mockReturnValue(process.stdin);

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    stdioTransport = serverTransport;

    const server = serverWithOnlyATool(silentLogger());
    const client = new Client({ name: "test-client", version: "0.0.0" });

    try {
      const started = server.start({ transportType: "stdio" });

      server.addTool({ execute: async () => "late", name: "late" });
      await Promise.all([started, client.connect(clientTransport)]);

      expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual(
        ["echo", "late"],
      );
    } finally {
      await client.close();
      vi.restoreAllMocks();
    }
  });

  it("serves a tool registered while an SSE session is connecting", async () => {
    const port = await getTestPort();
    const server = serverWithOnlyATool(silentLogger());

    await server.start({
      httpStream: { port },
      transportType: "httpStream",
    });

    const client = new Client({ name: "test-client", version: "0.0.0" });

    try {
      await client.connect(
        new SSEClientTransport(new URL(`http://localhost:${port}/sse`)),
      );

      server.addTool({ execute: async () => "late", name: "late" });

      await vi.waitFor(
        async () => {
          expect(
            (await client.listTools()).tools.map((tool) => tool.name),
          ).toEqual(["echo", "late"]);
        },
        { timeout: 3000 },
      );
    } finally {
      await client.close();
      await server.stop();
    }
  });
});
