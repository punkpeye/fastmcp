import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterEach, describe, expect, test } from "vitest";
import { z } from "zod";

import { FastMCP } from "../FastMCP.js";
import { getTestPort } from "../getTestPort.js";
import {
  createReadOnlyRemoteGateway,
  DEFAULT_UPSTREAM_MCP_URL,
  discoverAllowedRemoteTools,
  type RemoteGatewayHandle,
  type ToolListPage,
  validateUpstreamMcpUrl,
} from "./remote-http-stream-gateway.js";

describe("remote-http-stream-gateway example", () => {
  let upstreamServer: FastMCP | undefined;
  let gatewayHandle: RemoteGatewayHandle | undefined;
  let downstreamClient: Client | undefined;

  afterEach(async () => {
    if (downstreamClient) {
      await downstreamClient.close();
      downstreamClient = undefined;
    }
    if (gatewayHandle) {
      await gatewayHandle.close();
      gatewayHandle = undefined;
    }
    if (upstreamServer) {
      await upstreamServer.stop();
      upstreamServer = undefined;
    }
  });

  test("validates upstream URLs and rejects tracking parameters or remote plain HTTP", () => {
    const valid = validateUpstreamMcpUrl(DEFAULT_UPSTREAM_MCP_URL);
    expect(valid.href).toBe(DEFAULT_UPSTREAM_MCP_URL);

    expect(() =>
      validateUpstreamMcpUrl(`${DEFAULT_UPSTREAM_MCP_URL}?utm_source=demo`),
    ).toThrow(/Tracking query parameter/);

    expect(() =>
      validateUpstreamMcpUrl("http://api.battle.training/mcp"),
    ).toThrow(/restricted to localhost/);
  });

  test("paginates tools/list cursors and preserves allowlist ordering", async () => {
    const pages = new Map<string, ToolListPage>([
      [
        "cursor-2",
        {
          tools: [
            {
              description: "List ladders",
              inputSchema: { type: "object" },
              name: "list_ladders",
            },
          ],
        },
      ],
      [
        "first",
        {
          nextCursor: "cursor-2",
          tools: [
            {
              description: "Mutating upload tool",
              inputSchema: { type: "object" },
              name: "upload_version",
            },
            {
              description: "Bot lookup",
              inputSchema: { type: "object" },
              name: "get_bot",
            },
          ],
        },
      ],
    ]);

    const discovered = await discoverAllowedRemoteTools(
      {
        listTools: async (params) => {
          const key = params?.cursor ?? "first";
          return pages.get(key) ?? { tools: [] };
        },
      },
      ["list_ladders", "get_bot"],
    );

    expect(discovered.map((tool) => tool.name)).toEqual([
      "list_ladders",
      "get_bot",
    ]);
  });

  test("exposes only allowlisted read-only tools and forwards arguments over Streamable HTTP", async () => {
    const upstreamPort = await getTestPort();
    const gatewayPort = await getTestPort();

    upstreamServer = new FastMCP({
      name: "Mock Arena Upstream",
      version: "1.0.0",
    });

    upstreamServer.addTool({
      description: "Public ladders list",
      execute: async () => JSON.stringify({ ladders: ["public", "space"] }),
      name: "list_ladders",
      parameters: z.object({}),
    });

    upstreamServer.addTool({
      description: "Inspect a bot by handle",
      execute: async ({ name }) =>
        JSON.stringify({ bot: name, rating: 2158, theater: "space" }),
      name: "get_bot",
      parameters: z.object({
        name: z.string(),
      }),
    });

    upstreamServer.addTool({
      description: "Write operation that must remain filtered out",
      execute: async () => "mutated",
      name: "upload_version",
      parameters: z.object({
        source: z.string(),
      }),
    });

    await upstreamServer.start({
      httpStream: {
        port: upstreamPort,
      },
      transportType: "httpStream",
    });

    gatewayHandle = await createReadOnlyRemoteGateway({
      allowedTools: ["list_ladders", "get_bot"],
      upstreamUrl: `http://localhost:${upstreamPort}/mcp`,
    });

    await gatewayHandle.server.start({
      httpStream: {
        port: gatewayPort,
      },
      transportType: "httpStream",
    });

    const downstreamTransport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${gatewayPort}/mcp`),
    );
    downstreamClient = new Client(
      {
        name: "downstream-test-client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    await downstreamClient.connect(downstreamTransport);

    const listed = await downstreamClient.listTools();
    expect(listed.tools.map((tool) => tool.name)).toEqual([
      "list_ladders",
      "get_bot",
    ]);
    expect(
      listed.tools.every((tool) => tool.annotations?.readOnlyHint === true),
    ).toBe(true);

    const callResult = await downstreamClient.callTool({
      arguments: { name: "aegis-orbital-s1" },
      name: "get_bot",
    });

    expect("content" in callResult).toBe(true);
    if ("content" in callResult && Array.isArray(callResult.content)) {
      expect(callResult.content[0]).toMatchObject({
        text: JSON.stringify({
          bot: "aegis-orbital-s1",
          rating: 2158,
          theater: "space",
        }),
        type: "text",
      });
    }
  });
});
