import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { pathToFileURL } from "url";

import type { JsonSchemaObject } from "../jsonSchemaAdapter.js";

import { FastMCP } from "../FastMCP.js";
import { jsonSchemaAdapter } from "../jsonSchemaAdapter.js";

/**
 * Example demonstrating a read-only FastMCP gateway over a public remote
 * Streamable HTTP MCP server (https://api.battle.training/mcp).
 *
 * Shows how to:
 * - Connect to an unauthenticated upstream Streamable HTTP MCP server
 * - Paginate `listTools()` cursors and enforce a strict read-only allowlist
 * - Preserve each upstream tool's JSON Schema via `jsonSchemaAdapter`
 * - Forward tool calls while blocking upstream account or write tools
 *
 * Run with:
 * ```bash
 * npx tsx src/examples/remote-http-stream-gateway.ts
 * ```
 */

export const DEFAULT_UPSTREAM_MCP_URL = "https://api.battle.training/mcp";

export const DEFAULT_READ_ONLY_ALLOWLIST = [
  "list_ladders",
  "get_ladder",
  "get_rules",
  "get_bot",
  "list_matches",
  "get_live",
] as const;

const DISALLOWED_QUERY_KEYS = new Set([
  "aff",
  "ref",
  "utm_campaign",
  "utm_content",
  "utm_medium",
  "utm_source",
  "utm_term",
]);

const MAX_TOOL_PAGES = 25;

export interface DiscoveredRemoteTool {
  description?: string;
  inputSchema: JsonSchemaObject;
  name: string;
}

export interface RemoteGatewayHandle {
  close: () => Promise<void>;
  discoveredTools: DiscoveredRemoteTool[];
  server: FastMCP;
}

export interface RemoteGatewayOptions {
  allowedTools?: readonly string[];
  gatewayName?: string;
  gatewayVersion?: SemanticVersion;
  upstreamUrl?: string;
}

export type SemanticVersion = `${number}.${number}.${number}`;

export interface ToolListClient {
  listTools: (params?: { cursor?: string }) => Promise<ToolListPage>;
}

export interface ToolListPage {
  nextCursor?: string;
  tools: Array<{
    description?: string;
    inputSchema: unknown;
    name: string;
  }>;
}

export async function createReadOnlyRemoteGateway(
  options: RemoteGatewayOptions = {},
): Promise<RemoteGatewayHandle> {
  const upstreamUrl = validateUpstreamMcpUrl(
    options.upstreamUrl ?? DEFAULT_UPSTREAM_MCP_URL,
  );
  const allowedTools = options.allowedTools ?? DEFAULT_READ_ONLY_ALLOWLIST;
  const gatewayName = options.gatewayName ?? "Read-Only Arena Scouting Gateway";
  const gatewayVersion: SemanticVersion = options.gatewayVersion ?? "1.0.0";

  const transport = new StreamableHTTPClientTransport(upstreamUrl);
  const upstreamClient = new Client(
    {
      name: "fastmcp-readonly-gateway-client",
      version: gatewayVersion,
    },
    {
      capabilities: {},
    },
  );

  await upstreamClient.connect(transport);

  try {
    const discoveredTools = await discoverAllowedRemoteTools(
      upstreamClient,
      allowedTools,
    );

    const server = new FastMCP({
      name: gatewayName,
      version: gatewayVersion,
    });

    for (const remoteTool of discoveredTools) {
      server.addTool({
        annotations: {
          openWorldHint: true,
          readOnlyHint: true,
        },
        description:
          remoteTool.description ??
          `Read-only proxy for upstream tool ${remoteTool.name}`,
        execute: async (args) => {
          const argumentsRecord =
            typeof args === "object" && args !== null
              ? (args as Record<string, unknown>)
              : {};
          const upstreamResult = await upstreamClient.callTool({
            arguments: argumentsRecord,
            name: remoteTool.name,
          });

          if ("isError" in upstreamResult && upstreamResult.isError) {
            throw new Error(formatUpstreamContent(upstreamResult));
          }

          return formatUpstreamContent(upstreamResult);
        },
        name: remoteTool.name,
        parameters: jsonSchemaAdapter(remoteTool.inputSchema),
      });
    }

    return {
      close: async () => {
        await server.stop();
        await upstreamClient.close();
      },
      discoveredTools,
      server,
    };
  } catch (error) {
    await upstreamClient.close();
    throw error;
  }
}

export async function discoverAllowedRemoteTools(
  client: ToolListClient,
  allowedTools: readonly string[] = DEFAULT_READ_ONLY_ALLOWLIST,
): Promise<DiscoveredRemoteTool[]> {
  const allowOrder = new Map<string, number>(
    allowedTools.map((toolName, index) => [toolName, index]),
  );

  if (allowOrder.size === 0) {
    throw new Error("allowedTools must include at least one read-only tool.");
  }

  const collected = new Map<string, DiscoveredRemoteTool>();
  const seenCursors = new Set<string>();
  let cursor: string | undefined;

  for (let page = 0; page < MAX_TOOL_PAGES; page += 1) {
    const response = await client.listTools(cursor ? { cursor } : undefined);

    for (const tool of response.tools) {
      if (!allowOrder.has(tool.name) || collected.has(tool.name)) {
        continue;
      }

      collected.set(tool.name, {
        description: tool.description,
        inputSchema: toJsonSchemaObject(tool.inputSchema),
        name: tool.name,
      });
    }

    if (!response.nextCursor) {
      break;
    }

    if (seenCursors.has(response.nextCursor)) {
      throw new Error(
        `Detected repeating nextCursor during upstream tools/list: ${response.nextCursor}`,
      );
    }

    seenCursors.add(response.nextCursor);
    cursor = response.nextCursor;
  }

  return [...collected.values()].sort(
    (left, right) =>
      (allowOrder.get(left.name) ?? 0) - (allowOrder.get(right.name) ?? 0),
  );
}

export function validateUpstreamMcpUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  const parsed = new URL(trimmed);

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported MCP URL protocol: ${parsed.protocol}`);
  }

  if (
    parsed.protocol === "http:" &&
    parsed.hostname !== "127.0.0.1" &&
    parsed.hostname !== "localhost" &&
    parsed.hostname !== "[::1]"
  ) {
    throw new Error(
      "Plain HTTP upstream MCP endpoints are restricted to localhost/loopback.",
    );
  }

  for (const key of parsed.searchParams.keys()) {
    if (DISALLOWED_QUERY_KEYS.has(key.toLowerCase())) {
      throw new Error(
        `Tracking query parameter is not permitted on MCP URL: ${key}`,
      );
    }
  }

  return parsed;
}

function formatUpstreamContent(
  result: Awaited<ReturnType<Client["callTool"]>>,
): string {
  if ("content" in result && Array.isArray(result.content)) {
    const textParts = result.content
      .filter(
        (item): item is { text: string; type: "text" } =>
          typeof item === "object" &&
          item !== null &&
          "type" in item &&
          item.type === "text" &&
          "text" in item &&
          typeof item.text === "string",
      )
      .map((item) => item.text);

    if (textParts.length > 0) {
      return textParts.join("\n");
    }
  }

  return JSON.stringify(result);
}

function toJsonSchemaObject(schema: unknown): JsonSchemaObject {
  if (
    typeof schema === "object" &&
    schema !== null &&
    "type" in schema &&
    typeof (schema as { type: unknown }).type === "string"
  ) {
    return schema as JsonSchemaObject;
  }

  return {
    properties: {},
    type: "object",
  };
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectExecution) {
  const port = Number(process.env.PORT ?? "8080");
  const upstreamUrl = process.env.UPSTREAM_MCP_URL ?? DEFAULT_UPSTREAM_MCP_URL;

  const gateway = await createReadOnlyRemoteGateway({
    upstreamUrl,
  });

  await gateway.server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });
}
