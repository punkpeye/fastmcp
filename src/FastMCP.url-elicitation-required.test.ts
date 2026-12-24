import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  ErrorCode,
  McpError,
  UrlElicitationRequiredError,
} from "@modelcontextprotocol/sdk/types.js";
import { expect, it } from "vitest";

import { EdgeFastMCP } from "./edge/index.js";
import { FastMCP } from "./FastMCP.js";

const elicitations = [
  {
    elicitationId: "550e8400-e29b-41d4-a716-446655440000",
    message: "Connect your Example Co account to continue.",
    mode: "url" as const,
    url: "https://mcp.example.com/connect?elicitationId=550e8400-e29b-41d4-a716-446655440000",
  },
];

const listFiles = {
  description: "List files",
  execute: async (): Promise<string> => {
    throw new UrlElicitationRequiredError(elicitations);
  },
  name: "list-files",
};

const rejectedMcpError = {
  description: "Reject with another MCP error",
  execute: async (): Promise<string> => {
    throw new McpError(ErrorCode.InvalidParams, "Unknown account");
  },
  name: "rejected",
};

const connectCore = async () => {
  const server = new FastMCP({ name: "Test", version: "1.0.0" });
  server.addTool(listFiles);
  server.addTool(rejectedMcpError);

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" });

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return client;
};

const connectEdge = async () => {
  const server = new EdgeFastMCP({ name: "Test", version: "1.0.0" });
  server.addTool(listFiles);
  server.addTool(rejectedMcpError);

  const client = new Client({ name: "test-client", version: "0.0.0" });

  await client.connect(
    new StreamableHTTPClientTransport(new URL("http://localhost/mcp"), {
      fetch: (url, init) => server.fetch(new Request(url, init)),
    }),
  );

  return client;
};

it.each([
  { connect: connectCore, runtime: "FastMCP" },
  { connect: connectEdge, runtime: "EdgeFastMCP" },
])(
  "$runtime answers -32042 with the elicitations a tool requires",
  async ({ connect }) => {
    const client = await connect();

    try {
      const error = await client
        .callTool({ name: "list-files" })
        .catch((reason: unknown) => reason);

      // The SDK client rebuilds this class from the code and the data.
      expect(error).toBeInstanceOf(UrlElicitationRequiredError);
      expect(error).toMatchObject({
        code: ErrorCode.UrlElicitationRequired,
        data: { elicitations },
      });
    } finally {
      await client.close();
    }
  },
);

it.each([
  { connect: connectCore, runtime: "FastMCP" },
  { connect: connectEdge, runtime: "EdgeFastMCP" },
])(
  "$runtime keeps any other McpError a tool throws as a tool error",
  async ({ connect }) => {
    const client = await connect();

    try {
      await expect(client.callTool({ name: "rejected" })).resolves.toEqual({
        content: [
          { text: expect.stringContaining("Unknown account"), type: "text" },
        ],
        isError: true,
      });
    } finally {
      await client.close();
    }
  },
);
