import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { FastMCP } from "./FastMCP.js";

type JsonRpcResponse = {
  error?: { code: number; message: string };
  id: number;
  result?: unknown;
};

const withRawClient = async (
  server: FastMCP,
  run: (
    rpc: (method: string, params?: unknown) => Promise<JsonRpcResponse>,
  ) => Promise<void>,
) => {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);

  const pending = new Map<number, (message: JsonRpcResponse) => void>();
  clientTransport.onmessage = (message) => {
    const id = (message as JsonRpcResponse).id;
    pending.get(id)?.(message as JsonRpcResponse);
    pending.delete(id);
  };
  await clientTransport.start();

  let nextId = 1;
  const rpc = (method: string, params?: unknown) =>
    new Promise<JsonRpcResponse>((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      void clientTransport.send({
        id,
        jsonrpc: "2.0",
        method,
        params: params as Record<string, unknown> | undefined,
      });
    });

  try {
    await rpc("initialize", {
      capabilities: {},
      clientInfo: { name: "raw", version: "1.0.0" },
      protocolVersion: "2025-11-25",
    });
    await clientTransport.send({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    await run(rpc);
  } finally {
    await clientTransport.close();
    await server.stop();
  }
};

describe("malformed requests", () => {
  it.each([
    {
      method: "logging/setLevel",
      params: { level: "verbose" },
    },
    {
      method: "prompts/get",
      params: { arguments: { changes: 42 }, name: "commit" },
    },
    {
      method: "tools/call",
      params: { arguments: "oops", name: "echo" },
    },
    {
      method: "completion/complete",
      params: { ref: { name: "commit", type: "ref/prompt" } },
    },
    {
      method: "resources/read",
      params: {},
    },
  ])(
    "answers -32602 Invalid params for a malformed $method",
    async ({ method, params }) => {
      const server = new FastMCP({ name: "Test", version: "1.0.0" });
      server.addTool({
        execute: async () => "ok",
        name: "echo",
      });
      server.addPrompt({
        arguments: [{ name: "changes", required: true }],
        load: async ({ changes }) => changes,
        name: "commit",
      });
      server.addResource({
        load: async () => ({ text: "ok" }),
        name: "doc",
        uri: "test://doc",
      });

      await withRawClient(server, async (rpc) => {
        const response = await rpc(method, params);
        expect(response.error?.code).toBe(ErrorCode.InvalidParams);
        expect(response.result).toBeUndefined();
      });
    },
  );

  it("still serves a well-formed prompts/get", async () => {
    const server = new FastMCP({ name: "Test", version: "1.0.0" });
    server.addPrompt({
      arguments: [{ name: "changes", required: true }],
      load: async ({ changes }) => changes,
      name: "commit",
    });

    await withRawClient(server, async (rpc) => {
      const response = await rpc("prompts/get", {
        arguments: { changes: "fix types" },
        name: "commit",
      });
      expect(response.error).toBeUndefined();
      expect(response.result).toMatchObject({
        messages: [
          { content: { text: "fix types", type: "text" }, role: "user" },
        ],
      });
    });
  });
});
