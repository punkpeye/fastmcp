import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { expect, it, vi } from "vitest";
import { z } from "zod";

import { FastMCP } from "./FastMCP.js";

const setup = async (validate: (value: string) => unknown) => {
  const server = new FastMCP({ name: "Test", version: "1.0.0" });
  const execute = vi.fn(async () => "unexpected");

  server.addTool({
    execute,
    name: "decode",
    parameters: z.object({ value: z.string().transform(validate) }),
  });

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" });

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return { client, execute };
};

it.each([
  // `atob` throws a DOMException whose own `code` is 5, which is not a
  // JSON-RPC code.
  { name: "an error with a numeric code", validate: atob },
  {
    name: "a plain error",
    validate: () => {
      throw new Error("validator exploded");
    },
  },
])(
  "answers InternalError naming the tool when validation throws $name",
  async ({ validate }) => {
    const { client, execute } = await setup(validate);

    try {
      await expect(
        client.callTool({ arguments: { value: "%" }, name: "decode" }),
      ).rejects.toMatchObject({
        code: ErrorCode.InternalError,
        message: expect.stringContaining(
          "Tool 'decode' parameter validation failed: ",
        ),
      });
      expect(execute).not.toHaveBeenCalled();
    } finally {
      await client.close();
    }
  },
);

it("keeps the code and data of an McpError thrown by validation", async () => {
  const { client, execute } = await setup(() => {
    throw new McpError(ErrorCode.InvalidParams, "Unknown account", {
      account: "42",
    });
  });

  try {
    await expect(
      client.callTool({ arguments: { value: "42" }, name: "decode" }),
    ).rejects.toMatchObject({
      code: ErrorCode.InvalidParams,
      data: { account: "42" },
      message: expect.stringContaining("Unknown account"),
    });
    expect(execute).not.toHaveBeenCalled();
  } finally {
    await client.close();
  }
});

it("still reports invalid input as a tool execution error", async () => {
  const { client, execute } = await setup(atob);

  try {
    await expect(
      client.callTool({ arguments: { value: 1 }, name: "decode" }),
    ).resolves.toMatchObject({
      content: [
        {
          text: expect.stringContaining(
            "Tool 'decode' parameter validation failed: value: ",
          ),
          type: "text",
        },
      ],
      isError: true,
    });
    expect(execute).not.toHaveBeenCalled();
  } finally {
    await client.close();
  }
});
