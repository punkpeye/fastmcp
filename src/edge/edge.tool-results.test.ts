import { describe, expect, it } from "vitest";

import { EdgeFastMCP, type EdgeTool } from "./index.js";

const callTool = async (execute: EdgeTool["execute"]) => {
  const server = new EdgeFastMCP({ name: "Test", version: "1.0.0" });
  server.addTool({ description: "A tool", execute, name: "tool" });

  const response = await server.fetch(
    new Request("http://localhost/mcp", {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "tools/call",
        params: { name: "tool" },
      }),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );

  return ((await response.json()) as { result: unknown }).result;
};

describe("EdgeFastMCP tool results", () => {
  it.each([
    { text: "Hello", type: "text" },
    { data: "aGk=", mimeType: "image/png", type: "image" },
  ])("wraps a single $type block in a content list", async (block) => {
    expect(await callTool(async () => block)).toEqual({ content: [block] });
  });

  it("keeps the fields of an explicit result", async () => {
    const result = {
      _meta: { trace: "1" },
      content: [{ text: "Not found", type: "text" }],
      isError: true,
    };

    expect(await callTool(async () => result)).toEqual(result);
  });

  it.each([
    ["a plain object", { temperature: 21 }],
    ["an unknown block type", { text: "Hello", type: "note" }],
    ["a bare list of blocks", [{ text: "Hello", type: "text" }]],
    ["a number", 21],
    ["nothing", undefined],
  ])("reports %s as a tool error", async (_, value) => {
    expect(await callTool(async () => value as never)).toEqual({
      content: [
        {
          text: expect.stringContaining("returned no MCP content"),
          type: "text",
        },
      ],
      isError: true,
    });
  });
});
