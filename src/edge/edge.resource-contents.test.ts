import { ReadResourceResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { EdgeFastMCP, type EdgeResource } from "./index.js";

type Load = EdgeResource["load"];

// The schema an SDK client checks the answer against.
const read = async (server: EdgeFastMCP, uri: string) => {
  const response = await server.fetch(
    new Request("https://worker.example/mcp", {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "resources/read",
        params: { uri },
      }),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );
  const { result } = (await response.json()) as { result: unknown };

  return ReadResourceResultSchema.parse(result).contents;
};

const kinds = [
  [
    "resource",
    (load: Load) =>
      new EdgeFastMCP({ name: "TestServer", version: "1.0.0" }).addResource({
        load,
        mimeType: "text/plain",
        name: "Folder",
        uri: "file:///logs",
      }),
  ],
  [
    "resource template",
    (load: Load) =>
      new EdgeFastMCP({
        name: "TestServer",
        version: "1.0.0",
      }).addResourceTemplate({
        load: (_args, context) => load(context),
        mimeType: "text/plain",
        name: "Folder",
        uriTemplate: "file:///{folder}",
      }),
  ],
] as const;

describe.each(kinds)("EdgeFastMCP contents of a %s", (_kind, createServer) => {
  it("returns every content of a list", async () => {
    const server = createServer(async () => [
      { text: "First", uri: "file:///logs/1.txt" },
      { _meta: { size: 3 }, blob: "AAEC", mimeType: "image/png" },
    ]);

    expect(await read(server, "file:///logs")).toEqual([
      { mimeType: "text/plain", text: "First", uri: "file:///logs/1.txt" },
      {
        _meta: { size: 3 },
        blob: "AAEC",
        mimeType: "image/png",
        uri: "file:///logs",
      },
    ]);
  });

  it("returns no contents for an empty list", async () => {
    const server = createServer(async () => []);

    expect(await read(server, "file:///logs")).toEqual([]);
  });

  it("falls back to the URI that was read", async () => {
    const server = createServer(async () => ({ text: "One", uri: undefined }));

    expect(await read(server, "file:///logs")).toEqual([
      { mimeType: "text/plain", text: "One", uri: "file:///logs" },
    ]);
  });
});
