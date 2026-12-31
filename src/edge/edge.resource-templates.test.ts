import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { EdgeFastMCP, type EdgeResourceTemplate } from "./index.js";

const createServer = (...templates: Partial<EdgeResourceTemplate>[]) => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

  for (const template of templates) {
    server.addResourceTemplate({
      load: async (args) => JSON.stringify(args),
      name: "Docs",
      uriTemplate: "docs://{section}/{page}",
      ...template,
    });
  }

  return server;
};

const send = async (server: EdgeFastMCP, method: string, params = {}) => {
  const response = await server.fetch(
    new Request("https://worker.example/mcp", {
      body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );

  return (await response.json()) as { error?: unknown; result?: unknown };
};

const read = (server: EdgeFastMCP, uri: string) =>
  send(server, "resources/read", { uri });

describe("EdgeFastMCP resource templates", () => {
  it("advertises and lists them", async () => {
    const server = createServer({
      description: "A page of the docs",
      mimeType: "text/markdown",
    });

    expect(await send(server, "initialize")).toMatchObject({
      result: { capabilities: { resources: {} } },
    });
    expect(await send(server, "resources/templates/list")).toMatchObject({
      result: {
        resourceTemplates: [
          {
            description: "A page of the docs",
            mimeType: "text/markdown",
            name: "Docs",
            uriTemplate: "docs://{section}/{page}",
          },
        ],
      },
    });
    expect(await send(server, "resources/list")).toMatchObject({
      result: { resources: [] },
    });
  });

  it("loads a matching URI with the values in it", async () => {
    const server = createServer({ mimeType: "application/json" });

    expect(await read(server, "docs://guides/getting%20started")).toMatchObject(
      {
        result: {
          contents: [
            {
              mimeType: "application/json",
              text: '{"section":"guides","page":"getting started"}',
              uri: "docs://guides/getting%20started",
            },
          ],
        },
      },
    );
  });

  it("prefers a resource with exactly that URI", async () => {
    const server = createServer({}).addResource({
      load: async () => "The index",
      name: "Index",
      uri: "docs://guides/index",
    });

    expect(await read(server, "docs://guides/index")).toMatchObject({
      result: { contents: [{ text: "The index" }] },
    });
  });

  it("uses the first template that matches", async () => {
    const server = createServer(
      { name: "Users", uriTemplate: "users://{id}" },
      { load: async () => "first" },
      { load: async () => "second", name: "Other docs" },
    );

    expect(await read(server, "docs://a/b")).toMatchObject({
      result: { contents: [{ text: "first" }] },
    });
  });

  it("replaces a template added again under the same name", async () => {
    const server = createServer({}, { uriTemplate: "manual://{page}" });

    expect(await send(server, "resources/templates/list")).toMatchObject({
      result: { resourceTemplates: [{ uriTemplate: "manual://{page}" }] },
    });
  });

  it.each(["docs://guides", "docs://a/b/c", "docs://a/%ZZ"])(
    "answers that %s does not exist",
    async (uri) => {
      const load = vi.fn();

      expect(await read(createServer({ load }), uri)).toMatchObject({
        error: { code: ErrorCode.InvalidParams, data: { uri } },
      });
      expect(load).not.toHaveBeenCalled();
    },
  );

  it("does not let a template missing a required argument hide a later match", async () => {
    const filtered = vi.fn();
    const server = createServer(
      {
        arguments: [{ name: "status", required: true }],
        load: filtered,
        name: "PetsByStatus",
        uriTemplate: "issues://list{?status}",
      },
      {
        load: async () => "all issues",
        name: "AllIssues",
        uriTemplate: "issues://list",
      },
    );

    expect(await read(server, "issues://list")).toMatchObject({
      result: { contents: [{ text: "all issues" }] },
    });
    expect(filtered).not.toHaveBeenCalled();
  });

  it("requires the arguments marked as required", async () => {
    const load = vi.fn();
    const server = createServer({
      arguments: [{ name: "status", required: true }],
      load,
      uriTemplate: "issues://list{?status}",
    });

    expect(await read(server, "issues://list")).toMatchObject({
      error: {
        code: ErrorCode.InvalidParams,
        message: expect.stringContaining("requires argument 'status'"),
      },
    });
    expect(load).not.toHaveBeenCalled();
  });

  it.each([
    [new Error("offline"), ErrorCode.InternalError],
    [
      new McpError(ErrorCode.InvalidParams, "No such page"),
      ErrorCode.InvalidParams,
    ],
  ])("reports %s from the loader", async (error, code) => {
    const load = () => Promise.reject(error);

    expect(await read(createServer({ load }), "docs://a/b")).toMatchObject({
      error: { code, message: expect.stringContaining(error.message) },
    });
  });
});
