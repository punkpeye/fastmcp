import { describe, expect, it } from "vitest";

import { jsonSchemaAdapter } from "../jsonSchemaAdapter.js";
import { EdgeFastMCP } from "./index.js";

const post = (server: EdgeFastMCP, rawBody: string) =>
  server.fetch(
    new Request("http://localhost/mcp", {
      body: rawBody,
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    }),
  );

const echo = (server: EdgeFastMCP) =>
  server.addTool({
    description: "Echo the arguments it received",
    execute: async (params) => JSON.stringify(params),
    name: "echo",
  });

describe("EdgeFastMCP tools/call arguments", () => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });
  echo(server);

  it.each([`"text"`, "1", "true", "null", "[]"])(
    "answers -32602 when arguments is %s",
    async (argumentsValue) => {
      const response = await post(
        server,
        `{"id":7,"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":${argumentsValue}}}`,
      );
      const body = (await response.json()) as {
        error: { code: number };
        id: number;
      };

      expect(body.id).toBe(7);
      expect(body.error.code).toBe(-32602);
    },
  );

  it("passes an object through to the tool", async () => {
    const response = await post(
      server,
      '{"id":8,"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{"text":"ping"}}}',
    );
    const body = (await response.json()) as {
      result: { content: Array<{ text: string }> };
    };

    expect(body.result.content[0].text).toBe('{"text":"ping"}');
  });

  it("passes an empty object when arguments is omitted", async () => {
    const response = await post(
      server,
      '{"id":9,"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}}',
    );
    const body = (await response.json()) as {
      result: { content: Array<{ text: string }> };
    };

    expect(body.result.content[0].text).toBe("{}");
  });

  it("identifies a rejected empty property name", async () => {
    const validator = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });
    validator.addTool({
      description: "Save a label with a valid key",
      execute: async () => "saved",
      name: "saveLabel",
      parameters: jsonSchemaAdapter({
        propertyNames: { minLength: 1 },
        type: "object",
      }),
    });
    const response = await post(
      validator,
      JSON.stringify({
        id: 10,
        jsonrpc: "2.0",
        method: "tools/call",
        params: { arguments: { "": "home" }, name: "saveLabel" },
      }),
    );
    expect(await response.json()).toMatchObject({
      result: {
        content: [
          { text: expect.stringContaining('"": property name must be valid') },
        ],
        isError: true,
      },
    });
  });
});
