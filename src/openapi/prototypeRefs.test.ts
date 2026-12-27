import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ListToolsResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { fromOpenAPI } from "./fromOpenAPI.js";

const NAMES = ["constructor", "hasOwnProperty", "toString", "__proto__"];

describe("$ref to a missing component named like an Object.prototype member", () => {
  it.each(NAMES)("does not invent a definition for %s", async (name) => {
    const ref = { $ref: `#/components/schemas/${name}` };
    const server = await fromOpenAPI({
      baseUrl: "http://127.0.0.1",
      spec: {
        components: { schemas: { Pet: { type: "object" } } },
        info: { title: "t", version: "1" },
        openapi: "3.1.0",
        paths: {
          "/pets": {
            post: {
              operationId: "create_pet",
              requestBody: {
                content: {
                  "application/json": {
                    schema: { properties: { pet: ref }, type: "object" },
                  },
                },
              },
              responses: {
                "200": {
                  content: {
                    "application/json": {
                      schema: { properties: { pet: ref }, type: "object" },
                    },
                  },
                  description: "OK",
                },
              },
            },
          },
        },
      },
    });

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-client", version: "1" });
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    try {
      // `client.listTools()` would compile the output schema and reject the
      // reference, which is dangling in the document itself.
      const { tools } = await client.request(
        { method: "tools/list" },
        ListToolsResultSchema,
      );

      expect(tools[0].inputSchema).not.toHaveProperty("$defs");
      expect(tools[0].outputSchema).not.toHaveProperty("$defs");
    } finally {
      await client.close();
      await server.stop();
    }
  });
});
