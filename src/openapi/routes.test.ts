import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, test, vi } from "vitest";

import type { BundledOpenApiDocument } from "./types.js";

import { fromOpenAPI } from "./fromOpenAPI.js";
import { extractRoutes } from "./routes.js";

describe("extractRoutes structural $ref chains", () => {
  test("follows chained parameter, requestBody, and response $refs with OpenAPI 3.1 sibling fields", async () => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(JSON.stringify({ id: "42", name: "Widget" }), {
          headers: { "content-type": "application/json" },
          status: 200,
        }),
    );

    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          parameters: {
            AuthAlias: {
              $ref: "#/components/parameters/AuthHeader",
              description: "Ignored auth alias",
            },
            AuthHeader: {
              in: "header",
              name: "Authorization",
              schema: { type: "string" },
            },
            IdAlias: {
              $ref: "#/components/parameters/IdParam",
              description: "Item ID alias",
            },
            IdParam: {
              in: "path",
              name: "id",
              required: true,
              schema: { type: "string" },
            },
            LimitAlias: {
              $ref: "#/components/parameters/LimitParam",
              description: "Default page limit",
            },
            LimitParam: {
              in: "query",
              name: "limit",
              schema: { type: "integer" },
            },
          },
          requestBodies: {
            BodyAlias: {
              $ref: "#/components/requestBodies/RealBody",
              description: "Alias update body",
            },
            RealBody: {
              content: {
                "application/json": {
                  schema: {
                    properties: {
                      name: { type: "string" },
                    },
                    required: ["name"],
                    type: "object",
                  },
                },
              },
              required: true,
            },
          },
          responses: {
            OkAlias: {
              $ref: "#/components/responses/RealOk",
              description: "Alias OK response",
            },
            RealOk: {
              content: {
                "application/json": {
                  schema: {
                    properties: {
                      id: { type: "string" },
                      name: { type: "string" },
                    },
                    required: ["id", "name"],
                    type: "object",
                  },
                },
              },
              description: "OK",
            },
          },
        },
        info: { title: "Chained Refs API", version: "1.0.0" },
        openapi: "3.1.0",
        paths: {
          "/items/{id}": {
            parameters: [
              {
                $ref: "#/components/parameters/IdAlias",
                description: "Path-level ID",
              },
              {
                $ref: "#/components/parameters/LimitAlias",
                description: "Path-level limit",
              },
              {
                $ref: "#/components/parameters/AuthAlias",
                description: "Path-level auth",
              },
            ],
            post: {
              operationId: "updateItem",
              parameters: [
                {
                  in: "query",
                  name: "limit",
                  schema: { maximum: 50, type: "integer" },
                },
              ],
              requestBody: {
                $ref: "#/components/requestBodies/BodyAlias",
                description: "Operation update body",
              },
              responses: {
                "200": {
                  $ref: "#/components/responses/OkAlias",
                  description: "Updated item",
                },
              },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });

    const client = new Client({ name: "test-client", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(1);
      const [tool] = tools;
      expect(tool.name).toBe("updateItem");
      expect(Object.keys(tool.inputSchema.properties ?? {}).sort()).toEqual([
        "id",
        "limit",
        "name",
      ]);
      expect(tool.inputSchema.required).toEqual(["id", "name"]);
      expect(tool.outputSchema).toMatchObject({
        properties: {
          id: { type: "string" },
          name: { type: "string" },
        },
        required: ["id", "name"],
        type: "object",
      });

      const result = await client.callTool({
        arguments: { id: "42", limit: 10, name: "Widget" },
        name: "updateItem",
      });

      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual({ id: "42", name: "Widget" });
      expect(fetchImpl).toHaveBeenCalledWith(
        "https://api.example.com/items/42?limit=10",
        expect.objectContaining({
          body: JSON.stringify({ name: "Widget" }),
          method: "POST",
        }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  });

  test("terminates cleanly on cyclic structural $refs and preserves outer sibling overrides", () => {
    const document = {
      components: {
        parameters: {
          A: { $ref: "#/components/parameters/B", description: "from A" },
          B: { $ref: "#/components/parameters/A", description: "from B" },
          Inner: {
            description: "inner",
            in: "query",
            name: "q",
            schema: { type: "string" },
          },
          Outer: {
            $ref: "#/components/parameters/Inner",
            description: "outer",
          },
        },
      },
      openapi: "3.1.0",
      paths: {
        "/search": {
          get: {
            operationId: "search",
            parameters: [
              { $ref: "#/components/parameters/A" },
              {
                $ref: "#/components/parameters/Outer",
                description: "callsite",
              },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    } as unknown as BundledOpenApiDocument;

    const [route] = extractRoutes(document);
    expect(route.parameters).toHaveLength(2);
    expect(route.parameters[1]).toMatchObject({
      description: "callsite",
      in: "query",
      name: "q",
    });
  });

  test("ignores prototype keys when looking up structural $ref pointers", () => {
    const document = {
      components: {},
      openapi: "3.1.0",
      paths: {
        "/proto": {
          get: {
            operationId: "protoCheck",
            parameters: [{ $ref: "#/components/__proto__/toString" }],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    } as unknown as BundledOpenApiDocument;

    const [route] = extractRoutes(document);
    expect(route.parameters).toEqual([
      { $ref: "#/components/__proto__/toString" },
    ]);
  });

  test("does not throw URIError when a structural $ref pointer has malformed percent-encoding", () => {
    const document = {
      components: {},
      openapi: "3.1.0",
      paths: {
        "/percent": {
          get: {
            operationId: "percentCheck",
            parameters: [{ $ref: "#/components/parameters/100%" }],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    } as unknown as BundledOpenApiDocument;

    const [route] = extractRoutes(document);
    expect(route.parameters).toEqual([
      { $ref: "#/components/parameters/100%" },
    ]);
  });
});

test("an operation header parameter overrides a path-level one whatever the casing", () => {
  const document = {
    openapi: "3.1.0",
    paths: {
      "/items": {
        get: {
          operationId: "listItems",
          parameters: [
            {
              in: "header",
              name: "x-api-version",
              schema: { enum: ["2"], type: "string" },
            },
            { in: "query", name: "Limit", schema: { type: "integer" } },
          ],
          responses: { "200": { description: "OK" } },
        },
        parameters: [
          {
            in: "header",
            name: "X-Api-Version",
            schema: { enum: ["1"], type: "string" },
          },
          { in: "query", name: "limit", schema: { type: "integer" } },
        ],
      },
    },
  } as unknown as BundledOpenApiDocument;

  const [route] = extractRoutes(document);

  // Header names are case-insensitive, so only the operation's version is
  // left. Query names are not, so both spellings stay.
  expect(route.parameters.map((param) => `${param.in}:${param.name}`)).toEqual([
    "query:limit",
    "header:x-api-version",
    "query:Limit",
  ]);
});

test("percent-decodes URI fragment $ref segments before unescaping ~1 and ~0 (RFC 6901)", () => {
  const document = {
    components: {
      parameters: {
        "a/b": {
          in: "query",
          name: "slashParam",
          schema: { type: "string" },
        },
        "a~1b": {
          in: "query",
          name: "tildeOneParam",
          schema: { type: "string" },
        },
        "a~b": {
          in: "query",
          name: "tildeParam",
          schema: { type: "string" },
        },
      },
    },
    openapi: "3.1.0",
    paths: {
      "/items": {
        get: {
          operationId: "listItems",
          parameters: [
            { $ref: "#/components/parameters/a%7E1b" },
            { $ref: "#/components/parameters/a%7E0b" },
            { $ref: "#/components/parameters/a%7E01b" },
          ],
          responses: { "200": { description: "OK" } },
        },
      },
    },
  } as unknown as BundledOpenApiDocument;

  const [route] = extractRoutes(document);
  expect(route.parameters.map((p) => p.name)).toEqual([
    "slashParam",
    "tildeParam",
    "tildeOneParam",
  ]);
});

test("ignores OpenAPI specification extensions and malformed non-path entries in paths", async () => {
  const spec = {
    info: { title: "Extensions API", version: "1.0.0" },
    openapi: "3.1.0",
    paths: {
      "/pets": {
        get: {
          operationId: "listPets",
          responses: { "200": { description: "OK" } },
        },
      },
      "x-config": {
        parameters: { timeout: 30 },
      },
      "x-internal": null,
      "x-rate-limits": {
        get: { limit: 100 },
        post: { limit: 20 },
      },
    },
    servers: [{ url: "https://api.example.com" }],
  };

  const routes = extractRoutes(spec as unknown as BundledOpenApiDocument);
  expect(routes).toHaveLength(1);
  expect(routes[0]).toMatchObject({
    method: "get",
    operationId: "listPets",
    path: "/pets",
  });

  const server = await fromOpenAPI({ spec });
  const client = new Client({ name: "test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["listPets"]);
  } finally {
    await client.close();
    await server.stop();
  }
});
