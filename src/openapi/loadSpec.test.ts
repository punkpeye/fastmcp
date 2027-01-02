import SwaggerParser from "@apidevtools/swagger-parser";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, vi } from "vitest";

import { fromOpenAPI } from "./fromOpenAPI.js";
import { loadSpec } from "./loadSpec.js";
import { resolveBaseUrl } from "./requestBuilder.js";
import { extractRoutes } from "./routes.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const MULTI_FILE_SPEC = path.join(
  __dirname,
  "__fixtures__/multi-file-spec/root.yaml",
);

test("resolves external $refs across YAML files, including the bare fragment form", async () => {
  const { document, origin } = await loadSpec(MULTI_FILE_SPEC);

  expect(origin).toBeUndefined(); // loaded from a file path, not a URL
  expect(document.openapi).toBe("3.0.3");

  const routes = extractRoutes(document);
  const createPet = routes.find((route) => route.operationId === "createPet");
  const getPet = routes.find((route) => route.operationId === "getPet");

  // "resources/pets.yaml#/Pet" — relative path + bare fragment (no
  // "components" prefix)
  expect(createPet?.requestBody?.content?.["application/json"]?.schema).toEqual(
    {
      properties: {
        id: { type: "integer" },
        name: { type: "string" },
        tag: expect.anything(), // the nested "#/Tag" ref, resolved or spliced in
      },
      required: ["id", "name"],
      type: "object",
    },
  );

  // "resources/pets.yaml#/components/parameters/PetId" — relative path into
  // a nested "components" section of the *external* file.
  expect(getPet?.parameters).toEqual([
    { in: "path", name: "petId", required: true, schema: { type: "integer" } },
  ]);
});

test("a spec passed as an already-parsed object has no real resolution base for external $refs", async () => {
  // If a caller fetches a spec's text themselves and hands loadSpec the parsed object
  // instead of the URL/path, any external $ref in it resolves against the
  // wrong base (here, the process's cwd) instead of the document's own
  // location — so it fails loudly rather than silently dropping operations.
  // `loadSpec` avoids this itself by always passing the original
  // string/object straight through to swagger-parser (see loadSpec.ts).
  await expect(
    loadSpec({
      info: { title: "x", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/x": {
          get: {
            requestBody: {
              content: {
                "application/json": {
                  schema: { $ref: "resources/pets.yaml#/Pet" },
                },
              },
            },
            responses: { 200: { description: "OK" } },
          },
        },
      },
    }),
  ).rejects.toThrow();
});

test.each(["http", "HTTP", "HtTp", "https", "HTTPS", "HtTpS"])(
  "preserves the origin of a %s URL for relative servers",
  async (scheme) => {
    const spec = `${scheme}://api.example.com/Specs/OpenAPI.json`;
    const document = await SwaggerParser.bundle({
      info: { title: "Origin test", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {},
      servers: [{ url: "../API/v1" }],
    });
    // Isolate the remote document download; retain the real loader and URL
    // resolution used by generated tools. No public network is required.
    const bundle = vi
      .spyOn(SwaggerParser, "bundle")
      .mockResolvedValue(document);
    try {
      const loaded = await loadSpec(spec);
      expect(bundle).toHaveBeenCalledWith(spec);
      expect(loaded.origin).toBe(spec);
      expect(
        resolveBaseUrl(loaded.document.servers, loaded.origin, undefined),
      ).toBe(`${scheme.toLowerCase()}://api.example.com/API/v1`);
    } finally {
      bundle.mockRestore();
    }
  },
);

test("leaves a document without bundle-generated pointers unchanged", async () => {
  const spec = {
    info: { title: "x", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {},
  };

  const { document } = await loadSpec(spec);

  expect(document).not.toHaveProperty("components");
});

test("percent-decodes URI fragment pointer segments before unescaping ~1 and ~0 when hoisting refs", async () => {
  const bundled = {
    info: { title: "Fragment order", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {
      "/items": {
        get: {
          parameters: [
            {
              in: "query",
              name: "first",
              schema: { type: "string" },
            },
            {
              in: "query",
              name: "second",
              schema: { $ref: "#/paths/%7E1items/get/parameters/0/schema" },
            },
          ],
          responses: { 200: { description: "OK" } },
        },
      },
    },
  };
  const bundle = vi
    .spyOn(SwaggerParser, "bundle")
    .mockResolvedValue(bundled as never);
  try {
    const { document } = await loadSpec(bundled);
    const secondParam = (
      (
        document.paths?.["/items"] as {
          get: { parameters: Array<{ schema: { $ref?: string } }> };
        }
      ).get as {
        parameters: Array<{ schema: { $ref?: string } }>;
      }
    ).parameters[1];
    expect(secondParam.schema.$ref).toMatch(/^#\/components\/schemas\//);
  } finally {
    bundle.mockRestore();
  }
});

test("does not mistake parameters, headers, or form encodings named 'schema' for Schema Objects", async () => {
  const bundled = {
    components: {
      parameters: {
        schema: {
          $ref: "#/paths/~1tables/get/parameters/0",
        },
      },
    },
    info: { title: "Named schema entries", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {
      "/columns": {
        get: {
          operationId: "listColumns",
          parameters: [{ $ref: "#/components/parameters/schema" }],
          responses: {
            200: {
              description: "OK",
              headers: {
                schema: {
                  schema: {
                    $ref: "#/paths/~1tables/get/parameters/0/schema",
                  },
                },
              },
            },
          },
        },
      },
      "/tables": {
        get: {
          operationId: "listTables",
          parameters: [
            {
              in: "query",
              name: "schema",
              required: true,
              schema: { type: "string" },
            },
          ],
          responses: { 200: { description: "OK" } },
        },
      },
    },
  };
  const bundle = vi
    .spyOn(SwaggerParser, "bundle")
    .mockResolvedValue(bundled as never);
  try {
    const { document } = await loadSpec(bundled);

    // The parameter ref named `schema` must stay a parameter ref, not become a
    // hoisted schema ref under `#/components/schemas/...`.
    expect(
      (
        document.components as
          | Record<string, Record<string, unknown>>
          | undefined
      )?.parameters?.schema,
    ).toEqual({
      $ref: "#/paths/~1tables/get/parameters/0",
    });

    const routes = extractRoutes(document);
    const listColumns = routes.find(
      (route) => route.operationId === "listColumns",
    );
    expect(listColumns?.parameters).toEqual([
      {
        in: "query",
        name: "schema",
        required: true,
        schema: { type: "string" },
      },
    ]);

    // Meanwhile, the actual Schema Object inside the `schema` response header is hoisted.
    const headerSchemaRef = (
      (
        document.paths?.["/columns"] as {
          get: {
            responses: {
              200: { headers: { schema: { schema: { $ref?: string } } } };
            };
          };
        }
      ).get.responses[200].headers.schema as { schema: { $ref?: string } }
    ).schema.$ref;
    expect(headerSchemaRef).toMatch(/^#\/components\/schemas\//);
  } finally {
    bundle.mockRestore();
  }
});

test("leaves example, examples, and vendor-extension payloads untouched outside schemas", async () => {
  const examplePayload = {
    schema: { $ref: "#/paths/~1items/get/parameters/0/schema" },
  };
  const bundled = {
    info: { title: "Examples untouched", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {
      "/items": {
        get: {
          operationId: "listItems",
          parameters: [
            {
              example: structuredClone(examplePayload),
              in: "query",
              name: "filter",
              schema: { type: "string" },
            },
          ],
          responses: {
            200: {
              content: {
                "application/json": {
                  examples: {
                    sample: { value: structuredClone(examplePayload) },
                  },
                  schema: {
                    properties: { ok: { type: "boolean" } },
                    type: "object",
                  },
                },
              },
              description: "OK",
            },
          },
          "x-meta": structuredClone(examplePayload),
        },
      },
    },
  };
  const bundle = vi
    .spyOn(SwaggerParser, "bundle")
    .mockResolvedValue(bundled as never);
  try {
    const { document } = await loadSpec(bundled);
    expect(document).not.toHaveProperty("components");
    const getOp = (
      document.paths?.["/items"] as { get: Record<string, unknown> }
    ).get;
    expect(
      (getOp.parameters as Array<{ example: unknown }>)[0].example,
    ).toEqual(examplePayload);
    expect(
      (
        getOp.responses as {
          200: {
            content: {
              "application/json": {
                examples: { sample: { value: unknown } };
              };
            };
          };
        }
      )[200].content["application/json"].examples.sample.value,
    ).toEqual(examplePayload);
    expect(getOp["x-meta"]).toEqual(examplePayload);
  } finally {
    bundle.mockRestore();
  }
});

test("hoists bundle-generated $refs inside schema dependencies keyed by data-keyword names", async () => {
  const bundled = {
    info: { title: "Dependency refs", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {
      "/configs": {
        post: {
          operationId: "saveConfig",
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  allOf: [
                    {
                      dependencies: {
                        default: {
                          $ref: "#/paths/~1templates/get/responses/200/content/application~1json/schema",
                        },
                        mode: ["default"],
                      },
                      properties: {
                        default: { type: "boolean" },
                        fallback: { type: "string" },
                        mode: { type: "string" },
                      },
                      type: "object",
                    },
                  ],
                },
              },
            },
            required: true,
          },
          responses: { 200: { description: "OK" } },
        },
      },
      "/templates": {
        get: {
          operationId: "getTemplate",
          responses: {
            200: {
              content: {
                "application/json": {
                  schema: {
                    required: ["fallback"],
                    type: "object",
                  },
                },
              },
              description: "OK",
            },
          },
        },
      },
    },
    servers: [{ url: "https://api.example.com" }],
  };
  const bundle = vi
    .spyOn(SwaggerParser, "bundle")
    .mockResolvedValue(bundled as never);
  try {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ saved: true }), {
          headers: { "content-type": "application/json" },
          status: 200,
        }),
    );
    const server = await fromOpenAPI({
      fetch: fetchMock as unknown as typeof fetch,
      spec: bundled,
    });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "c", version: "0.0.0" });
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    try {
      const invalid = await client.callTool({
        arguments: { body: { default: true } },
        name: "saveConfig",
      });
      expect(invalid.isError).toBe(true);

      const valid = await client.callTool({
        arguments: { body: { default: true, fallback: "basic" } },
        name: "saveConfig",
      });
      expect(valid.isError).toBeFalsy();
    } finally {
      await client.close();
      await server.stop();
    }
  } finally {
    bundle.mockRestore();
  }
});
