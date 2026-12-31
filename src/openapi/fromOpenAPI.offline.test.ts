import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { UriTemplate } from "@modelcontextprotocol/sdk/shared/uriTemplate.js";
import { fileURLToPath } from "node:url";
import { expect, test, vi } from "vitest";

import { FastMCP } from "../FastMCP.js";
import { jsonSchemaAdapter } from "../jsonSchemaAdapter.js";
import { fromOpenAPI } from "./fromOpenAPI.js";

const WIDGETS_SPEC = {
  info: { title: "Widgets API", version: "1.0.0" },
  openapi: "3.0.3",
  paths: {
    "/widgets": {
      post: {
        operationId: "createWidget",
        requestBody: {
          content: {
            "application/json": {
              schema: {
                properties: { name: { type: "string" } },
                required: ["name"],
                type: "object",
              },
            },
          },
        },
        responses: { 200: { description: "OK" } },
      },
    },
  },
  servers: [{ url: "https://api.example.com" }],
};

const WIDGETS_TYPED_SPEC = {
  info: { title: "Widgets API", version: "1.0.0" },
  openapi: "3.0.3",
  paths: {
    "/widgets/typed": {
      get: {
        operationId: "listTypedWidgets",
        responses: {
          200: {
            content: {
              "application/json": {
                schema: { items: { type: "string" }, type: "array" },
              },
            },
            description: "OK",
          },
        },
      },
      post: {
        operationId: "createTypedWidget",
        requestBody: {
          content: {
            "application/json": {
              schema: {
                properties: { name: { type: "string" } },
                required: ["name"],
                type: "object",
              },
            },
          },
        },
        responses: {
          200: {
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
    },
  },
  servers: [{ url: "https://api.example.com" }],
};

const WIDGETS_READ_SPEC = {
  info: { title: "Widgets API", version: "1.0.0" },
  openapi: "3.0.3",
  paths: {
    "/widgets": {
      get: {
        description: "List the widgets in the current catalog.",
        operationId: "listWidgets",
        responses: { 200: { description: "OK" } },
      },
    },
    "/widgets/{widgetId}": {
      get: {
        description: "Look up a widget by its catalog identifier.",
        operationId: "getWidget",
        parameters: [
          {
            in: "path",
            name: "widgetId",
            required: true,
            schema: { type: "string" },
          },
        ],
        responses: { 200: { description: "OK" } },
      },
    },
  },
  servers: [{ url: "https://api.example.com" }],
};

const PATH_SERVERS = [
  { url: "https://path.example.com/v2" },
  { url: "https://unused.example.com" },
];
const OPERATION_SERVERS = [
  {
    url: "https://{region}.example.com/v3",
    variables: { region: { default: "operation" } },
  },
  { url: "https://unused.example.com" },
];

async function connect(server: FastMCP) {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" });

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return client;
}

const widgetDescription = "Create a widget in the **current catalog**.";

test.each([
  [{ description: widgetDescription }, widgetDescription, "post_widgets"],
  [
    { description: widgetDescription, summary: "Create widget" },
    "Create widget",
    "Create_widget",
  ],
  [
    { description: widgetDescription, summary: "" },
    widgetDescription,
    "post_widgets",
  ],
  [{ description: "  " }, "POST /widgets", "post_widgets"],
  [{ description: 42 }, "POST /widgets", "post_widgets"],
  [{}, "POST /widgets", "post_widgets"],
] as const)(
  "advertises operation text in tools/list: %j",
  async (metadata, expected, name) => {
    const server = await fromOpenAPI({
      spec: {
        ...WIDGETS_SPEC,
        paths: {
          "/widgets": {
            post: { ...metadata, responses: { 200: { description: "OK" } } },
          },
        },
      },
    });
    const client = await connect(server);
    try {
      expect((await client.listTools()).tools).toMatchObject([
        { description: expected, name },
      ]);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("advertises parameter descriptions in tools/list", async () => {
  const server = await fromOpenAPI({
    spec: {
      ...WIDGETS_SPEC,
      paths: {
        "/widgets/{id}": {
          get: {
            operationId: "getWidget",
            parameters: [
              {
                description: "Catalog identifier of the widget.",
                in: "path",
                name: "id",
                required: true,
                schema: { type: "string" },
              },
              {
                description: "Fields to include.",
                in: "query",
                name: "fields",
                schema: {
                  description: "Comma-separated field names.",
                  type: "string",
                },
              },
              {
                content: {
                  "application/json": { schema: { type: "object" } },
                },
                description: "Filter as one JSON value.",
                in: "query",
                name: "filter",
              },
              {
                description: "  ",
                in: "header",
                name: "trace",
                schema: { type: "string" },
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
    },
  });
  const client = await connect(server);
  try {
    const [tool] = (await client.listTools()).tools;
    expect(tool.inputSchema.properties).toEqual({
      fields: { description: "Comma-separated field names.", type: "string" },
      filter: { description: "Filter as one JSON value.", type: "object" },
      id: { description: "Catalog identifier of the widget.", type: "string" },
      trace: { type: "string" },
    });
  } finally {
    await client.close();
    await server.stop();
  }
});

const widgetNames = { items: { type: "string" }, type: "array" };

test.each([
  [
    widgetNames,
    "Names to import.",
    { ...widgetNames, description: "Names to import." },
  ],
  [widgetNames, "  ", widgetNames],
  [
    { ...widgetNames, description: "Widget names." },
    "Names to import.",
    { ...widgetNames, description: "Widget names." },
  ],
  [
    { properties: { body: widgetNames }, type: "object" },
    "Import options.",
    widgetNames,
  ],
] as const)(
  "advertises request body descriptions in tools/list: %j, %j",
  async (schema, description, expected) => {
    const requestBody = {
      content: { "application/json": { schema } },
      description,
    };
    const original = structuredClone(requestBody);
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        ...WIDGETS_SPEC,
        paths: {
          "/widgets": {
            post: { ...WIDGETS_SPEC.paths["/widgets"].post, requestBody },
          },
        },
      },
    });
    const client = await connect(server);
    try {
      const [tool] = (await client.listTools()).tools;
      expect(tool.inputSchema.properties).toEqual({ body: expected });
      expect(requestBody).toEqual(original);

      const args = { body: ["lamp"] };
      const result = await client.callTool({
        arguments: args,
        name: tool.name,
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/widgets",
        expect.objectContaining({
          body: JSON.stringify("properties" in schema ? args : args.body),
        }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

const JOB_SCHEMA = {
  properties: { label: { type: "string" } },
  type: "object",
};
const JOB_JSON = { "application/json": { schema: JOB_SCHEMA } };
const FORM_CONTENT_TYPE = "application/x-www-form-urlencoded";
const JOB_FORM = { [FORM_CONTENT_TYPE]: { schema: JOB_SCHEMA } };
const JOB_REF_JSON = {
  "application/json": { schema: { $ref: "#/components/schemas/Job" } },
};

test.each(
  ["3.0.3", "3.1.0"].flatMap((openapi) =>
    [
      {
        args: {},
        expectedBody: "{}",
        label: "required object with optional properties",
        requestBody: { content: JOB_JSON, required: true },
      },
      {
        args: {},
        expectedBody: "{}",
        label: "required closed empty object",
        requestBody: {
          content: {
            "application/json": {
              schema: {
                additionalProperties: false,
                properties: {},
                type: "object",
              },
            },
          },
          required: true,
        },
      },
      {
        args: {},
        expectedBody: "{}",
        label: "required JSON without a schema",
        requestBody: { content: { "application/json": {} }, required: true },
      },
      {
        args: {},
        expectedBody: undefined,
        label: "omitted optional object",
        requestBody: { content: JOB_JSON, required: false },
      },
      {
        args: {},
        expectedBody: undefined,
        label: "omitted object with default requiredness",
        requestBody: { content: JOB_JSON },
      },
      {
        args: { label: "nightly" },
        expectedBody: '{"label":"nightly"}',
        label: "required object with a supplied property",
        requestBody: { content: JOB_JSON, required: true },
      },
      {
        args: { limit: 10 },
        expectedBody: "{}",
        label: "required object with only query arguments supplied",
        requestBody: { content: JOB_JSON, required: true },
      },
      {
        args: { body: {} },
        expectedBody: "{}",
        label: "explicit empty whole body",
        requestBody: { content: JOB_REF_JSON, required: true },
      },
      {
        args: {},
        expectedBody: undefined,
        label: "omitted optional whole body",
        requestBody: { content: JOB_REF_JSON, required: false },
      },
      {
        args: { limit: 10 },
        expectedBody: "",
        expectedContentType: FORM_CONTENT_TYPE,
        label: "required form with only query arguments supplied",
        requestBody: { content: JOB_FORM, required: true },
      },
      {
        args: {},
        expectedBody: "",
        expectedContentType: FORM_CONTENT_TYPE,
        label: "required form without a schema",
        requestBody: {
          content: { [FORM_CONTENT_TYPE]: {} },
          required: true,
        },
      },
      {
        args: {},
        expectedBody: undefined,
        label: "omitted optional form",
        requestBody: { content: JOB_FORM, required: false },
      },
      {
        args: {},
        expectedBody: undefined,
        label: "operation without a request body",
        requestBody: undefined,
      },
    ].map((entry) => ({ ...entry, openapi })),
  ),
)(
  "request body encoding: $label in OpenAPI $openapi",
  async ({ args, expectedBody, expectedContentType, openapi, requestBody }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: { schemas: { Job: JOB_SCHEMA } },
        info: { title: "Jobs API", version: "1.0.0" },
        openapi,
        paths: {
          "/jobs": {
            post: {
              operationId: "createJob",
              parameters: [
                { in: "query", name: "limit", schema: { type: "integer" } },
              ],
              requestBody,
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: args,
        name: "createJob",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/jobs" + ("limit" in args ? "?limit=10" : ""),
        expect.objectContaining({ body: expectedBody, method: "POST" }),
      );
      expect(
        new Headers(fetchImpl.mock.calls[0][1]?.headers).get("content-type"),
      ).toBe(
        expectedBody === undefined
          ? null
          : (expectedContentType ?? "application/json"),
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each(
  ["3.0.3", "3.1.0"].flatMap((openapi) => [
    { allowReserved: true, expected: "?formula=x/y", openapi },
    { allowReserved: false, expected: "?formula=x%2Fy", openapi },
    { allowReserved: undefined, expected: "?formula=x%2Fy", openapi },
  ]),
)(
  "a referenced query parameter respects allowReserved=$allowReserved in OpenAPI $openapi",
  async ({ allowReserved, expected, openapi }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          parameters: {
            Formula: {
              allowReserved,
              in: "query",
              name: "formula",
              schema: { type: "string" },
            },
          },
        },
        info: { title: "Formulas API", version: "1.0.0" },
        openapi,
        paths: {
          "/formulas": {
            get: {
              operationId: "getFormula",
              parameters: [{ $ref: "#/components/parameters/Formula" }],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: { formula: "x/y" },
        name: "getFormula",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      const [calledUrl] = fetchImpl.mock.calls[0]!;
      expect(new URL(calledUrl).search).toBe(expected);
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { explode: false, style: undefined },
  { explode: false, style: "simple" },
  { explode: true, style: undefined },
  { explode: true, style: "simple" },
  { explode: undefined, style: undefined },
  { explode: undefined, style: "simple" },
])(
  "a referenced path object uses simple serialization with style=$style, explode=$explode",
  async ({ explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          parameters: {
            Color: {
              explode,
              in: "path",
              name: "color",
              required: true,
              schema: {
                properties: {
                  B: { type: "integer" },
                  G: { type: "integer" },
                  R: { type: "integer" },
                },
                required: ["R", "G", "B"],
                type: "object",
              },
              style,
            },
          },
        },
        info: { title: "Colors API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/colors/{color}": {
            get: {
              operationId: "getColor",
              parameters: [{ $ref: "#/components/parameters/Color" }],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: { color: { B: 150, G: 200, R: 100 } },
        name: "getColor",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      expect(fetchImpl.mock.calls[0]![0]).toBe(
        explode === true
          ? "https://api.example.com/colors/B=150,G=200,R=100"
          : "https://api.example.com/colors/B,150,G,200,R,100",
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { explode: false, style: undefined },
  { explode: false, style: "simple" },
  { explode: true, style: undefined },
  { explode: true, style: "simple" },
  { explode: undefined, style: undefined },
  { explode: undefined, style: "simple" },
])(
  "a referenced path array preserves item boundaries with style=$style, explode=$explode",
  async ({ explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          parameters: {
            Colors: {
              explode,
              in: "path",
              name: "colors",
              required: true,
              schema: { items: { type: "string" }, type: "array" },
              style,
            },
          },
        },
        info: { title: "Colors API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/colors/{colors}": {
            get: {
              operationId: "getColors",
              parameters: [{ $ref: "#/components/parameters/Colors" }],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: { colors: ["blue,green", "red/white"] },
        name: "getColors",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      expect(fetchImpl.mock.calls[0]![0]).toBe(
        "https://api.example.com/colors/blue%2Cgreen,red%2Fwhite",
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test("a path parameter that is a dot segment is rejected instead of rewriting the request path", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      info: { title: "Users API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/v1/users/{id}/profile": {
          get: {
            operationId: "getProfile",
            parameters: [
              {
                in: "path",
                name: "id",
                required: true,
                schema: { type: "string" },
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    for (const id of ["..", "."]) {
      const result = await client.callTool({
        arguments: { id },
        name: "getProfile",
      });
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result.content)).toMatch(/path segment/);
    }
    expect(fetchImpl).not.toHaveBeenCalled();

    const ok = await client.callTool({
      arguments: { id: "42" },
      name: "getProfile",
    });
    expect(ok.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledOnce();
    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).pathname).toBe("/v1/users/42/profile");
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test.each(["application/json", "application/x-www-form-urlencoded"])(
  "secondary parameter collisions preserve the HTTP request with %s bodies",
  async (contentType) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        info: { title: "Items API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/items/{id}": {
            post: {
              operationId: "updateItem",
              parameters: [
                {
                  in: "path",
                  name: "id",
                  required: true,
                  schema: { type: "string" },
                },
                {
                  explode: false,
                  in: "query",
                  name: "id",
                  schema: { items: { type: "string" }, type: "array" },
                  style: "form",
                },
                { in: "header", name: "id", schema: { type: "string" } },
                { in: "cookie", name: "id", schema: { type: "string" } },
                {
                  in: "query",
                  name: "id__query",
                  required: true,
                  schema: { type: "integer" },
                },
                {
                  in: "query",
                  name: "id__query_2",
                  schema: { type: "integer" },
                },
              ],
              requestBody: {
                content: {
                  [contentType]: {
                    schema: {
                      properties: { id__path: { type: "integer" } },
                      required: ["id__path"],
                      type: "object",
                    },
                  },
                },
                required: true,
              },
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);
    const args = {
      id__cookie: "cookie-value",
      id__header: "header-value",
      id__path: 31,
      id__path_2: "path/value",
      id__query: 17,
      id__query_2: 29,
      id__query_3: ["first", "second"],
    };

    try {
      const { tools } = await client.listTools();
      expect(tools[0].inputSchema.required?.toSorted()).toEqual([
        "id__path",
        "id__path_2",
        "id__query",
      ]);
      const result = await client.callTool({
        arguments: args,
        name: "updateItem",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      const [calledUrl, init] = fetchImpl.mock.calls[0]!;
      const url = new URL(calledUrl);
      expect(url.pathname).toBe("/items/path%2Fvalue");
      expect(Object.fromEntries(url.searchParams)).toEqual({
        id: "first,second",
        id__query: "17",
        id__query_2: "29",
      });
      const headers = new Headers(init?.headers);
      expect(headers.get("id")).toBe("header-value");
      expect(headers.get("cookie")).toBe("id=cookie-value");
      expect(headers.get("content-type")).toBe(contentType);
      expect(init?.body).toBe(
        contentType === "application/json" ? '{"id__path":31}' : "id__path=31",
      );

      fetchImpl.mockClear();
      const invalidResult1 = await client.callTool({
        arguments: { ...args, id__path_2: 42 },
        name: "updateItem",
      });
      expect(invalidResult1).toMatchObject({
        content: [
          {
            text: expect.stringMatching(/must be string/),
            type: "text",
          },
        ],
        isError: true,
      });

      const invalidResult2 = await client.callTool({
        arguments: { id__path: 31, id__query: 17 },
        name: "updateItem",
      });
      expect(invalidResult2).toMatchObject({
        content: [
          {
            text: expect.stringMatching(/id__path_2/),
            type: "text",
          },
        ],
        isError: true,
      });
      expect(fetchImpl).not.toHaveBeenCalled();
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test("resource templates preserve parameters whose literal names collide with generated aliases", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Items API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/items/{id}": {
          get: {
            operationId: "getItem",
            parameters: [
              {
                in: "path",
                name: "id",
                required: true,
                schema: { type: "string" },
              },
              { in: "query", name: "id", schema: { type: "string" } },
              { in: "query", name: "id__query", schema: { type: "string" } },
              { in: "query", name: "id__path", schema: { type: "string" } },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { resourceTemplates } = await client.listResourceTemplates();
    expect(resourceTemplates.map((template) => template.uriTemplate)).toEqual([
      "openapi://getItem/items/{id__path_2}{?id__query_2,id__query,id__path}",
    ]);
    const result = await client.readResource({
      uri: "openapi://getItem/items/path-value?id__query_2=query-value&id__query=literal-query&id__path=literal-path",
    });
    expect(result.contents).toEqual([expect.objectContaining({ text: "ok" })]);
    expect(fetchImpl).toHaveBeenCalledOnce();
    const [calledUrl] = fetchImpl.mock.calls[0]!;
    const url = new URL(calledUrl);
    expect(url.pathname).toBe("/items/path-value");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      id: "query-value",
      id__path: "literal-path",
      id__query: "literal-query",
    });
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test("resource templates rewrite each path placeholder only once", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Alias API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/x/{a}/{a__path}": {
          get: {
            operationId: "getX",
            parameters: [
              {
                in: "path",
                name: "a",
                required: true,
                schema: { type: "string" },
              },
              { in: "query", name: "a", schema: { type: "string" } },
              {
                in: "path",
                name: "a__path",
                required: true,
                schema: { type: "string" },
              },
              { in: "query", name: "a__path", schema: { type: "string" } },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { resourceTemplates } = await client.listResourceTemplates();
    expect(resourceTemplates.map((template) => template.uriTemplate)).toEqual([
      "openapi://getX/x/{a__path}/{a__path__path}{?a__query,a__path__query}",
    ]);

    await client.readResource({ uri: "openapi://getX/x/one/two" });
    expect(fetchImpl).toHaveBeenCalledOnce();
    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).pathname).toBe("/x/one/two");
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test.each([
  { expected: ["id,name"], explode: false, style: undefined },
  { expected: ["id,name"], explode: false, style: "form" },
  { expected: ["id", "name"], explode: true, style: undefined },
  { expected: ["id", "name"], explode: true, style: "form" },
  { expected: ["id", "name"], explode: undefined, style: undefined },
  { expected: ["id", "name"], explode: undefined, style: "form" },
])(
  "a referenced query array respects style=$style, explode=$explode",
  async ({ expected, explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          parameters: {
            Fields: {
              explode,
              in: "query",
              name: "fields",
              schema: { items: { type: "string" }, type: "array" },
              style,
            },
          },
        },
        info: { title: "Files API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/files/{file_id}": {
            get: {
              operationId: "getFile",
              parameters: [
                {
                  in: "path",
                  name: "file_id",
                  required: true,
                  schema: { type: "string" },
                },
                { $ref: "#/components/parameters/Fields" },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: { fields: ["id", "name"], file_id: "123" },
        name: "getFile",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      const [calledUrl] = fetchImpl.mock.calls[0]!;
      const url = new URL(calledUrl);
      expect(url.pathname).toBe("/files/123");
      expect(url.search).toBe(
        explode === false ? "?fields=id,name" : "?fields=id&fields=name",
      );
      expect(url.searchParams.getAll("fields")).toEqual(expected);
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { explode: false, style: undefined },
  { explode: false, style: "form" },
  { explode: true, style: undefined },
  { explode: true, style: "form" },
  { explode: undefined, style: undefined },
  { explode: undefined, style: "form" },
])(
  "a form query object preserves its properties with style=$style, explode=$explode",
  async ({ explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          parameters: {
            Filter: {
              explode,
              in: "query",
              name: "filter",
              schema: {
                properties: {
                  active: { type: "boolean" },
                  count: { type: "integer" },
                  "display name": { type: "string" },
                },
                type: "object",
              },
              style,
            },
          },
        },
        info: { title: "Widgets API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/widgets": {
            get: {
              operationId: "findWidgets",
              parameters: [{ $ref: "#/components/parameters/Filter" }],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: {
          filter: { active: false, count: 0, "display name": "a&b=c+文 字" },
        },
        name: "findWidgets",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      const [calledUrl] = fetchImpl.mock.calls[0]!;
      const url = new URL(calledUrl);
      expect(url.pathname).toBe("/widgets");
      expect([...url.searchParams]).toEqual(
        explode === false
          ? [["filter", "active,false,count,0,display name,a&b=c+文 字"]]
          : [
              ["active", "false"],
              ["count", "0"],
              ["display name", "a&b=c+文 字"],
            ],
      );
      expect(url.search).toBe(
        explode === false
          ? "?filter=active,false,count,0,display+name,a%26b%3Dc%2B%E6%96%87+%E5%AD%97"
          : "?active=false&count=0&display+name=a%26b%3Dc%2B%E6%96%87+%E5%AD%97",
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { explode: true, style: undefined },
  { explode: true, style: "form" },
  { explode: undefined, style: undefined },
  { explode: undefined, style: "form" },
])(
  "an exploded form query object expands nested objects and arrays with style=$style, explode=$explode",
  async ({ explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        info: { title: "Widgets API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/widgets": {
            get: {
              operationId: "findWidgetsNested",
              parameters: [
                {
                  explode,
                  in: "query",
                  name: "filter",
                  schema: {
                    properties: {
                      empty: { items: { type: "string" }, type: "array" },
                      range: {
                        properties: {
                          gte: { type: "integer" },
                          lte: { nullable: true, type: "integer" },
                        },
                        type: "object",
                      },
                      status: { type: "string" },
                      tags: { items: { type: "string" }, type: "array" },
                    },
                    type: "object",
                  },
                  style,
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: {
          filter: {
            empty: [],
            range: { gte: 2, lte: null },
            status: "open",
            tags: ["a", "b"],
          },
        },
        name: "findWidgetsNested",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
      const [calledUrl] = fetchImpl.mock.calls[0]!;
      const url = new URL(calledUrl);
      expect(url.pathname).toBe("/widgets");
      expect([...url.searchParams]).toEqual([
        ["range[gte]", "2"],
        ["status", "open"],
        ["tags", "a"],
        ["tags", "b"],
      ]);
      expect(url.search).not.toContain("object+Object");
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { additionalProperties: false, type: "object" },
  { additionalProperties: undefined, type: "object" },
  { additionalProperties: false, type: ["object", "null"] },
  { additionalProperties: undefined, type: undefined },
])(
  "preserves patternProperties in a JSON request body with type=$type and additionalProperties=$additionalProperties",
  async ({ additionalProperties, type }) => {
    const spec = structuredClone(WIDGETS_SPEC);
    spec.openapi = "3.1.0";
    const media: { schema: Record<string, unknown> } =
      spec.paths["/widgets"].post.requestBody.content["application/json"];
    media.schema = {
      ...(type === undefined ? {} : { type }),
      ...(additionalProperties === false ? { additionalProperties } : {}),
      patternProperties: {
        "^x-": { properties: { stock: { type: "integer" } }, type: "object" },
      },
      properties: { name: { type: "string" } },
      required: ["name"],
    };

    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);
    try {
      const { tools } = await client.listTools();
      const advertised = jsonSchemaAdapter(tools[0].inputSchema)["~standard"];
      for (const { body, valid } of [
        {
          body: { name: "lamp", "x-depot": { stock: 5, unit: "box" } },
          valid: true,
        },
        { body: { name: "lamp", "x-depot": { stock: "five" } }, valid: false },
        { body: { "x-depot": { stock: 5 } }, valid: false },
        { body: null, valid: type !== "object" },
        {
          body: { name: "lamp", other: 5 },
          valid: additionalProperties !== false,
        },
      ]) {
        fetchImpl.mockClear();
        const validation = await advertised.validate({ body });
        const result = await client.callTool({
          arguments: { body },
          name: "createWidget",
        });
        if (valid) {
          expect(validation.issues).toBeUndefined();
          expect(result.isError).toBeFalsy();
          expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
            "https://api.example.com/widgets",
            expect.objectContaining({
              body: JSON.stringify(body),
              method: "POST",
            }),
          );
        } else {
          expect(validation.issues).toBeDefined();
          expect(result.isError).toBe(true);
          expect(fetchImpl).not.toHaveBeenCalled();
        }
      }
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { openapi: "3.0.3", required: false },
  { openapi: "3.0.3", required: true },
  { openapi: "3.1.0", required: false },
  { openapi: "3.1.0", required: true },
])(
  "a nullable JSON object distinguishes null from an omitted body (OpenAPI $openapi, required=$required)",
  async ({ openapi, required }) => {
    const spec = structuredClone(WIDGETS_SPEC);
    spec.openapi = openapi;
    const { requestBody } = spec.paths["/widgets"].post;
    Object.assign(requestBody, { required });
    Object.assign(
      requestBody.content["application/json"].schema,
      openapi === "3.0.3" ? { nullable: true } : { type: ["object", "null"] },
    );
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      const advertised = jsonSchemaAdapter(tools[0].inputSchema)["~standard"];
      for (const { args, expectedBody, valid } of [
        { args: { body: null }, expectedBody: "null", valid: true },
        {
          args: { body: { name: "lamp" } },
          expectedBody: '{"name":"lamp"}',
          valid: true,
        },
        { args: { body: {} }, valid: false },
        { args: {}, valid: !required },
      ]) {
        fetchImpl.mockClear();
        const result = await client.callTool({
          arguments: args,
          name: "createWidget",
        });
        const { issues } = await advertised.validate(args);
        if (valid) {
          expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
          expect(issues).toBeUndefined();
          expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
            "https://api.example.com/widgets",
            expect.objectContaining({ body: expectedBody }),
          );
        } else {
          expect(result.isError).toBe(true);
          expect(issues).toBeDefined();
          expect(fetchImpl).not.toHaveBeenCalled();
        }
      }
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("a JSON request body with not rejects the forbidden combination before the request", async () => {
  const spec = structuredClone(WIDGETS_SPEC);
  const media: { schema: Record<string, unknown> } =
    spec.paths["/widgets"].post.requestBody.content["application/json"];
  media.schema = {
    not: { required: ["email", "username"] },
    properties: {
      email: { type: "string" },
      username: { type: "string" },
    },
    type: "object",
  };

  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);
  try {
    const { tools } = await client.listTools();
    expect(tools[0].inputSchema.properties).toEqual({
      body: expect.objectContaining({
        not: { required: ["email", "username"] },
      }),
    });

    const rejected = await client.callTool({
      arguments: { body: { email: "a@b.c", username: "a" } },
      name: "createWidget",
    });
    expect(rejected.isError).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();

    const result = await client.callTool({
      arguments: { body: { username: "a" } },
      name: "createWidget",
    });
    expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/widgets",
      expect.objectContaining({
        body: JSON.stringify({ username: "a" }),
        method: "POST",
      }),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each(
  ["application/json", FORM_CONTENT_TYPE].flatMap((contentType) =>
    [true, false].map((required) => ({ contentType, required })),
  ),
)(
  "preserves the body reference and sibling constraints for $contentType, required=$required",
  async ({ contentType, required }) => {
    const spec = {
      ...structuredClone(WIDGETS_SPEC),
      components: {
        schemas: {
          Base: {
            properties: { id: { pattern: "^W[0-9]+$", type: "string" } },
            required: ["id"],
            type: "object",
          },
        },
      },
      openapi: "3.1.0",
    };
    const schema = {
      $ref: "#/components/schemas/Base",
      properties: { label: { minLength: 1, type: "string" } },
      required: ["label"],
      type: "object",
    };
    Object.assign(spec.paths["/widgets"].post.requestBody, {
      content: { [contentType]: { schema } },
      required,
    });
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);
    try {
      const { tools } = await client.listTools();
      const advertised = jsonSchemaAdapter(tools[0].inputSchema);
      for (const body of [
        { id: "W1", label: "lamp" },
        { label: "lamp" },
        { id: "W1" },
        { id: "invalid", label: "lamp" },
        { id: "W1", label: "" },
      ]) {
        const valid = body.id === "W1" && body.label === "lamp";
        const validation = await advertised["~standard"].validate({ body });
        expect(Boolean(validation.issues)).toBe(!valid);
        fetchImpl.mockClear();
        const result = await client.callTool({
          arguments: { body },
          name: "createWidget",
        });
        expect(Boolean(result.isError)).toBe(!valid);
        if (valid) {
          expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
            "https://api.example.com/widgets",
            expect.objectContaining({
              body:
                contentType === FORM_CONTENT_TYPE
                  ? "id=W1&label=lamp"
                  : JSON.stringify(body),
            }),
          );
          expect(
            (fetchImpl.mock.calls[0]![1]!.headers as Headers).get(
              "content-type",
            ),
          ).toBe(contentType);
        } else {
          expect(fetchImpl).not.toHaveBeenCalled();
        }
      }
      fetchImpl.mockClear();
      const omitted = await client.callTool({
        arguments: {},
        name: "createWidget",
      });
      expect(Boolean(omitted.isError)).toBe(required);
      if (required) {
        expect(fetchImpl).not.toHaveBeenCalled();
      } else {
        expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
          "https://api.example.com/widgets",
          expect.objectContaining({ body: undefined }),
        );
      }
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { base: {}, label: "no type", sibling: {} },
  { base: { type: ["object", "null"] }, label: "null allowed", sibling: {} },
  { base: {}, label: "nullable reference", sibling: { nullable: true } },
])(
  "a form body with fields beside a reference takes only an object: $label",
  async ({ base, sibling }) => {
    const spec = {
      ...structuredClone(WIDGETS_SPEC),
      components: {
        schemas: {
          Base: {
            properties: { id: { type: "string" } },
            required: ["id"],
            ...base,
          },
        },
      },
      openapi: "3.1.0",
    };
    Object.assign(spec.paths["/widgets"].post.requestBody, {
      content: {
        [FORM_CONTENT_TYPE]: {
          schema: {
            $ref: "#/components/schemas/Base",
            properties: { label: { type: "string" } },
            ...sibling,
          },
        },
      },
    });
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);
    try {
      for (const body of ["id=W1&label=lamp", ["W1"], 1, null]) {
        const rejected = await client.callTool({
          arguments: { body },
          name: "createWidget",
        });
        expect(fetchImpl, JSON.stringify(body)).not.toHaveBeenCalled();
        expect(rejected.isError).toBe(true);
      }

      await client.callTool({
        arguments: { body: { id: "W1", label: "lamp" } },
        name: "createWidget",
      });
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/widgets",
        expect.objectContaining({ body: "id=W1&label=lamp" }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    dependentSchemas: {
      card: { properties: { cvc: { type: "string" } }, required: ["cvc"] },
    },
  },
  {
    if: { required: ["card"] },
    then: { properties: { cvc: { type: "string" } }, required: ["cvc"] },
  },
])("keeps the keys a JSON request body declares in %j", async (rules) => {
  const spec = structuredClone(WIDGETS_SPEC);
  spec.openapi = "3.1.0";
  const media: { schema: Record<string, unknown> } =
    spec.paths["/widgets"].post.requestBody.content["application/json"];
  media.schema = {
    ...rules,
    properties: { card: { type: "string" }, name: { type: "string" } },
    required: ["name"],
    type: "object",
  };

  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);
  try {
    for (const { body, valid } of [
      { body: { card: "4242", cvc: "123", name: "lamp" }, valid: true },
      { body: { name: "lamp" }, valid: true },
      { body: { card: "4242", name: "lamp" }, valid: false },
    ]) {
      fetchImpl.mockClear();
      const result = await client.callTool({
        arguments: { body },
        name: "createWidget",
      });
      if (valid) {
        expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
        expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
          "https://api.example.com/widgets",
          expect.objectContaining({
            body: JSON.stringify(body),
            method: "POST",
          }),
        );
      } else {
        expect(result.isError).toBe(true);
        expect(fetchImpl).not.toHaveBeenCalled();
      }
    }
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  { invalid: {}, rules: { minProperties: 1 } },
  { invalid: { id: "42", name: "lamp" }, rules: { maxProperties: 1 } },
])(
  "counts only JSON body properties for $rules",
  async ({ invalid, rules }) => {
    const spec = structuredClone(WIDGETS_SPEC);
    const request = spec.paths["/widgets"].post.requestBody;
    Object.assign(request, { required: true });
    const media: { schema: Record<string, unknown> } =
      request.content["application/json"];
    media.schema = {
      ...rules,
      properties: { id: { type: "string" }, name: { type: "string" } },
      type: "object",
    };

    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);
    try {
      const { tools } = await client.listTools();
      expect(tools[0].inputSchema.properties).toMatchObject({ body: rules });

      const result = await client.callTool({
        arguments: { body: invalid },
        name: "createWidget",
      });
      expect(result.isError).toBe(true);
      expect(fetchImpl).not.toHaveBeenCalled();

      await client.callTool({
        arguments: { body: { name: "lamp" } },
        name: "createWidget",
      });
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/widgets",
        expect.objectContaining({ body: '{"name":"lamp"}' }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    label: "an OpenAPI 3.0 schema dependency",
    openapi: "3.0.3",
    properties: { card: { type: "string" }, name: { type: "string" } },
    rules: {
      dependencies: {
        card: { properties: { cvc: { type: "string" } }, required: ["cvc"] },
      },
    },
  },
  {
    label: "an OpenAPI 3.0 property dependency",
    openapi: "3.0.3",
    properties: {
      card: { type: "string" },
      cvc: { type: "string" },
      name: { type: "string" },
    },
    rules: { dependencies: { card: ["cvc"] } },
  },
  {
    label: "dependentRequired",
    openapi: "3.1.0",
    properties: {
      card: { type: "string" },
      cvc: { type: "string" },
      name: { type: "string" },
    },
    rules: { dependentRequired: { card: ["cvc"] } },
  },
])(
  "keeps a JSON request body whole for $label",
  async ({ openapi, properties, rules }) => {
    const spec = structuredClone(WIDGETS_SPEC);
    spec.openapi = openapi;
    const media: { schema: Record<string, unknown> } =
      spec.paths["/widgets"].post.requestBody.content["application/json"];
    media.schema = {
      ...rules,
      properties,
      required: ["name"],
      type: "object",
    };

    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);
    try {
      for (const { body, valid } of [
        { body: { card: "4242", cvc: "123", name: "lamp" }, valid: true },
        { body: { name: "lamp" }, valid: true },
        { body: { card: "4242", name: "lamp" }, valid: false },
      ]) {
        fetchImpl.mockClear();
        const result = await client.callTool({
          arguments: { body },
          name: "createWidget",
        });
        if (valid) {
          expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
          expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
            "https://api.example.com/widgets",
            expect.objectContaining({
              body: JSON.stringify(body),
              method: "POST",
            }),
          );
        } else {
          expect(result.isError).toBe(true);
          expect(fetchImpl).not.toHaveBeenCalled();
        }
      }
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    label: "dependentRequired",
    openapi: "3.1.0",
    rules: { dependentRequired: { nullable: ["foo"] } },
  },
  {
    label: "an OpenAPI 3.0 schema dependency",
    openapi: "3.0.3",
    rules: { dependencies: { nullable: { required: ["foo"] } } },
  },
])(
  "a dependency on a property named nullable is still enforced ($label)",
  async ({ openapi, rules }) => {
    const spec = structuredClone(WIDGETS_SPEC);
    spec.openapi = openapi;
    const media: { schema: Record<string, unknown> } =
      spec.paths["/widgets"].post.requestBody.content["application/json"];
    media.schema = {
      ...rules,
      properties: {
        foo: { type: "string" },
        name: { type: "string" },
        nullable: { type: "string" },
      },
      required: ["name"],
      type: "object",
    };

    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);
    try {
      const missing = await client.callTool({
        arguments: { body: { name: "lamp", nullable: "set" } },
        name: "createWidget",
      });
      expect(missing.isError).toBe(true);
      expect(fetchImpl).not.toHaveBeenCalled();

      const result = await client.callTool({
        arguments: { body: { foo: "bar", name: "lamp", nullable: "set" } },
        name: "createWidget",
      });
      expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    cases: [
      { body: { name: "lamp", "x-color": "blue" }, valid: true },
      { body: { color: "blue", name: "lamp" }, valid: false },
    ],
    rules: { propertyNames: { pattern: "^(name|x-[a-z]+)$" } },
  },
  {
    cases: [
      { body: {}, valid: true },
      { body: { name: "lamp" }, valid: false },
    ],
    rules: { propertyNames: false },
  },
  {
    cases: [
      { body: { name: "lamp", sku: "a1" }, valid: true },
      { body: { name: "lamp" }, valid: true },
      { body: { name: "lamp", sku: 1 }, valid: false },
    ],
    rules: { required: ["name"], unevaluatedProperties: { type: "string" } },
  },
])("preserves $rules on a JSON request body", async ({ cases, rules }) => {
  const spec = structuredClone(WIDGETS_SPEC);
  spec.openapi = "3.1.0";
  const media: { schema: Record<string, unknown> } =
    spec.paths["/widgets"].post.requestBody.content["application/json"];
  media.schema = {
    ...rules,
    properties: { name: { type: "string" } },
    type: "object",
  };

  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);
  try {
    const { tools } = await client.listTools();
    const advertised = jsonSchemaAdapter(tools[0].inputSchema)["~standard"];
    for (const { body, valid } of cases) {
      fetchImpl.mockClear();
      const validation = await advertised.validate({ body });
      const result = await client.callTool({
        arguments: { body },
        name: "createWidget",
      });
      expect(validation.issues === undefined).toBe(valid);
      if (valid) {
        expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
        expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
          "https://api.example.com/widgets",
          expect.objectContaining({
            body: JSON.stringify(body),
            method: "POST",
          }),
        );
      } else {
        expect(result.isError).toBe(true);
        expect(fetchImpl).not.toHaveBeenCalled();
      }
    }
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  { propertyNames: true },
  { propertyNames: {} },
  { unevaluatedProperties: false },
])("still flattens a JSON object with %j", async (rules) => {
  const spec = structuredClone(WIDGETS_SPEC);
  spec.openapi = "3.1.0";
  const media: { schema: Record<string, unknown> } =
    spec.paths["/widgets"].post.requestBody.content["application/json"];
  media.schema = {
    ...rules,
    properties: { name: { type: "string" } },
    required: ["name"],
    type: "object",
  };

  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);
  try {
    const { tools } = await client.listTools();
    expect(Object.keys(tools[0].inputSchema.properties ?? {})).toEqual([
      "name",
    ]);
    const result = await client.callTool({
      arguments: { name: "lamp" },
      name: "createWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/widgets",
      expect.objectContaining({
        body: JSON.stringify({ name: "lamp" }),
        method: "POST",
      }),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test("a flattened JSON body keeps unevaluatedProperties on a nested object", async () => {
  const spec = structuredClone(WIDGETS_SPEC);
  spec.openapi = "3.1.0";
  const media: { schema: Record<string, unknown> } =
    spec.paths["/widgets"].post.requestBody.content["application/json"];
  media.schema = {
    properties: {
      meta: {
        properties: { id: { type: "string" } },
        type: "object",
        unevaluatedProperties: { type: "string" },
      },
      name: { type: "string" },
    },
    required: ["name"],
    type: "object",
  };

  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("OK"));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);
  try {
    const { tools } = await client.listTools();
    const advertised = jsonSchemaAdapter(tools[0].inputSchema)["~standard"];
    const valid = { meta: { id: "1", sku: "a" }, name: "lamp" };
    const invalid = { meta: { id: "1", sku: 1 }, name: "lamp" };

    expect((await advertised.validate(valid)).issues).toBeUndefined();
    expect((await advertised.validate(invalid)).issues).toBeDefined();

    const result = await client.callTool({
      arguments: valid,
      name: "createWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/widgets",
      expect.objectContaining({
        body: JSON.stringify(valid),
        method: "POST",
      }),
    );

    fetchImpl.mockClear();
    const rejected = await client.callTool({
      arguments: invalid,
      name: "createWidget",
    });
    expect(rejected.isError).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  { emptyProperties: false, required: false },
  { emptyProperties: false, required: true },
  { emptyProperties: true, required: false },
  { emptyProperties: true, required: true },
])(
  "a JSON dictionary body remains callable with emptyProperties=$emptyProperties, required=$required",
  async ({ emptyProperties, required }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        info: { title: "Labels API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/labels": {
            post: {
              operationId: "setLabels",
              parameters: [
                { in: "query", name: "body", schema: { type: "string" } },
              ],
              requestBody: {
                content: {
                  "application/json": {
                    // zod-to-json-schema's openApi3 target emits these shapes
                    // for z.record(z.string()) and z.object({}).catchall(z.string()).
                    schema: {
                      additionalProperties: { type: "string" },
                      ...(emptyProperties ? { properties: {} } : {}),
                      type: "object",
                    },
                  },
                },
                required,
              },
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      const labels = { environment: "staging", team: "infra" };
      const result = await client.callTool({
        arguments: { body: labels, body__query: "preview" },
        name: "setLabels",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/labels?body=preview",
        expect.objectContaining({
          body: JSON.stringify(labels),
          method: "POST",
        }),
      );
      expect(fetchImpl.mock.calls[0][1]?.headers).toBeInstanceOf(Headers);
      expect(
        (fetchImpl.mock.calls[0][1]?.headers as Headers).get("content-type"),
      ).toBe("application/json");
      expect(Object.keys(tools[0].inputSchema.properties!).sort()).toEqual([
        "body",
        "body__query",
      ]);
      expect(tools[0].inputSchema.properties!.body).toMatchObject({
        additionalProperties: { type: "string" },
      });
      expect(tools[0].inputSchema.required).toEqual(
        required ? ["body"] : undefined,
      );

      fetchImpl.mockClear();
      const invalidDict = await client.callTool({
        arguments: { body: { team: 42 } },
        name: "setLabels",
      });
      expect(invalidDict).toMatchObject({
        content: [
          {
            text: expect.stringMatching(/must be string/),
            type: "text",
          },
        ],
        isError: true,
      });
      expect(fetchImpl).not.toHaveBeenCalled();

      const empty = await client.callTool({
        arguments: { body: {} },
        name: "setLabels",
      });
      expect(empty.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/labels",
        expect.objectContaining({ body: "{}" }),
      );

      fetchImpl.mockClear();
      if (required) {
        const invalidReq = await client.callTool({
          arguments: {},
          name: "setLabels",
        });
        expect(invalidReq).toMatchObject({
          content: [
            {
              text: expect.stringMatching(/body.*[Rr]equired|required.*body/),
              type: "text",
            },
          ],
          isError: true,
        });
        expect(fetchImpl).not.toHaveBeenCalled();
      } else {
        const omitted = await client.callTool({
          arguments: {},
          name: "setLabels",
        });
        expect(omitted.isError).toBeFalsy();
        expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
          "https://api.example.com/labels",
          expect.objectContaining({ body: undefined }),
        );
      }
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  { expected: "https://api.example.com", label: "root fallback" },
  {
    expected: "https://path.example.com/v2",
    label: "path overrides root",
    pathServers: PATH_SERVERS,
  },
  {
    expected: "https://operation.example.com/v3",
    label: "operation overrides root",
    operationServers: OPERATION_SERVERS,
  },
  {
    expected: "https://operation.example.com/v3",
    label: "operation overrides path and root",
    operationServers: OPERATION_SERVERS,
    pathServers: PATH_SERVERS,
  },
  {
    expected: "https://path.example.com/v2",
    label: "path without root servers",
    pathServers: PATH_SERVERS,
    withoutRootServers: true,
  },
  {
    expected: "https://operation.example.com/v3",
    label: "operation without root servers",
    operationServers: OPERATION_SERVERS,
    withoutRootServers: true,
  },
  {
    expected: "https://path.example.com/v2",
    label: "empty operation servers inherit path servers",
    operationServers: [],
    pathServers: PATH_SERVERS,
  },
  {
    expected: "https://api.example.com",
    label: "empty path servers inherit root servers",
    pathServers: [],
  },
  {
    expected: "https://api.example.com",
    label: "empty operation and path servers inherit root servers",
    operationServers: [],
    pathServers: [],
  },
  {
    baseUrl: "https://proxy.example.com/api/",
    expected: "https://proxy.example.com/api",
    label: "baseUrl overrides every server level",
    operationServers: OPERATION_SERVERS,
    pathServers: PATH_SERVERS,
  },
])(
  "tool server selection: $label",
  async ({
    baseUrl,
    expected,
    operationServers,
    pathServers,
    withoutRootServers,
  }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      baseUrl,
      fetch: fetchImpl,
      spec: {
        ...WIDGETS_SPEC,
        paths: {
          "/widgets": {
            post: {
              ...WIDGETS_SPEC.paths["/widgets"].post,
              servers: operationServers,
            },
            servers: pathServers,
          },
        },
        servers: withoutRootServers ? undefined : WIDGETS_SPEC.servers,
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: { name: "sprocket" },
        name: "createWidget",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        `${expected}/widgets`,
        expect.objectContaining({
          body: JSON.stringify({ name: "sprocket" }),
          method: "POST",
        }),
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([undefined, "https://proxy.example.com/api"])(
  "resources keep each route's servers, including referenced path items (baseUrl: %s)",
  async (baseUrl) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      baseUrl,
      fetch: fetchImpl,
      resources: true,
      spec: {
        components: {
          pathItems: {
            Widget: {
              get: {
                parameters:
                  WIDGETS_READ_SPEC.paths["/widgets/{widgetId}"].get.parameters,
                responses: { 200: { description: "OK" } },
              },
            },
          },
        },
        info: WIDGETS_READ_SPEC.info,
        openapi: "3.1.0",
        paths: {
          "/archived-widgets/{widgetId}": {
            $ref: "#/components/pathItems/Widget",
            servers: [{ url: "https://archive.example.com" }],
          },
          "/health": {
            get: {
              operationId: "health",
              responses: { 200: { description: "OK" } },
            },
          },
          "/widgets": {
            get: {
              ...WIDGETS_READ_SPEC.paths["/widgets"].get,
              servers: OPERATION_SERVERS,
            },
            servers: PATH_SERVERS,
          },
          "/widgets/{widgetId}": {
            $ref: "#/components/pathItems/Widget",
            servers: PATH_SERVERS,
          },
        },
        servers: WIDGETS_READ_SPEC.servers,
      },
    });
    const client = await connect(server);

    try {
      for (const [name, path, expectedBase] of [
        ["get_widgets_widgetId", "/widgets/w1", "https://path.example.com/v2"],
        [
          "get_archived_widgets_widgetId",
          "/archived-widgets/w1",
          "https://archive.example.com",
        ],
        ["listWidgets", "/widgets", "https://operation.example.com/v3"],
        ["health", "/health", "https://api.example.com"],
      ]) {
        const result = await client.readResource({
          uri: `openapi://${name}${path}`,
        });
        expect(result.contents).toEqual([
          expect.objectContaining({ text: "{}" }),
        ]);
        expect(fetchImpl).toHaveBeenLastCalledWith(
          `${baseUrl ?? expectedBase}${path}`,
          expect.objectContaining({ method: "GET" }),
        );
      }
      expect(fetchImpl).toHaveBeenCalledTimes(4);
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each(["path", "operation"])(
  "relative %s servers resolve against the spec URL with variable defaults",
  async (level) => {
    const servers = [
      { url: "../{version}", variables: { version: { default: "v2" } } },
    ];
    const specFetch = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () =>
        Response.json({
          ...WIDGETS_SPEC,
          paths: {
            "/widgets": {
              post: {
                ...WIDGETS_SPEC.paths["/widgets"].post,
                ...(level === "operation" ? { servers } : {}),
              },
              servers: level === "path" ? servers : PATH_SERVERS,
            },
          },
        }),
      );

    try {
      const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
      const server = await fromOpenAPI({
        fetch: fetchImpl,
        spec: "https://specs.example.com/specs/openapi.json",
      });
      const client = await connect(server);

      try {
        const result = await client.callTool({
          arguments: { name: "sprocket" },
          name: "createWidget",
        });
        expect(result.isError).toBeFalsy();
        expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
          "https://specs.example.com/v2/widgets",
          expect.objectContaining({ method: "POST" }),
        );
      } finally {
        await server.sessions[0]?.close();
        await client.close();
        await server.stop();
      }
    } finally {
      specFetch.mockRestore();
    }
  },
);

test.each([false, true])(
  "shared external path items stay callable at each path (resources: %s)",
  async (resources) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () => new Response(JSON.stringify({ id: 42 })),
    );
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      resources,
      spec: fileURLToPath(
        new URL("./__fixtures__/shared-path-items/root.yaml", import.meta.url),
      ),
    });
    const client = await connect(server);

    try {
      if (resources) {
        const { resourceTemplates } = await client.listResourceTemplates();
        expect(
          resourceTemplates.map((template) => template.uriTemplate).sort(),
        ).toEqual([
          "openapi://get_archived_pets_petId/archived-pets/{petId}",
          "openapi://get_pets_petId/pets/{petId}",
        ]);

        for (const template of resourceTemplates) {
          const result = await client.readResource({
            uri: template.uriTemplate.replace("{petId}", "42"),
          });
          expect(result.contents).toEqual([
            expect.objectContaining({ text: JSON.stringify({ id: 42 }) }),
          ]);
        }
      } else {
        const { tools } = await client.listTools();
        expect(tools.map((tool) => tool.name).sort()).toEqual([
          "get_archived_pets_petId",
          "get_pets_petId",
        ]);

        for (const tool of tools) {
          const result = await client.callTool({
            arguments: { petId: 42 },
            name: tool.name,
          });
          expect(result.isError).toBeFalsy();
          expect(result.content).toEqual([
            { text: JSON.stringify({ id: 42 }), type: "text" },
          ]);
        }
      }

      expect(fetchImpl.mock.calls.map(([url]) => url).sort()).toEqual([
        "https://api.example.com/archived-pets/42",
        "https://api.example.com/pets/42",
      ]);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each(["3.0.3", "3.1.0"])(
  "internal path item references preserve sibling parameters in OpenAPI %s",
  async (openapi) => {
    const prefix =
      openapi === "3.0.3" ? "#/x-path-items" : "#/components/pathItems";
    const pathItems = {
      Alias: { $ref: `${prefix}/Pet` },
      Pet: {
        get: {
          operationId: "getPet",
          responses: { 200: { description: "OK" } },
        },
      },
    };
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("pet"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        ...(openapi === "3.0.3"
          ? { "x-path-items": pathItems }
          : { components: { pathItems } }),
        info: { title: "Internal path items", version: "1.0.0" },
        openapi,
        paths: {
          "/pets/{petId}": {
            $ref: `${prefix}/Alias`,
            parameters: [
              {
                in: "path",
                name: "petId",
                required: true,
                schema: { type: "integer" },
              },
            ],
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name)).toEqual(["getPet"]);
      const result = await client.callTool({
        arguments: { petId: 42 },
        name: "getPet",
      });
      expect(result.content).toEqual([{ text: "pet", type: "text" }]);
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledWith(
        "https://api.example.com/pets/42",
        expect.objectContaining({ method: "GET" }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("path item reference chains keep sibling fields from intermediate items", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("pet"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        pathItems: {
          Pet: {
            get: {
              operationId: "getPet",
              responses: { 200: { description: "OK" } },
            },
          },
          PetById: {
            $ref: "#/components/pathItems/Pet",
            parameters: [
              {
                in: "path",
                name: "petId",
                required: true,
                schema: { type: "integer" },
              },
            ],
          },
        },
      },
      info: { title: "Path item chains", version: "1.0.0" },
      openapi: "3.1.0",
      paths: {
        "/pets/{petId}": { $ref: "#/components/pathItems/PetById" },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["getPet"]);
    const result = await client.callTool({
      arguments: { petId: 42 },
      name: "getPet",
    });
    expect(result.content).toEqual([{ text: "pet", type: "text" }]);
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledWith(
      "https://api.example.com/pets/42",
      expect.objectContaining({ method: "GET" }),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test("paths sharing an external path item keep only their own sibling parameters", async () => {
  const server = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    spec: fileURLToPath(
      new URL(
        "./__fixtures__/shared-path-items/sibling-parameters.yaml",
        import.meta.url,
      ),
    ),
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(
      Object.fromEntries(
        tools.map((tool) => [
          tool.name,
          Object.keys(tool.inputSchema.properties ?? {}),
        ]),
      ),
    ).toEqual({
      get_archived_pets_archivedId: ["archivedId"],
      get_pets_petId: ["petId"],
    });
  } finally {
    await client.close();
    await server.stop();
  }
});

test("defaults the server name to the spec's info.title, and the version to 1.0.0", async () => {
  const server = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    spec: WIDGETS_SPEC,
  });

  const client = await connect(server);
  expect(client.getServerVersion()).toMatchObject({
    name: "Widgets API",
    version: "1.0.0",
  });
});

test("an explicit fetch is used to execute a tool call, and the request is built correctly", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response(JSON.stringify({ id: "w1" })),
  );

  const server = await fromOpenAPI({ fetch: fetchImpl, spec: WIDGETS_SPEC });
  const client = await connect(server);

  const result = await client.callTool({
    arguments: { name: "sprocket" },
    name: "createWidget",
  });

  expect(fetchImpl).toHaveBeenCalledWith(
    "https://api.example.com/widgets",
    expect.objectContaining({ method: "POST" }),
  );
  expect((result.content as { text: string }[])[0].text).toContain("w1");
});

test("registers onto an existing server (`server` option) instead of always creating a new one", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addTool({
    execute: async () => "pong",
    name: "ping",
  });

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    server: existing,
    spec: WIDGETS_SPEC,
  });

  expect(returned).toBe(existing);

  const client = await connect(returned);
  const { tools } = await client.listTools();
  expect(tools.map((tool) => tool.name).sort()).toEqual([
    "createWidget",
    "ping",
  ]);
});

test("a generated tool colliding with an existing tool gets a _2 suffix instead of replacing it (#589)", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addTool({
    execute: async () => "pong",
    name: "ping",
  });

  const fetchImpl = vi.fn(
    async () => new Response(JSON.stringify({ id: "w1" })),
  );
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

  const returned = await fromOpenAPI({
    fetch: fetchImpl,
    mcpNames: { createWidget: "ping" },
    server: existing,
    spec: WIDGETS_SPEC,
  });

  // The requested name was not used, so the rename is reported.
  expect(warn).toHaveBeenCalledWith(
    "fromOpenAPI: renamed 1 tool(s) whose name was already taken on the server: ping -> ping_2",
  );
  warn.mockRestore();

  const client = await connect(returned);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual(["ping", "ping_2"]);

    // The pre-existing tool survives: "ping" still answers locally.
    const pingResult = await client.callTool({ arguments: {}, name: "ping" });
    expect((pingResult.content as { text: string }[])[0].text).toContain(
      "pong",
    );

    // The imported operation is reachable under its suffixed name.
    const ping2Result = await client.callTool({
      arguments: { name: "sprocket" },
      name: "ping_2",
    });
    expect(fetchImpl).toHaveBeenCalledWith(
      "https://api.example.com/widgets",
      expect.objectContaining({ method: "POST" }),
    );
    expect((ping2Result.content as { text: string }[])[0].text).toContain("w1");
  } finally {
    await client.close();
    await returned.stop();
  }
});

test("a collision walks past names already taken by existing tools (#589)", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addTool({ execute: async () => "pong", name: "ping" });
  existing.addTool({ execute: async () => "pong 2", name: "ping_2" });

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    mcpNames: { createWidget: "ping" },
    server: existing,
    spec: WIDGETS_SPEC,
  });

  const client = await connect(returned);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual([
      "ping",
      "ping_2",
      "ping_3",
    ]);
  } finally {
    await client.close();
    await returned.stop();
  }
});

test("two generated tools colliding with the same existing tool get distinct suffixes (#589)", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addTool({ execute: async () => "pong", name: "ping" });

  const twoOpSpec = {
    info: { title: "Widgets API", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {
      "/gadgets": {
        post: {
          operationId: "createGadget",
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  properties: { name: { type: "string" } },
                  required: ["name"],
                  type: "object",
                },
              },
            },
          },
          responses: { 200: { description: "OK" } },
        },
      },
      "/widgets": {
        post: {
          operationId: "createWidget",
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  properties: { name: { type: "string" } },
                  required: ["name"],
                  type: "object",
                },
              },
            },
          },
          responses: { 200: { description: "OK" } },
        },
      },
    },
    servers: [{ url: "https://api.example.com" }],
  };

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    mcpNames: { createGadget: "ping", createWidget: "ping" },
    server: existing,
    spec: twoOpSpec,
  });

  const client = await connect(returned);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual([
      "ping",
      "ping_2",
      "ping_3",
    ]);
    // Only the tool that collided is renamed: createWidget keeps the ping_2
    // that generateNames gave it.
    expect(
      Object.fromEntries(tools.map((tool) => [tool.name, tool.description])),
    ).toMatchObject({ ping_2: "POST /widgets", ping_3: "POST /gadgets" });
  } finally {
    await client.close();
    await returned.stop();
  }
});

test("a resource-mapped GET colliding with an existing tool keeps its resource name and consumes no suffix (#589)", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addTool({ execute: async () => "pong", name: "ping" });

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response(JSON.stringify({ widgets: [] }))),
    mcpNames: { listWidgets: "ping" },
    resources: true,
    server: existing,
    spec: WIDGETS_READ_SPEC,
  });

  const client = await connect(returned);

  try {
    // No tool was suffixed into existence: the only tool is the original.
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["ping"]);

    const pingResult = await client.callTool({ arguments: {}, name: "ping" });
    expect((pingResult.content as { text: string }[])[0].text).toContain(
      "pong",
    );

    // The GET is still a resource under its generated name.
    const { resources } = await client.listResources();
    expect(resources.map((r) => r.uri)).toContain("openapi://ping/widgets");
  } finally {
    await client.close();
    await returned.stop();
  }
});

test("a skipped operation colliding with an existing tool consumes no suffix (#589)", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addTool({ execute: async () => "pong", name: "ping" });

  const uploadSpec = {
    info: { title: "Widgets API", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {
      "/widgets/upload": {
        post: {
          operationId: "uploadWidget",
          requestBody: {
            content: {
              "multipart/form-data": {
                schema: {
                  properties: { file: { type: "string" } },
                  type: "object",
                },
              },
            },
          },
          responses: { 200: { description: "OK" } },
        },
      },
    },
    servers: [{ url: "https://api.example.com" }],
  };

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    mcpNames: { uploadWidget: "ping" },
    server: existing,
    spec: uploadSpec,
  });

  const client = await connect(returned);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["ping"]);
  } finally {
    await client.close();
    await returned.stop();
  }
});

test("resources: true — a parameterless GET becomes a static resource, readable end-to-end", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response(JSON.stringify({ widgets: [] })),
  );

  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: WIDGETS_READ_SPEC,
  });
  const client = await connect(server);

  const { resources } = await client.listResources();
  expect(resources).toContainEqual(
    expect.objectContaining({
      description: "List the widgets in the current catalog.",
      uri: "openapi://listWidgets/widgets",
    }),
  );
  // The spec has exactly one operation, and it became a resource — no tools
  // capability is declared at all (not just an empty tools/list).
  expect(client.getServerCapabilities()?.tools).toBeUndefined();

  const result = await client.readResource({
    uri: "openapi://listWidgets/widgets",
  });
  expect(fetchImpl).toHaveBeenCalledWith(
    "https://api.example.com/widgets",
    expect.objectContaining({ method: "GET" }),
  );
  expect(result.contents[0].mimeType).toBe("application/json");
  expect((result.contents[0] as { text: string }).text).toContain("widgets");
});

test("resources: true — a generated resource colliding with an existing resource gets a _2 suffix instead of replacing it", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addResource({
    async load() {
      return { text: "local widgets" };
    },
    name: "listWidgets",
    uri: "local://widgets",
  });

  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    resources: true,
    server: existing,
    spec: WIDGETS_READ_SPEC,
  });

  const client = await connect(returned);

  try {
    const { resources } = await client.listResources();
    expect(resources.map((r) => r.uri).sort()).toEqual([
      "local://widgets",
      "openapi://listWidgets_2/widgets",
    ]);

    // The pre-existing resource survives and still answers locally.
    const result = await client.readResource({ uri: "local://widgets" });
    expect((result.contents[0] as { text: string }).text).toBe("local widgets");

    // The generated name was taken, so the rename is reported.
    expect(warn).toHaveBeenCalledWith(
      "fromOpenAPI: renamed 1 resource(s) whose name was already taken on the server: listWidgets -> listWidgets_2",
    );
  } finally {
    warn.mockRestore();
    await client.close();
    await returned.stop();
  }
});

test("resources: true — a generated resource template colliding with an existing template gets a _2 suffix instead of replacing it", async () => {
  const existing = new FastMCP({ name: "My Server", version: "2.0.0" });
  existing.addResourceTemplate({
    arguments: [{ name: "id", required: true }],
    async load(args) {
      return { text: `local widget ${args.id}` };
    },
    name: "getWidget",
    uriTemplate: "local://widgets/{id}",
  });

  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

  const returned = await fromOpenAPI({
    fetch: vi.fn(async () => new Response("{}")),
    resources: true,
    server: existing,
    spec: WIDGETS_READ_SPEC,
  });

  const client = await connect(returned);

  try {
    const { resourceTemplates } = await client.listResourceTemplates();
    expect(
      resourceTemplates.map((template) => template.uriTemplate).sort(),
    ).toEqual([
      "local://widgets/{id}",
      "openapi://getWidget_2/widgets/{widgetId}",
    ]);

    // The pre-existing template survives and still answers locally.
    const result = await client.readResource({ uri: "local://widgets/w1" });
    expect((result.contents[0] as { text: string }).text).toBe(
      "local widget w1",
    );

    // The generated name was taken, so the rename is reported.
    expect(warn).toHaveBeenCalledWith(
      "fromOpenAPI: renamed 1 resource(s) whose name was already taken on the server: getWidget -> getWidget_2",
    );
  } finally {
    warn.mockRestore();
    await client.close();
    await returned.stop();
  }
});

test.each([
  {
    expected: "/search?sort%2Corder=red",
    location: "query",
    name: "sort,order",
  },
  { expected: "/search/red", location: "path", name: "item:id" },
  { expected: "/search?page+=red", location: "query", name: "page " },
  { expected: "/search/red", location: "path", name: ".format" },
])(
  "keeps $location parameter $name callable with resources enabled",
  async ({ expected, location, name }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
    const path = location === "path" ? `/search/{${name}}` : "/search";
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      resources: true,
      spec: {
        ...WIDGETS_READ_SPEC,
        paths: {
          ...WIDGETS_READ_SPEC.paths,
          [path]: {
            get: {
              operationId: "search",
              parameters: [
                {
                  in: location,
                  name,
                  required: true,
                  schema: { type: "string" },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
      },
    });
    const client = await connect(server);
    try {
      const { resourceTemplates } = await client.listResourceTemplates();
      expect(resourceTemplates.map((template) => template.name)).toEqual([
        "getWidget",
      ]);
      const result = await client.callTool({
        arguments: { [name]: "red" },
        name: "search",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledWith(
        `https://api.example.com${expected}`,
        expect.objectContaining({ method: "GET" }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    expected: "/search?api-version=red",
    location: "query",
    name: "api-version",
  },
  { expected: "/search?%24filter=red", location: "query", name: "$filter" },
  {
    expected: "/search?page%5Bsize%5D=red",
    location: "query",
    name: "page[size]",
  },
  {
    expected: "/search?StartTime%3C=red",
    location: "query",
    name: "StartTime<",
  },
  { expected: "/search/red", location: "path", name: "item-id" },
])(
  "keeps $location parameter $name in a readable resource template",
  async ({ expected, location, name }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
    const path = location === "path" ? `/search/{${name}}` : "/search";
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      resources: true,
      spec: {
        ...WIDGETS_READ_SPEC,
        paths: {
          [path]: {
            get: {
              operationId: "search",
              parameters: [
                {
                  in: location,
                  name,
                  required: true,
                  schema: { type: "string" },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
      },
    });
    const client = await connect(server);
    try {
      const { resourceTemplates } = await client.listResourceTemplates();
      expect(resourceTemplates.map((template) => template.name)).toEqual([
        "search",
      ]);
      await client.readResource({
        uri: new UriTemplate(resourceTemplates[0].uriTemplate).expand({
          [name]: "red",
        }),
      });
      expect(fetchImpl).toHaveBeenCalledWith(
        `https://api.example.com${expected}`,
        expect.objectContaining({ method: "GET" }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("resources: true — a GET with a path parameter becomes a resource template, readable end-to-end", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response(JSON.stringify({ id: "w1", name: "sprocket" })),
  );

  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: WIDGETS_READ_SPEC,
  });
  const client = await connect(server);

  const { resourceTemplates } = await client.listResourceTemplates();
  const template = resourceTemplates.find((t) => t.name === "getWidget");
  expect(template).toMatchObject({
    description: "Look up a widget by its catalog identifier.",
    uriTemplate: "openapi://getWidget/widgets/{widgetId}",
  });

  const result = await client.readResource({
    uri: "openapi://getWidget/widgets/w1",
  });
  expect(fetchImpl).toHaveBeenCalledWith(
    "https://api.example.com/widgets/w1",
    expect.objectContaining({ method: "GET" }),
  );
  expect(JSON.parse((result.contents[0] as { text: string }).text)).toEqual({
    id: "w1",
    name: "sprocket",
  });
});

test("resources: true — a required query is not requested when the URI omits it", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("[]"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          get: {
            operationId: "findPets",
            parameters: [
              {
                in: "query",
                name: "status",
                required: true,
                schema: { type: "string" },
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    await expect(
      client.readResource({ uri: "openapi://findPets/pets" }),
    ).rejects.toThrow(/requires argument 'status'/);
    expect(fetchImpl).not.toHaveBeenCalled();

    await client.readResource({
      uri: "openapi://findPets/pets?status=available",
    });
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/pets?status=available",
      expect.objectContaining({ method: "GET" }),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  {
    label: "array",
    openapi: "3.0.3",
    schema: { items: { type: "string" }, type: "array" },
  },
  {
    label: "nullable array (3.0)",
    openapi: "3.0.3",
    schema: { items: { type: "string" }, nullable: true, type: "array" },
  },
  {
    label: "nullable array (3.1)",
    openapi: "3.1.0",
    schema: { items: { type: "string" }, type: ["array", "null"] },
  },
  {
    label: "chained array reference",
    openapi: "3.0.3",
    schema: { $ref: "#/components/schemas/TagList" },
  },
  ...(["allOf", "anyOf", "oneOf"] as const).map((composition) => ({
    label: `${composition} array reference`,
    openapi: "3.1.0",
    schema: {
      [composition]: [
        { $ref: "#/components/schemas/TagList" },
        ...(composition === "allOf" ? [] : [{ type: "null" }]),
      ],
    },
  })),
])(
  "resources: true — a referenced $label stays a callable tool alongside scalar resource templates",
  async ({ openapi, schema }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      resources: true,
      spec: {
        components: {
          schemas: {
            TagList: { items: { type: "string" }, type: "array" },
            Tags: schema,
            WidgetId: { type: "string" },
          },
        },
        info: { title: "Widgets API", version: "1.0.0" },
        openapi,
        paths: {
          "/widgets": {
            get: {
              operationId: "listWidgets",
              parameters: [
                {
                  in: "query",
                  name: "tags",
                  schema: { $ref: "#/components/schemas/Tags" },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
          "/widgets/{widgetId}": {
            get: {
              operationId: "getWidget",
              parameters: [
                {
                  in: "path",
                  name: "widgetId",
                  required: true,
                  schema: { $ref: "#/components/schemas/WidgetId" },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { resourceTemplates } = await client.listResourceTemplates();
      expect(resourceTemplates.map((template) => template.name)).toEqual([
        "getWidget",
      ]);
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name)).toEqual(["listWidgets"]);
      const result = await client.callTool({
        arguments: { tags: ["red", "blue"] },
        name: "listWidgets",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenNthCalledWith(
        1,
        "https://api.example.com/widgets?tags=red&tags=blue",
        expect.objectContaining({ method: "GET" }),
      );
      await client.readResource({ uri: "openapi://getWidget/widgets/w1" });
      expect(fetchImpl).toHaveBeenNthCalledWith(
        2,
        "https://api.example.com/widgets/w1",
        expect.objectContaining({ method: "GET" }),
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    expectedPath:
      "/search?filter%5Bowner%5D=alice+%26+bob&filter%5Bstatus%5D=active",
    label: "deepObject query",
    parameter: { explode: true, in: "query", style: "deepObject" },
    path: "/search",
  },
  {
    expectedPath: "/search?owner=alice+%26+bob&status=active",
    label: "default form query",
    parameter: { in: "query" },
    path: "/search",
  },
  {
    expectedPath: "/search?filter=owner,alice+%26+bob,status,active",
    label: "unexploded form query",
    parameter: { explode: false, in: "query", style: "form" },
    path: "/search",
  },
  {
    expectedPath: "/search/owner,alice%20%26%20bob,status,active",
    label: "default simple path",
    parameter: { in: "path" },
    path: "/search/{filter}",
  },
  {
    expectedPath: "/search/owner=alice%20%26%20bob,status=active",
    label: "exploded simple path",
    parameter: { explode: true, in: "path", style: "simple" },
    path: "/search/{filter}",
  },
])(
  "resources: true — $label object parameters stay callable tools",
  async ({ expectedPath, parameter, path }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      resources: true,
      spec: {
        ...WIDGETS_READ_SPEC,
        components: {
          schemas: {
            Filter: {
              properties: {
                owner: { type: "string" },
                status: { type: "string" },
              },
              required: ["owner", "status"],
              type: "object",
            },
            FilterAlias: { $ref: "#/components/schemas/Filter" },
          },
        },
        paths: {
          ...WIDGETS_READ_SPEC.paths,
          [path]: {
            get: {
              operationId: "searchWidgets",
              parameters: [
                {
                  ...parameter,
                  name: "filter",
                  required: true,
                  schema: { $ref: "#/components/schemas/FilterAlias" },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
      },
    });
    const client = await connect(server);

    try {
      const { resourceTemplates } = await client.listResourceTemplates();
      expect(resourceTemplates.map((template) => template.name)).toEqual([
        "getWidget",
      ]);
      const { resources } = await client.listResources();
      expect(resources.map((resource) => resource.uri)).toEqual([
        "openapi://listWidgets/widgets",
      ]);
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name)).toEqual(["searchWidgets"]);

      const result = await client.callTool({
        arguments: { filter: { owner: "alice & bob", status: "active" } },
        name: "searchWidgets",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        `https://api.example.com${expectedPath}`,
        expect.objectContaining({ method: "GET" }),
      );
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test("a FastAPI-style form body (`$ref` to a component schema) becomes a tool with flattened parameters that posts form-encoded", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response(JSON.stringify({ access_token: "t" })),
  );

  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        schemas: {
          Body_login: {
            properties: {
              password: { type: "string" },
              username: { type: "string" },
            },
            required: ["username", "password"],
            type: "object",
          },
        },
      },
      info: { title: "Auth API", version: "1.0.0" },
      openapi: "3.1.0",
      paths: {
        "/token": {
          post: {
            operationId: "login",
            requestBody: {
              content: {
                "application/x-www-form-urlencoded": {
                  schema: { $ref: "#/components/schemas/Body_login" },
                },
              },
              required: true,
            },
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  const { tools } = await client.listTools();
  expect(tools.map((tool) => tool.name)).toEqual(["login"]);
  expect(Object.keys(tools[0].inputSchema.properties ?? {}).sort()).toEqual([
    "password",
    "username",
  ]);

  await client.callTool({
    arguments: { password: "pw", username: "ann" },
    name: "login",
  });

  const [url, init] = fetchImpl.mock.calls[0]!;
  expect(url).toBe("https://api.example.com/token");
  expect((init!.headers as Headers).get("content-type")).toBe(
    "application/x-www-form-urlencoded",
  );
  expect(new URLSearchParams(init!.body as string).get("username")).toBe("ann");
});

test("a form field uses the encoding object instead of the default expansion", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      info: { title: "Forms", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/forms": {
          post: {
            operationId: "submit",
            requestBody: {
              content: {
                "application/x-www-form-urlencoded; charset=utf-8": {
                  encoding: {
                    color: { style: "pipeDelimited" },
                    created: { explode: true, style: "deepObject" },
                    filter: { explode: true, style: "form" },
                    id: { explode: false, style: "form" },
                  },
                  schema: {
                    properties: {
                      color: { items: { type: "string" }, type: "array" },
                      created: {
                        properties: { gte: { type: "integer" } },
                        type: "object",
                      },
                      filter: {
                        properties: {
                          active: { type: "boolean" },
                          name: { type: "string" },
                          range: {
                            properties: { gte: { type: "integer" } },
                            type: "object",
                          },
                        },
                        type: "object",
                      },
                      id: { items: { type: "string" }, type: "array" },
                      metadata: {
                        properties: { orderId: { type: "string" } },
                        type: "object",
                      },
                      tags: { items: { type: "string" }, type: "array" },
                      toString: {
                        properties: { label: { type: "string" } },
                        type: "object",
                      },
                    },
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    await client.callTool({
      arguments: {
        color: ["red", "blue"],
        created: { gte: 1 },
        filter: { active: false, name: "A&B", range: { gte: 2 } },
        id: ["a,b", "c"],
        metadata: { orderId: "o_1" },
        tags: ["x", "y"],
        toString: { label: "text" },
      },
      name: "submit",
    });

    const body = String(fetchImpl.mock.calls[0]![1]?.body);
    const params = new URLSearchParams(body);
    expect(body).toContain("id=a%2Cb,c");
    expect(params.get("color")).toBe("red|blue");
    expect(params.get("created[gte]")).toBe("1");
    expect(params.get("active")).toBe("false");
    expect(params.get("name")).toBe("A&B");
    expect(params.get("range[gte]")).toBe("2");
    expect(params.has("filter[name]")).toBe(false);
    expect(params.get("metadata[orderId]")).toBe("o_1");
    expect(params.getAll("tags")).toEqual(["x", "y"]);
    expect(params.get("toString[label]")).toBe("text");
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test("a form field whose encoding declares a JSON contentType is sent as JSON text", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const object = { type: "object" };
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      info: { title: "Forms", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/forms": {
          post: {
            operationId: "submit",
            requestBody: {
              content: {
                "application/x-www-form-urlencoded": {
                  encoding: {
                    address: { contentType: "application/json; charset=utf-8" },
                    blocks: { contentType: "application/json" },
                    empty: { contentType: "application/json" },
                    filter: { contentType: "application/json", explode: true },
                    links: { contentType: "application/hal+json" },
                    metadata: { contentType: "text/plain" },
                    omitted: { contentType: "application/json" },
                    raw: { contentType: "application/json" },
                    reserved: {
                      allowReserved: true,
                      contentType: "application/json",
                    },
                  },
                  schema: {
                    properties: {
                      address: object,
                      blocks: {
                        items: { nullable: true, type: "object" },
                        type: "array",
                      },
                      empty: { items: object, type: "array" },
                      filter: object,
                      links: object,
                      metadata: object,
                      omitted: { nullable: true, type: "object" },
                      raw: { type: "string" },
                      reserved: object,
                    },
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    await client.callTool({
      arguments: {
        address: { city: "A&B", geo: { lat: 1.5 }, unit: null },
        blocks: [{ type: "text" }, null, { type: "image" }],
        empty: [],
        filter: { active: false },
        links: { self: "/a" },
        metadata: { orderId: "o_1" },
        omitted: null,
        raw: '{"a":1}',
        reserved: { path: "a/b" },
      },
      name: "submit",
    });

    const params = new URLSearchParams(
      String(fetchImpl.mock.calls[0]![1]?.body),
    );
    expect([...params]).toEqual([
      ["address", '{"city":"A&B","geo":{"lat":1.5},"unit":null}'],
      ["blocks", '{"type":"text"}'],
      ["blocks", '{"type":"image"}'],
      ["links", '{"self":"/a"}'],
      ["metadata[orderId]", "o_1"],
      ["raw", '{"a":1}'],
      ["reserved[path]", "a/b"],
      ["active", "false"],
    ]);
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test.each([false, true])(
  "an explicit non-nullable input keeps its type validation (explicit=$0)",
  async (explicit) => {
    const spec = structuredClone(WIDGETS_SPEC);
    if (explicit) {
      Object.assign(
        spec.paths["/widgets"].post.requestBody.content["application/json"]
          .schema.properties.name,
        { nullable: false },
      );
    }
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);

    try {
      for (const name of [42, null]) {
        const invalidName = await client.callTool({
          arguments: { name },
          name: "createWidget",
        });
        expect(invalidName).toMatchObject({
          content: [
            {
              text: expect.stringMatching(/must be string/),
              type: "text",
            },
          ],
          isError: true,
        });
      }
      expect(fetchImpl).not.toHaveBeenCalled();

      const { tools } = await client.listTools();
      expect(tools[0].inputSchema.properties?.name).toEqual({ type: "string" });

      const result = await client.callTool({
        arguments: { name: "sprocket" },
        name: "createWidget",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/widgets",
        expect.objectContaining({ body: '{"name":"sprocket"}' }),
      );
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test.each([false, true])(
  "an explicit non-nullable response keeps structured output (referenced=$0)",
  async (referenced) => {
    const spec = structuredClone(WIDGETS_TYPED_SPEC);
    const response =
      spec.paths["/widgets/typed"].post.responses[200].content[
        "application/json"
      ];
    const schema = { ...response.schema, nullable: false };
    Object.assign(response, {
      schema: referenced ? { $ref: "#/components/schemas/Widget" } : schema,
    });
    Object.assign(spec, { components: { schemas: { Widget: schema } } });
    const payload = { id: "w1", name: "sprocket" };
    const fetchImpl = vi.fn<typeof fetch>(async () => Response.json(payload));
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      expect(
        tools.find((tool) => tool.name === "createTypedWidget")?.outputSchema,
      ).toMatchObject({ properties: schema.properties, type: "object" });

      const result = await client.callTool({
        arguments: { name: "sprocket" },
        name: "createTypedWidget",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual(payload);
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test("a pattern with an escape AJV rejects validates input and keeps tools/list and structured output working", async () => {
  const spec = structuredClone(WIDGETS_TYPED_SPEC);
  const operation = spec.paths["/widgets/typed"].post;
  const time = { pattern: String.raw`^\d{2}\:\d{2}$`, type: "string" };
  Object.assign(
    operation.requestBody.content["application/json"].schema.properties,
    { opensAt: time },
  );
  Object.assign(
    operation.responses[200].content["application/json"].schema.properties,
    { opensAt: time },
  );
  const payload = { id: "w1", name: "sprocket", opensAt: "09:30" };
  const fetchImpl = vi.fn<typeof fetch>(async () => Response.json(payload));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);

  try {
    // The SDK client compiles every advertised output schema here, so one
    // such pattern used to make this call throw.
    const { tools } = await client.listTools();
    expect(tools.map(({ name }) => name)).toContain("createTypedWidget");

    const invalid = await client.callTool({
      arguments: { name: "sprocket", opensAt: "0930" },
      name: "createTypedWidget",
    });
    expect(invalid).toMatchObject({
      content: [{ text: expect.stringMatching(/must match pattern/) }],
      isError: true,
    });
    expect(fetchImpl).not.toHaveBeenCalled();

    const result = await client.callTool({
      arguments: { name: "sprocket", opensAt: "09:30" },
      name: "createTypedWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual(payload);
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test("a patternProperties key with an escape AJV rejects validates input and keeps tools/list and structured output working", async () => {
  const spec = structuredClone(WIDGETS_TYPED_SPEC);
  spec.openapi = "3.1.0";
  const operation = spec.paths["/widgets/typed"].post;
  const patternProperties = { [String.raw`^x\-`]: { type: "integer" } };
  Object.assign(operation.requestBody.content["application/json"].schema, {
    patternProperties,
  });
  Object.assign(operation.responses[200].content["application/json"].schema, {
    patternProperties,
  });
  const payload = { id: "w1", name: "sprocket", "x-stock": 5 };
  const fetchImpl = vi.fn<typeof fetch>(async () => Response.json(payload));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools.map(({ name }) => name)).toContain("createTypedWidget");

    const invalid = await client.callTool({
      arguments: { body: { name: "sprocket", "x-stock": "five" } },
      name: "createTypedWidget",
    });
    expect(invalid).toMatchObject({
      content: [{ text: expect.stringMatching(/must be integer/) }],
      isError: true,
    });
    expect(fetchImpl).not.toHaveBeenCalled();

    const result = await client.callTool({
      arguments: { body: { name: "sprocket", "x-stock": 5 } },
      name: "createTypedWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual(payload);
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test("OpenAPI 3.0's boolean exclusive bounds validate input and keep tools/list and structured output working", async () => {
  const spec = structuredClone(WIDGETS_TYPED_SPEC);
  const operation = spec.paths["/widgets/typed"].post;
  Object.assign(
    operation.requestBody.content["application/json"].schema.properties,
    { price: { exclusiveMinimum: true, minimum: 0, type: "number" } },
  );
  Object.assign(
    operation.responses[200].content["application/json"].schema.properties,
    { price: { exclusiveMaximum: true, maximum: 100, type: "number" } },
  );
  const payload = { id: "w1", name: "sprocket", price: 5 };
  const fetchImpl = vi.fn<typeof fetch>(async () => Response.json(payload));
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);

  try {
    // The SDK client compiles every advertised output schema here, so a
    // boolean bound in any one of them used to make this call throw.
    const { tools } = await client.listTools();
    const tool = tools.find(({ name }) => name === "createTypedWidget");
    expect(tool?.inputSchema.properties?.price).toEqual({
      exclusiveMinimum: 0,
      type: "number",
    });
    expect(tool?.outputSchema?.properties?.price).toEqual({
      exclusiveMaximum: 100,
      type: "number",
    });

    const invalidBounds = await client.callTool({
      arguments: { name: "sprocket", price: 0 },
      name: "createTypedWidget",
    });
    expect(invalidBounds).toMatchObject({
      content: [
        {
          text: expect.stringMatching(/must be > 0/),
          type: "text",
        },
      ],
      isError: true,
    });
    expect(fetchImpl).not.toHaveBeenCalled();

    const result = await client.callTool({
      arguments: { name: "sprocket", price: 5 },
      name: "createTypedWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual(payload);
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test.each([
  { payload: { id: "job-1" }, responseKey: "202", status: 200 },
  { payload: { jobId: "job-1" }, responseKey: "202", status: 202 },
  { payload: { id: "job-1" }, responseKey: "2XX", status: 200 },
  { payload: { jobId: "job-1" }, responseKey: "2XX", status: 202 },
])(
  "outputSchema: accepts each declared success response ($status with $responseKey)",
  async ({ payload, responseKey, status }) => {
    const spec = {
      info: { title: "Jobs API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/jobs": {
          post: {
            operationId: "createJob",
            responses: {
              200: {
                content: {
                  "application/json": {
                    schema: {
                      properties: { id: { type: "string" } },
                      required: ["id"],
                      type: "object",
                    },
                  },
                },
                description: "Completed",
              },
              [responseKey]: {
                content: {
                  "application/json": {
                    schema: {
                      properties: { jobId: { type: "string" } },
                      required: ["jobId"],
                      type: "object",
                    },
                  },
                },
                description: "Accepted",
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    };
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(JSON.stringify(payload), {
          headers: { "content-type": "application/json" },
          status,
        }),
    );
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      expect(tools[0].outputSchema).toMatchObject({ type: "object" });
      const result = await client.callTool({
        arguments: {},
        name: "createJob",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual(payload);
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test("outputSchema: a 200 response can return either of two JSON media types", async () => {
  const spec = structuredClone(WIDGETS_TYPED_SPEC);
  const summary = "application/vnd.widget.summary+json";
  Object.assign(spec.paths["/widgets/typed"].post.responses[200].content, {
    [summary]: {
      schema: {
        properties: { count: { type: "integer" } },
        required: ["count"],
        type: "object",
      },
    },
  });
  const fetchImpl = vi
    .fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ id: "w1", name: "sprocket" }))
    .mockResolvedValueOnce(
      Response.json({ count: 3 }, { headers: { "content-type": summary } }),
    )
    .mockResolvedValueOnce(
      Response.json(
        { count: "three" },
        { headers: { "content-type": summary } },
      ),
    );
  const server = await fromOpenAPI({ fetch: fetchImpl, spec });
  const client = await connect(server);
  try {
    await client.listTools();
    const call = () =>
      client.callTool({
        arguments: { name: "sprocket" },
        name: "createTypedWidget",
      });
    expect((await call()).structuredContent).toEqual({
      id: "w1",
      name: "sprocket",
    });
    expect((await call()).structuredContent).toEqual({ count: 3 });
    expect((await call()).isError).toBe(true);
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test.each([
  { status: 204, withSchema: false },
  { status: 204, withSchema: true },
  { status: 205, withSchema: true },
])(
  "outputSchema: a $status success stays plain text (withSchema: $withSchema)",
  async ({ status, withSchema }) => {
    const spec = structuredClone(WIDGETS_TYPED_SPEC);
    const { responses } = spec.paths["/widgets/typed"].post;
    Object.assign(responses, {
      [status]: withSchema ? responses[200] : { description: "No content" },
    });
    const fetchImpl = vi.fn<typeof fetch>(
      async () => new Response(null, { status }),
    );
    const server = await fromOpenAPI({ fetch: fetchImpl, spec });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      const result = await client.callTool({
        arguments: { name: "sprocket" },
        name: "createTypedWidget",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toBeUndefined();
      expect(
        tools.find((tool) => tool.name === "createTypedWidget")?.outputSchema,
      ).toBeUndefined();
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test("outputSchema: a schema-matching JSON response returns structuredContent", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify({ id: "w1", name: "sprocket" }), {
        headers: { "content-type": "application/json" },
      }),
  );

  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: WIDGETS_TYPED_SPEC,
  });
  const client = await connect(server);

  const { tools } = await client.listTools();
  expect(
    tools.find((tool) => tool.name === "createTypedWidget")?.outputSchema,
  ).toBeDefined();

  const result = await client.callTool({
    arguments: { name: "sprocket" },
    name: "createTypedWidget",
  });

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ id: "w1", name: "sprocket" });
});

test("outputSchema: an allOf of object schemas returns structuredContent", async () => {
  const payload = { id: 1, name: "sprocket" };
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify(payload), {
        headers: { "content-type": "application/json" },
      }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        schemas: {
          NewPet: {
            properties: { name: { type: "string" } },
            required: ["name"],
            type: "object",
          },
          Pet: {
            allOf: [
              { $ref: "#/components/schemas/NewPet" },
              { properties: { id: { type: "integer" } }, type: "object" },
            ],
          },
        },
      },
      info: { title: "Pets", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          post: {
            operationId: "createPet",
            requestBody: {
              content: {
                "application/json": {
                  schema: {
                    properties: { name: { type: "string" } },
                    required: ["name"],
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: {
              "200": {
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/Pet" },
                  },
                },
                description: "Created",
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);
  try {
    const { tools } = await client.listTools();
    expect(
      tools.find((tool) => tool.name === "createPet")?.outputSchema,
    ).toMatchObject({
      type: "object",
    });
    const result = await client.callTool({
      arguments: { name: "sprocket" },
      name: "createPet",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual(payload);
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test("a vendor JSON request is sent with its declared media type and a vendor JSON object response is structured content", async () => {
  const payload = { id: "w1", name: "sprocket" };
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify(payload), {
        headers: { "content-type": "application/vnd.api+json" },
      }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      info: { title: "Widgets API", version: "1.0.0" },
      openapi: "3.1.0",
      paths: {
        "/widgets": {
          post: {
            operationId: "createWidget",
            requestBody: {
              content: {
                "application/vnd.api+json": {
                  schema: {
                    properties: { name: { type: "string" } },
                    required: ["name"],
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: {
              "201": {
                content: {
                  "application/vnd.api+json": {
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
                description: "Created",
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(1);
    expect(tools[0].outputSchema).toMatchObject({ type: "object" });
    const result = await client.callTool({
      arguments: { name: "sprocket" },
      name: "createWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual(payload);
    expect(fetchImpl).toHaveBeenCalledOnce();
    const init = fetchImpl.mock.calls[0][1];
    expect(init?.body).toBe(JSON.stringify({ name: "sprocket" }));
    expect(new Headers(init?.headers).get("content-type")).toBe(
      "application/vnd.api+json",
    );
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test.each(["Application/JSON", "APPLICATION/JSON; charset=utf-8"])(
  "outputSchema: a mixed-case JSON media type preserves structuredContent: %s",
  async (contentType) => {
    const payload = { id: "w1", name: "sprocket" };
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(JSON.stringify(payload), {
          headers: { "content-type": contentType },
        }),
    );
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: WIDGETS_TYPED_SPEC,
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: { name: "sprocket" },
        name: "createTypedWidget",
      });

      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual(payload);
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    body: JSON.stringify({ unexpected: true }, null, 2),
    label: "schema drift",
  },
  { body: JSON.stringify(["a", "b"], null, 2), label: "an array" },
  { body: "null", label: "null" },
  { body: "42", label: "a number" },
  { body: "true", label: "a boolean" },
  { body: '"sprocket"', label: "a string" },
  { body: "invalid JSON", label: "invalid JSON" },
  {
    body: '{"id":"w1","name":"sprocket"}',
    contentType: "text/plain",
    label: "conforming JSON served as text/plain",
  },
  { body: "", label: "an empty body" },
])(
  "outputSchema: $label returns a tool error preserving the response text",
  async ({ body, contentType = "application/json" }) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(body, {
          headers: { "content-type": contentType },
        }),
    );
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: WIDGETS_TYPED_SPEC,
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      expect(
        tools.find((tool) => tool.name === "createTypedWidget")?.outputSchema,
      ).toBeDefined();

      const result = await client.callTool({
        arguments: { name: "sprocket" },
        name: "createTypedWidget",
      });

      expect(result.isError).toBe(true);
      expect(result.structuredContent).toBeUndefined();
      expect(result.content).toEqual([{ text: body, type: "text" }]);
    } finally {
      await Promise.all(server.sessions.map((session) => session.close()));
      await client.close();
      await server.stop();
    }
  },
);

test("outputSchema: an array-shaped response schema is never wired, and a real array response stays plain text", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify(["a", "b"]), {
        headers: { "content-type": "application/json" },
      }),
  );

  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: WIDGETS_TYPED_SPEC,
  });
  const client = await connect(server);

  const { tools } = await client.listTools();
  expect(
    tools.find((tool) => tool.name === "listTypedWidgets")?.outputSchema,
  ).toBeUndefined();

  const result = await client.callTool({
    arguments: {},
    name: "listTypedWidgets",
  });

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toBeUndefined();
  expect((result.content as { text: string }[])[0].text).toContain("a");
});

test("mcpNames only uses own overrides for prototype-named operations", async () => {
  const server = await fromOpenAPI({
    mcpNames: { valueOf: "getValue" },
    spec: {
      info: { title: "Naming API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: Object.fromEntries(
        ["toString", "constructor", "valueOf"].map((operationId) => [
          `/${operationId}`,
          { post: { operationId, responses: { 200: { description: "OK" } } } },
        ]),
      ),
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);
  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual([
      "constructor",
      "getValue",
      "toString",
    ]);
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test("preserves replacement tokens in server variable defaults when calling a tool", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      ...WIDGETS_SPEC,
      servers: [
        {
          url: "https://api.example.com/{basePath}/mirror/{basePath}",
          variables: { basePath: { default: "$&" } },
        },
      ],
    },
  });
  const client = await connect(server);
  try {
    const result = await client.callTool({
      arguments: { name: "test" },
      name: "createWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/$&/mirror/$&/widgets",
      expect.objectContaining({ method: "POST" }),
    );
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test("does not rescan a server variable default for other placeholders when calling a tool", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      ...WIDGETS_SPEC,
      servers: [
        {
          url: "https://example.com/{path}/items/{id}",
          variables: Object.fromEntries([
            ["path", { default: "files/{id}" }],
            ["id", { default: "0" }],
          ]),
        },
      ],
    },
  });
  const client = await connect(server);
  try {
    const result = await client.callTool({
      arguments: { name: "test" },
      name: "createWidget",
    });
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://example.com/files/%7Bid%7D/items/0/widgets",
      expect.objectContaining({ method: "POST" }),
    );
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test("keeps a server URL query when calling a tool", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      ...WIDGETS_SPEC,
      paths: {
        "/widgets": {
          get: {
            operationId: "listWidgets",
            parameters: [
              { in: "query", name: "top", schema: { type: "integer" } },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [
        {
          url: "https://management.azure.com/subscriptions/abc?api-version=2021-04-01",
        },
      ],
    },
  });
  const client = await connect(server);
  try {
    const result = await client.callTool({
      arguments: { top: 5 },
      name: "listWidgets",
    });
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://management.azure.com/subscriptions/abc/widgets?api-version=2021-04-01&top=5",
      expect.objectContaining({ method: "GET" }),
    );
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test.each(["3.0.3", "3.1.0"])(
  "a $ref to a component name that needs a JSON Pointer escape keeps the component in OpenAPI %s",
  async (openapi) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(JSON.stringify({ city: "Berlin" }), {
          headers: { "content-type": "application/json" },
        }),
    );
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          schemas: {
            "Pet/Address": {
              additionalProperties: false,
              properties: { city: { type: "string" } },
              required: ["city"],
              type: "object",
            },
          },
        },
        info: { title: "Escaped component names", version: "1.0.0" },
        openapi,
        paths: {
          "/address": {
            post: {
              operationId: "saveAddress",
              requestBody: {
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/Pet~1Address" },
                  },
                },
              },
              responses: {
                200: {
                  content: {
                    "application/json": {
                      schema: { $ref: "#/components/schemas/Pet~1Address" },
                    },
                  },
                  description: "OK",
                },
              },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      // Both halves travel with the tool: the definition the input ref needs,
      // and the resolved object shape the response ref advertises. Without
      // them, `tools/list` succeeds but every call fails with -32603 ("can't
      // resolve reference #/$defs/Pet~1Address from id #").
      expect(tools[0].inputSchema).toMatchObject({
        $defs: { "Pet/Address": expect.any(Object) },
      });
      expect(tools[0].outputSchema).toMatchObject({ type: "object" });

      const result = await client.callTool({
        arguments: { body: { city: "Berlin" } },
        name: "saveAddress",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual({ city: "Berlin" });
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each(["3.0.3", "3.1.0"])(
  "a $ref into a component sub-schema keeps the component in OpenAPI %s",
  async (openapi) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("pet"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          schemas: {
            Pet: {
              properties: {
                age: { type: "integer" },
                name: { type: "string" },
              },
              required: ["name"],
              type: "object",
            },
          },
        },
        info: { title: "Sub-schema refs", version: "1.0.0" },
        openapi,
        paths: {
          "/pets": {
            get: {
              operationId: "listPets",
              parameters: [
                {
                  in: "query",
                  name: "name",
                  required: true,
                  schema: { $ref: "#/components/schemas/Pet/properties/name" },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      // The definition the ref points into has to travel with the schema, or the
      // reference cannot be resolved when the tool is called.
      expect(tools[0].inputSchema).toMatchObject({
        $defs: { Pet: expect.any(Object) },
      });
      const result = await client.callTool({
        arguments: { name: "Rex" },
        name: "listPets",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledWith(
        "https://api.example.com/pets?name=Rex",
        expect.objectContaining({ method: "GET" }),
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("Accept, Content-Type and Authorization header parameters are ignored, as OpenAPI requires", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    headers: { Authorization: "Bearer configured" },
    spec: {
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          get: {
            operationId: "listPets",
            parameters: [
              {
                in: "header",
                name: "Authorization",
                required: true,
                schema: { type: "string" },
              },
              { in: "header", name: "accept", schema: { type: "string" } },
              {
                in: "header",
                name: "Content-Type",
                schema: { type: "string" },
              },
              {
                in: "header",
                name: "X-Request-Id",
                schema: { type: "string" },
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(Object.keys(tools[0].inputSchema.properties ?? {})).toEqual([
      "X-Request-Id",
    ]);
    expect(tools[0].inputSchema.required ?? []).toEqual([]);

    const result = await client.callTool({
      arguments: { "X-Request-Id": "r-1" },
      name: "listPets",
    });
    expect(result.isError).toBeFalsy();
    const [, init] = fetchImpl.mock.calls[0]!;
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBe("Bearer configured");
    expect(headers.get("x-request-id")).toBe("r-1");
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test("a header parameter without a name does not stop the spec from loading", async () => {
  await expect(
    fromOpenAPI({
      spec: {
        info: { title: "Pets API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/pets": {
            get: {
              operationId: "listPets",
              parameters: [{ in: "header", schema: { type: "string" } }],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    }),
  ).resolves.toBeDefined();
});

test("a multi-file spec that reuses the same external schema keeps every tool callable", async () => {
  // `bundle()` inlines an external `$ref` at one use site and rewrites the
  // other uses of it into local pointers at that site (`#/paths/~1a/...`).
  // Those resolve in the document but not in a standalone tool schema, so the
  // second tool used to be advertised and then fail every call with -32603,
  // while a reused response schema silently lost its outputSchema.
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(
        JSON.stringify({ child: { value: "x" }, ok: true, value: "root" }),
        {
          headers: { "content-type": "application/json" },
        },
      ),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: fileURLToPath(
      new URL("./__fixtures__/multi-file-reuse/root.yaml", import.meta.url),
    ),
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(6);

    // "Filter" is used by both query parameters.
    for (const name of ["getA", "getB"]) {
      const result = await client.callTool({
        arguments: { q: { s: "x" } },
        name,
      });
      expect(result.isError, name).toBeFalsy();
    }

    // "Payload" is used by both responses, so both tools have to keep an
    // object outputSchema rather than silently dropping it.
    for (const name of ["getC", "getD"]) {
      expect(
        tools.find((tool) => tool.name === name)?.outputSchema,
        name,
      ).toMatchObject({ type: "object" });
      const result = await client.callTool({ arguments: {}, name });
      expect(result.isError, name).toBeFalsy();
      expect(result.structuredContent, name).toMatchObject({ ok: true });
    }

    // "Node" is recursive: the inlined copy references itself too, so it
    // needs a definition to point at on both routes.
    for (const name of ["getE", "getF"]) {
      const result = await client.callTool({ arguments: {}, name });
      expect(result.isError, name).toBeFalsy();
      expect(result.structuredContent, name).toMatchObject({ value: "root" });
    }

    expect(fetchImpl).toHaveBeenCalledTimes(6);
  } finally {
    await client.close();
    await server.stop();
  }
});

test("a reused external schema stays callable when first inlined in a shared parameter or reused under a property named default", async () => {
  // `bundle()` inlines a reused schema at its shallowest use. That can be a
  // shared parameter, so the other uses point at `#/components/parameters/...`.
  // A property named `default` is a schema, not instance data.
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response("{}", { headers: { "content-type": "application/json" } }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: fileURLToPath(
      new URL(
        "./__fixtures__/multi-file-reuse/component-sites.yaml",
        import.meta.url,
      ),
    ),
  });
  const client = await connect(server);

  try {
    for (const [name, args] of [
      ["listPages", { page: { size: 1 } }],
      ["savePage", { body: { size: 1 } }],
      ["saveTag", { label: "x" }],
      ["saveDefaultTag", { default: { label: "x" } }],
    ] as const) {
      const result = await client.callTool({ arguments: args, name });
      expect(result.isError, name).toBeFalsy();
    }

    expect(fetchImpl).toHaveBeenCalledTimes(4);
  } finally {
    await client.close();
    await server.stop();
  }
});

test("headers() receives the call context, so a token can come from the session", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    headers: (context) => ({
      Authorization: `Bearer ${String(context?.session?.token)}`,
    }),
    resources: true,
    spec: {
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          get: {
            operationId: "listPets",
            responses: { 200: { description: "OK" } },
          },
          post: {
            operationId: "createPet",
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    server.sessions[0].updateAuth({ token: "user-1" });

    await client.callTool({ arguments: {}, name: "createPet" });
    await client.readResource({ uri: "openapi://listPets/pets" });

    expect(
      fetchImpl.mock.calls.map(([, init]) =>
        new Headers(init?.headers).get("authorization"),
      ),
    ).toEqual(["Bearer user-1", "Bearer user-1"]);
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});

test.each(["3.0.3", "3.1.0"])(
  "a read-only property in a required list is not required to call the tool (OpenAPI %s)",
  async (openapi) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(JSON.stringify({ id: 7, name: "rex" }), {
          headers: { "content-type": "application/json" },
        }),
    );
    const pet = {
      properties: {
        id: { readOnly: true, type: "integer" },
        name: { type: "string" },
      },
      required: ["id", "name"],
      type: "object",
    };
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: { schemas: { Pet: pet } },
        info: { title: "Pets API", version: "1.0.0" },
        openapi,
        paths: {
          "/pets": {
            post: {
              operationId: "createPet",
              requestBody: {
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/Pet" },
                  },
                },
                required: true,
              },
              responses: { 201: { description: "Created" } },
            },
          },
          "/pets/{petId}": {
            get: {
              operationId: "getPet",
              parameters: [
                {
                  in: "path",
                  name: "petId",
                  required: true,
                  schema: { type: "integer" },
                },
              ],
              responses: {
                200: {
                  content: {
                    "application/json": {
                      schema: { $ref: "#/components/schemas/Pet" },
                    },
                  },
                  description: "OK",
                },
              },
            },
          },
          "/pets/inline": {
            post: {
              operationId: "createInlinePet",
              requestBody: {
                content: { "application/json": { schema: pet } },
                required: true,
              },
              responses: { 201: { description: "Created" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const byRef = await client.callTool({
        arguments: { body: { name: "rex" } },
        name: "createPet",
      });
      const inline = await client.callTool({
        arguments: { name: "rex" },
        name: "createInlinePet",
      });
      const missingName = await client.callTool({
        arguments: { body: {} },
        name: "createPet",
      });

      expect(byRef.isError).toBeFalsy();
      expect(inline.isError).toBeFalsy();
      expect(missingName.isError).toBe(true);
      expect(fetchImpl.mock.calls.map(([, init]) => init?.body)).toEqual([
        JSON.stringify({ name: "rex" }),
        JSON.stringify({ name: "rex" }),
      ]);

      // A response still carries the property, so the output schema keeps it.
      const { tools } = await client.listTools();
      expect(
        tools.find((tool) => tool.name === "getPet")?.outputSchema?.required,
      ).toEqual(["id", "name"]);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each(
  ["3.0.3", "3.1.0"].flatMap((openapi) =>
    ["inline", "reference", "nested reference"].map((shape) => ({
      openapi,
      shape,
    })),
  ),
)(
  "write-only fields stay required in requests, not successful responses ($openapi, $shape)",
  async ({ openapi, shape }) => {
    const account = {
      properties: {
        id: { readOnly: true, type: "integer" },
        name: { type: "string" },
        password: { type: "string", writeOnly: true },
      },
      required: ["id", "name", "password"],
      type: "object",
    };
    const reference = { $ref: "#/components/schemas/Account" };
    const schema =
      shape === "inline"
        ? account
        : shape === "reference"
          ? reference
          : {
              properties: { account: reference },
              required: ["account"],
              type: "object",
            };
    const payload = (value: Record<string, unknown>) =>
      shape === "nested reference" ? { account: value } : value;
    const args = (value: Record<string, unknown>) =>
      shape === "reference" ? { body: value } : payload(value);
    const response = payload({ id: 7, name: "alice" });
    const jsonResponse = (value: unknown) =>
      new Response(JSON.stringify(value), {
        headers: { "content-type": "application/json" },
        status: 201,
      });
    const fetchImpl = vi.fn<typeof fetch>(async () => jsonResponse(response));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: { schemas: { Account: account } },
        info: { title: "Accounts API", version: "1.0.0" },
        openapi,
        paths: {
          "/accounts": {
            post: {
              operationId: "createAccount",
              requestBody: {
                content: { "application/json": { schema } },
                required: true,
              },
              responses: {
                201: {
                  content: { "application/json": { schema } },
                  description: "Created",
                },
              },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      // The SDK client validates structured content against tools/list too.
      await client.listTools();
      const input = { name: "alice", password: "fixture-password" };
      const result = await client.callTool({
        arguments: args(input),
        name: "createAccount",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual(response);
      expect(fetchImpl.mock.calls[0][1]?.body).toBe(
        JSON.stringify(payload(input)),
      );

      const missingPassword = await client.callTool({
        arguments: args({ name: "alice" }),
        name: "createAccount",
      });
      expect(missingPassword.isError).toBe(true);
      expect(fetchImpl).toHaveBeenCalledTimes(1);

      // A read-only property is still required in the response.
      fetchImpl.mockResolvedValueOnce(jsonResponse(payload({ name: "alice" })));
      const missingId = await client.callTool({
        arguments: args(input),
        name: "createAccount",
      });
      expect(missingId.isError).toBe(true);
      expect(missingId.structuredContent).toBeUndefined();
      expect(fetchImpl).toHaveBeenCalledTimes(2);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("a property that references a component keeps its readOnly and writeOnly annotations", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify({ name: "widget" }), {
        headers: { "content-type": "application/json" },
      }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      // The annotation sits on the definition, as a spec shared across
      // operations usually writes it, not at the property that uses it.
      components: {
        schemas: {
          CreatedAt: { format: "date-time", readOnly: true, type: "string" },
          Secret: { type: "string", writeOnly: true },
          UpdatedAt: { format: "date-time", readOnly: true, type: "string" },
        },
      },
      info: { title: "Widgets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/widgets": {
          post: {
            operationId: "createWidget",
            requestBody: {
              content: {
                "application/json": {
                  schema: {
                    properties: {
                      createdAt: { $ref: "#/components/schemas/CreatedAt" },
                      meta: {
                        properties: {
                          note: { type: "string" },
                          updatedAt: { $ref: "#/components/schemas/UpdatedAt" },
                        },
                        required: ["updatedAt"],
                        type: "object",
                      },
                      name: { type: "string" },
                    },
                    required: ["createdAt", "name"],
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: {
              200: {
                content: {
                  "application/json": {
                    schema: {
                      properties: {
                        name: { type: "string" },
                        secret: { $ref: "#/components/schemas/Secret" },
                      },
                      required: ["name", "secret"],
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
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    const tool = tools.find((candidate) => candidate.name === "createWidget");

    // Advertised, but not required: the server fills a readOnly property in.
    expect(tool?.inputSchema.required).toEqual(["name"]);
    expect(tool?.inputSchema.properties).toMatchObject({
      createdAt: { $ref: "#/$defs/CreatedAt" },
      meta: { properties: { updatedAt: { $ref: "#/$defs/UpdatedAt" } } },
    });
    expect(
      (tool?.inputSchema.properties?.meta as { required?: string[] }).required,
    ).toBeUndefined();
    // A writeOnly property never comes back, so a response cannot be required
    // to carry it.
    expect(tool?.outputSchema?.required).toEqual(["name"]);

    const result = await client.callTool({
      arguments: { meta: { note: "hi" }, name: "widget" },
      name: "createWidget",
    });

    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual({ name: "widget" });
    expect(fetchImpl.mock.calls[0]?.[1]?.body).toBe(
      JSON.stringify({ meta: { note: "hi" }, name: "widget" }),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test("readOnly and writeOnly annotations inside allOf are not required on the wrong side", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify({ id: 7, name: "ada" }), {
        headers: { "content-type": "application/json" },
      }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        schemas: {
          Id: { readOnly: true, type: "integer" },
          Secret: { type: "string", writeOnly: true },
        },
      },
      info: { title: "Accounts API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/accounts": {
          post: {
            operationId: "createAccount",
            requestBody: {
              content: {
                "application/json": {
                  schema: {
                    properties: {
                      id: { allOf: [{ $ref: "#/components/schemas/Id" }] },
                      name: { type: "string" },
                      password: {
                        allOf: [{ $ref: "#/components/schemas/Secret" }],
                      },
                    },
                    required: ["id", "name", "password"],
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: {
              201: {
                content: {
                  "application/json": {
                    schema: {
                      properties: {
                        id: { allOf: [{ $ref: "#/components/schemas/Id" }] },
                        name: { type: "string" },
                        password: {
                          allOf: [{ $ref: "#/components/schemas/Secret" }],
                        },
                      },
                      required: ["id", "name", "password"],
                      type: "object",
                    },
                  },
                },
                description: "Created",
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    const tool = tools.find((candidate) => candidate.name === "createAccount");
    expect(tool?.inputSchema.required).toEqual(["name", "password"]);
    expect(tool?.outputSchema?.required).toEqual(["id", "name"]);

    const missingPassword = await client.callTool({
      arguments: { name: "ada" },
      name: "createAccount",
    });
    expect(missingPassword.isError).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();

    const result = await client.callTool({
      arguments: { name: "ada", password: "secret" },
      name: "createAccount",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual({ id: 7, name: "ada" });
    expect(fetchImpl.mock.calls[0]?.[1]?.body).toBe(
      JSON.stringify({ name: "ada", password: "secret" }),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test("a required name declared on an allOf target is not required on the wrong side", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify({ id: "pet-1", name: "Rex" }), {
        headers: { "content-type": "application/json" },
      }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        schemas: {
          PetProps: {
            properties: {
              id: { readOnly: true, type: "string" },
              name: { type: "string" },
              secret: { type: "string", writeOnly: true },
            },
            type: "object",
          },
        },
      },
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          post: {
            operationId: "createPet",
            requestBody: {
              content: {
                "application/json": {
                  schema: {
                    allOf: [{ $ref: "#/components/schemas/PetProps" }],
                    required: ["id", "name"],
                    type: "object",
                  },
                },
              },
              required: true,
            },
            responses: {
              201: {
                content: {
                  "application/json": {
                    schema: {
                      allOf: [{ $ref: "#/components/schemas/PetProps" }],
                      required: ["id", "secret"],
                      type: "object",
                    },
                  },
                },
                description: "Created",
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    const tool = tools.find((candidate) => candidate.name === "createPet");
    const bodySchema = tool?.inputSchema.properties?.body as
      | { required?: string[] }
      | undefined;
    expect(bodySchema?.required).toEqual(["name"]);
    expect(tool?.outputSchema?.required).toEqual(["id"]);

    const missingName = await client.callTool({
      arguments: { body: {} },
      name: "createPet",
    });
    expect(missingName.isError).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();

    const created = await client.callTool({
      arguments: { body: { name: "Rex" } },
      name: "createPet",
    });
    expect(created.isError, JSON.stringify(created.content)).toBeFalsy();
    expect(created.structuredContent).toEqual({ id: "pet-1", name: "Rex" });
    expect(fetchImpl.mock.calls[0]?.[1]?.body).toBe(
      JSON.stringify({ name: "Rex" }),
    );

    fetchImpl.mockResolvedValueOnce(
      new Response(JSON.stringify({ name: "Rex" }), {
        headers: { "content-type": "application/json" },
      }),
    );
    const missingId = await client.callTool({
      arguments: { body: { name: "Rex" } },
      name: "createPet",
    });
    expect(missingId.isError).toBe(true);
    expect(missingId.structuredContent).toBeUndefined();
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each(["deepObject", "application/json"])(
  "inline %s query parameters do not require readOnly properties on input",
  async (encoding) => {
    const item = { quantity: 2, sku: "desk" };
    const quote = { ...item, subtotal: 150 };
    const fetchImpl = vi.fn<typeof fetch>(async () => Response.json(quote));
    const schema = {
      properties: {
        quantity: { type: "integer" },
        sku: { type: "string" },
        subtotal: { readOnly: true, type: "number" },
      },
      required: ["sku", "quantity", "subtotal"],
      type: "object",
    };
    const content = { "application/json": { schema } };
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        info: { title: "Pricing", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/quote": {
            get: {
              operationId: "quote",
              parameters: [
                {
                  in: "query",
                  name: "item",
                  required: true,
                  ...(encoding === "deepObject"
                    ? { explode: true, schema, style: "deepObject" }
                    : { content }),
                },
              ],
              responses: { 200: { content, description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      expect(tools[0]?.inputSchema.required).toEqual(["item"]);
      expect(tools[0]?.inputSchema.properties).toMatchObject({
        item: {
          properties: { subtotal: { readOnly: true } },
          required: ["sku", "quantity"],
        },
      });
      expect(tools[0]?.outputSchema?.required).toEqual([
        "sku",
        "quantity",
        "subtotal",
      ]);

      const missing = await client.callTool({
        arguments: { item: { sku: "desk" } },
        name: "quote",
      });
      expect(missing.isError).toBe(true);
      expect(fetchImpl).not.toHaveBeenCalled();

      const result = await client.callTool({
        arguments: { item },
        name: "quote",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual(quote);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test("a query parameter declared with application/json content is advertised as that object and sent as one JSON value", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response("{}", { headers: { "content-type": "application/json" } }),
  );
  const filter = { color: "brown", type: "dog" };
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          get: {
            operationId: "listPets",
            parameters: [
              {
                content: {
                  "application/json": {
                    schema: {
                      properties: {
                        color: { type: "string" },
                        type: { type: "string" },
                      },
                      required: ["type"],
                      type: "object",
                    },
                  },
                },
                in: "query",
                name: "filter",
                required: true,
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["listPets"]);
    expect(tools[0]?.inputSchema.properties).toMatchObject({
      filter: {
        properties: {
          color: { type: "string" },
          type: { type: "string" },
        },
        required: ["type"],
        type: "object",
      },
    });

    const result = await client.callTool({
      arguments: { filter },
      name: "listPets",
    });
    expect(result.isError).toBeFalsy();
    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).searchParams.get("filter")).toBe(
      JSON.stringify(filter),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test("a query parameter declared with a +json content type is sent as one JSON value", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response("{}", { headers: { "content-type": "application/json" } }),
  );
  const filter = { id: "1", name: "lamp" };
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      info: { title: "Widgets API", version: "1.0.0" },
      openapi: "3.1.0",
      paths: {
        "/widgets": {
          get: {
            operationId: "listWidgets",
            parameters: [
              {
                content: {
                  "application/vnd.api+json": {
                    schema: {
                      properties: {
                        id: { type: "string" },
                        name: { type: "string" },
                      },
                      required: ["id"],
                      type: "object",
                    },
                  },
                },
                in: "query",
                name: "filter",
                required: true,
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools[0]?.inputSchema.properties).toMatchObject({
      filter: {
        properties: { id: { type: "string" }, name: { type: "string" } },
        required: ["id"],
        type: "object",
      },
    });

    const result = await client.callTool({
      arguments: { filter },
      name: "listWidgets",
    });
    expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
    expect(
      new URL(fetchImpl.mock.calls[0]![0]).searchParams.get("filter"),
    ).toBe(JSON.stringify(filter));
  } finally {
    await client.close();
    await server.stop();
  }
});

test("a query parameter whose content is not JSON stays a string tool argument, sent as given", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response("{}", { headers: { "content-type": "application/json" } }),
  );
  const filter = '<filter type="dog" color="brown"/>';
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          get: {
            operationId: "listPets",
            parameters: [
              {
                content: {
                  "application/xml": {
                    schema: { type: "object" },
                  },
                },
                in: "query",
                name: "filter",
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["listPets"]);
    expect(tools[0]?.inputSchema.properties).toEqual({
      filter: { type: "string" },
    });

    const result = await client.callTool({
      arguments: { filter },
      name: "listPets",
    });
    expect(result.isError).toBeFalsy();
    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).searchParams.get("filter")).toBe(filter);
  } finally {
    await client.close();
    await server.stop();
  }
});

test("resources: true — a comma in a resource template's query value is sent as one value", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("[]"));

  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Items API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/items": {
          get: {
            operationId: "listItems",
            parameters: [
              { in: "query", name: "fields", schema: { type: "string" } },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  await client.readResource({
    uri: "openapi://listItems/items?fields=id,name",
  });

  const url = new URL(String(fetchImpl.mock.calls[0]![0]));
  expect(url.searchParams.getAll("fields")).toEqual(["id,name"]);
});

test.each([true, false])(
  "a generated tool sends a query array of objects as JSON items (explode: %s)",
  async (explode) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        info: { title: "Colors API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/colors": {
            get: {
              operationId: "getColors",
              parameters: [
                {
                  explode,
                  in: "query",
                  name: "color",
                  schema: {
                    items: {
                      properties: {
                        G: { type: "integer" },
                        R: { type: "integer" },
                      },
                      type: "object",
                    },
                    type: "array",
                  },
                },
              ],
              responses: { 200: { description: "OK" } },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const result = await client.callTool({
        arguments: {
          color: [
            { G: 200, R: 100 },
            { G: 50, R: 150 },
          ],
        },
        name: "getColors",
      });
      expect(result.isError).toBeFalsy();
      expect(fetchImpl).toHaveBeenCalledOnce();

      const items = ['{"G":200,"R":100}', '{"G":50,"R":150}'];
      expect(
        new URL(fetchImpl.mock.calls[0]![0]).searchParams.getAll("color"),
      ).toEqual(explode ? items : [items.join(",")]);
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test("enforces both referenced base and sibling requirements on an OpenAPI 3.1 response $ref", async () => {
  const bodies = [{ id: "W1", label: "lamp" }, { id: "W1" }, { label: "lamp" }];
  let index = 0;
  const fetchImpl = vi.fn(
    async () =>
      new Response(JSON.stringify(bodies[index++]), {
        headers: { "content-type": "application/json" },
      }),
  );
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        schemas: {
          Base: {
            properties: { id: { type: "string" } },
            required: ["id"],
            type: "object",
          },
        },
      },
      info: { title: "Widgets", version: "1.0.0" },
      openapi: "3.1.0",
      paths: {
        "/widgets": {
          get: {
            operationId: "getWidget",
            responses: {
              "200": {
                content: {
                  "application/json": {
                    schema: {
                      $ref: "#/components/schemas/Base",
                      description: "Widget response",
                      properties: { label: { type: "string" } },
                      required: ["label"],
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
    },
  });
  const client = await connect(server);

  try {
    const { tools } = await client.listTools();
    expect(tools[0]?.outputSchema).toEqual({
      $defs: {
        Base: {
          properties: { id: { type: "string" } },
          required: ["id"],
          type: "object",
        },
      },
      allOf: [{ $ref: "#/$defs/Base" }],
      description: "Widget response",
      properties: { label: { type: "string" } },
      required: ["label"],
      type: "object",
    });

    const valid = await client.callTool({ arguments: {}, name: "getWidget" });
    expect(valid.isError).toBeFalsy();
    expect(valid.structuredContent).toEqual({ id: "W1", label: "lamp" });

    const missingSibling = await client.callTool({
      arguments: {},
      name: "getWidget",
    });
    expect(missingSibling.isError).toBe(true);

    const missingBase = await client.callTool({
      arguments: {},
      name: "getWidget",
    });
    expect(missingBase.isError).toBe(true);
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test.each([
  { allOf: [{ $ref: "#/components/schemas/Owner" }] },
  { oneOf: [{ $ref: "#/components/schemas/Owner" }] },
  { $ref: "#/components/schemas/Owner" },
])("`nullable: true` next to %j accepts null", async (reference) => {
  const properties = { owner: { ...reference, nullable: true } };
  const fetchImpl = vi
    .fn<typeof fetch>()
    .mockImplementationOnce(async () => Response.json({ owner: null }))
    .mockImplementationOnce(async () => Response.json({ owner: { name: 1 } }));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    spec: {
      components: {
        schemas: {
          Owner: {
            properties: { name: { type: "string" } },
            type: "object",
          },
          Pet: { properties, required: ["owner"], type: "object" },
        },
      },
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pet": {
          put: {
            operationId: "updatePet",
            requestBody: {
              content: {
                "application/json": { schema: { properties, type: "object" } },
              },
              required: true,
            },
            responses: {
              200: {
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/Pet" },
                  },
                },
                description: "OK",
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    // Listing first makes the client validate structured content as well.
    await client.listTools();

    const result = await client.callTool({
      arguments: { owner: null },
      name: "updatePet",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual({ owner: null });
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/pet",
      expect.objectContaining({ body: '{"owner":null}' }),
    );

    const mismatch = await client.callTool({
      arguments: { owner: { name: "Ada" } },
      name: "updatePet",
    });
    expect(mismatch.isError).toBe(true);
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});

test.each([
  { allOf: [{ $ref: "#/components/schemas/Owner" }] },
  { anyOf: [{ $ref: "#/components/schemas/Owner" }] },
  { oneOf: [{ $ref: "#/components/schemas/Owner" }] },
  { $ref: "#/components/schemas/Owner" },
  { allOf: [{ $ref: "#/components/schemas/Owner" }], type: "object" },
])(
  "a component with `nullable: true` next to %j accepts null",
  async (reference) => {
    const properties = {
      owner: { $ref: "#/components/schemas/NullableOwner" },
    };
    const fetchImpl = vi
      .fn<typeof fetch>()
      .mockImplementationOnce(async () => Response.json({ owner: null }))
      .mockImplementationOnce(async () =>
        Response.json({ owner: { name: 1 } }),
      );
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          schemas: {
            NullableOwner: { ...reference, nullable: true },
            Owner: {
              properties: { name: { type: "string" } },
              type: "object",
            },
            Pet: { properties, required: ["owner"], type: "object" },
          },
        },
        info: { title: "Pets API", version: "1.0.0" },
        openapi: "3.0.3",
        paths: {
          "/pet": {
            put: {
              operationId: "updatePet",
              requestBody: {
                content: {
                  "application/json": {
                    schema: { properties, type: "object" },
                  },
                },
                required: true,
              },
              responses: {
                200: {
                  content: {
                    "application/json": {
                      schema: { $ref: "#/components/schemas/Pet" },
                    },
                  },
                  description: "OK",
                },
              },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      // Listing first makes the client validate structured content as well.
      await client.listTools();

      const result = await client.callTool({
        arguments: { owner: null },
        name: "updatePet",
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toEqual({ owner: null });
      expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
        "https://api.example.com/pet",
        expect.objectContaining({ body: '{"owner":null}' }),
      );

      const invalidInput = await client.callTool({
        arguments: { owner: { name: 1 } },
        name: "updatePet",
      });
      expect(invalidInput.isError).toBe(true);
      expect(fetchImpl).toHaveBeenCalledTimes(1);

      const invalidResponse = await client.callTool({
        arguments: { owner: { name: "Ada" } },
        name: "updatePet",
      });
      expect(invalidResponse.isError).toBe(true);
      expect(fetchImpl).toHaveBeenCalledTimes(2);
    } finally {
      await server.sessions[0]?.close();
      await client.close();
      await server.stop();
    }
  },
);

test("accepts null arguments for nullable composed query parameters end to end", async () => {
  const fetchImpl = vi.fn(
    async () =>
      new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json" },
        status: 200,
      }),
  );

  const server = await fromOpenAPI({
    fetch: fetchImpl as unknown as typeof fetch,
    spec: {
      components: {
        schemas: {
          Filter: {
            properties: { tag: { type: "string" } },
            required: ["tag"],
            type: "object",
          },
        },
      },
      info: { title: "Pets API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pets": {
          get: {
            operationId: "searchPets",
            parameters: [
              {
                in: "query",
                name: "filter",
                schema: {
                  $ref: "#/components/schemas/Filter",
                  nullable: true,
                },
              },
              {
                content: {
                  "application/json": {
                    schema: {
                      allOf: [{ $ref: "#/components/schemas/Filter" }],
                      nullable: true,
                    },
                  },
                },
                in: "query",
                name: "jsonFilter",
              },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = await connect(server);

  try {
    const result = await client.callTool({
      arguments: { filter: null, jsonFilter: null },
      name: "searchPets",
    });
    expect(result.isError).toBeFalsy();
    expect(fetchImpl).toHaveBeenCalledExactlyOnceWith(
      "https://api.example.com/pets?jsonFilter=null",
      expect.objectContaining({ method: "GET" }),
    );
  } finally {
    await server.sessions[0]?.close();
    await client.close();
    await server.stop();
  }
});
