import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { expect, test, vi } from "vitest";
import { toJsonSchema } from "xsschema";

import { FastMCP } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";
import {
  jsonSchemaAdapter,
  type JsonSchemaObject,
} from "./jsonSchemaAdapter.js";

const personSchema = {
  properties: {
    age: { type: "number" },
    name: { type: "string" },
  },
  required: ["name"],
  type: "object",
};

test("validates schema-valued additional properties without type assertions", async () => {
  const dictionary: JsonSchemaObject = {
    additionalProperties: { type: "string" },
    type: "object",
  };
  const schema = jsonSchemaAdapter(dictionary);

  expect(
    (await schema["~standard"].validate({ team: "infra" })).issues,
  ).toBeUndefined();
  expect((await schema["~standard"].validate({ team: 42 })).issues).toEqual([
    expect.objectContaining({ path: ["team"] }),
  ]);
  await expect(toJsonSchema(schema)).resolves.toEqual(dictionary);
});

test.each([true, false, undefined])(
  "preserves additionalProperties: %s validation",
  async (additionalProperties) => {
    const schema = jsonSchemaAdapter({ additionalProperties, type: "object" });
    const result = await schema["~standard"].validate({ team: "infra" });

    if (additionalProperties === false) {
      expect(result.issues?.length).toBeGreaterThan(0);
    } else {
      expect(result.issues).toBeUndefined();
    }
  },
);

test("preserves dictionary schemas through tool discovery and calls", async () => {
  const dictionary = {
    additionalProperties: { type: "string" },
    type: "object",
  };
  const server = new FastMCP({ name: "Dictionary server", version: "1.0.0" });
  const execute = vi.fn(async () => ({ team: "infra" }));
  server.addTool({
    execute,
    name: "dictionary",
    outputSchema: jsonSchemaAdapter(dictionary),
    parameters: jsonSchemaAdapter(dictionary),
  });
  const port = await getTestPort();
  const client = new Client({ name: "Dictionary client", version: "1.0.0" });
  await server.start({ httpStream: { port }, transportType: "httpStream" });

  try {
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
      ),
    );
    const { tools } = await client.listTools();
    expect(tools[0]?.inputSchema).toEqual(dictionary);
    expect(tools[0]?.outputSchema).toEqual(dictionary);
    const result = await client.callTool({
      arguments: { team: "infra" },
      name: "dictionary",
    });
    expect(result.structuredContent).toEqual({ team: "infra" });
    const invalidResult = await client.callTool({
      arguments: { team: 42 },
      name: "dictionary",
    });
    expect(invalidResult).toMatchObject({
      content: [
        {
          text: expect.stringMatching(/team: must be string/),
          type: "text",
        },
      ],
      isError: true,
    });
    expect(execute).toHaveBeenCalledTimes(1);
  } finally {
    await client.close();
    await server.stop();
  }
});

test("accepts input matching the schema", async () => {
  const schema = jsonSchemaAdapter({ ...personSchema });

  const result = await schema["~standard"].validate({ age: 30, name: "Alice" });

  expect(result.issues).toBeUndefined();
  expect(result.issues === undefined && result.value).toEqual({
    age: 30,
    name: "Alice",
  });
});

test.each([
  "http://json-schema.org/draft-07/schema",
  "http://json-schema.org/draft-07/schema#",
  "https://json-schema.org/draft-07/schema",
  "https://json-schema.org/draft-07/schema#",
])("validates draft-07 schemas (%s)", async ($schema) => {
  const declaredSchema = {
    $schema,
    else: { required: ["name"] },
    if: {
      properties: { anonymous: { const: true } },
      required: ["anonymous"],
    },
    properties: {
      anonymous: { type: "boolean" },
      name: { type: "string" },
      pair: {
        additionalItems: false,
        items: [{ type: "string" }, { type: "number" }],
        type: "array",
      },
    },
    required: ["pair"],
    type: "object",
  };
  const schema = jsonSchemaAdapter(declaredSchema);
  const valid = { name: "Alice", pair: ["answer", 42] };

  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });
  await expect(toJsonSchema(schema)).resolves.toEqual(declaredSchema);
  expect(declaredSchema.$schema).toBe($schema);

  for (const input of [
    { name: "Alice", pair: [42, "answer"] },
    { name: "Alice", pair: ["answer", 42, true] },
    { pair: ["answer", 42] },
  ]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test.each([
  "http://json-schema.org/draft-06/schema",
  "http://json-schema.org/draft-06/schema#",
  "https://json-schema.org/draft-06/schema",
  "https://json-schema.org/draft-06/schema#",
])("validates draft-06 schemas (%s)", async ($schema) => {
  const declaredSchema = {
    $schema,
    properties: {
      name: { type: "string" },
      pair: {
        additionalItems: false,
        items: [{ type: "string" }, { type: "number" }],
        type: "array",
      },
    },
    required: ["pair"],
    type: "object",
  };
  const schema = jsonSchemaAdapter(declaredSchema);
  const valid = { name: "Alice", pair: ["answer", 42] };

  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });
  await expect(toJsonSchema(schema)).resolves.toEqual(declaredSchema);
  expect(declaredSchema.$schema).toBe($schema);

  for (const input of [
    { name: "Alice", pair: [42, "answer"] },
    { name: "Alice", pair: ["answer", 42, true] },
    { name: "Alice" },
  ]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test.each([
  "http://json-schema.org/draft-04/schema",
  "http://json-schema.org/draft-04/schema#",
  "https://json-schema.org/draft-04/schema",
  "https://json-schema.org/draft-04/schema#",
])("validates draft-04 schemas as draft-07 (%s)", async ($schema) => {
  const declaredSchema = {
    $schema,
    properties: {
      // Draft-04 writes an exclusive bound as a boolean beside the bound.
      score: { exclusiveMaximum: true, maximum: 10, type: "number" },
      weight: { exclusiveMinimum: false, minimum: 0, type: "number" },
    },
    required: ["score"],
    type: "object",
  };
  const schema = jsonSchemaAdapter(declaredSchema);
  const valid = { score: 9, weight: 0 };

  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });
  await expect(toJsonSchema(schema)).resolves.toEqual({
    $schema: "http://json-schema.org/draft-07/schema#",
    properties: {
      score: { exclusiveMaximum: 10, type: "number" },
      weight: { minimum: 0, type: "number" },
    },
    required: ["score"],
    type: "object",
  });
  expect(declaredSchema.$schema).toBe($schema);
  expect(declaredSchema.properties.score.exclusiveMaximum).toBe(true);

  for (const input of [{ score: 10 }, { score: 9, weight: -1 }, {}]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test("converts draft-04 bounds in subschemas, not in fields or data named like them", async () => {
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    definitions: {
      percent: {
        exclusiveMinimum: true,
        maximum: 100,
        minimum: 0,
        type: "number",
      },
    },
    properties: {
      exclusiveMaximum: { $ref: "#/definitions/percent" },
      mode: { enum: [{ exclusiveMaximum: true }] },
      pair: {
        items: [
          { exclusiveMaximum: true, maximum: 1, type: "number" },
          { type: "string" },
        ],
        type: "array",
      },
    },
    type: "object",
  });

  await expect(toJsonSchema(schema)).resolves.toEqual({
    $schema: "http://json-schema.org/draft-07/schema#",
    definitions: {
      percent: { exclusiveMinimum: 0, maximum: 100, type: "number" },
    },
    properties: {
      exclusiveMaximum: { $ref: "#/definitions/percent" },
      mode: { enum: [{ exclusiveMaximum: true }] },
      pair: {
        items: [{ exclusiveMaximum: 1, type: "number" }, { type: "string" }],
        type: "array",
      },
    },
    type: "object",
  });

  const valid = {
    exclusiveMaximum: 100,
    mode: { exclusiveMaximum: true },
    pair: [0.5, "a"],
  };
  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });

  for (const input of [{ exclusiveMaximum: 0 }, { pair: [1, "a"] }]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test("converts the draft-04 ids of a schema whose refs use them to $id", async () => {
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    definitions: {
      name: { id: "#name", type: "string" },
      size: { id: "size.json", type: "number" },
    },
    id: "http://example.com/order.json",
    properties: {
      // A property, an enum value and an unknown keyword can hold an `id` too.
      id: { type: "string" },
      kind: { enum: [{ id: "a" }] },
      // Draft-04 ignores the keywords beside a $ref.
      label: { $ref: "#/definitions/name", id: "http://example.com/label" },
      name: { $ref: "#name" },
      size: { $ref: "http://example.com/size.json" },
      tags: { items: [{ id: "tag.json", type: "string" }], type: "array" },
    },
    type: "object",
    "x-examples": { first: { id: "1" }, second: { id: "1", name: "b" } },
  });

  await expect(toJsonSchema(schema)).resolves.toEqual({
    $id: "http://example.com/order.json",
    $schema: "http://json-schema.org/draft-07/schema#",
    definitions: {
      name: { $id: "#name", type: "string" },
      size: { $id: "size.json", type: "number" },
    },
    properties: {
      id: { type: "string" },
      kind: { enum: [{ id: "a" }] },
      label: { $ref: "#/definitions/name" },
      name: { $ref: "#name" },
      size: { $ref: "http://example.com/size.json" },
      tags: { items: [{ $id: "tag.json", type: "string" }], type: "array" },
    },
    type: "object",
    "x-examples": { first: { id: "1" }, second: { id: "1", name: "b" } },
  });

  const valid = {
    id: "7",
    kind: { id: "a" },
    label: "x",
    name: "y",
    size: 1,
    tags: ["z"],
  };
  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });

  for (const input of [
    { id: 7 },
    { label: 1 },
    { name: 1 },
    { size: "1" },
    { tags: [1] },
  ]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test("resolves a draft-04 pointer from the nearest schema with an id", async () => {
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    definitions: {
      name: { type: "number" },
      person: {
        definitions: { name: { type: "string" } },
        id: "http://example.com/person.json",
        properties: {
          name: { $ref: "#/definitions/name" },
          parent: { $ref: "#" },
        },
        type: "object",
      },
    },
    properties: { person: { $ref: "#/definitions/person" } },
    type: "object",
  });

  const valid = { person: { name: "a", parent: { name: "b" } } };
  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });

  for (const person of [{ name: 1 }, { parent: { name: 1 } }]) {
    const invalid = await schema["~standard"].validate({ person });
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test("removes the draft-04 ids of a schema whose refs are pointers from the root", async () => {
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    definitions: {
      // Every object inherits a `constructor`, also one that declares none.
      constructor: { type: "number" },
      name: { id: "name.json", type: "string" },
      // AJV never reads this pointer, as nothing refers to the definition.
      unused: { id: "unused.json", items: { $ref: "#/definitions/100%" } },
    },
    id: "http://example.com/node.json",
    properties: {
      child: { $ref: "#" },
      owner: {
        definitions: { age: { type: "number" } },
        id: "http://example.com/owner.json",
        properties: {
          count: { $ref: "#/definitions/constructor" },
          name: { $ref: "#/definitions/name" },
        },
        type: "object",
      },
    },
    type: "object",
  });

  await expect(toJsonSchema(schema)).resolves.toEqual({
    $schema: "http://json-schema.org/draft-07/schema#",
    definitions: {
      constructor: { type: "number" },
      name: { type: "string" },
      unused: { items: { $ref: "#/definitions/100%" } },
    },
    properties: {
      child: { $ref: "#" },
      owner: {
        definitions: { age: { type: "number" } },
        properties: {
          count: { $ref: "#/definitions/constructor" },
          name: { $ref: "#/definitions/name" },
        },
        type: "object",
      },
    },
    type: "object",
  });

  const valid = { child: { owner: { name: "a" } } };
  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });
  const invalid = await schema["~standard"].validate({
    child: { owner: { name: 1 } },
  });
  expect(invalid.issues?.length).toBeGreaterThan(0);
});

test("removes unused draft-04 ids when $ref only appears in data or extension keywords", async () => {
  const sharedId = "http://example.com/shared.json";
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    dependencies: {
      a: ["b"],
      c: { default: { $ref: "https://example.com/not-a-schema" } },
    },
    id: sharedId,
    properties: {
      // A property named `$ref` is a schema-map entry, not a schema keyword.
      $ref: { type: "string" },
      a: {
        const: { $ref: "https://example.com/const" },
        default: { $ref: "https://example.com/default" },
        enum: [{ $ref: "https://example.com/enum" }],
        example: { $ref: "https://example.com/example" },
        examples: [{ $ref: "https://example.com/examples" }],
        id: "http://example.com/nested.json",
        type: "object",
      },
      b: {
        // Local pointer matching the enclosing subschema id is still data here.
        default: { $ref: "#" },
        id: "http://example.com/local.json",
        type: "object",
      },
    },
    type: "object",
    "x-examples": { first: { $ref: "https://example.com/ext" } },
  });

  await expect(toJsonSchema(schema)).resolves.toEqual({
    $schema: "http://json-schema.org/draft-07/schema#",
    dependencies: {
      a: ["b"],
      c: { default: { $ref: "https://example.com/not-a-schema" } },
    },
    properties: {
      $ref: { type: "string" },
      a: {
        const: { $ref: "https://example.com/const" },
        default: { $ref: "https://example.com/default" },
        enum: [{ $ref: "https://example.com/enum" }],
        example: { $ref: "https://example.com/example" },
        examples: [{ $ref: "https://example.com/examples" }],
        type: "object",
      },
      b: {
        default: { $ref: "#" },
        type: "object",
      },
    },
    type: "object",
    "x-examples": { first: { $ref: "https://example.com/ext" } },
  });

  const server = new FastMCP({
    name: "Draft-04 data-ref server",
    version: "1.0.0",
  });
  server.addTool({
    execute: async () => ({ a: {} }),
    name: "first",
    outputSchema: jsonSchemaAdapter({
      $schema: "http://json-schema.org/draft-04/schema#",
      id: sharedId,
      properties: {
        a: { default: { $ref: "https://example.com/doc" }, type: "object" },
      },
      required: ["a"],
      type: "object",
    }),
  });
  server.addTool({
    execute: async () => ({ text: "ok" }),
    name: "second",
    outputSchema: jsonSchemaAdapter({
      $schema: "http://json-schema.org/draft-04/schema#",
      id: sharedId,
      properties: {
        note: {
          example: { $ref: "https://example.com/other" },
          type: "string",
        },
        text: { type: "string" },
      },
      required: ["text"],
      type: "object",
    }),
  });
  const port = await getTestPort();
  const client = new Client({
    name: "Draft-04 data-ref client",
    version: "1.0.0",
  });
  await server.start({ httpStream: { port }, transportType: "httpStream" });

  try {
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
      ),
    );
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.outputSchema?.$id)).toEqual([
      undefined,
      undefined,
    ]);
    expect(
      (await client.callTool({ name: "first" })).structuredContent,
    ).toEqual({ a: {} });
    expect(
      (await client.callTool({ name: "second" })).structuredContent,
    ).toEqual({ text: "ok" });
  } finally {
    await client.close();
    await server.stop();
  }
});

test("keeps draft-04 ids in properties and definitions named like data keywords", async () => {
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    definitions: {
      example: { id: "example.json", type: "number" },
    },
    id: "http://example.com/order.json",
    properties: {
      default: { $ref: "http://example.com/example.json" },
    },
    type: "object",
  });

  await expect(toJsonSchema(schema)).resolves.toEqual({
    $id: "http://example.com/order.json",
    $schema: "http://json-schema.org/draft-07/schema#",
    definitions: {
      example: { $id: "example.json", type: "number" },
    },
    properties: {
      default: { $ref: "http://example.com/example.json" },
    },
    type: "object",
  });

  await expect(schema["~standard"].validate({ default: 3 })).resolves.toEqual({
    value: { default: 3 },
  });
});

test.each([
  ["additionalItems", (item: object) => ({ additionalItems: item, items: [] })],
  ["additionalProperties", (item: object) => ({ additionalProperties: item })],
  ["allOf", (item: object) => ({ allOf: [item] })],
  ["anyOf", (item: object) => ({ anyOf: [item] })],
  ["contains", (item: object) => ({ contains: item })],
  ["definitions", (item: object) => ({ definitions: { item } })],
  ["dependencies", (item: object) => ({ dependencies: { a: ["b"], c: item } })],
  ["if", (item: object) => ({ else: item, if: item, then: item })],
  ["items", (item: object) => ({ items: item })],
  ["not", (item: object) => ({ not: { not: item } })],
  ["oneOf", (item: object) => ({ oneOf: [item] })],
  ["patternProperties", (item: object) => ({ patternProperties: { x: item } })],
  ["properties", (item: object) => ({ properties: { items: item } })],
  ["propertyNames", (item: object) => ({ propertyNames: item })],
])("removes an unused draft-04 id under %s", async (_keyword, wrap) => {
  const schema = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-04/schema#",
    properties: { value: wrap({ id: "item.json", minimum: 0 }) },
    type: "object",
  });

  await expect(toJsonSchema(schema)).resolves.toEqual({
    $schema: "http://json-schema.org/draft-07/schema#",
    properties: { value: wrap({ minimum: 0 }) },
    type: "object",
  });
});

test("lists and calls a tool whose output schema is draft-04", async () => {
  const draft04 = {
    $schema: "http://json-schema.org/draft-04/schema#",
    id: "http://example.com/bounded.json",
    properties: {
      n: { exclusiveMaximum: true, maximum: 5, type: "number" },
    },
    required: ["n"],
    type: "object",
  };
  const server = new FastMCP({ name: "Draft-04 server", version: "1.0.0" });
  server.addTool({
    execute: async (args) => ({ n: (args as { n: number }).n }),
    name: "bounded",
    outputSchema: jsonSchemaAdapter(draft04),
    parameters: jsonSchemaAdapter(draft04),
  });
  // The client must not check this result against the schema above.
  server.addTool({
    execute: async () => ({ text: "ok" }),
    name: "same-id",
    outputSchema: jsonSchemaAdapter({
      $schema: draft04.$schema,
      id: draft04.id,
      properties: { text: { type: "string" } },
      required: ["text"],
      type: "object",
    }),
  });
  const port = await getTestPort();
  const client = new Client({ name: "Draft-04 client", version: "1.0.0" });
  await server.start({ httpStream: { port }, transportType: "httpStream" });

  try {
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
      ),
    );
    // The SDK client compiles every output schema here, so a boolean bound
    // would make this throw for every tool on the server.
    const { tools } = await client.listTools();
    expect(tools[0]?.outputSchema?.properties).toEqual({
      n: { exclusiveMaximum: 5, type: "number" },
    });
    const result = await client.callTool({
      arguments: { n: 4 },
      name: "bounded",
    });
    expect(result.structuredContent).toEqual({ n: 4 });
    const sameId = await client.callTool({ name: "same-id" });
    expect(sameId.structuredContent).toEqual({ text: "ok" });
    const invalidResult = await client.callTool({
      arguments: { n: 5 },
      name: "bounded",
    });
    expect(invalidResult).toMatchObject({
      content: [{ text: expect.stringMatching(/n: must be < 5/) }],
      isError: true,
    });
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  "http://json-schema.org/draft/2020-12/schema",
  "http://json-schema.org/draft/2020-12/schema#",
  "https://json-schema.org/draft/2020-12/schema",
  "https://json-schema.org/draft/2020-12/schema#",
])("validates draft 2020-12 schemas (%s)", async ($schema) => {
  const schema = jsonSchemaAdapter({
    $schema,
    properties: {
      pair: {
        items: false,
        prefixItems: [{ type: "string" }, { type: "number" }],
        type: "array",
      },
    },
    required: ["pair"],
    type: "object",
    unevaluatedProperties: false,
  });

  const valid = await schema["~standard"].validate({ pair: ["answer", 42] });
  expect(valid.issues).toBeUndefined();
  await expect(toJsonSchema(schema)).resolves.toMatchObject({ $schema });

  for (const input of [
    { pair: [42, "answer"] },
    { pair: ["answer", 42, true] },
    { extra: true, pair: ["answer", 42] },
  ]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test.each([
  "http://json-schema.org/draft/2019-09/schema",
  "http://json-schema.org/draft/2019-09/schema#",
  "https://json-schema.org/draft/2019-09/schema",
  "https://json-schema.org/draft/2019-09/schema#",
])("validates draft 2019-09 schemas (%s)", async ($schema) => {
  const declaredSchema = {
    $schema,
    dependentRequired: { pair: ["label"] },
    properties: {
      label: { type: "string" },
      pair: {
        additionalItems: false,
        items: [{ type: "string" }, { type: "number" }],
        type: "array",
      },
    },
    required: ["pair"],
    type: "object",
    unevaluatedProperties: false,
  };
  const schema = jsonSchemaAdapter(declaredSchema);
  const valid = { label: "answer", pair: ["answer", 42] };

  await expect(schema["~standard"].validate(valid)).resolves.toEqual({
    value: valid,
  });
  await expect(toJsonSchema(schema)).resolves.toEqual(declaredSchema);
  expect(declaredSchema.$schema).toBe($schema);

  for (const input of [
    { label: "answer", pair: [42, "answer"] },
    { label: "answer", pair: ["answer", 42, true] },
    { pair: ["answer", 42] },
    { extra: true, label: "answer", pair: ["answer", 42] },
  ]) {
    const invalid = await schema["~standard"].validate(input);
    expect(invalid.issues?.length).toBeGreaterThan(0);
  }
});

test("reports issues for input that does not match", async () => {
  const schema = jsonSchemaAdapter({ ...personSchema });

  const result = await schema["~standard"].validate({ age: "not a number" });

  expect(result.issues?.length).toBeGreaterThan(0);
});

test("points a missing-property issue at the missing field", async () => {
  const schema = jsonSchemaAdapter({ ...personSchema });

  const result = await schema["~standard"].validate({ age: 30 });

  // AJV reports `required` against the parent object, so without fixing up the
  // path the issue would point at the root and say nothing about which field.
  expect(result.issues?.map((issue) => issue.path)).toContainEqual(["name"]);
});

test.each([
  {
    keyword: "dependentRequired",
    rule: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      dependentRequired: { card: ["cvc"] },
    },
  },
  { keyword: "dependencies", rule: { dependencies: { card: ["cvc"] } } },
])("points a $keyword issue at the missing field", async ({ rule }) => {
  const schema = jsonSchemaAdapter({
    ...rule,
    properties: { card: { type: "string" }, cvc: { type: "string" } },
    type: "object",
  });

  const result = await schema["~standard"].validate({ card: "4242" });

  // AJV reports these against the parent object too, so without the same
  // fix-up the issue names the object and not the field to add.
  expect(result.issues?.map((issue) => issue.path)).toEqual([["cvc"]]);
});

test("points an additional-property issue at the unexpected field", async () => {
  const schema = jsonSchemaAdapter({
    additionalProperties: false,
    properties: { name: { type: "string" } },
    type: "object",
  });

  const result = await schema["~standard"].validate({ extra: 1, name: "x" });

  // AJV reports `additionalProperties` against the parent object as well, so
  // without the same fix-up the caller is told the object is wrong but not
  // which key to remove.
  expect(result.issues?.map((issue) => issue.path)).toContainEqual(["extra"]);
});

test("reports paths into nested objects and arrays", async () => {
  const schema = jsonSchemaAdapter({
    properties: {
      contacts: {
        items: {
          properties: { email: { type: "string" } },
          required: ["email"],
          type: "object",
        },
        type: "array",
      },
    },
    required: ["contacts"],
    type: "object",
  });

  const result = await schema["~standard"].validate({
    contacts: [{ email: "a@example.com" }, { email: 42 }],
  });

  // Array indices come back as numbers, not as the strings AJV puts in its
  // JSON Pointer.
  expect(result.issues?.map((issue) => issue.path)).toContainEqual([
    "contacts",
    1,
    "email",
  ]);
});

test("preserves non-canonical numeric object keys in issue paths", async () => {
  const numericObjectKeys = ["01", "-1", "1.0", "9007199254740993"];
  const schema = jsonSchemaAdapter({
    properties: Object.fromEntries(
      numericObjectKeys.map((key) => [key, { type: "number" }]),
    ),
    required: numericObjectKeys,
    type: "object",
  });

  const result = await schema["~standard"].validate(
    Object.fromEntries(numericObjectKeys.map((key) => [key, "not a number"])),
  );

  expect(result.issues?.map((issue) => issue.path)).toEqual(
    numericObjectKeys.map((key) => [key]),
  );
});

test.each([
  { input: null, name: "the document root", path: [] },
  { input: { "": 42 }, name: "an empty property name", path: [""] },
  {
    input: { "": [{ "a/b": "not a number" }] },
    name: "an array item under an empty property name",
    path: ["", 0, "a/b"],
  },
  {
    input: { "": [{}] },
    name: "a missing property under an empty property name",
    path: ["", 0, "a/b"],
  },
])("preserves issue paths for $name", async ({ input, path }) => {
  const schema = jsonSchemaAdapter({
    properties: {
      "": {
        items: {
          properties: { "a/b": { type: "number" } },
          required: ["a/b"],
          type: "object",
        },
        type: "array",
      },
    },
    type: "object",
  });

  const result = await schema["~standard"].validate(input);

  expect(result.issues?.map((issue) => issue.path)).toEqual([path]);
});

test("validates nested objects", async () => {
  const schema = jsonSchemaAdapter({
    properties: {
      address: {
        properties: {
          street: { type: "string" },
          zip: { type: "string" },
        },
        required: ["street"],
        type: "object",
      },
    },
    required: ["address"],
    type: "object",
  });

  const valid = await schema["~standard"].validate({
    address: { street: "123 Main St", zip: "12345" },
  });
  expect(valid.issues).toBeUndefined();

  const invalid = await schema["~standard"].validate({
    address: { zip: "12345" },
  });
  expect(invalid.issues?.length).toBeGreaterThan(0);
});

test("enforces format keywords when ajv-formats is installed", async () => {
  const schema = jsonSchemaAdapter({
    properties: { email: { format: "email", type: "string" } },
    required: ["email"],
    type: "object",
  });

  const valid = await schema["~standard"].validate({
    email: "user@example.com",
  });
  expect(valid.issues).toBeUndefined();

  const invalid = await schema["~standard"].validate({ email: "not-an-email" });
  expect(invalid.issues?.length).toBeGreaterThan(0);
});

test("compiles the schema once across many validations", async () => {
  let compileCount = 0;

  const counted = new Proxy({ ...personSchema } as Record<string, unknown>, {
    ownKeys(target) {
      // AJV reads the schema's keys while compiling, so this counts
      // compilations without reaching into AJV internals.
      compileCount++;
      return Reflect.ownKeys(target);
    },
  });

  const schema = jsonSchemaAdapter(
    counted as unknown as { type: string } & Record<string, unknown>,
  );

  await Promise.all(
    Array.from({ length: 5 }, () =>
      schema["~standard"].validate({ name: "Alice" }),
    ),
  );
  await schema["~standard"].validate({ name: "Bob" });

  const afterFirstBatch = compileCount;

  await schema["~standard"].validate({ name: "Carol" });

  // Whatever AJV reads during compilation, it must not read it again.
  expect(compileCount).toBe(afterFirstBatch);
  expect(compileCount).toBeGreaterThan(0);
});

test("converts to JSON Schema without a vendor-specific converter", async () => {
  const schema = jsonSchemaAdapter({ ...personSchema });

  // xsschema has no "json-schema" vendor; it has to take the schema straight
  // off `~standard.jsonSchema` instead. This is what lets the adapter work for
  // both parameters and outputSchema with no special-casing in FastMCP.
  await expect(toJsonSchema(schema)).resolves.toEqual(personSchema);
});

/** Starts a server exposing one JSON Schema tool and connects a client to it. */
const withGreetServer = async (
  run: (client: Client) => Promise<void>,
): Promise<void> => {
  const port = await getTestPort();
  const server = new FastMCP({ name: "Test server", version: "1.0.0" });

  server.addTool({
    description: "Greet a user",
    execute: async (args) => ({
      greeting: `Hello, ${(args as { name: string }).name}!`,
    }),
    name: "greet",
    outputSchema: jsonSchemaAdapter({
      properties: { greeting: { type: "string" } },
      required: ["greeting"],
      type: "object",
    }),
    parameters: jsonSchemaAdapter({ ...personSchema }),
  });

  await server.start({ httpStream: { port }, transportType: "httpStream" });

  const client = new Client({ name: "Test client", version: "1.0.0" });

  try {
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
      ),
    );
    await run(client);
    await client.close();
  } finally {
    await server.stop();
  }
};

test("advertises strict inputs and preserves the declared output schema", async () => {
  await withGreetServer(async (client) => {
    const { tools } = await client.listTools();
    const greet = tools.find((tool) => tool.name === "greet");

    // Input schemas still go through strictJsonSchema, including adapters.
    expect(greet?.inputSchema).toEqual({
      additionalProperties: false,
      properties: {
        age: { type: "number" },
        name: { type: "string" },
      },
      required: ["name"],
      type: "object",
    });

    // Omitting additionalProperties allows extra output fields; keep that
    // contract consistent with the adapter's runtime validation.
    expect(greet?.outputSchema).toEqual({
      properties: { greeting: { type: "string" } },
      required: ["greeting"],
      type: "object",
    });
  });
});

test("rejects a tool call whose arguments do not match", async () => {
  await withGreetServer(async (client) => {
    // The issue path fix is what puts "name:" in front of the message; without
    // it the client is told a property is missing but not which one.
    const invalidResult = await client.callTool({
      arguments: { age: 30 },
      name: "greet",
    });
    expect(invalidResult).toMatchObject({
      content: [
        {
          text: expect.stringMatching(
            /name: must have required property 'name'/,
          ),
          type: "text",
        },
      ],
      isError: true,
    });

    const accepted = await client.callTool({
      arguments: { name: "Alice" },
      name: "greet",
    });
    expect(accepted.structuredContent).toEqual({ greeting: "Hello, Alice!" });
  });
});

test("validates a schema without $schema as 2020-12", async () => {
  // The MCP specification says a JSON Schema without $schema is JSON Schema
  // 2020-12. Draft-07 ignores prefixItems and reads `items: false` as "no
  // items", so a closed tuple would reject every correct call.
  const schema = jsonSchemaAdapter({
    properties: {
      pair: {
        items: false,
        prefixItems: [{ type: "string" }, { type: "number" }],
        type: "array",
      },
    },
    required: ["pair"],
    type: "object",
  });

  expect(
    (await schema["~standard"].validate({ pair: ["answer", 42] })).issues,
  ).toBeUndefined();
  expect(
    (await schema["~standard"].validate({ pair: ["answer", "42"] })).issues,
  ).toEqual([expect.objectContaining({ path: ["pair", 1] })]);
});

test("accepts a schema whose type array repeats a member", async () => {
  // Live OpenAPI documents ship `type: ["boolean", "null", "null"]`. A
  // repeated member has no meaning and the 2020-12 meta-schema rejects it, so
  // folding the duplicate keeps a document that works today working.
  const schema = jsonSchemaAdapter({
    properties: {
      available: { type: ["boolean", "null", "null"] },
    },
    required: ["available"],
    type: "object",
  });

  expect(
    (await schema["~standard"].validate({ available: null })).issues,
  ).toBeUndefined();
  expect(
    (await schema["~standard"].validate({ available: "yes" })).issues,
  ).toEqual([expect.objectContaining({ path: ["available"] })]);
});

test("accepts a referenced schema whose required array repeats a name", async () => {
  // Draft-07 never checked a schema under `$defs`, so a repeated name there
  // worked before 2020-12 became the default.
  const schema = jsonSchemaAdapter({
    $defs: {
      item: {
        properties: { id: { type: "string" } },
        required: ["id", "id"],
        type: "object",
      },
    },
    properties: { item: { $ref: "#/$defs/item" } },
    required: ["item"],
    type: "object",
  });

  expect(
    (await schema["~standard"].validate({ item: { id: "a" } })).issues,
  ).toBeUndefined();
  expect((await schema["~standard"].validate({ item: {} })).issues).toEqual([
    expect.objectContaining({ path: ["item", "id"] }),
  ]);
});

test("keeps const and enum values as declared", async () => {
  const value = { type: ["a", "a"] };
  const schema = jsonSchemaAdapter({
    properties: {
      default: { const: value },
      one: { const: value },
      some: { enum: [value] },
    },
    type: "object",
  });

  expect(
    (
      await schema["~standard"].validate({
        default: value,
        one: value,
        some: value,
      })
    ).issues,
  ).toBeUndefined();
});

test("folds repeated type and required members inside properties and $defs named after data keywords", async () => {
  const schema = jsonSchemaAdapter({
    $defs: {
      default: {
        properties: { id: { type: "string" } },
        required: ["id", "id"],
        type: "object",
      },
    },
    properties: {
      const: { type: ["string", "null", "null"] },
      default: { type: ["boolean", "null", "null"] },
      enum: {
        properties: { name: { type: "string" } },
        required: ["name", "name"],
        type: "object",
      },
      examples: { $ref: "#/$defs/default" },
    },
    type: "object",
  });

  expect(
    (
      await schema["~standard"].validate({
        const: null,
        default: true,
        enum: { name: "x" },
        examples: { id: "1" },
      })
    ).issues,
  ).toBeUndefined();
  expect(
    (await schema["~standard"].validate({ default: "yes" })).issues,
  ).toEqual([expect.objectContaining({ path: ["default"] })]);
  expect((await schema["~standard"].validate({ enum: {} })).issues).toEqual([
    expect.objectContaining({ path: ["enum", "name"] }),
  ]);
  expect((await schema["~standard"].validate({ examples: {} })).issues).toEqual(
    [expect.objectContaining({ path: ["examples", "id"] })],
  );
});

test("folds repeated members in dependentRequired and draft-07 dependencies", async () => {
  const draft2020 = jsonSchemaAdapter({
    dependentRequired: {
      card: ["cvc", "cvc"],
      default: ["label", "label"],
    },
    properties: {
      card: { type: "string" },
      cvc: { type: "string" },
      default: { type: "boolean" },
      label: { type: "string" },
    },
    type: "object",
  });

  expect(
    (await draft2020["~standard"].validate({ card: "4242", cvc: "123" }))
      .issues,
  ).toBeUndefined();
  expect(
    (await draft2020["~standard"].validate({ card: "4242" })).issues,
  ).toEqual([expect.objectContaining({ path: ["cvc"] })]);

  const draft07 = jsonSchemaAdapter({
    $schema: "http://json-schema.org/draft-07/schema#",
    dependencies: {
      card: ["cvc", "cvc"],
      default: {
        properties: { label: { type: ["string", "null", "null"] } },
        required: ["label", "label"],
      },
    },
    properties: {
      card: { type: "string" },
      cvc: { type: "string" },
      default: { type: "boolean" },
    },
    type: "object",
  });

  expect(
    (
      await draft07["~standard"].validate({
        card: "4242",
        cvc: "123",
        default: true,
        label: null,
      })
    ).issues,
  ).toBeUndefined();
  expect(
    (await draft07["~standard"].validate({ default: true })).issues,
  ).toEqual([expect.objectContaining({ path: ["label"] })]);
});

test("explains what to install when ajv is missing", async () => {
  vi.doMock("ajv", () => {
    throw new Error("Cannot find module 'ajv'");
  });
  // A schema without $schema is validated as 2020-12, which loads the 2020
  // build; both entry points have to be missing for the peer dependency to be
  // absent.
  vi.doMock("ajv/dist/2020.js", () => {
    throw new Error("Cannot find module 'ajv/dist/2020.js'");
  });
  vi.resetModules();

  const { jsonSchemaAdapter: freshAdapter } =
    await import("./jsonSchemaAdapter.js");
  const schema = freshAdapter({ ...personSchema });

  await expect(schema["~standard"].validate({ name: "Alice" })).rejects.toThrow(
    /npm install ajv/,
  );

  // The failure is not cached, so installing ajv and retrying works without
  // rebuilding the schema.
  await expect(schema["~standard"].validate({ name: "Alice" })).rejects.toThrow(
    /npm install ajv/,
  );

  vi.doUnmock("ajv");
  vi.resetModules();
});
