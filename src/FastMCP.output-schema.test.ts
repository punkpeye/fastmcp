import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { type } from "arktype";
import { expect, test } from "vitest";
import { z } from "zod";
import { z as z3 } from "zod/v3";

import { FastMCP, type ToolParameters } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const callDiscoveredTool = async (
  outputSchema: ToolParameters,
  output: unknown,
) => {
  const server = new FastMCP({ name: "Inventory", version: "1.0.0" });
  server.addTool({
    execute: async () => output,
    name: "getInventory",
    outputSchema,
  });

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "inventory-client", version: "1.0.0" });

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    // Discovery caches the advertised output schema for client-side validation.
    const { tools } = await client.listTools();
    const result = await client.callTool({ name: "getInventory" });
    return { result, schema: tools[0].outputSchema };
  } finally {
    await client.close();
    await server.stop();
  }
};

test.each([
  {
    name: "a record",
    output: { warehouse_a: 12, warehouse_b: 8 },
    schema: z.record(z.string(), z.number()),
  },
  {
    name: "a nested record",
    output: { stock: { warehouse_a: 12, warehouse_b: 8 } },
    schema: z.object({ stock: z.record(z.string(), z.number()) }),
  },
  {
    name: "a loose object",
    output: { product: "sprocket", warehouse_a: 12 },
    schema: z.looseObject({ product: z.string() }),
  },
  {
    name: "an object with a typed catchall",
    output: { product: "sprocket", warehouse_a: 12 },
    schema: z.object({ product: z.string() }).catchall(z.number()),
  },
])("accepts $name output after tools/list", async ({ output, schema }) => {
  const { result } = await callDiscoveredTool(schema, output);

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual(output);
});

// The colon needs no escape, and the `u` flag that clients use rejects it.
const escapedTime = new RegExp(String.raw`^\d{2}\:\d{2}$`);

test.each([
  {
    name: "a Zod 4 regex",
    pattern: String.raw`^\d{2}:\d{2}$`,
    schema: z.object({ value: z.string().regex(escapedTime) }),
  },
  {
    // zod-to-json-schema escapes every character that is not alphanumeric.
    name: "a Zod 3 startsWith",
    output: "https://example.com",
    pattern: String.raw`^https:\/\/`,
    schema: z3.object({ value: z3.string().startsWith("https://") }),
  },
  {
    name: "an ArkType regex",
    pattern: String.raw`^\d{2}:\d{2}$`,
    schema: type({ value: escapedTime }),
  },
  {
    // A class such as `\w` cannot start a range with the `u` flag.
    name: "a regex with no Unicode form",
    pattern: undefined,
    schema: z.object({ value: z.string().regex(/^[\w-:]+$/) }),
  },
])(
  "lists a tool whose outputSchema has $name, and still validates with it",
  async ({ output = "09:30", pattern, schema }) => {
    const valid = await callDiscoveredTool(schema, { value: output });

    expect(valid.schema?.properties?.value).toEqual({
      pattern,
      type: "string",
    });
    expect(valid.result.isError).toBeFalsy();
    expect(valid.result.structuredContent).toEqual({ value: output });

    const invalid = await callDiscoveredTool(schema, { value: "no match" });

    expect(invalid.result.isError).toBe(true);
  },
);

test("changes the regexes of an output schema, but not its data or property names", async () => {
  const output = { default: "09:30", example: "x", rule: { pattern: "\\:" } };
  const { result, schema } = await callDiscoveredTool(
    z.object({
      default: z.string().regex(escapedTime).regex(/^0/),
      example: z.union([z.string().regex(/^[\w-:]$/), z.number()]),
      rule: z.object({ pattern: z.string() }).default({ pattern: "\\:" }),
    }),
    output,
  );

  expect(schema?.properties).toMatchObject({
    default: {
      allOf: [{ pattern: String.raw`^\d{2}:\d{2}$` }, { pattern: "^0" }],
    },
    example: { anyOf: [{ type: "string" }, { type: "number" }] },
    rule: {
      default: { pattern: "\\:" },
      properties: { pattern: { type: "string" } },
    },
  });
  expect(result.structuredContent).toEqual(output);
});

test("keeps strict output objects closed after tools/list", async () => {
  const { result, schema } = await callDiscoveredTool(
    z.strictObject({ warehouse_a: z.number() }),
    { warehouse_a: 12 },
  );

  expect(schema?.additionalProperties).toBe(false);
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ warehouse_a: 12 });
});

test.each([
  {
    name: "an invalid record value",
    output: { warehouse_a: "twelve" },
    schema: z.record(z.string(), z.number()),
  },
  {
    name: "an extra property in a strict object",
    output: { warehouse_a: 12, warehouse_b: 8 },
    schema: z.strictObject({ warehouse_a: z.number() }),
  },
])("rejects $name after tools/list", async ({ output, schema }) => {
  const { result } = await callDiscoveredTool(schema, output);

  expect(result.isError).toBe(true);
  expect(result.content).toEqual([
    {
      text: expect.stringContaining("structured output validation failed"),
      type: "text",
    },
  ]);
});

test.each([
  { name: "a string", output: "12 in stock" },
  { name: "undefined", output: undefined },
  {
    name: "content without structuredContent",
    output: { content: [{ text: "12 in stock", type: "text" }] },
  },
])("returns a tool error for $name after tools/list", async ({ output }) => {
  const { result } = await callDiscoveredTool(
    z.object({ warehouse_a: z.number() }),
    output,
  );

  expect(result).toEqual({
    content: [
      {
        text: "Tool 'getInventory' returned no structured content. Please return a value that matches the tool's outputSchema.",
        type: "text",
      },
    ],
    isError: true,
  });
});

test.each([
  { name: "empty", output: { content: [] } },
  { name: "not empty", output: { content: ["12 in stock"] } },
])(
  "returns structuredContent for an output whose content list is $name",
  async ({ output }) => {
    const { result } = await callDiscoveredTool(
      z.object({ content: z.array(z.string()) }),
      output,
    );

    expect(result).toEqual({
      content: [{ text: JSON.stringify(output), type: "text" }],
      structuredContent: output,
    });
  },
);

test("returns a structured list even when its entries are valid MCP blocks", async () => {
  const output = { content: [{ text: "12 in stock", type: "text" }] };
  const { result } = await callDiscoveredTool(
    z.object({
      content: z.array(z.object({ text: z.string(), type: z.literal("text") })),
    }),
    output,
  );

  expect(result).toEqual({
    content: [{ text: JSON.stringify(output), type: "text" }],
    structuredContent: output,
  });
});

test.each([
  {
    fields: {},
    name: "a schema that strips content",
    schema: z.object({ warehouse_a: z.number().optional() }),
  },
  {
    fields: { _meta: { requestId: "abc" } },
    name: "an explicit result with metadata",
    schema: z.looseObject({ content: z.array(z.unknown()) }),
  },
])(
  "still reports missing structured content for $name",
  async ({ fields, schema }) => {
    const { result } = await callDiscoveredTool(schema, {
      ...fields,
      content: [{ text: "12 in stock", type: "text" }],
    });

    expect(result.isError).toBe(true);
    expect(result.structuredContent).toBeUndefined();
  },
);

test.each([
  {
    name: "",
    output: {
      content: [{ text: "warehouse offline", type: "text" }],
      isError: true,
    },
  },
  { name: " without content", output: { content: [], isError: true } },
])(
  "keeps a tool's own error result$name after tools/list",
  async ({ output }) => {
    const { result } = await callDiscoveredTool(
      z.object({ warehouse_a: z.number() }),
      output,
    );

    expect(result).toEqual(output);
  },
);

const callIntersectionTool = async (
  outputSchema: z.ZodType,
  output: unknown,
) => {
  const server = new FastMCP({ name: "Inventory", version: "1.0.0" });
  server.addTool({
    execute: async () => output,
    name: "getInventory",
    outputSchema,
  });

  const client = new Client({ name: "inventory-client", version: "1.0.0" });

  try {
    // Exercise JSON serialization: in-memory transport can pass non-JSON
    // schema values through that become invalid once sent over the wire.
    const port = await getTestPort();
    await server.start({
      httpStream: { host: "127.0.0.1", port, stateless: false },
      transportType: "httpStream",
    });
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://127.0.0.1:${port}/mcp`),
      ),
    );
    const { tools } = await client.listTools();
    const result = await client.callTool({ name: "getInventory" });
    return { result, schema: tools[0].outputSchema };
  } finally {
    await client.close();
    await server.stop();
  }
};

test("flattens a Zod 4 intersection output before tools/list", async () => {
  const { result, schema } = await callIntersectionTool(
    z
      .object({ warehouse_a: z.number() })
      .and(z.object({ warehouse_b: z.number() })),
    { warehouse_a: 12, warehouse_b: 8 },
  );

  // Zod before 4.2 closes each `allOf` operand to the other, so the client
  // rejects structured content the tool itself validated.
  expect(schema).toMatchObject({
    additionalProperties: false,
    properties: {
      warehouse_a: { type: "number" },
      warehouse_b: { type: "number" },
    },
    required: ["warehouse_a", "warehouse_b"],
    type: "object",
  });
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ warehouse_a: 12, warehouse_b: 8 });
});

test.each(["constructor", "toString", "hasOwnProperty"])(
  "preserves a %s property in intersection output after tools/list",
  async (key) => {
    const output = { [key]: "Widget", version: 1 };
    const { result, schema } = await callIntersectionTool(
      z.object({ [key]: z.string() }).and(z.object({ version: z.number() })),
      output,
    );

    expect(schema?.properties?.[key]).toEqual({ type: "string" });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual(output);
  },
);

test("preserves prototype-named properties in nested output intersections", async () => {
  const output = { descriptor: { constructor: "Widget", version: 1 } };
  const { result } = await callIntersectionTool(
    z.object({
      descriptor: z
        .object({ constructor: z.string() })
        .and(z.object({ version: z.number() })),
    }),
    output,
  );

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual(output);
});

test("keeps both constraints on a shared prototype-named output property", async () => {
  const output = { constructor: "Widget" };
  const { result, schema } = await callIntersectionTool(
    z
      .object({ constructor: z.string().min(3) })
      .and(z.object({ constructor: z.string().max(8) })),
    output,
  );

  expect(schema?.properties?.constructor).toEqual({
    allOf: [
      { minLength: 3, type: "string" },
      { maxLength: 8, type: "string" },
    ],
  });
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual(output);
});

test("keeps an optional intersection operand optional after tools/list", async () => {
  const schema = z
    .object({ warehouse_a: z.number() })
    .and(z.object({ note: z.string().optional() }));
  const { result, schema: advertised } = await callIntersectionTool(schema, {
    warehouse_a: 12,
  });

  expect(advertised?.required).toEqual(["warehouse_a"]);
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ warehouse_a: 12 });
});

test("flattens a nested and a three-way intersection output", async () => {
  const schema = z
    .object({
      stock: z
        .object({ warehouse_a: z.number() })
        .and(z.object({ warehouse_b: z.number() })),
    })
    .and(z.object({ product: z.string() }))
    .and(z.object({ active: z.boolean() }));
  const output = {
    active: true,
    product: "sprocket",
    stock: { warehouse_a: 12, warehouse_b: 8 },
  };
  const { result } = await callIntersectionTool(schema, output);

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual(output);
});

test("keeps a strict intersection operand closed after tools/list", async () => {
  const { result, schema } = await callIntersectionTool(
    z
      .strictObject({ warehouse_a: z.number() })
      .and(z.object({ note: z.string().optional() })),
    { warehouse_a: 12 },
  );

  expect(schema?.additionalProperties).toBe(false);
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ warehouse_a: 12 });
});

test("agrees with a shared property across intersection operands", async () => {
  const shared = z.object({ site: z.string() });
  const schema = z
    .object({ stock: shared, warehouse_a: z.number() })
    .and(z.object({ picked: shared }));
  const output = {
    picked: { site: "north" },
    stock: { site: "north" },
    warehouse_a: 12,
  };
  const { result } = await callIntersectionTool(schema, output);

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual(output);
});

test.each([
  {
    name: "a field pipeline",
    output: { n: "abcd" },
    schema: z3.object({
      n: z3
        .string()
        .transform((value) => value.length)
        .pipe(z3.number()),
    }),
  },
  {
    name: "an object pipeline",
    output: { raw: "abcd" },
    schema: z3
      .object({ raw: z3.string() })
      .transform(({ raw }) => ({ n: raw.length }))
      .pipe(z3.object({ n: z3.number() })),
  },
])(
  "advertises the parsed output of $name in Zod 3",
  async ({ output, schema: outputSchema }) => {
    const { result, schema } = await callDiscoveredTool(outputSchema, output);

    expect(schema?.properties?.n).toEqual({ type: "number" });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual({ n: 4 });
  },
);

test("advertises the parsed output of an ArkType pipeline", async () => {
  const outputSchema = type({ n: "string" })
    .pipe(({ n }) => ({ n: n.length }))
    .to({ n: "number" });
  const { result, schema } = await callDiscoveredTool(outputSchema, {
    n: "abcd",
  });

  expect(schema?.properties?.n).toEqual({ type: "number" });
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ n: 4 });
});

test("lists a defaulted ArkType field as required in the output schema", async () => {
  const { result, schema } = await callDiscoveredTool(
    type({ n: "number = 4" }),
    {},
  );

  expect(schema?.required).toEqual(["n"]);
  expect(result.structuredContent).toEqual({ n: 4 });
});

test("leaves a Zod 3 transform unconstrained but keeps a refinement's type", async () => {
  const { result, schema } = await callDiscoveredTool(
    z3.object({
      n: z3.string().transform((value) => value.length),
      s: z3.string().refine((value) => value.length > 0),
    }),
    { n: "abcd", s: "x" },
  );

  expect(schema?.properties).toEqual({ n: {}, s: { type: "string" } });
  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual({ n: 4, s: "x" });
});

test("lists a tool whose output schema has a Zod registry id", async () => {
  const warehouse = z
    .object({ id: z.string(), stock: z.number() })
    .meta({ id: "OutputWarehouse" });
  const output = {
    from: { id: "a", stock: 1 },
    to: { id: "b", stock: 2 },
  };
  const { result, schema } = await callDiscoveredTool(
    z.object({ from: warehouse, to: warehouse }).meta({ id: "OutputTransfer" }),
    output,
  );

  expect(result.isError).toBeFalsy();
  expect(result.structuredContent).toEqual(output);
  expect(schema).not.toHaveProperty("id");
  // Only the keyword goes: a property named `id` is still described.
  expect(schema).toMatchObject({
    definitions: {
      OutputWarehouse: { properties: { id: { type: "string" } } },
    },
  });
});
