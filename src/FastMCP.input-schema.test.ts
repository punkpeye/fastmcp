import type { StandardSchemaV1 } from "@standard-schema/spec";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Ajv } from "ajv";
import { type } from "arktype";
import { expect, test } from "vitest";
import { toJsonSchema } from "xsschema";
import { z } from "zod";
import { z as z3 } from "zod/v3";

import { FastMCP, jsonSchemaAdapter } from "./FastMCP.js";
import { objectRootSchema } from "./strictInputSchema.js";

const objectBranches = [
  z.object({ kind: z.literal("a"), n: z.number() }),
  z.object({ kind: z.literal("b"), s: z.string() }),
] as const;

const objectValues = [
  { kind: "a", n: 1 },
  { kind: "b", s: "ok" },
];
const repeatedBranch = z3.object({ kind: z3.literal("a"), n: z3.number() });

// The adapter's descriptor type expects a string, but union roots can omit
// the type or use an array of types.
const unionAdapter = (
  schema: Omit<Parameters<typeof jsonSchemaAdapter>[0], "type">,
) => jsonSchemaAdapter(schema as Parameters<typeof jsonSchemaAdapter>[0]);

test.each(
  [
    {
      acceptsExtra: false,
      name: "a discriminated union",
      schema: z.discriminatedUnion("kind", objectBranches),
    },
    {
      acceptsExtra: false,
      name: "an object union",
      schema: z.union(objectBranches),
    },
    {
      acceptsExtra: false,
      name: "a oneOf object union",
      schema: jsonSchemaAdapter({
        oneOf: objectBranches.map((branch) => z.toJSONSchema(branch)),
        type: "object",
      }),
    },
    {
      acceptsExtra: true,
      name: "a loose object union",
      schema: z.union([objectBranches[0].loose(), objectBranches[1].loose()]),
    },
    {
      acceptsExtra: false,
      name: "a nested Zod 4 object union",
      schema: z.union([
        objectBranches[0],
        z.union([
          objectBranches[1],
          z.object({ flag: z.boolean(), kind: z.literal("c") }),
        ]),
      ]),
      values: [...objectValues, { flag: true, kind: "c" }],
    },
    {
      acceptsExtra: false,
      name: "a nested Zod 3 object union",
      schema: z3.union([
        repeatedBranch,
        z3.union([
          z3.object({ kind: z3.literal("b"), s: z3.string() }),
          z3.object({ flag: z3.boolean(), kind: z3.literal("c") }),
        ]),
      ]),
      values: [...objectValues, { flag: true, kind: "c" }],
    },
    {
      acceptsExtra: false,
      name: "a Zod 3 local $ref branch union",
      schema: z3.union([repeatedBranch, repeatedBranch]),
      values: [objectValues[0]],
    },
    {
      acceptsExtra: false,
      name: "a oneOf object union without a root type",
      schema: unionAdapter({
        oneOf: objectBranches.map((branch) => z.toJSONSchema(branch)),
      }),
    },
    {
      acceptsExtra: false,
      name: "an object-only oneOf beside a mixed anyOf",
      schema: unionAdapter({
        anyOf: [
          ...objectBranches.map((branch) => z.toJSONSchema(branch)),
          { type: "string" },
        ],
        oneOf: objectBranches.map((branch) => z.toJSONSchema(branch)),
      }),
    },
    {
      acceptsExtra: false,
      name: "a percent-encoded local $ref branch union",
      schema: unionAdapter({
        anyOf: [
          { $ref: "#%2Fdefinitions%2Fa" },
          { $ref: "#%2Fdefinitions%2Fb" },
        ],
        definitions: {
          a: z.toJSONSchema(objectBranches[0]),
          b: z.toJSONSchema(objectBranches[1]),
        },
      }),
    },
    {
      acceptsExtra: false,
      name: "an object union with both combinators",
      schema: unionAdapter({
        anyOf: objectBranches.map((branch) => z.toJSONSchema(branch)),
        oneOf: [
          { oneOf: objectBranches.map((branch) => z.toJSONSchema(branch)) },
        ],
      }),
    },
  ].flatMap((entry) =>
    (["parameters", "outputSchema"] as const).map((field) => ({
      ...entry,
      field,
      values: entry.values ?? objectValues,
    })),
  ),
)(
  "lists and calls $name as $field",
  async ({ acceptsExtra, field, schema, values }) => {
    const server = new FastMCP({ name: "Unions", version: "1.0.0" });
    let output: Record<string, unknown> = { kind: "a", n: 1 };
    server.addTool({
      execute: async (args) =>
        field === "parameters" ? JSON.stringify(args) : output,
      [field]: schema,
      name: "union",
    });
    server.addTool({
      execute: async () => "ok",
      name: "plain",
      parameters: z.object({ message: z.string() }),
    });

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "unions-client", version: "1.0.0" });

    try {
      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name)).toEqual(["union", "plain"]);
      expect(tools[1].inputSchema).toEqual({
        $schema: "http://json-schema.org/draft-07/schema#",
        additionalProperties: false,
        properties: { message: { type: "string" } },
        required: ["message"],
        type: "object",
      });
      const advertised =
        tools[0][field === "parameters" ? "inputSchema" : field];
      expect(advertised?.type).toBe("object");
      expect(advertised?.properties).toBeUndefined();
      expect(advertised?.additionalProperties).toBeUndefined();
      expect(advertised).toMatchObject(await toJsonSchema(schema));
      // Both branch shapes must remain usable after discovery.
      for (const value of values) {
        expect(acceptsArguments(advertised!, value)).toBe(true);
        expect(acceptsArguments(advertised!, { ...value, extra: true })).toBe(
          acceptsExtra,
        );
        output = value;
        const result = await client.callTool({
          arguments: value,
          name: "union",
        });
        expect(result.isError).toBeFalsy();
        if (field === "parameters") {
          expect(result.content).toEqual([
            { text: JSON.stringify(value), type: "text" },
          ]);
        } else {
          // listTools installs the SDK's output validator before this call.
          expect(result.structuredContent).toEqual(value);
        }
      }
      expect(acceptsArguments(advertised!, { kind: "a", n: "wrong" })).toBe(
        false,
      );
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

const listInputSchema = async (parameters: StandardSchemaV1) => {
  const server = new FastMCP({ name: "Labels", version: "1.0.0" });
  server.addTool({
    execute: async (args) => JSON.stringify(args),
    name: "setLabels",
    parameters,
  });

  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "labels-client", version: "1.0.0" });

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    const { tools } = await client.listTools();
    return tools[0].inputSchema;
  } finally {
    await client.close();
    await server.stop();
  }
};

const acceptsArguments = (schema: object, args: unknown) =>
  new Ajv({ strict: false }).validate(schema, args);

test.each([{ type: "object" }, { type: ["object"] }])(
  "lists boolean property schemas with type $type",
  async ({ type }) => {
    const advertised = await listInputSchema(
      unionAdapter({ properties: { allowed: true, forbidden: false }, type }),
    );
    expect(acceptsArguments(advertised, { allowed: 1 })).toBe(true);
    expect(acceptsArguments(advertised, { forbidden: 1 })).toBe(false);
  },
);

test.each([
  { field: { type: ["string", "null"] }, name: "a nullable field" },
  { field: { $ref: "#" }, name: "a recursive field" },
])("lists and calls a nullable object with $name", async ({ field }) => {
  const schema = unionAdapter({
    properties: { next: field },
    required: ["next"],
    type: ["null", "object"],
  });
  const server = new FastMCP({ name: "Labels", version: "1.0.0" });
  server.addTool({
    execute: async () => ({ next: null }),
    name: "setLabel",
    outputSchema: schema,
    parameters: schema,
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "labels-client", version: "1.0.0" });

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    const { tools } = await client.listTools();
    const result = await client.callTool({
      arguments: { next: null },
      name: "setLabel",
    });
    expect(result.structuredContent).toEqual({ next: null });
    expect(tools.map((tool) => tool.name)).toEqual(["setLabel"]);
    const { inputSchema, outputSchema } = tools[0];
    for (const advertised of [inputSchema, outputSchema!]) {
      expect(advertised.type).toBe("object");
      expect(acceptsArguments(advertised, { next: null })).toBe(true);
      expect(acceptsArguments(advertised, { next: 1 })).toBe(false);
      expect(acceptsArguments(advertised, {})).toBe(false);
    }
    const extra = { extra: true, next: null };
    expect(acceptsArguments(inputSchema, extra)).toBe(false);
    expect(acceptsArguments(outputSchema!, extra)).toBe(true);
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  {
    args: { cursor: "c1", limit: 10 },
    name: "a Zod 4 intersection",
    parameters: z.intersection(
      z.object({ cursor: z.string() }),
      z.object({ limit: z.number() }),
    ),
  },
  {
    args: { cursor: "c1", limit: 10 },
    name: "a Zod 4 intersection with a union operand",
    parameters: z
      .union([
        z.object({ cursor: z.string() }),
        z.object({ offset: z.number() }),
      ])
      .and(z.object({ limit: z.number() })),
  },
])("lists and calls $name parameters", async ({ args, parameters }) => {
  const server = new FastMCP({ name: "Intersections", version: "1.0.0" });
  server.addTool({
    execute: async (value) => JSON.stringify(value),
    name: "pagination",
    parameters,
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "intersections-client", version: "1.0.0" });

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    const schema = (await client.listTools()).tools[0].inputSchema;
    expect(parameters.safeParse(args).success).toBe(true);
    expect(acceptsArguments(schema, args)).toBe(true);
    expect(acceptsArguments(schema, { ...args, limit: "wrong" })).toBe(false);
    expect(
      await client.callTool({ arguments: args, name: "pagination" }),
    ).toEqual({ content: [{ text: JSON.stringify(args), type: "text" }] });
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each(["before", "after"])(
  "keeps nested and reused objects closed %s an intersection occurrence",
  async (order) => {
    const shared = z.object({ details: z.object({ name: z.string() }) });
    const ordinary = z.array(shared);
    const intersection = shared.and(z.object({ count: z.number() }));
    const entries = [
      ["ordinary", ordinary],
      ["intersection", intersection],
    ] as const;
    const schema = await listInputSchema(
      z.object(
        Object.fromEntries(
          order === "before" ? entries : [...entries].reverse(),
        ),
      ),
    );
    const args = {
      intersection: { count: 1, details: { name: "Alice" } },
      ordinary: [{ details: { name: "Alice" } }],
    };

    expect(acceptsArguments(schema, args)).toBe(true);
    expect(
      acceptsArguments(schema, {
        ...args,
        intersection: { count: 1, details: { extra: true, name: "Alice" } },
      }),
    ).toBe(false);
    expect(
      acceptsArguments(schema, {
        ...args,
        ordinary: [{ details: { name: "Alice" }, extra: true }],
      }),
    ).toBe(false);
  },
);

test("keeps a deliberately strict intersection operand closed", async () => {
  const parameters = z
    .object({ name: z.string() })
    .strict()
    .and(z.object({ count: z.number().optional() }));
  const schema = await listInputSchema(parameters);

  expect(schema.allOf).toMatchObject([{ additionalProperties: false }, {}]);
  expect(acceptsArguments(schema, { name: "Alice" })).toBe(true);
  const extra = { count: 1, name: "Alice" };
  expect(parameters.safeParse(extra).success).toBe(false);
  expect(acceptsArguments(schema, extra)).toBe(false);
});

test("keeps a referenced operand's ordinary occurrences closed", async () => {
  type Shared = {
    children?: Shared[];
    combinedChildren?: ({ count: number } & Shared)[];
    details: { name: string };
  };
  const shared: z.ZodType<Shared> = z.object({
    get children() {
      return z.array(shared).optional();
    },
    get combinedChildren() {
      return z.array(shared.and(z.object({ count: z.number() }))).optional();
    },
    details: z.object({ name: z.string() }),
  });
  const schema = await listInputSchema(
    z.object({
      combined: shared.and(z.object({ count: z.number() })),
      ordinary: z.array(shared),
    }),
  );
  const value = { details: { name: "Alice" } };
  const args = {
    combined: {
      ...value,
      combinedChildren: [
        { ...value, combinedChildren: [{ ...value, count: 3 }], count: 2 },
      ],
      count: 1,
    },
    ordinary: [value],
  };

  expect(acceptsArguments(schema, args)).toBe(true);
  expect(
    acceptsArguments(schema, {
      ...args,
      ordinary: [{ ...value, extra: true }],
    }),
  ).toBe(false);
  expect(
    acceptsArguments(schema, {
      ...args,
      combined: { ...args.combined, children: [{ ...value, extra: true }] },
    }),
  ).toBe(false);
});

test.each([
  {
    name: "a description",
    wrap: (schema: z.ZodType) => schema.describe("Recursive input"),
  },
  {
    name: "a default",
    wrap: (schema: z.ZodType) => schema.default({ name: "Alice" }),
  },
])("keeps a recursive object closed with $name", async ({ wrap }) => {
  const shared = z.object({
    get children() {
      return z.array(shared).optional();
    },
    name: z.string(),
  });
  const schema = await listInputSchema(z.object({ value: wrap(shared) }));

  expect(acceptsArguments(schema, { value: { name: "Alice" } })).toBe(true);
  expect(
    acceptsArguments(schema, { value: { extra: true, name: "Alice" } }),
  ).toBe(false);
});

// Zod 4.3+ converts a `looseRecord` with a regex key to `patternProperties`.
// The Zod this repo pins predates it, so the keyword is attached by hand.
test("closes objects under patternProperties", async () => {
  const schema = await listInputSchema(
    z.object({
      values: z.object({}).meta({
        patternProperties: {
          "^x-": { properties: { a: { type: "string" } }, type: "object" },
        },
      }),
    }),
  );

  expect(acceptsArguments(schema, { values: { "x-k": { a: "v" } } })).toBe(
    true,
  );
  expect(
    acceptsArguments(schema, { values: { "x-k": { a: "v", extra: true } } }),
  ).toBe(false);
});

test("does not close an object that allows unevaluated properties", async () => {
  const parameters = jsonSchemaAdapter({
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
  });
  const server = new FastMCP({ name: "Unevaluated", version: "1.0.0" });
  server.addTool({
    execute: async (args) => JSON.stringify(args),
    name: "create",
    parameters,
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "unevaluated-client", version: "1.0.0" });

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    const advertised = (await client.listTools()).tools[0].inputSchema;
    const validate = jsonSchemaAdapter(advertised)["~standard"].validate;
    const stringExtra = { meta: { id: "1", sku: "a" }, name: "lamp" };
    const numberExtra = { meta: { id: "1", sku: 1 }, name: "lamp" };

    expect((await validate(stringExtra)).issues).toBeUndefined();
    expect((await validate(numberExtra)).issues).toBeDefined();
    expect(
      await client.callTool({ arguments: stringExtra, name: "create" }),
    ).toMatchObject({
      content: [{ text: JSON.stringify(stringExtra), type: "text" }],
    });
    expect(
      await client.callTool({ arguments: numberExtra, name: "create" }),
    ).toMatchObject({ isError: true });
  } finally {
    await client.close();
    await server.stop();
  }
});

test("unevaluatedProperties false still rejects extra keys", async () => {
  const schema = await listInputSchema(
    jsonSchemaAdapter({
      properties: { name: { type: "string" } },
      required: ["name"],
      type: "object",
      unevaluatedProperties: false,
    }),
  );

  expect(acceptsArguments(schema, { name: "lamp" })).toBe(true);
  expect(acceptsArguments(schema, { extra: "no", name: "lamp" })).toBe(false);
});

test.each([
  {
    name: "an object inside array items",
    schema: {
      properties: {
        tags: {
          items: { properties: { a: { type: "string" } }, type: "object" },
          type: "array",
        },
      },
      type: "object",
    },
    withExtra: { tags: [{ a: "v", extra: true }] },
    withoutExtra: { tags: [{ a: "v" }] },
  },
  {
    name: "an object under patternProperties",
    schema: {
      properties: {
        values: {
          patternProperties: {
            "^x-": { properties: { a: { type: "string" } }, type: "object" },
          },
          type: "object",
        },
      },
      type: "object",
    },
    withExtra: { values: { "x-k": { a: "v", extra: true } } },
    withoutExtra: { values: { "x-k": { a: "v" } } },
  },
  {
    name: "an object inside a schema-valued additionalProperties",
    schema: {
      additionalProperties: {
        properties: { a: { type: "string" } },
        type: "object",
      },
      type: "object",
    },
    withExtra: { anything: { a: "v", extra: true } },
    withoutExtra: { anything: { a: "v" } },
  },
])(
  "closes $name like every other input object",
  async ({ schema, withExtra, withoutExtra }) => {
    const advertised = await listInputSchema(jsonSchemaAdapter(schema));
    expect(acceptsArguments(advertised, withoutExtra)).toBe(true);
    expect(acceptsArguments(advertised, withExtra)).toBe(false);
  },
);

test.each([
  { type: ["null", "object"] },
  { type: ["object"] },
  { type: ["object", "null"] },
])("closes a nested object whose type is $type", async ({ type }) => {
  const advertised = await listInputSchema(
    unionAdapter({
      properties: {
        address: {
          properties: { city: { type: "string" } },
          required: ["city"],
          type,
        },
      },
      type: "object",
    }),
  );

  expect(advertised.properties?.address).toMatchObject({
    additionalProperties: false,
  });
  expect(acceptsArguments(advertised, { address: { city: "X" } })).toBe(true);
  expect(
    acceptsArguments(advertised, { address: { city: "X", extra: true } }),
  ).toBe(false);
  expect(acceptsArguments(advertised, { address: null })).toBe(
    type.includes("null"),
  );
});

test.each([
  {
    acceptsExtra: true,
    name: "allOf",
    schema: {
      allOf: [
        { properties: { name: { type: "string" } }, required: ["name"] },
        {
          properties: { age: { minimum: 0, type: "integer" } },
          required: ["age"],
        },
      ],
      type: "object",
    },
  },
  {
    acceptsExtra: false,
    name: "a root $ref",
    schema: {
      $defs: {
        person: {
          additionalProperties: false,
          properties: {
            age: { minimum: 0, type: "integer" },
            name: { type: "string" },
          },
          required: ["name", "age"],
          type: "object",
        },
      },
      $ref: "#/$defs/person",
      type: "object",
    },
  },
  ...(["allOf", "anyOf", "oneOf"] as const).map((keyword) => ({
    acceptsExtra: true,
    name: `${keyword} with root properties`,
    schema: {
      [keyword]: [
        {
          properties: { age: { minimum: 0, type: "integer" } },
          required: ["age"],
        },
      ],
      properties: { name: { type: "string" } },
      required: ["name"],
      type: "object",
    },
  })),
  {
    acceptsExtra: true,
    name: "a root $ref with root properties",
    schema: {
      $defs: {
        extension: {
          properties: { age: { minimum: 0, type: "integer" } },
          required: ["age"],
          type: "object",
        },
      },
      $ref: "#/$defs/extension",
      properties: { name: { type: "string" } },
      required: ["name"],
      type: "object",
    },
  },
])("advertises usable $name parameters", async ({ acceptsExtra, schema }) => {
  const server = new FastMCP({ name: "Composed inputs", version: "1.0.0" });
  server.addTool({
    execute: async (args) => JSON.stringify(args),
    name: "person",
    parameters: jsonSchemaAdapter(schema),
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({
    name: "composed-inputs-client",
    version: "1.0.0",
  });

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    const advertised = (await client.listTools()).tools[0].inputSchema;
    const args = { age: 20, name: "Alice" };
    expect(acceptsArguments(advertised, args)).toBe(true);
    expect(acceptsArguments(advertised, { ...args, extra: true })).toBe(
      acceptsExtra,
    );
    for (const invalid of [
      { name: "Alice" },
      { age: -1, name: "Alice" },
      { age: 20, name: 42 },
    ]) {
      expect(acceptsArguments(advertised, invalid)).toBe(false);
      expect(
        await client.callTool({ arguments: invalid, name: "person" }),
      ).toMatchObject({ isError: true });
    }
    expect(await client.callTool({ arguments: args, name: "person" })).toEqual({
      content: [{ text: JSON.stringify(args), type: "text" }],
    });
    expect(advertised).toEqual(schema);
  } finally {
    await client.close();
    await server.stop();
  }
});

test.each([
  {
    keyword: "allOf",
    schema: {
      properties: {
        plain: {
          properties: { label: { type: "string" } },
          required: ["label"],
          type: "object",
        },
        value: {
          allOf: [
            {
              properties: { age: { minimum: 0, type: "integer" } },
              required: ["age"],
              type: "object",
            },
          ],
          properties: {
            meta: {
              properties: { tag: { type: "string" } },
              required: ["tag"],
              type: "object",
            },
            name: { type: "string" },
          },
          required: ["name"],
          type: "object",
        },
      },
      required: ["plain", "value"],
      type: "object",
    },
    valid: [{ plain: { label: "ok" }, value: { age: 30, name: "Alice" } }],
  },
  {
    keyword: "$ref with target $id",
    schema: {
      $defs: {
        age: {
          $id: "https://example.test/schemas/age",
          properties: { age: { minimum: 0, type: "integer" } },
          required: ["age"],
          type: "object",
        },
      },
      $schema: "https://json-schema.org/draft/2020-12/schema",
      properties: {
        plain: {
          properties: { label: { type: "string" } },
          required: ["label"],
          type: "object",
        },
        value: {
          $ref: "#/$defs/age",
          properties: { name: { type: "string" } },
          required: ["name"],
          type: "object",
        },
      },
      required: ["plain", "value"],
      type: "object",
    },
    valid: [{ plain: { label: "ok" }, value: { age: 30, name: "Alice" } }],
  },
  {
    keyword: "inline if",
    schema: {
      properties: {
        plain: {
          properties: { label: { type: "string" } },
          required: ["label"],
          type: "object",
        },
        value: {
          else: {
            properties: { phone: { type: "string" } },
            required: ["phone"],
          },
          if: {
            properties: { kind: { const: "email" } },
            required: ["kind"],
            type: "object",
          },
          properties: { kind: { enum: ["email", "sms"] } },
          required: ["kind"],
          then: {
            properties: { address: { type: "string" } },
            required: ["address"],
          },
          type: "object",
        },
      },
      required: ["plain", "value"],
      type: "object",
    },
    valid: [
      {
        plain: { label: "ok" },
        value: { address: "alice@example.test", kind: "email" },
      },
      { plain: { label: "ok" }, value: { kind: "sms", phone: "5550100" } },
    ],
  },
  {
    keyword: "referenced if predicate",
    schema: {
      $defs: {
        isEmail: {
          properties: { kind: { const: "email" } },
          required: ["kind"],
          type: "object",
        },
      },
      $schema: "https://json-schema.org/draft/2020-12/schema",
      properties: {
        plain: {
          properties: { label: { type: "string" } },
          required: ["label"],
          type: "object",
        },
        value: {
          else: {
            properties: { phone: { type: "string" } },
            required: ["phone"],
          },
          if: { $ref: "#/$defs/isEmail" },
          properties: { kind: { enum: ["email", "sms"] } },
          required: ["kind"],
          then: {
            properties: { address: { type: "string" } },
            required: ["address"],
          },
          type: "object",
        },
      },
      required: ["plain", "value"],
      type: "object",
    },
    valid: [
      {
        plain: { label: "ok" },
        value: { address: "alice@example.test", kind: "email" },
      },
      { plain: { label: "ok" }, value: { kind: "sms", phone: "5550100" } },
    ],
  },
  ...(
    [
      ["dependentSchemas", "https://json-schema.org/draft/2020-12/schema"],
      ["dependencies", undefined],
    ] as const
  ).map(([keyword, $schema]) => ({
    keyword,
    schema: {
      ...($schema ? { $schema } : {}),
      properties: {
        plain: {
          properties: { label: { type: "string" } },
          required: ["label"],
          type: "object",
        },
        value: {
          [keyword]: {
            card: {
              properties: {
                billing: {
                  properties: { street: { type: "string" } },
                  type: "object",
                },
              },
              required: ["billing"],
            },
          },
          properties: { card: { type: "string" } },
          type: "object",
        },
      },
      required: ["plain", "value"],
      type: "object",
    },
    valid: [
      {
        plain: { label: "ok" },
        value: { billing: { street: "Main St" }, card: "4242" },
      },
      { plain: { label: "ok" }, value: {} },
    ],
  })),
])(
  "preserves nested composition and keeps ordinary nested objects closed ($keyword)",
  async ({ schema, valid }) => {
    const { Ajv2020 } = await import("ajv/dist/2020.js");
    const server = new FastMCP({
      name: "Nested Composition",
      version: "1.0.0",
    });
    server.addTool({
      execute: async (args) => JSON.stringify(args),
      name: "echo",
      parameters: jsonSchemaAdapter(schema),
    });
    const client = new Client({
      name: "nested-composition-client",
      version: "1.0.0",
    });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    try {
      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);
      const {
        tools: [echo],
      } = await client.listTools();
      const validate = new Ajv2020({ strict: false }).compile(echo.inputSchema);

      for (const args of valid) {
        expect(validate(args), JSON.stringify(validate.errors)).toBe(true);
        const result = await client.callTool({ arguments: args, name: "echo" });
        expect(result.isError).toBeFalsy();
      }
      expect(
        validate({ ...valid[0], plain: { extra: true, label: "ok" } }),
      ).toBe(false);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

const metaObject = {
  properties: { tag: { type: "string" } },
  type: "object",
};

test.each([
  {
    accepted: [{ value: { age: 1, meta: { tag: "t" }, name: "a" } }],
    name: "an allOf branch",
    rejected: [{ value: { age: 1, meta: { extra: true }, name: "a" } }],
    schema: {
      properties: {
        value: {
          allOf: [
            {
              properties: { age: { type: "integer" }, meta: metaObject },
              type: "object",
            },
          ],
          properties: { name: { type: "string" } },
          type: "object",
        },
      },
      type: "object",
    },
  },
  {
    accepted: [{ value: { age: 1, meta: { tag: "t" }, name: "a" } }],
    name: "the properties of an object with allOf",
    rejected: [{ value: { age: 1, meta: { extra: true }, name: "a" } }],
    schema: {
      properties: {
        value: {
          allOf: [{ properties: { age: { type: "integer" } }, type: "object" }],
          properties: { meta: metaObject, name: { type: "string" } },
          type: "object",
        },
      },
      type: "object",
    },
  },
  {
    accepted: [{ value: { meta: { tag: "t" } } }, { value: null }],
    name: "an anyOf branch",
    rejected: [{ value: { meta: { extra: true } } }],
    schema: {
      properties: {
        value: {
          anyOf: [
            { properties: { meta: metaObject }, type: "object" },
            { type: "null" },
          ],
        },
      },
      type: "object",
    },
  },
  {
    accepted: [
      { value: { kind: "a", meta: { tag: "t" } } },
      { value: { kind: "b", meta: { tag: "t" } } },
    ],
    name: "then and else",
    rejected: [
      { value: { kind: "a", meta: { extra: true } } },
      { value: { kind: "b", meta: { extra: true } } },
    ],
    schema: {
      properties: {
        value: {
          else: { properties: { meta: metaObject }, type: "object" },
          if: {
            properties: { kind: { const: "a" } },
            required: ["kind"],
          },
          properties: { kind: { enum: ["a", "b"] } },
          required: ["kind"],
          then: { properties: { meta: metaObject }, type: "object" },
          type: "object",
        },
      },
      type: "object",
    },
  },
  {
    accepted: [{ value: { card: "4242", meta: { tag: "t" } } }, { value: {} }],
    name: "a dependent schema",
    rejected: [{ value: { card: "4242", meta: { extra: true } } }],
    schema: {
      properties: {
        value: {
          dependencies: {
            card: { properties: { meta: metaObject }, required: ["meta"] },
          },
          properties: { card: { type: "string" } },
          type: "object",
        },
      },
      type: "object",
    },
  },
  {
    accepted: [{ age: 1, meta: { tag: "t" }, name: "a" }],
    name: "a root with allOf",
    rejected: [{ age: 1, meta: { extra: true }, name: "a" }],
    schema: {
      allOf: [{ properties: { age: { type: "integer" } }, type: "object" }],
      properties: { meta: metaObject, name: { type: "string" } },
      type: "object",
    },
  },
])(
  "closes ordinary objects inside $name, but not the composed objects",
  async ({ accepted, rejected, schema }) => {
    const advertised = await listInputSchema(jsonSchemaAdapter(schema));

    for (const args of accepted) {
      expect(acceptsArguments(advertised, args), JSON.stringify(args)).toBe(
        true,
      );
    }
    for (const args of rejected) {
      expect(acceptsArguments(advertised, args), JSON.stringify(args)).toBe(
        false,
      );
    }
  },
);

test.each([
  {
    name: "a union that also admits a string",
    parameters: z.union([...objectBranches, z.string()]),
  },
  {
    name: "a nullable union",
    parameters: z.union(objectBranches).nullable(),
  },
])("lists $name with an object root", async ({ parameters }) => {
  const schema = await listInputSchema(parameters);
  expect(schema.type).toBe("object");
  for (const value of objectValues) {
    expect(acceptsArguments(schema, value)).toBe(true);
  }
});

test("keeps a root type the schema states", () => {
  expect(objectRootSchema({ type: "array" })).toEqual({ type: "array" });
});

test.each(
  [
    {
      args: (value: unknown) => ({ value: [value] }),
      name: "arrays",
      parameters: (value: z.ZodType) => z.object({ value: z.array(value) }),
    },
    {
      args: (value: unknown) => ({ value }),
      name: "unions",
      parameters: (value: z.ZodType) =>
        z.object({ value: z.union([value, z.string()]) }),
    },
    {
      args: (value: unknown) => ({ value: { entry: value } }),
      name: "record values",
      parameters: (value: z.ZodType) =>
        z.object({ value: z.record(z.string(), value) }),
    },
  ].flatMap(({ args, name, parameters }) =>
    [
      {
        acceptsExtra: false,
        acceptsNumberExtra: false,
        kind: "ordinary objects",
        object: z.object({ name: z.string() }),
      },
      {
        acceptsExtra: true,
        acceptsNumberExtra: true,
        kind: "explicitly loose objects",
        object: z.looseObject({ name: z.string() }),
      },
      {
        acceptsExtra: true,
        acceptsNumberExtra: false,
        kind: "objects with typed catchalls",
        object: z.object({ name: z.string() }).catchall(z.string()),
      },
    ].map(({ object, ...control }) => ({
      ...control,
      args,
      name,
      parameters: parameters(object),
    })),
  ),
)(
  "preserves $kind inside $name in input schemas",
  async ({ acceptsExtra, acceptsNumberExtra, args, parameters }) => {
    const schema = await listInputSchema(parameters);

    expect(acceptsArguments(schema, args({ name: "a" }))).toBe(true);
    expect(acceptsArguments(schema, args({ name: 42 }))).toBe(false);
    expect(
      acceptsArguments(schema, args({ extra: "allowed", name: "a" })),
    ).toBe(acceptsExtra);
    expect(acceptsArguments(schema, args({ extra: 42, name: "a" }))).toBe(
      acceptsNumberExtra,
    );
  },
);

test.each([
  {
    args: { n: "abcd" },
    expected: { n: 4 },
    fieldSchema: { type: "string" },
    name: "a transform",
    parameters: z.object({ n: z.string().transform((value) => value.length) }),
    required: ["n"],
  },
  {
    args: {},
    expected: { n: 5 },
    fieldSchema: { default: 5, type: "number" },
    name: "a default",
    parameters: z.object({ n: z.number().default(5) }),
    required: undefined,
  },
])(
  "lists and calls a tool with $name alongside a plain tool",
  async ({ args, expected, fieldSchema, parameters, required }) => {
    const server = new FastMCP({ name: "Inputs", version: "1.0.0" });
    server.addTool({
      execute: async (value) => JSON.stringify(value),
      name: "converted",
      parameters,
    });
    server.addTool({
      execute: async ({ message }) => message,
      name: "plain",
      parameters: z.object({ message: z.string() }),
    });

    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "inputs-client", version: "1.0.0" });

    try {
      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name)).toEqual(["converted", "plain"]);
      const schema = tools[0].inputSchema;
      expect(schema.$schema).toBe("http://json-schema.org/draft-07/schema#");
      expect(schema.properties?.n).toMatchObject(fieldSchema);
      expect(schema.required).toEqual(required);
      expect(schema.additionalProperties).toBe(false);
      expect(acceptsArguments(schema, args)).toBe(true);

      const result = await client.callTool({
        arguments: args,
        name: "converted",
      });
      expect(result.isError).toBeFalsy();
      expect(result.content).toEqual([
        { text: JSON.stringify(expected), type: "text" },
      ]);
      const plainResult = await client.callTool({
        arguments: { message: "ok" },
        name: "plain",
      });
      expect(plainResult.isError).toBeFalsy();
      expect(plainResult.content).toEqual([{ text: "ok", type: "text" }]);
    } finally {
      await client.close();
      await server.stop();
    }
  },
);

test.each([
  {
    args: { labels: { environment: "staging", team: "infra" } },
    name: "a record",
    parameters: z.object({ labels: z.record(z.string(), z.string()) }),
  },
  {
    args: { labels: { environment: "staging", team: "infra" } },
    name: "an empty object with a typed catchall",
    parameters: z.object({ labels: z.object({}).catchall(z.string()) }),
  },
])(
  "advertises $name argument that accepts the keys execute receives",
  async ({ args, parameters }) => {
    const schema = await listInputSchema(parameters);

    expect(acceptsArguments(schema, args)).toBe(true);
    expect(acceptsArguments(schema, { labels: { team: 42 } })).toBe(false);
    expect(acceptsArguments(schema, { ...args, extra: true })).toBe(false);
  },
);

test("admits keys listed only in required without opening the input object", async () => {
  const input = {
    properties: { topic: { type: "string" } },
    required: ["topic", "payload"],
    type: "object",
  };
  const advertised = await listInputSchema(jsonSchemaAdapter(input));
  const args = { payload: { count: 2 }, topic: "orders" };

  expect(acceptsArguments(advertised, args)).toBe(true);
  expect(acceptsArguments(advertised, { topic: "orders" })).toBe(false);
  expect(acceptsArguments(advertised, { ...args, topic: 1 })).toBe(false);
  expect(acceptsArguments(advertised, { ...args, extra: 1 })).toBe(false);
  expect(input.properties).not.toHaveProperty("payload");
});

test("required keys keep their patternProperties and additionalProperties constraints", async () => {
  const schema = await listInputSchema(
    jsonSchemaAdapter({
      properties: {
        item: {
          additionalProperties: { type: "integer" },
          patternProperties: { "^x-": { type: "string" } },
          properties: { name: { type: "string" } },
          required: ["id", "x-tag"],
          type: "object",
        },
      },
      type: "object",
    }),
  );

  const accepts = (item: object) => acceptsArguments(schema, { item });
  expect(accepts({ id: 1, "x-tag": "new" })).toBe(true);
  expect(accepts({ id: "1", "x-tag": "new" })).toBe(false);
  expect(accepts({ id: 1, "x-tag": 2 })).toBe(false);
  expect(accepts({ "x-tag": "new" })).toBe(false);
});

test.each([{ additionalProperties: false }, { unevaluatedProperties: false }])(
  "a required key cannot override an explicit restriction (%j)",
  async (restriction) => {
    const schema = await listInputSchema(
      jsonSchemaAdapter({ ...restriction, required: ["id"], type: "object" }),
    );

    expect(acceptsArguments(schema, { id: 1 })).toBe(false);
  },
);

test("keeps objects with declared properties closed", async () => {
  const schema = await listInputSchema(
    z.object({
      owner: z.looseObject({ name: z.string() }),
      target: z.object({ id: z.string() }).catchall(z.string()),
    }),
  );

  expect(schema.additionalProperties).toBe(false);
  expect(schema.properties?.owner).toMatchObject({
    additionalProperties: false,
  });
  expect(schema.properties?.target).toMatchObject({
    additionalProperties: false,
  });
});

test.each([
  { metadata: { type: "object" }, name: "a bare object" },
  {
    metadata: { additionalProperties: true, type: "object" },
    name: "an object with additionalProperties: true",
  },
])(
  "advertises a free-form argument written as $name that accepts any keys",
  async ({ metadata }) => {
    const schema = await listInputSchema(
      jsonSchemaAdapter({
        properties: { metadata, name: { type: "string" } },
        required: ["name"],
        type: "object",
      }),
    );

    expect(
      acceptsArguments(schema, { metadata: { team: "infra" }, name: "a" }),
    ).toBe(true);
    expect(acceptsArguments(schema, { extra: true, name: "a" })).toBe(false);
  },
);

test("keeps an object that declares no keys closed", async () => {
  const schema = await listInputSchema(
    jsonSchemaAdapter({
      properties: { options: { properties: {}, type: "object" } },
      type: "object",
    }),
  );

  expect(acceptsArguments(schema, { options: {} })).toBe(true);
  expect(acceptsArguments(schema, { options: { team: "infra" } })).toBe(false);
});

test.each([
  { name: "ArkType's", parameters: type({}) },
  {
    name: "a plain JSON Schema",
    parameters: jsonSchemaAdapter({ type: "object" }),
  },
])(
  "keeps $name bare top-level object closed, as a tool without arguments",
  async ({ parameters }) => {
    const schema = await listInputSchema(parameters);

    expect(schema.additionalProperties).toBe(false);
  },
);

test("does not throw URIError when an intersection references a schema id containing an unescaped percent sign", async () => {
  const shared = z.object({ a: z.string() }).meta({ id: "100%" });
  const schema = await listInputSchema(
    z.object({
      combined: z.intersection(shared, z.object({ b: z.string() })),
    }),
  );

  expect(schema.additionalProperties).toBe(false);
  expect(schema.properties?.combined).toBeDefined();
  expect(acceptsArguments(schema, { combined: { a: "x", b: "y" } })).toBe(true);
});
