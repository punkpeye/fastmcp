import { expect, test } from "vitest";

import type {
  BundledOpenApiDocument,
  HttpRoute,
  OpenApiParameter,
  OpenApiResponse,
  OpenApiSchema,
} from "./types.js";

import {
  buildFlatSchema,
  buildOutputSchema,
  buildSharedDefs,
  resolveComponentRef,
  rewriteComponentRefs,
} from "./schemas.js";

function route(overrides: Partial<HttpRoute>): HttpRoute {
  return {
    deprecated: false,
    method: "post",
    parameters: [],
    path: "/x",
    tags: [],
    ...overrides,
  };
}

test("a path param and a body property with the same name: path gets suffixed, body keeps its bare name", () => {
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        { in: "path", name: "id", required: true, schema: { type: "string" } },
      ],
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { id: { type: "integer" }, name: { type: "string" } },
              required: ["id"],
              type: "object",
            },
          },
        },
        required: true,
      },
    }),
    undefined,
  );

  expect(Object.keys(flatSchema.properties!).sort()).toEqual([
    "id",
    "id__path",
    "name",
  ]);
  expect(parameterMap["id__path"]).toEqual({ in: "path", name: "id" });
  expect(parameterMap.id).toEqual({ in: "body", name: "id" });
  expect(flatSchema.required).toContain("id__path");
  expect(flatSchema.required).toContain("id"); // body's own `required: ["id"]`
});

test("no collision: names are left bare", () => {
  const { parameterMap } = buildFlatSchema(
    route({
      parameters: [{ in: "query", name: "status", schema: { type: "string" } }],
    }),
    undefined,
  );

  expect(parameterMap.status).toEqual({ in: "query", name: "status" });
});

test.each([false, true])(
  "generated parameter aliases reserve literal names, reversed=%s",
  (reversed) => {
    const parameters: OpenApiParameter[] = [
      { in: "path", name: "id", required: true, schema: { type: "string" } },
      {
        explode: false,
        in: "query",
        name: "id",
        schema: { items: { type: "string" }, type: "array" },
        style: "form",
      },
      {
        in: "query",
        name: "id__query",
        required: true,
        schema: { type: "integer" },
      },
      { in: "header", name: "id__query_2", schema: { type: "boolean" } },
    ];
    const { flatSchema, parameterMap } = buildFlatSchema(
      route({ parameters: reversed ? parameters.toReversed() : parameters }),
      undefined,
    );

    expect(flatSchema.properties).toEqual({
      id__path: { type: "string" },
      id__query: { type: "integer" },
      id__query_2: { type: "boolean" },
      id__query_3: { items: { type: "string" }, type: "array" },
    });
    expect(flatSchema.required?.toSorted()).toEqual(["id__path", "id__query"]);
    expect(parameterMap).toEqual({
      id__path: { in: "path", name: "id" },
      id__query: { in: "query", name: "id__query" },
      id__query_2: { in: "header", name: "id__query_2" },
      id__query_3: { explode: false, in: "query", name: "id", style: "form" },
    });
  },
);

test("repeated parameter name/location pairs keep distinct generated aliases", () => {
  // OpenAPI forbids these duplicates, but route normalization retains them.
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        { in: "query", name: "x", required: true },
        { in: "query", name: "x", schema: { type: "integer" } },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties).toEqual({
    x__query: { type: "string" },
    x__query_2: { type: "integer" },
  });
  expect(flatSchema.required).toEqual(["x__query"]);
  expect(parameterMap).toEqual({
    x__query: { in: "query", name: "x" },
    x__query_2: { in: "query", name: "x" },
  });
});

test.each(["path", "query", "header", "cookie"] as const)(
  "generated parameter aliases do not overwrite a body property ending in __%s",
  (location) => {
    const bodyKey = `id__${location}`;
    const otherLocation = location === "query" ? "path" : "query";
    const otherKey = `id__${otherLocation}`;
    const { flatSchema, parameterMap } = buildFlatSchema(
      route({
        parameters: [
          {
            in: location,
            name: "id",
            required: true,
            schema: { type: "string" },
          },
          {
            in: otherLocation,
            name: "id",
            required: true,
            schema: { type: "boolean" },
          },
        ],
        requestBody: {
          content: {
            "application/json": {
              schema: {
                properties: { [bodyKey]: { type: "integer" } },
                type: "object",
              },
            },
          },
        },
      }),
      undefined,
    );

    expect(flatSchema.properties).toEqual({
      [`${bodyKey}_2`]: { type: "string" },
      [bodyKey]: { type: "integer" },
      [otherKey]: { type: "boolean" },
    });
    expect(flatSchema.required?.toSorted()).toEqual(
      [`${bodyKey}_2`, otherKey].toSorted(),
    );
    expect(parameterMap).toEqual({
      [`${bodyKey}_2`]: { in: location, name: "id" },
      [bodyKey]: { in: "body", name: bodyKey },
      [otherKey]: { in: otherLocation, name: "id" },
    });
  },
);

test("an unused bare parameter name does not displace an existing generated alias", () => {
  const { parameterMap } = buildFlatSchema(
    route({
      parameters: [
        { in: "path", name: "id", required: true },
        { in: "query", name: "id" },
        { in: "query", name: "id__path" },
        { in: "header", name: "id__path" },
      ],
    }),
    undefined,
  );

  expect(parameterMap).toEqual({
    id__path: { in: "path", name: "id" },
    id__path__header: { in: "header", name: "id__path" },
    id__path__query: { in: "query", name: "id__path" },
    id__query: { in: "query", name: "id" },
  });
});

test("generated parameter aliases preserve whole-body mappings", () => {
  const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
    route({
      parameters: [
        { in: "query", name: "body", schema: { type: "string" } },
        { in: "header", name: "body__query", schema: { type: "integer" } },
      ],
      requestBody: {
        content: {
          "application/json": {
            schema: { items: { type: "string" }, type: "array" },
          },
        },
        required: true,
      },
    }),
    undefined,
  );

  expect(wholeBodyKey).toBe("body");
  expect(flatSchema.properties).toEqual({
    body: { items: { type: "string" }, type: "array" },
    body__query: { type: "integer" },
    body__query_2: { type: "string" },
  });
  expect(flatSchema.required).toEqual(["body"]);
  expect(parameterMap).toEqual({
    body: { in: "body", name: "body" },
    body__query: { in: "header", name: "body__query" },
    body__query_2: { in: "query", name: "body" },
  });
});

test("path parameters are always required, regardless of the `required` flag", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      parameters: [
        { in: "path", name: "id", schema: { type: "string" } }, // no `required: true`
      ],
    }),
    undefined,
  );

  expect(flatSchema.required).toContain("id");
});

test("a non-object request body is exposed as a single `body` property", () => {
  const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: { items: { type: "string" }, type: "array" },
          },
        },
        required: true,
      },
    }),
    undefined,
  );

  expect(wholeBodyKey).toBe("body");
  expect(parameterMap.body).toEqual({ in: "body", name: "body" });
  expect(flatSchema.properties!.body).toEqual({
    items: { type: "string" },
    type: "array",
  });
  expect(flatSchema.required).toContain("body");
});

test.each(["allOf", "anyOf", "oneOf"])(
  "a JSON body with %s keeps its own properties and composition together",
  (composition) => {
    const schema = {
      additionalProperties: false,
      [composition]: [{ required: ["name"] }],
      properties: { name: { type: "string" } },
      type: "object",
    };
    const { bodyEncoding, flatSchema, parameterMap, wholeBodyKey } =
      buildFlatSchema(
        route({
          requestBody: {
            content: { "application/json": { schema } },
            required: true,
          },
        }),
        undefined,
      );

    expect(bodyEncoding).toBe("json");
    expect(wholeBodyKey).toBe("body");
    expect(flatSchema.properties).toEqual({ body: schema });
    expect(flatSchema.required).toEqual(["body"]);
    expect(parameterMap).toEqual({ body: { in: "body", name: "body" } });
  },
);

test.each(["allOf", "anyOf", "oneOf"])(
  "a composition inside a JSON body property does not change flattening: %s",
  (composition) => {
    const field = { [composition]: [{ type: "string" }] };
    const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
      route({
        requestBody: {
          content: {
            "application/json": {
              schema: {
                properties: { name: field },
                required: ["name"],
                type: "object",
              },
            },
          },
          required: true,
        },
      }),
      undefined,
    );

    expect(wholeBodyKey).toBeUndefined();
    expect(flatSchema.properties).toEqual({ name: field });
    expect(flatSchema.required).toEqual(["name"]);
    expect(parameterMap).toEqual({ name: { in: "body", name: "name" } });
  },
);

test("a JSON body with a reference and sibling properties keeps both schemas", () => {
  const base = {
    properties: { id: { type: "string" } },
    required: ["id"],
    type: "object",
  };
  const schema = {
    $ref: "#/components/schemas/Base",
    properties: { label: { type: "string" } },
    required: ["label"],
    type: "object",
  };
  const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
    route({
      requestBody: {
        content: { "application/json": { schema } },
        required: true,
      },
    }),
    { Base: base },
  );

  expect(wholeBodyKey).toBe("body");
  expect(flatSchema.properties).toEqual({
    body: { ...schema, $ref: "#/$defs/Base" },
  });
  expect(flatSchema.$defs).toEqual({ Base: base });
  expect(flatSchema.required).toEqual(["body"]);
  expect(parameterMap).toEqual({ body: { in: "body", name: "body" } });
});

test("a JSON body with not keeps that constraint on the whole body", () => {
  const schema = {
    not: { required: ["email", "username"] },
    properties: {
      email: { type: "string" },
      username: { type: "string" },
    },
    type: "object",
  };
  const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
    route({
      requestBody: {
        content: { "application/json": { schema } },
        required: true,
      },
    }),
    undefined,
  );

  expect(wholeBodyKey).toBe("body");
  expect(flatSchema.properties).toEqual({ body: schema });
  expect(flatSchema.required).toEqual(["body"]);
  expect(parameterMap).toEqual({ body: { in: "body", name: "body" } });
});

test("not inside a JSON body property does not change flattening", () => {
  const field = { not: { const: "admin" }, type: "string" };
  const { flatSchema, wholeBodyKey } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { role: field },
              required: ["role"],
              type: "object",
            },
          },
        },
        required: true,
      },
    }),
    undefined,
  );

  expect(wholeBodyKey).toBeUndefined();
  expect(flatSchema.properties).toEqual({ role: field });
});

test.each([true, { type: "string" }])(
  "a JSON body with named and additional properties keeps the whole body: %j",
  (additionalProperties) => {
    const schema = {
      additionalProperties,
      properties: { namespace: { type: "string" } },
      required: ["namespace"],
      type: "object",
    };
    const { bodyEncoding, flatSchema, parameterMap, wholeBodyKey } =
      buildFlatSchema(
        route({
          requestBody: {
            content: { "application/json": { schema } },
            required: true,
          },
        }),
        undefined,
      );
    expect(bodyEncoding).toBe("json");
    expect(wholeBodyKey).toBe("body");
    expect(
      resolveComponentRef(
        flatSchema.properties!.body as OpenApiSchema,
        flatSchema.$defs as Record<string, OpenApiSchema>,
      ),
    ).toEqual(schema);
    expect(flatSchema.required).toEqual(["body"]);
    expect(parameterMap).toEqual({ body: { in: "body", name: "body" } });
  },
);

test.each([
  { additionalProperties: undefined, contentType: "application/json" },
  { additionalProperties: false, contentType: "application/json" },
  {
    additionalProperties: { type: "string" },
    contentType: "application/x-www-form-urlencoded",
  },
])(
  "$contentType named properties keep their existing mapping with additionalProperties=$additionalProperties",
  ({ additionalProperties, contentType }) => {
    const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
      route({
        requestBody: {
          content: {
            [contentType]: {
              schema: {
                ...(additionalProperties === undefined
                  ? {}
                  : { additionalProperties }),
                properties: { namespace: { type: "string" } },
                required: ["namespace"],
                type: "object",
              },
            },
          },
          required: true,
        },
      }),
      undefined,
    );
    expect(wholeBodyKey).toBeUndefined();
    expect(flatSchema.properties).toEqual({ namespace: { type: "string" } });
    expect(flatSchema.required).toEqual(["namespace"]);
    expect(parameterMap).toEqual({
      namespace: { in: "body", name: "namespace" },
    });
  },
);

test.each([
  { additionalProperties: { type: "string" }, label: "typed values" },
  { additionalProperties: true, label: "unconstrained values" },
  { label: "implicitly allowed values" },
])(
  "a JSON dictionary with empty properties keeps $label",
  ({ additionalProperties }) => {
    const schema = {
      ...(additionalProperties === undefined ? {} : { additionalProperties }),
      properties: {},
      type: "object",
    };
    const { bodyEncoding, flatSchema, parameterMap, wholeBodyKey } =
      buildFlatSchema(
        route({
          requestBody: {
            content: { "application/json": { schema } },
            required: true,
          },
        }),
        undefined,
      );

    expect(bodyEncoding).toBe("json");
    expect(wholeBodyKey).toBe("body");
    expect(flatSchema.properties).toEqual({ body: schema });
    expect(flatSchema.required).toEqual(["body"]);
    expect(parameterMap).toEqual({ body: { in: "body", name: "body" } });
  },
);

test.each([
  {
    additionalProperties: false,
    contentType: "application/json",
    encoding: "json",
    label: "a closed JSON object",
  },
  {
    additionalProperties: { type: "string" },
    contentType: "application/x-www-form-urlencoded",
    encoding: "form",
    label: "a form object",
  },
])(
  "empty properties in $label keep their existing mapping",
  ({ additionalProperties, contentType, encoding }) => {
    const { bodyEncoding, flatSchema, parameterMap, wholeBodyKey } =
      buildFlatSchema(
        route({
          requestBody: {
            content: {
              [contentType]: {
                schema: {
                  additionalProperties,
                  properties: {},
                  type: "object",
                },
              },
            },
          },
        }),
        undefined,
      );

    expect(bodyEncoding).toBe(encoding);
    expect(wholeBodyKey).toBeUndefined();
    expect(flatSchema.properties).toEqual({});
    expect(parameterMap).toEqual({});
  },
);

test("buildSharedDefs rewrites #/components/schemas refs to #/$defs, embedded per-tool", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Pet: {
          properties: { tag: { $ref: "#/components/schemas/Tag" } },
          type: "object",
        },
        Tag: { type: "string" },
      },
    },
  };

  const defs = buildSharedDefs(document);
  expect(defs!.Pet.properties).toEqual({ tag: { $ref: "#/$defs/Tag" } });

  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: { $ref: "#/components/schemas/Pet" },
          },
        },
      },
    }),
    defs,
  );

  // The bare $ref body case: rewritten the same way, and $defs travels with
  // the tool's own schema so AJV can resolve it standalone.
  expect(flatSchema.properties!.body).toEqual({ $ref: "#/$defs/Pet" });
  // Both Pet (directly referenced) and Tag (transitively, via Pet) travel
  // with the tool — but as a filtered copy, not the whole shared map.
  expect(flatSchema.$defs).toEqual(defs);
});

test("$defs are filtered to what a tool's schema actually (transitively) references", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Pet: { type: "object" },
        Unrelated: { type: "string" },
      },
    },
  };

  const defs = buildSharedDefs(document);

  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { pet: { $ref: "#/components/schemas/Pet" } },
              type: "object",
            },
          },
        },
      },
    }),
    defs,
  );

  expect(flatSchema.$defs).toEqual({ Pet: { type: "object" } });
});

test("no $defs key is added when a tool's schema references nothing shared", () => {
  const document: BundledOpenApiDocument = {
    components: { schemas: { Pet: { type: "object" } } },
  };

  const { flatSchema } = buildFlatSchema(
    route({
      parameters: [{ in: "query", name: "status", schema: { type: "string" } }],
    }),
    buildSharedDefs(document),
  );

  expect(flatSchema.$defs).toBeUndefined();
});

test.each([
  { minLength: 1, type: "string" },
  { minimum: 0, type: "integer" },
  { type: "number" },
  { type: "boolean" },
  { items: { type: "string" }, type: "array" },
  { properties: { name: { type: "string" } }, type: "object" },
  { type: ["string", "null"] },
])("`nullable: false` preserves the rest of the schema: %j", (schema) => {
  const original = { ...schema, nullable: false };

  expect(rewriteComponentRefs(original)).toEqual(schema);
  expect(original.nullable).toBe(false);
});

test("`nullable: false` preserves types in shared definitions and nested properties", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Tag: { nullable: false, type: "string" },
        Widget: {
          nullable: false,
          properties: {
            name: { nullable: false, type: "string" },
            tag: { $ref: "#/components/schemas/Tag" },
          },
          type: "object",
        },
      },
    },
  };

  expect(buildSharedDefs(document)).toEqual({
    Tag: { type: "string" },
    Widget: {
      properties: {
        name: { type: "string" },
        tag: { $ref: "#/$defs/Tag" },
      },
      type: "object",
    },
  });
});

test("`nullable: true` alongside a `type` is folded into a type array", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      parameters: [
        {
          in: "query",
          name: "status",
          schema: { nullable: true, type: "string" },
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties!.status).toEqual({ type: ["string", "null"] });
});

test("`nullable` with no sibling `type` (e.g. next to `oneOf`) is dropped rather than left for AJV to reject", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      parameters: [
        {
          in: "query",
          name: "length",
          schema: {
            nullable: false,
            oneOf: [{ type: "string" }, { type: "integer" }],
          },
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties!.length).toEqual({
    oneOf: [{ type: "string" }, { type: "integer" }],
  });
});

test.each([
  [
    { exclusiveMinimum: true, minimum: 0, type: "number" },
    { exclusiveMinimum: 0, type: "number" },
  ],
  [
    { exclusiveMaximum: true, maximum: 100, type: "integer" },
    { exclusiveMaximum: 100, type: "integer" },
  ],
  [
    { exclusiveMinimum: false, minimum: 0, type: "number" },
    { minimum: 0, type: "number" },
  ],
  [{ exclusiveMaximum: true, type: "number" }, { type: "number" }],
  [
    { exclusiveMinimum: 0, maximum: 1, minimum: -1, type: "number" },
    { exclusiveMinimum: 0, maximum: 1, minimum: -1, type: "number" },
  ],
])(
  "OpenAPI 3.0's boolean exclusive bounds become JSON Schema's numeric form: %j",
  (schema, expected) => {
    expect(rewriteComponentRefs(schema)).toEqual(expected);
  },
);

test("a property named nullable keeps its dependency rules", () => {
  expect(
    rewriteComponentRefs({
      dependencies: {
        card: ["cvc"],
        credit_card: {
          properties: { billing: { nullable: true, type: "string" } },
        },
        nullable: { required: ["x"] },
      },
      dependentRequired: { card: ["cvc"], nullable: ["foo"] },
      type: "object",
    }),
  ).toEqual({
    dependencies: {
      card: ["cvc"],
      credit_card: {
        properties: { billing: { type: ["string", "null"] } },
      },
      nullable: { required: ["x"] },
    },
    dependentRequired: { card: ["cvc"], nullable: ["foo"] },
    type: "object",
  });
});

test.each([
  // Anchore's published spec: a colon needs no backslash.
  [String.raw`^\d{2}:\d{2}(?:\:\d+)?$`, String.raw`^\d{2}:\d{2}(?::\d+)?$`],
  // Threat Jammer's published spec: neither does an underscore.
  [String.raw`^([A-Z0-9\_]+)$`, "^([A-Z0-9_]+)$"],
  // A hyphen keeps its backslash inside a class, where it could form a range.
  [String.raw`^[a\-z\@]+\-\d$`, String.raw`^[a\-z@]+-\d$`],
  // Escaped backslashes and brackets do not open or close anything.
  [String.raw`^\\\[\-\]\:$`, String.raw`^\\\[-\]:$`],
  // Already valid patterns are left exactly as written.
  [String.raw`^[\w.\-]+\/\u00e9$`, String.raw`^[\w.\-]+\/\u00e9$`],
])("a pattern loses the escapes AJV rejects: %s", (pattern, expected) => {
  expect(rewriteComponentRefs({ pattern, type: "string" })).toEqual({
    pattern: expected,
    type: "string",
  });
});

test("a pattern that is not a JavaScript regular expression is dropped, but a property named pattern is kept", () => {
  expect(
    rewriteComponentRefs({
      properties: {
        name: { pattern: "(?i)^[a-z]+$", type: "string" },
        pattern: { type: "string" },
      },
      type: "object",
    }),
  ).toEqual({
    properties: { name: { type: "string" }, pattern: { type: "string" } },
    type: "object",
  });
});

test("a patternProperties key loses the escapes AJV rejects, and one that is still not valid accepts any key", () => {
  expect(
    rewriteComponentRefs({
      additionalProperties: false,
      patternProperties: {
        "(?i)^y-": { type: "string" },
        "^x-": { minLength: 1 },
        "^x\\-": { pattern: "\\:", type: "string" },
      },
      type: "object",
    }),
  ).toEqual({
    additionalProperties: false,
    patternProperties: {
      ".*": {},
      "^x-": { allOf: [{ minLength: 1 }, { pattern: ":", type: "string" }] },
    },
    type: "object",
  });
});

test("boolean exclusive bounds are converted in nested and shared schemas, but not in property names", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Price: {
          exclusiveMinimum: true,
          minimum: 0,
          nullable: true,
          type: "number",
        },
        Range: {
          properties: {
            exclusiveMinimum: { type: "boolean" },
            upper: {
              items: { exclusiveMaximum: true, maximum: 10, type: "number" },
              type: "array",
            },
          },
          type: "object",
        },
      },
    },
  };

  expect(buildSharedDefs(document)).toEqual({
    Price: { exclusiveMinimum: 0, type: ["number", "null"] },
    Range: {
      properties: {
        exclusiveMinimum: { type: "boolean" },
        upper: {
          items: { exclusiveMaximum: 10, type: "number" },
          type: "array",
        },
      },
      type: "object",
    },
  });
});

test("GET never contributes a request body — fetch rejects a body on GET, so it would be permanently broken", () => {
  const { flatSchema, parameterMap, wholeBodyKey } = buildFlatSchema(
    route({
      method: "get",
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { q: { type: "string" } },
              type: "object",
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(flatSchema.properties).toEqual({});
  expect(parameterMap).toEqual({});
  expect(wholeBodyKey).toBeUndefined();
});

test("GET's body skip happens before content-type inspection: a multipart-only body on a GET is not flagged unsupported", () => {
  const { bodyEncoding, unsupportedBodyContentType } = buildFlatSchema(
    route({
      method: "get",
      requestBody: {
        content: { "multipart/form-data": { schema: { type: "object" } } },
      },
    }),
    undefined,
  );

  expect(bodyEncoding).toBeUndefined();
  expect(unsupportedBodyContentType).toBeUndefined();
});

test("a form-urlencoded body is flattened like a JSON one, with bodyEncoding: 'form'", () => {
  const { bodyEncoding, flatSchema, parameterMap } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/x-www-form-urlencoded": {
            schema: {
              properties: {
                amount: { type: "integer" },
                currency: { type: "string" },
              },
              required: ["amount"],
              type: "object",
            },
          },
        },
        required: true,
      },
    }),
    undefined,
  );

  expect(bodyEncoding).toBe("form");
  expect(flatSchema.properties).toEqual({
    amount: { type: "integer" },
    currency: { type: "string" },
  });
  expect(parameterMap.amount).toEqual({ in: "body", name: "amount" });
  expect(flatSchema.required).toEqual(["amount"]);
});

test("application/json is preferred over form-urlencoded when a route declares both", () => {
  const { bodyEncoding, flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { fromJson: { type: "string" } },
              type: "object",
            },
          },
          "application/x-www-form-urlencoded": {
            schema: {
              properties: { fromForm: { type: "string" } },
              type: "object",
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(bodyEncoding).toBe("json");
  expect(flatSchema.properties).toEqual({ fromJson: { type: "string" } });
});

test.each([
  ["application/json; charset=utf-8", "json"],
  ["Application/JSON", "json"],
  ["application/x-www-form-urlencoded; charset=UTF-8", "form"],
  ["Application/X-WWW-Form-Urlencoded", "form"],
])(
  "a request body declared as %s is recognized, since media types are case-insensitive and may carry parameters",
  (contentType, encoding) => {
    const { bodyEncoding, flatSchema, unsupportedBodyContentType } =
      buildFlatSchema(
        route({
          requestBody: {
            content: {
              [contentType]: {
                schema: {
                  properties: { amount: { type: "integer" } },
                  type: "object",
                },
              },
            },
          },
        }),
        undefined,
      );

    expect(unsupportedBodyContentType).toBeUndefined();
    expect(bodyEncoding).toBe(encoding);
    expect(flatSchema.properties).toEqual({ amount: { type: "integer" } });
  },
);

test.each([
  "application/vnd.github+json",
  "application/vnd.api+json; charset=utf-8",
  "Application/Merge-Patch+JSON",
])(
  "a JSON request body declared as %s stays a JSON body and keeps that media type",
  (contentType) => {
    const {
      bodyEncoding,
      bodyMediaType,
      flatSchema,
      unsupportedBodyContentType,
    } = buildFlatSchema(
      route({
        requestBody: {
          content: {
            [contentType]: {
              schema: {
                properties: { name: { type: "string" } },
                required: ["name"],
                type: "object",
              },
            },
          },
          required: true,
        },
      }),
      undefined,
    );

    expect(unsupportedBodyContentType).toBeUndefined();
    expect(bodyEncoding).toBe("json");
    expect(bodyMediaType).toBe(contentType);
    expect(flatSchema.properties).toEqual({ name: { type: "string" } });
    expect(flatSchema.required).toEqual(["name"]);
  },
);

test("application/json is preferred over a vendor JSON media type", () => {
  const { bodyEncoding, bodyMediaType, flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { fromJson: { type: "string" } },
              type: "object",
            },
          },
          "application/vnd.github+json": {
            schema: {
              properties: { fromVendor: { type: "string" } },
              type: "object",
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(bodyEncoding).toBe("json");
  expect(bodyMediaType).toBe("application/json");
  expect(flatSchema.properties).toEqual({ fromJson: { type: "string" } });
});

test("a JSON Patch array body stays one JSON value instead of being skipped", () => {
  const patch = {
    items: { type: "object" },
    type: "array",
  };
  const {
    bodyEncoding,
    bodyMediaType,
    flatSchema,
    unsupportedBodyContentType,
    wholeBodyKey,
  } = buildFlatSchema(
    route({
      requestBody: {
        content: { "application/json-patch+json": { schema: patch } },
        required: true,
      },
    }),
    undefined,
  );

  expect(unsupportedBodyContentType).toBeUndefined();
  expect(bodyEncoding).toBe("json");
  expect(bodyMediaType).toBe("application/json-patch+json");
  expect(wholeBodyKey).toBe("body");
  expect(flatSchema.properties?.body).toEqual(patch);
  expect(flatSchema.required).toEqual(["body"]);
});

test.each([
  "application/octet-stream",
  "application/x-ndjson",
  "application/*+json",
])("%s is still skipped", (contentType) => {
  const { unsupportedBodyContentType } = buildFlatSchema(
    route({
      requestBody: {
        content: { [contentType]: { schema: { type: "string" } } },
      },
    }),
    undefined,
  );

  expect(unsupportedBodyContentType).toBe(contentType);
});

test("a success response declared only as a +json media type is an object output schema", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/vnd.api+json": {
              schema: {
                properties: { id: { type: "string" } },
                required: ["id"],
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema).toMatchObject({
    properties: { id: { type: "string" } },
    required: ["id"],
    type: "object",
  });
});

test("a request body declared only in an unsupported content type is signaled for skipping, not silently emptied", () => {
  const { flatSchema, unsupportedBodyContentType } = buildFlatSchema(
    route({
      requestBody: {
        content: { "multipart/form-data": { schema: { type: "object" } } },
      },
    }),
    undefined,
  );

  expect(unsupportedBodyContentType).toBe("multipart/form-data");
  expect(flatSchema.properties).toEqual({});
});

test("a requestBody with no content types at all is treated as no body, not unsupported", () => {
  const { bodyEncoding, unsupportedBodyContentType } = buildFlatSchema(
    route({ requestBody: { content: {} } }),
    undefined,
  );

  expect(bodyEncoding).toBeUndefined();
  expect(unsupportedBodyContentType).toBeUndefined();
});

test("a supported content type declared with no schema at all (an unconstrained body) is not flagged unsupported", () => {
  const { bodyEncoding, flatSchema, unsupportedBodyContentType } =
    buildFlatSchema(
      route({ requestBody: { content: { "application/json": {} } } }),
      undefined,
    );

  expect(bodyEncoding).toBe("json");
  expect(unsupportedBodyContentType).toBeUndefined();
  expect(flatSchema.properties).toEqual({});
});

test("a non-object form-urlencoded body is reported unsupported, since form encoding can't represent it", () => {
  const { bodyEncoding, unsupportedBodyContentType, wholeBodyKey } =
    buildFlatSchema(
      route({
        requestBody: {
          content: {
            "application/x-www-form-urlencoded": {
              schema: { items: { type: "string" }, type: "array" },
            },
          },
        },
      }),
      undefined,
    );

  expect(unsupportedBodyContentType).toBe("application/x-www-form-urlencoded");
  expect(bodyEncoding).toBeUndefined();
  expect(wholeBodyKey).toBeUndefined();
});

test("a body property literally named `nullable` is a field name, not the OpenAPI keyword, and survives", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: {
                column: {
                  properties: {
                    name: { type: "string" },
                    nullable: { type: "boolean" },
                  },
                  type: "object",
                },
              },
              type: "object",
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(flatSchema.properties!.column).toEqual({
    properties: {
      name: { type: "string" },
      nullable: { type: "boolean" },
    },
    type: "object",
  });
});

test("a component schema named `nullable` survives, while a real `nullable: true` keyword still folds into `type`", () => {
  const document = {
    components: {
      schemas: {
        Column: {
          properties: { label: { nullable: true, type: "string" } },
          type: "object",
        },
        nullable: { type: "boolean" },
      },
    },
  } as unknown as BundledOpenApiDocument;

  expect(buildSharedDefs(document)).toEqual({
    Column: {
      properties: { label: { type: ["string", "null"] } },
      type: "object",
    },
    nullable: { type: "boolean" },
  });
});

test("`default` payload is instance data, not a schema, and is passed through verbatim", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: {
                config: {
                  default: { $ref: "#/components/schemas/X", nullable: 1 },
                  type: "object",
                },
              },
              type: "object",
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(flatSchema.properties!.config).toEqual({
    default: { $ref: "#/components/schemas/X", nullable: 1 },
    type: "object",
  });
});

const AMBIGUOUS_EXAMPLE = { $id: "01234500-12f1-1234-aa12-b1d234cb567e" };

test("`example`/`examples` are dropped entirely from an outputSchema, not just left unwalked — a real sample payload can coincidentally contain JSON-Schema-keyword-shaped keys (e.g. Box's own `$id` field) that would otherwise confuse AJV's $id discovery", () => {
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                example: AMBIGUOUS_EXAMPLE,
                examples: [AMBIGUOUS_EXAMPLE],
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(outputSchema).toEqual({ type: "object" });
});

test("the `$defs` an outputSchema embeds are stripped too — the shared defs are built once and reused by the input path, so the strip has to happen where they are embedded", () => {
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                properties: { item: { $ref: "#/components/schemas/Item" } },
                type: "object",
              },
            },
          },
        },
      },
    }),
    {
      Item: { example: AMBIGUOUS_EXAMPLE, type: "object" },
    },
  );

  expect(outputSchema!.$defs).toEqual({ Item: { type: "object" } });
});

test("a tool's *input* schema keeps its examples — they are useful signal for a model filling in arguments, and the AJV collision has only ever been observed on the output path", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      parameters: [
        {
          in: "query",
          name: "metadata",
          schema: { example: AMBIGUOUS_EXAMPLE, type: "object" },
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties!.metadata).toEqual({
    example: AMBIGUOUS_EXAMPLE,
    type: "object",
  });
});

test("a property literally named `example` survives in an outputSchema — inside `properties` it is a field name, not the annotation keyword", () => {
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                properties: { example: { type: "string" } },
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(outputSchema!.properties).toEqual({ example: { type: "string" } });
});

test("a property literally named `example` (inside `properties`, a schemaMap) is a field name, not the annotation keyword, and survives", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { example: { type: "string" } },
              type: "object",
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(flatSchema.properties!.example).toEqual({ type: "string" });
});

test("a form-urlencoded body declared as a `$ref` to a component object schema is resolved and flattened (FastAPI's `Body_<operation>` shape)", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Body_login: {
          properties: {
            grant_type: { $ref: "#/components/schemas/GrantType" },
            password: { type: "string" },
            username: { type: "string" },
          },
          required: ["username", "password"],
          type: "object",
        },
        GrantType: { enum: ["password"], type: "string" },
      },
    },
  };

  const { bodyEncoding, flatSchema, parameterMap, unsupportedBodyContentType } =
    buildFlatSchema(
      route({
        requestBody: {
          content: {
            "application/x-www-form-urlencoded": {
              schema: { $ref: "#/components/schemas/Body_login" },
            },
          },
          required: true,
        },
      }),
      buildSharedDefs(document),
    );

  expect(unsupportedBodyContentType).toBeUndefined();
  expect(bodyEncoding).toBe("form");
  expect(Object.keys(flatSchema.properties!).sort()).toEqual([
    "grant_type",
    "password",
    "username",
  ]);
  expect([...flatSchema.required!].sort()).toEqual(["password", "username"]);
  expect(parameterMap.username).toEqual({ in: "body", name: "username" });
  // A property that itself references a shared schema still travels with
  // the tool as a filtered $defs entry, exactly as an inline body would —
  // while the resolved body schema itself is inlined, not carried as a def.
  expect(flatSchema.properties!.grant_type).toEqual({
    $ref: "#/$defs/GrantType",
  });
  expect(flatSchema.$defs).toEqual({
    GrantType: { enum: ["password"], type: "string" },
  });
});

test("a form-urlencoded `$ref` is followed through an alias chain to the object it ends at", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Credentials: { $ref: "#/components/schemas/LoginForm" },
        LoginForm: {
          properties: { username: { type: "string" } },
          type: "object",
        },
      },
    },
  };

  const { bodyEncoding, flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/x-www-form-urlencoded": {
            schema: { $ref: "#/components/schemas/Credentials" },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(bodyEncoding).toBe("form");
  expect(flatSchema.properties).toEqual({ username: { type: "string" } });
});

test.each([
  { properties: { label: { type: "string" } } },
  { required: ["id"] },
])(
  "a form body keeps %j on an intermediate reference in OpenAPI 3.1",
  (sibling) => {
    const defs = buildSharedDefs({
      components: {
        schemas: {
          Base: { properties: { id: { type: "string" } }, type: "object" },
          Login: { $ref: "#/components/schemas/Base", ...sibling },
        },
      },
    });
    const form = route({
      requestBody: {
        content: {
          "application/x-www-form-urlencoded": {
            schema: { $ref: "#/components/schemas/Login" },
          },
        },
        required: true,
      },
    });

    const { bodyEncoding, flatSchema, wholeBodyKey } = buildFlatSchema(
      form,
      defs,
      "3.1.0",
    );
    expect(bodyEncoding).toBe("form");
    expect(wholeBodyKey).toBe("body");
    expect(flatSchema.properties).toEqual({ body: { $ref: "#/$defs/Login" } });
    expect(flatSchema.$defs).toEqual(defs);

    const legacy = buildFlatSchema(form, defs, "3.0.3");
    expect(legacy.wholeBodyKey).toBeUndefined();
    expect(legacy.flatSchema.properties).toEqual({ id: { type: "string" } });
  },
);

test.each([
  { label: "no type", schema: {} },
  { label: "a type array", schema: { type: ["object", "null"] } },
  {
    label: "a nullable component",
    schema: { nullable: true, type: "object" },
  },
])("a form body whose schema has $label keeps its fields", ({ schema }) => {
  const defs = buildSharedDefs({
    components: {
      schemas: {
        Login: {
          properties: {
            password: { type: "string" },
            user: { type: "string" },
          },
          required: ["user"],
          ...schema,
        },
      },
    },
  });
  const result = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/x-www-form-urlencoded": {
            schema: { $ref: "#/components/schemas/Login" },
          },
        },
        required: true,
      },
    }),
    defs,
  );

  expect(result.unsupportedBodyContentType).toBeUndefined();
  expect(result.bodyEncoding).toBe("form");
  expect(result.flatSchema.properties).toEqual({
    password: { type: "string" },
    user: { type: "string" },
  });
  expect(result.flatSchema.required).toEqual(["user"]);
});

test.each([
  { properties: { id: { type: "string" } }, type: "string" },
  { allOf: [{ required: ["id"] }], properties: { id: { type: "string" } } },
  { description: "Anything" },
])("a form body declared as %j is still reported unsupported", (schema) => {
  const { flatSchema, unsupportedBodyContentType } = buildFlatSchema(
    route({
      requestBody: {
        content: { "application/x-www-form-urlencoded": { schema } },
      },
    }),
    undefined,
  );

  expect(unsupportedBodyContentType).toBe("application/x-www-form-urlencoded");
  expect(flatSchema.properties).toEqual({});
});

test("a form-urlencoded `$ref` that resolves to a non-object schema is still reported unsupported", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: { Ids: { items: { type: "string" }, type: "array" } },
    },
  };

  const { bodyEncoding, unsupportedBodyContentType, wholeBodyKey } =
    buildFlatSchema(
      route({
        requestBody: {
          content: {
            "application/x-www-form-urlencoded": {
              schema: { $ref: "#/components/schemas/Ids" },
            },
          },
        },
      }),
      buildSharedDefs(document),
    );

  expect(unsupportedBodyContentType).toBe("application/x-www-form-urlencoded");
  expect(bodyEncoding).toBeUndefined();
  expect(wholeBodyKey).toBeUndefined();
});

test("a form-urlencoded `$ref` that can't be resolved is reported unsupported rather than throwing", () => {
  const { unsupportedBodyContentType } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/x-www-form-urlencoded": {
            schema: { $ref: "#/components/schemas/Missing" },
          },
        },
      },
    }),
    undefined,
  );

  expect(unsupportedBodyContentType).toBe("application/x-www-form-urlencoded");
});

test("a query parameter's `style` is threaded into its parameterMap entry", () => {
  const { parameterMap } = buildFlatSchema(
    route({
      parameters: [
        {
          in: "query",
          name: "created",
          schema: { type: "object" },
          style: "deepObject",
        },
      ],
    }),
    undefined,
  );

  expect(parameterMap.created).toEqual({
    in: "query",
    name: "created",
    style: "deepObject",
  });
});

test("buildOutputSchema ignores non-success response schemas", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                properties: { id: { type: "integer" } },
                type: "object",
              },
            },
          },
        },
        "400": {
          content: {
            "application/json": { schema: { type: "object" } },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema).toEqual({
    properties: { id: { type: "integer" } },
    type: "object",
  });
});

test.each([true, false, undefined])(
  "buildOutputSchema only excludes required properties marked writeOnly: true (%s)",
  (writeOnly) => {
    const account = {
      properties: {
        id: { readOnly: true, type: "integer" },
        name: { type: "string" },
        password: { type: "string", writeOnly },
        writeOnly: { type: "string" },
      },
      required: ["id", "name", "password", "writeOnly"],
      type: "object",
    };
    const original = structuredClone(account);
    const schema = buildOutputSchema(
      route({
        responses: {
          "200": { content: { "application/json": { schema: account } } },
        },
      }),
      undefined,
    );

    expect(schema?.required).toEqual(
      writeOnly === true ? ["id", "name", "writeOnly"] : account.required,
    );
    expect(schema?.properties).toEqual(account.properties);
    expect(account).toEqual(original);
  },
);

test("annotations inside allOf count, and a oneOf branch does not", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Id: { readOnly: true, type: "integer" },
        Secret: { allOf: [{ $ref: "#/components/schemas/SecretText" }] },
        SecretText: { type: "string", writeOnly: true },
      },
    },
    openapi: "3.0.3",
  };
  const sharedDefs = buildSharedDefs(document);
  const body = {
    properties: {
      id: { allOf: [{ $ref: "#/components/schemas/Id" }] },
      name: { type: "string" },
      password: { allOf: [{ $ref: "#/components/schemas/Secret" }] },
      token: {
        oneOf: [{ type: "string", writeOnly: true }, { type: "string" }],
      },
    },
    required: ["id", "name", "password", "token"],
    type: "object",
  };
  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: { "application/json": { schema: body } },
        required: true,
      },
    }),
    sharedDefs,
  );
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": { content: { "application/json": { schema: body } } },
      },
    }),
    sharedDefs,
  );

  expect(flatSchema.required).toEqual(["name", "password", "token"]);
  expect(outputSchema?.required).toEqual(["id", "name", "token"]);
});

test("buildOutputSchema omits required when every required property is write-only", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                properties: { password: { type: "string", writeOnly: true } },
                required: ["password"],
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema).toEqual({
    properties: { password: { type: "string", writeOnly: true } },
    type: "object",
  });
});

test.each(["allOf", "anyOf", "oneOf"])(
  "buildOutputSchema handles write-only properties in nested %s schemas and shared definitions without mutating them",
  (keyword) => {
    const account = {
      properties: {
        id: { readOnly: true, type: "integer" },
        password: { type: "string", writeOnly: true },
      },
      required: ["id", "password"],
      type: "object",
    };
    const defs = { Account: account };
    const original = structuredClone(defs);
    const envelope = {
      properties: {
        accounts: {
          items: { [keyword]: [account], type: "object" },
          type: "array",
        },
        owner: { $ref: "#/$defs/Account" },
      },
      required: ["accounts", "owner"],
      type: "object",
    };
    const schema = buildOutputSchema(
      route({
        responses: {
          "200": { content: { "application/json": { schema: envelope } } },
          "201": { content: { "application/json": { schema: account } } },
        },
      }),
      defs,
    );

    expect(schema).toMatchObject({
      $defs: { Account: { required: ["id"] } },
      anyOf: [
        {
          properties: {
            accounts: { items: { [keyword]: [{ required: ["id"] }] } },
          },
          required: ["accounts", "owner"],
        },
        { required: ["id"] },
      ],
    });
    expect(defs).toEqual(original);
    expect(envelope.properties.accounts.items[keyword][0]).toEqual(account);
  },
);

test("buildOutputSchema leaves schema-shaped default, const and enum data intact", () => {
  const data = {
    properties: { secret: { writeOnly: true } },
    required: ["secret"],
  };
  const properties = {
    payload: { const: data, default: data, enum: [data], type: "object" },
    token: { type: "string", writeOnly: true },
  };
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                properties,
                required: ["payload", "token"],
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema?.required).toEqual(["payload"]);
  expect(schema?.properties).toEqual(properties);
});

test.each(["202", "2XX"])(
  "buildOutputSchema combines 200 and %s schemas and retains their referenced definitions",
  (status) => {
    const completed = {
      properties: { result: { $ref: "#/$defs/Result" } },
      required: ["result"],
      type: "object",
    };
    const accepted = {
      properties: { job: { $ref: "#/$defs/Job" } },
      required: ["job"],
      type: "object",
    };
    const defs = { Job: { type: "string" }, Result: { type: "integer" } };
    const schema = buildOutputSchema(
      route({
        responses: {
          "200": { content: { "application/json": { schema: completed } } },
          [status]: { content: { "application/json": { schema: accepted } } },
        },
      }),
      defs,
    );

    expect(schema).toEqual({
      $defs: defs,
      anyOf: [completed, accepted],
      type: "object",
    });
  },
);

test("buildOutputSchema combines distinct +json types for one status and shares their definitions", () => {
  const geo = {
    properties: { features: { $ref: "#/$defs/Features" } },
    required: ["features"],
    type: "object",
  };
  const linked = {
    properties: { "@graph": { $ref: "#/$defs/Graph" } },
    required: ["@graph"],
    type: "object",
  };
  const defs = { Features: { type: "array" }, Graph: { type: "array" } };
  const content = {
    "application/*+json": {},
    "application/geo+json": {
      schema: { $ref: "#/components/schemas/Collection" },
    },
    "application/ld+json": { schema: linked },
    "application/vnd.map+json": {
      schema: { $ref: "#/components/schemas/Collection" },
    },
    "text/plain": { schema: { type: "string" } },
  };

  expect(
    buildOutputSchema(route({ responses: { "200": { content } } }), {
      ...defs,
      Collection: geo,
    }),
  ).toEqual({
    $defs: defs,
    anyOf: [geo, linked],
    type: "object",
  });
});

test.each<OpenApiResponse>([
  { content: {} },
  { content: { "application/json": { schema: { type: "array" } } } },
  { content: { "text/plain": { schema: { type: "string" } } } },
  {
    content: {
      "application/json": { schema: { type: "object" } },
      "application/vnd.list+json": { schema: { type: "array" } },
    },
  },
  {
    content: {
      "application/json": { schema: { type: "object" } },
      "application/vnd.summary+json": {},
    },
  },
])(
  "buildOutputSchema skips structured output if any success is incompatible: %j",
  (response) => {
    expect(
      buildOutputSchema(
        route({
          responses: {
            "200": {
              content: { "application/json": { schema: { type: "object" } } },
            },
            "2XX": response,
          },
        }),
        undefined,
      ),
    ).toBeUndefined();
  },
);

test("buildOutputSchema reads a JSON response declared with different casing or parameters, preferring an exact application/json", () => {
  const object = (name: string) => ({
    properties: { [name]: { type: "string" } },
    type: "object",
  });

  expect(
    buildOutputSchema(
      route({
        responses: {
          "200": {
            content: {
              "Application/JSON; charset=utf-8": { schema: object("id") },
            },
          },
        },
      }),
      undefined,
    ),
  ).toEqual(object("id"));

  // Declared after the parameterized key, so a first-match lookup would miss it.
  const content = Object.fromEntries([
    ["application/json; charset=utf-8", { schema: object("other") }],
    ["application/json", { schema: object("exact") }],
  ]);

  expect(
    buildOutputSchema(route({ responses: { "200": { content } } }), undefined),
  ).toEqual(object("exact"));
});

test.each(["allOf", "anyOf"] as const)(
  "buildOutputSchema treats a %s of object schemas as an object",
  (keyword) => {
    const schema = buildOutputSchema(
      route({
        responses: {
          "200": {
            content: {
              "application/json": {
                schema: {
                  [keyword]: [
                    {
                      properties: { id: { type: "integer" } },
                      type: "object",
                    },
                    {
                      properties: { name: { type: "string" } },
                      type: "object",
                    },
                  ],
                },
              },
            },
          },
        },
      }),
      undefined,
    );

    expect(schema).toEqual({
      [keyword]: [
        {
          properties: { id: { type: "integer" } },
          type: "object",
        },
        {
          properties: { name: { type: "string" } },
          type: "object",
        },
      ],
      type: "object",
    });
  },
);

test("buildOutputSchema follows a $ref to an allOf of object schemas", () => {
  const document: BundledOpenApiDocument = {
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
            {
              properties: { id: { type: "integer" } },
              type: "object",
            },
          ],
        },
      },
    },
  };

  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Pet" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(schema).toEqual({
    $defs: {
      NewPet: {
        properties: { name: { type: "string" } },
        required: ["name"],
        type: "object",
      },
    },
    allOf: [
      { $ref: "#/$defs/NewPet" },
      { properties: { id: { type: "integer" } }, type: "object" },
    ],
    type: "object",
  });
});

test("buildOutputSchema skips a composition that can produce a non-object", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                anyOf: [
                  { properties: { id: { type: "string" } }, type: "object" },
                  { items: { type: "string" }, type: "array" },
                ],
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema).toBeUndefined();
});

test("buildOutputSchema skips a oneOf, which a response matching two branches fails", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Cat: {
          properties: {
            meows: { type: "boolean" },
            petType: { type: "string" },
          },
          required: ["petType"],
          type: "object",
        },
        Dog: {
          properties: {
            barks: { type: "boolean" },
            petType: { type: "string" },
          },
          required: ["petType"],
          type: "object",
        },
      },
    },
  };

  // { petType: "dog", barks: true } matches both branches, so it fails the
  // oneOf and a valid response would come back as a tool error.
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                discriminator: { propertyName: "petType" },
                oneOf: [
                  { $ref: "#/components/schemas/Cat" },
                  { $ref: "#/components/schemas/Dog" },
                ],
              },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(schema).toBeUndefined();
});

test("buildOutputSchema skips a properties-only schema that never says it is an object", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { properties: { name: { type: "string" } } },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema).toBeUndefined();
});

test("buildOutputSchema skips a response that's explicitly non-object (e.g. an array)", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { items: { type: "string" }, type: "array" },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema).toBeUndefined();
});

test("buildOutputSchema resolves a bare $ref to the object it points to, rather than advertising an unresolved $ref", () => {
  // The MCP SDK's client-side tools/list validation requires an advertised
  // outputSchema.type to literally be "object" — an unresolved bare $ref
  // (no top-level type) fails that check and breaks tools/list for every
  // tool in the response, not just this one. A response schema being a
  // bare $ref (e.g. `{ $ref: "#/components/schemas/Pet" }`) is extremely
  // common, so this has to resolve it, not just accept or reject it as-is.
  const document: BundledOpenApiDocument = {
    components: { schemas: { Pet: { type: "object" } } },
  };

  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Pet" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(schema).toEqual({ type: "object" });
});

test("buildOutputSchema still attaches $defs when the resolved object itself references another component", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Pet: {
          properties: { tag: { $ref: "#/components/schemas/Tag" } },
          type: "object",
        },
        Tag: { type: "string" },
      },
    },
  };

  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Pet" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(schema).toEqual({
    $defs: { Tag: { type: "string" } },
    properties: { tag: { $ref: "#/$defs/Tag" } },
    type: "object",
  });
});

test("buildOutputSchema skips a response whose $ref doesn't resolve to an object (or doesn't resolve at all)", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: { PetIds: { items: { type: "integer" }, type: "array" } },
    },
  };

  const arraySchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/PetIds" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(arraySchema).toBeUndefined();

  const danglingSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Missing" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(danglingSchema).toBeUndefined();
});

test("buildOutputSchema does not set additionalProperties: false — an undocumented extra field is the most common form of drift", () => {
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                properties: { id: { type: "integer" } },
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema?.additionalProperties).toBeUndefined();
});

test("buildOutputSchema returns undefined when there's no 2xx response with a JSON schema", () => {
  const schema = buildOutputSchema(
    route({ responses: { "204": { content: {} } } }),
    undefined,
  );

  expect(schema).toBeUndefined();
});

test("buildOutputSchema normalizes an inline nullable object response to the literal type 'object', not an array", () => {
  // The MCP SDK's tools/list validation requires outputSchema.type to be
  // literally the string "object" — rewriteComponentRefs folds `nullable:
  // true` into `type: ["object", "null"]`, which would fail that check
  // (breaking tools/list for every tool, not just this one) if the
  // object-shape check ran before normalization instead of after.
  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                nullable: true,
                properties: { id: { type: "string" } },
                type: "object",
              },
            },
          },
        },
      },
    }),
    undefined,
  );

  expect(schema?.type).toBe("object");
});

test("buildOutputSchema normalizes a $ref to an already-nullable shared def to the literal type 'object'", () => {
  // buildSharedDefs already normalizes nullable when building $defs, so a
  // $ref target arrives with type: ["object", "null"] rather than a
  // `nullable` keyword to fold — the same normalization has to apply here
  // too, not just to inline schemas.
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        Pet: {
          nullable: true,
          properties: { id: { type: "string" } },
          type: "object",
        },
      },
    },
  };

  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Pet" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(schema?.type).toBe("object");
});

test("buildOutputSchema skips wiring when the schema transitively references too many definitions", () => {
  // Real "core" response objects (Stripe's Charge/Customer/PaymentIntent)
  // routinely reference hundreds of other types this way — measured
  // directly, the median Stripe operation's output schema pulled in 868
  // definitions, and the full tools/list response across all 588
  // operations would have been ~320MB. A schema built from a document with
  // 60 mutually-independent, transitively-reachable defs exercises the cap
  // without needing a fixture that large.
  const schemas: Record<string, OpenApiSchema> = {
    Root: {
      properties: { child: { $ref: "#/components/schemas/Def0" } },
      type: "object",
    },
  };

  for (let i = 0; i < 60; i++) {
    schemas[`Def${i}`] = {
      properties:
        i < 59 ? { next: { $ref: `#/components/schemas/Def${i + 1}` } } : {},
      type: "object",
    };
  }

  const document: BundledOpenApiDocument = { components: { schemas } };

  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Root" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  expect(schema).toBeUndefined();
});

test("a $defs name that needs a JSON Pointer escape keeps its definition", () => {
  const document: BundledOpenApiDocument = {
    components: {
      schemas: {
        "A~B": { type: "string" },
        "Pet/Address": { type: "object" },
      },
    },
  };

  const defs = buildSharedDefs(document);

  // `~1` is "/" and `~0` is "~" (RFC 6901). A ref may also point into a
  // definition, so only the first pointer segment names it.
  for (const ref of [
    "#/components/schemas/Pet~1Address",
    "#/components/schemas/A~0B",
    "#/components/schemas/Pet~1Address/properties/city",
  ]) {
    const { flatSchema } = buildFlatSchema(
      route({
        requestBody: {
          content: {
            "application/json": {
              schema: { properties: { value: { $ref: ref } }, type: "object" },
            },
          },
        },
      }),
      defs,
    );

    expect(Object.keys(flatSchema.$defs ?? {}), ref).toHaveLength(1);
  }
});

test("a $defs name that contains '~1' decodes correctly: '~1' is undone before '~0'", () => {
  const document: BundledOpenApiDocument = {
    components: { schemas: { "A~1B": { type: "string" } } },
  };

  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { value: { $ref: "#/components/schemas/A~01B" } },
              type: "object",
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  // Undoing "~0" first would decode this to "A/1B" and drop the definition.
  expect(flatSchema.$defs).toEqual({ "A~1B": { type: "string" } });
});

test("buildOutputSchema resolves a bare $ref whose name needs a JSON Pointer escape", () => {
  const document: BundledOpenApiDocument = {
    components: { schemas: { "Pet/Address": { type: "object" } } },
  };

  const schema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Pet~1Address" },
            },
          },
        },
      },
    }),
    buildSharedDefs(document),
  );

  // Otherwise `resolveComponentRef` can't follow the ref, the schema never
  // resolves to `type: "object"`, and the outputSchema is silently dropped.
  expect(schema).toEqual({ type: "object" });
});

const FILTER_SCHEMA = {
  properties: { color: { type: "string" }, type: { type: "string" } },
  type: "object",
};

test("a query parameter with application/json content keeps that schema and JSON encoding", () => {
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        {
          content: { "application/json": { schema: FILTER_SCHEMA } },
          in: "query",
          name: "filter",
          required: true,
          style: "form",
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties).toEqual({ filter: FILTER_SCHEMA });
  expect(flatSchema.required).toEqual(["filter"]);
  expect(parameterMap.filter).toMatchObject({
    encoding: "json",
    in: "query",
    name: "filter",
  });
});

test("application/json parameter content matches a media type with parameters", () => {
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        {
          content: {
            "Application/JSON; charset=utf-8": { schema: FILTER_SCHEMA },
          },
          in: "query",
          name: "filter",
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties).toEqual({ filter: FILTER_SCHEMA });
  expect(parameterMap.filter).toMatchObject({ encoding: "json" });
});

test.each([
  "application/vnd.api+json",
  "application/vnd.api+json; charset=utf-8",
  "Application/Merge-Patch+JSON",
])(
  "parameter content declared as %s keeps that schema and JSON encoding",
  (contentType) => {
    const { flatSchema, parameterMap } = buildFlatSchema(
      route({
        parameters: [
          {
            content: { [contentType]: { schema: FILTER_SCHEMA } },
            in: "query",
            name: "filter",
            required: true,
          },
        ],
      }),
      undefined,
    );

    expect(flatSchema.properties).toEqual({ filter: FILTER_SCHEMA });
    expect(flatSchema.required).toEqual(["filter"]);
    expect(parameterMap.filter).toMatchObject({
      encoding: "json",
      in: "query",
      name: "filter",
    });
  },
);

test("application/json parameter content wins over a vendor JSON type", () => {
  const vendor = {
    properties: { sku: { type: "string" } },
    type: "object",
  };
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        {
          content: {
            "application/json": { schema: FILTER_SCHEMA },
            "application/vnd.api+json": { schema: vendor },
          },
          in: "query",
          name: "filter",
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties).toEqual({ filter: FILTER_SCHEMA });
  expect(parameterMap.filter).toMatchObject({ encoding: "json" });
});

test("a $ref inside application/json parameter content is rewritten into $defs", () => {
  const document: BundledOpenApiDocument = {
    components: { schemas: { Filter: FILTER_SCHEMA } },
  };
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Filter" },
            },
          },
          in: "query",
          name: "filter",
        },
      ],
    }),
    buildSharedDefs(document),
  );

  expect(flatSchema.properties?.filter).toEqual({ $ref: "#/$defs/Filter" });
  expect(flatSchema.$defs).toEqual({ Filter: FILTER_SCHEMA });
  expect(parameterMap.filter).toMatchObject({ encoding: "json" });
});

test("a parameter schema wins when content is also present", () => {
  const { flatSchema, parameterMap } = buildFlatSchema(
    route({
      parameters: [
        {
          content: { "application/json": { schema: FILTER_SCHEMA } },
          in: "query",
          name: "filter",
          schema: { type: "string" },
        },
      ],
    }),
    undefined,
  );

  expect(flatSchema.properties).toEqual({ filter: { type: "string" } });
  expect(parameterMap.filter).not.toHaveProperty("encoding");
});

test.each<NonNullable<OpenApiParameter["content"]>>([
  { "application/xml": { schema: FILTER_SCHEMA } },
  { "text/plain": { schema: { type: "string" } } },
  {},
])(
  "parameter content other than application/json stays a plain string (%o)",
  (content) => {
    const { flatSchema, parameterMap } = buildFlatSchema(
      route({ parameters: [{ content, in: "query", name: "filter" }] }),
      undefined,
    );

    expect(flatSchema.properties).toEqual({ filter: { type: "string" } });
    expect(parameterMap.filter).not.toHaveProperty("encoding");
  },
);

test("a response schema with a `$ref` and sibling keywords keeps both", () => {
  const base = {
    properties: { id: { type: "string" } },
    required: ["id"],
    type: "object",
  };
  const outputSchema = buildOutputSchema(
    route({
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
        },
      },
    }),
    { Base: base },
  );

  expect(outputSchema).toEqual({
    $defs: { Base: base },
    allOf: [{ $ref: "#/$defs/Base" }],
    description: "Widget response",
    properties: { label: { type: "string" } },
    required: ["label"],
    type: "object",
  });
});

test("a response schema whose `$ref` points at a schema with sibling keywords stops at that schema", () => {
  const base = {
    properties: { id: { type: "string" } },
    required: ["id"],
    type: "object",
  };
  const extended = {
    $ref: "#/$defs/Base",
    properties: { label: { type: "string" } },
    required: ["label"],
  };
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Extended" },
            },
          },
        },
      },
    }),
    { Base: base, Extended: extended },
  );

  expect(outputSchema).toEqual({
    $defs: { Base: base },
    allOf: [{ $ref: "#/$defs/Base" }],
    properties: { label: { type: "string" } },
    required: ["label"],
    type: "object",
  });
});

test("a response schema `$ref` whose only sibling is `nullable` or `example` still resolves cleanly", () => {
  const base = {
    properties: { id: { type: "string" } },
    required: ["id"],
    type: "object",
  };
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                $ref: "#/components/schemas/Base",
                example: { id: "1" },
                nullable: true,
              },
            },
          },
        },
      },
    }),
    { Base: base },
  );

  expect(outputSchema).toEqual(base);
});

test("a response schema `$ref` with sibling `allOf` keeps all branches", () => {
  const base = {
    properties: { id: { type: "string" } },
    type: "object",
  };
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                $ref: "#/components/schemas/Base",
                allOf: [{ required: ["id"] }],
              },
            },
          },
        },
      },
    }),
    { Base: base },
  );

  expect(outputSchema).toEqual({
    $defs: { Base: base },
    allOf: [{ $ref: "#/$defs/Base" }, { required: ["id"] }],
    type: "object",
  });
});

test("a response schema `$ref` with sibling `required` still drops a `writeOnly` property defined on the referenced base", () => {
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: {
                $ref: "#/components/schemas/Base",
                required: ["secret", "label"],
              },
            },
          },
        },
      },
    }),
    {
      Base: {
        properties: {
          label: { type: "string" },
          secret: { type: "string", writeOnly: true },
        },
        type: "object",
      },
    },
  );

  expect(outputSchema).toEqual({
    $defs: {
      Base: {
        properties: {
          label: { type: "string" },
          secret: { type: "string", writeOnly: true },
        },
        type: "object",
      },
    },
    allOf: [{ $ref: "#/$defs/Base" }],
    required: ["label"],
    type: "object",
  });
});

test.each(["toString", "constructor", "hasOwnProperty", "__proto__"])(
  "ignores inherited Object.prototype key %s as a `$ref` target",
  (name) => {
    // Regression test for #760
    const sharedDefs = buildSharedDefs({
      components: { schemas: { Pet: { type: "object" } } },
    } as BundledOpenApiDocument);
    const refSchema: OpenApiSchema = { $ref: `#/components/schemas/${name}` };

    expect(resolveComponentRef(refSchema, sharedDefs)).toBe(refSchema);

    const { flatSchema } = buildFlatSchema(
      route({
        requestBody: {
          content: {
            "application/json": {
              schema: {
                properties: {
                  item: refSchema,
                },
                required: ["item"],
                type: "object",
              },
            },
          },
          required: true,
        },
      }),
      sharedDefs,
    );

    expect(flatSchema.$defs).toBeUndefined();
    expect(flatSchema.required).toEqual(["item"]);

    expect(
      buildOutputSchema(
        route({
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: {
                    $ref: `#/components/schemas/${name}`,
                    required: ["field"],
                  },
                },
              },
            },
          },
        }),
        sharedDefs,
      ),
    ).toBeUndefined();
  },
);

test("still resolves an own-property component schema named `__proto__`", () => {
  const protoSchema: OpenApiSchema = {
    properties: { value: { type: "string" } },
    type: "object",
  };
  const sharedDefs = buildSharedDefs({
    components: {
      schemas: JSON.parse(JSON.stringify({ ["__proto__"]: protoSchema })),
    },
  } as BundledOpenApiDocument);
  const refSchema: OpenApiSchema = { $ref: "#/components/schemas/__proto__" };

  expect(resolveComponentRef(refSchema, sharedDefs)).toEqual(protoSchema);

  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { item: refSchema },
              type: "object",
            },
          },
        },
        required: true,
      },
    }),
    sharedDefs,
  );

  expect(Object.hasOwn(flatSchema.$defs!, "__proto__")).toBe(true);
  expect(
    (flatSchema.$defs as Record<string, OpenApiSchema>)["__proto__"],
  ).toEqual(protoSchema);
});

test("a nullable reference keeps the `readOnly` of its component", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      method: "post",
      requestBody: {
        content: {
          "application/json": { schema: { $ref: "#/components/schemas/Pet" } },
        },
        required: true,
      },
    }),
    buildSharedDefs({
      components: {
        schemas: {
          DeletedAt: { readOnly: true, type: "string" },
          Pet: {
            properties: {
              deletedAt: {
                allOf: [{ $ref: "#/components/schemas/DeletedAt" }],
                nullable: true,
              },
              name: { type: "string" },
            },
            required: ["deletedAt", "name"],
            type: "object",
          },
        },
      },
      info: { title: "Pets API" },
      openapi: "3.0.3",
    }),
  );

  expect((flatSchema.$defs as Record<string, unknown>).Pet).toEqual({
    properties: {
      deletedAt: {
        anyOf: [{ allOf: [{ $ref: "#/$defs/DeletedAt" }] }, { type: "null" }],
      },
      name: { type: "string" },
    },
    required: ["name"],
    type: "object",
  });
});

test("a response that is a nullable component itself keeps its output schema", () => {
  const outputSchema = buildOutputSchema(
    route({
      responses: {
        "200": {
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/NullablePet" },
            },
          },
        },
      },
    }),
    buildSharedDefs({
      components: {
        schemas: {
          NullablePet: {
            allOf: [{ $ref: "#/components/schemas/Pet" }],
            nullable: true,
          },
          Pet: { properties: { id: { type: "string" } }, type: "object" },
        },
      },
      info: { title: "Pets API" },
      openapi: "3.0.3",
    }),
  );

  expect(outputSchema).toEqual({
    $defs: { Pet: { properties: { id: { type: "string" } }, type: "object" } },
    allOf: [{ $ref: "#/$defs/Pet" }],
    type: "object",
  });
});

test("a nullable component leaves out a required `readOnly` name from its `allOf`", () => {
  const { flatSchema } = buildFlatSchema(
    route({
      method: "post",
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: { pet: { $ref: "#/components/schemas/NullablePet" } },
              type: "object",
            },
          },
        },
        required: true,
      },
    }),
    buildSharedDefs({
      components: {
        schemas: {
          NullablePet: {
            allOf: [{ properties: { id: { readOnly: true, type: "string" } } }],
            nullable: true,
            required: ["id", "name"],
          },
        },
      },
      info: { title: "Pets API" },
      openapi: "3.0.3",
    }),
  );

  expect((flatSchema.$defs as Record<string, unknown>).NullablePet).toEqual({
    anyOf: [
      {
        allOf: [{ properties: { id: { readOnly: true, type: "string" } } }],
      },
      { type: "null" },
    ],
    required: ["name"],
  });
});

test("resolves and collects percent-encoded component schema $refs (RFC 6901 §6)", () => {
  const sharedDefs = buildSharedDefs({
    components: {
      schemas: {
        "Pet Item": {
          properties: {
            id: { readOnly: true, type: "string" },
            name: { type: "string" },
          },
          required: ["id", "name"],
          type: "object",
        },
        "Read Only Id": {
          readOnly: true,
          type: "string",
        },
      },
    },
    info: { title: "Percent-encoded schema names", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {},
  } as unknown as BundledOpenApiDocument);

  expect(
    resolveComponentRef(
      { $ref: "#/components/schemas/Pet%20Item" },
      sharedDefs,
    ),
  ).toMatchObject({ type: "object" });

  // Malformed percent-encoding should miss cleanly without throwing URIError.
  expect(
    resolveComponentRef({ $ref: "#/components/schemas/100%" }, sharedDefs),
  ).toEqual({ $ref: "#/components/schemas/100%" });

  const { flatSchema } = buildFlatSchema(
    route({
      requestBody: {
        content: {
          "application/json": {
            schema: {
              properties: {
                id: { $ref: "#/components/schemas/Read%20Only%20Id" },
                pet: { $ref: "#/components/schemas/Pet%20Item" },
              },
              required: ["id", "pet"],
              type: "object",
            },
          },
        },
        required: true,
      },
    }),
    sharedDefs,
  );

  // readOnly on the percent-encoded component schema excludes "id" from required.
  expect(flatSchema.required).toEqual(["pet"]);
  // $defs must include the referenced percent-encoded component schema.
  expect(flatSchema.$defs).toHaveProperty("Pet Item");
});

test("preserves `nullable: true` beside `$ref`, `allOf`, and `oneOf` on operation parameters", () => {
  const sharedDefs = buildSharedDefs({
    components: {
      schemas: {
        Filter: {
          properties: {
            id: { readOnly: true, type: "string" },
            tag: { type: "string" },
          },
          required: ["id", "tag"],
          type: "object",
        },
      },
    },
    info: { title: "Nullable Params API", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {},
  } as unknown as BundledOpenApiDocument);

  const { flatSchema } = buildFlatSchema(
    route({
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
        {
          in: "header",
          name: "X-Range",
          schema: {
            nullable: true,
            oneOf: [{ type: "string" }, { type: "integer" }],
          },
        },
      ],
    }),
    sharedDefs,
  );

  expect(flatSchema.properties!.filter).toEqual({
    anyOf: [{ $ref: "#/$defs/Filter" }, { type: "null" }],
  });
  expect(flatSchema.properties!.jsonFilter).toEqual({
    anyOf: [{ allOf: [{ $ref: "#/$defs/Filter" }] }, { type: "null" }],
  });
  expect(flatSchema.properties!["X-Range"]).toEqual({
    anyOf: [
      { oneOf: [{ type: "string" }, { type: "integer" }] },
      { type: "null" },
    ],
  });
  expect(flatSchema.$defs).toEqual({
    Filter: {
      properties: {
        id: { readOnly: true, type: "string" },
        tag: { type: "string" },
      },
      required: ["tag"],
      type: "object",
    },
  });
});

test("preserves `nullable: true` on hoisted whole bodies and nested schema maps or tuples", () => {
  const sharedDefs = buildSharedDefs({
    components: {
      schemas: {
        Tag: { type: "string" },
      },
    },
    info: { title: "Nested Nullable API", version: "1.0.0" },
    openapi: "3.0.3",
    paths: {},
  } as unknown as BundledOpenApiDocument);

  const { flatSchema } = buildFlatSchema(
    route({
      method: "post",
      requestBody: {
        content: {
          "application/json": {
            schema: {
              allOf: [
                {
                  properties: {
                    pair: {
                      prefixItems: [
                        { $ref: "#/components/schemas/Tag", nullable: true },
                      ],
                      type: "array",
                    },
                  },
                  type: "object",
                },
              ],
              dependentSchemas: {
                extra: {
                  $ref: "#/components/schemas/Tag",
                  nullable: true,
                },
              },
              nullable: true,
              patternProperties: {
                "^x-": {
                  $ref: "#/components/schemas/Tag",
                  nullable: true,
                },
              },
            },
          },
        },
        required: true,
      },
    }),
    sharedDefs,
  );

  expect(flatSchema.properties!.body).toEqual({ $ref: "#/$defs/RequestBody" });
  expect((flatSchema.$defs as Record<string, unknown>).RequestBody).toEqual({
    anyOf: [
      {
        allOf: [
          {
            properties: {
              pair: {
                prefixItems: [
                  { anyOf: [{ $ref: "#/$defs/Tag" }, { type: "null" }] },
                ],
                type: "array",
              },
            },
            type: "object",
          },
        ],
      },
      { type: "null" },
    ],
    dependentSchemas: {
      extra: { anyOf: [{ $ref: "#/$defs/Tag" }, { type: "null" }] },
    },
    patternProperties: {
      "^x-": { anyOf: [{ $ref: "#/$defs/Tag" }, { type: "null" }] },
    },
  });
});
