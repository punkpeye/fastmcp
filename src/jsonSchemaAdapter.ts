import { StandardSchemaV1 } from "@standard-schema/spec";

/**
 * A plain JSON Schema object descriptor.
 */
export type JsonSchemaObject = {
  [key: string]: unknown;
  $schema?: string;
  additionalProperties?: boolean | Record<string, unknown>;
  properties?: Record<string, unknown>;
  required?: string[];
  type: string;
};

/**
 * A Standard Schema that also carries the JSON Schema it was built from.
 *
 * `~standard.jsonSchema` is the Standard JSON Schema extension. Anything that
 * knows about it — including the `xsschema` conversion FastMCP uses to build
 * `tools/list` — reads the schema straight off the object instead of trying to
 * derive one from a validation library it does not recognise.
 */
export interface JsonSchemaStandardSchema extends StandardSchemaV1 {
  readonly "~standard": {
    readonly jsonSchema: {
      readonly input: () => JsonSchemaObject;
      readonly output: () => JsonSchemaObject;
    };
  } & StandardSchemaV1.Props;
}

interface AjvErrorObject {
  instancePath: string;
  keyword: string;
  message?: string;
  params?: Record<string, unknown>;
  propertyName?: string;
}

type AjvValidateFunction = {
  errors?: AjvErrorObject[] | null;
  (data: unknown): boolean;
};

/**
 * Wraps a plain JSON Schema object so it can be used as a tool's `parameters`
 * or `outputSchema`, without pulling in Zod, Valibot, or another validation
 * library.
 *
 * Validation uses AJV, which is an optional peer dependency — install `ajv`
 * (and `ajv-formats` if you use `format` keywords) to use this. It is imported
 * on first validation, so servers that never call this pay nothing for it.
 *
 * A schema without `$schema` is validated as JSON Schema 2020-12, the MCP
 * default.
 *
 * FastMCP advertises tool input objects with `additionalProperties: false`.
 * Output schemas preserve the declared rules for additional properties.
 *
 * @example
 * ```ts
 * import { FastMCP, jsonSchemaAdapter } from "fastmcp";
 *
 * const server = new FastMCP({ name: "Example", version: "1.0.0" });
 *
 * server.addTool({
 *   name: "greet",
 *   description: "Greet a user",
 *   parameters: jsonSchemaAdapter({
 *     type: "object",
 *     properties: {
 *       name: { type: "string" },
 *     },
 *     required: ["name"],
 *   }),
 *   execute: async ({ name }) => `Hello, ${name}!`,
 * });
 * ```
 *
 * @param declaredSchema - A plain JSON Schema object
 * @returns A Standard Schema that validates against `declaredSchema`
 */
export function jsonSchemaAdapter(
  declaredSchema: JsonSchemaObject,
): JsonSchemaStandardSchema {
  const schema = fromDraft04(declaredSchema);
  // Compiling a schema makes AJV generate and evaluate JavaScript, so it has
  // to happen once rather than per call. The promise is memoised, not just the
  // result, so concurrent first calls share a single compilation.
  let compiled: Promise<AjvValidateFunction> | undefined;

  const getValidator = (): Promise<AjvValidateFunction> => {
    compiled ??= compileSchema(schema).catch((error: unknown) => {
      // Do not memoise a failure: a missing dependency should be reported on
      // every call, not swallowed after the first.
      compiled = undefined;
      throw error;
    });

    return compiled;
  };

  return {
    "~standard": {
      jsonSchema: {
        input: () => schema,
        output: () => schema,
      },
      validate: async (
        data: unknown,
      ): Promise<StandardSchemaV1.Result<unknown>> => {
        const validate = await getValidator();

        if (validate(data)) {
          return { value: data };
        }

        return { issues: (validate.errors ?? []).map(toIssue) };
      },
      vendor: "json-schema",
      version: 1,
    },
  };
}

async function compileSchema(
  schema: JsonSchemaObject,
): Promise<AjvValidateFunction> {
  const dialect =
    schema.$schema?.replace(/^http:\/\//, "https://").replace(/#$/, "") ??
    // The MCP specification says a JSON Schema without $schema is JSON Schema
    // 2020-12, so a missing dialect must not fall back to AJV's draft-07
    // default.
    "https://json-schema.org/draft/2020-12/schema";
  const isDraft2020 =
    dialect === "https://json-schema.org/draft/2020-12/schema";
  const isDraft2019 =
    dialect === "https://json-schema.org/draft/2019-09/schema";
  const isDraft07 = dialect === "https://json-schema.org/draft-07/schema";
  const isDraft06 = dialect === "https://json-schema.org/draft-06/schema";
  let ajvModule;

  try {
    if (isDraft2020) {
      ajvModule = await import("ajv/dist/2020.js");
    } else if (isDraft2019) {
      ajvModule = await import("ajv/dist/2019.js");
    } else {
      ajvModule = await import("ajv");
    }
  } catch {
    throw new Error(
      'The "ajv" package is required to validate JSON Schema tool parameters. ' +
        "Install it with: npm install ajv",
    );
  }

  // ajv ships CommonJS, so depending on the loader the class arrives as the
  // module namespace, as `.default`, or as `.default.default`.
  const Ajv = unwrapDefault(unwrapDefault(ajvModule)) as unknown as new (
    options: Record<string, unknown>,
  ) => {
    compile: (schema: unknown) => AjvValidateFunction;
  };

  const ajv = new Ajv({ allErrors: true, strict: false });

  try {
    const formatsModule = await import("ajv-formats");
    const addFormats = unwrapDefault(
      unwrapDefault(formatsModule),
    ) as unknown as (ajv: unknown) => void;

    addFormats(ajv);
  } catch {
    // ajv-formats is optional; `format` keywords are simply not enforced.
  }

  // AJV registers the 2019-09 and 2020-12 meta-schemas under canonical HTTPS
  // URIs, and the draft-07 one under its HTTP URI. It has no draft-06
  // meta-schema by default: draft-07 only adds keywords to draft-06, so a
  // draft-06 schema is compiled as draft-07, which is how AJV validates it
  // anyway. Normalize only the compiled copy, preserving the caller's
  // advertised schema.
  const metaSchema =
    isDraft2020 || isDraft2019
      ? dialect
      : isDraft07 || isDraft06
        ? "http://json-schema.org/draft-07/schema#"
        : undefined;

  return ajv.compile(
    metaSchema
      ? { ...(withUniqueMembers(schema) as object), $schema: metaSchema }
      : schema,
  );
}

/**
 * Draft-04 writes `exclusiveMaximum` and `exclusiveMinimum` as booleans beside
 * `maximum` and `minimum`. AJV has no draft-04 meta-schema, and the MCP SDK
 * client compiles output schemas with an AJV that rejects the boolean form, so
 * a draft-04 schema is rewritten to draft-07, and both validated and
 * advertised in that form. Draft-04 also names a schema with `id`, which is
 * `$id` since draft-06 and which both AJVs refuse to compile. Those are the
 * only changes it needs: draft-06 and draft-07 otherwise only add keywords.
 */
function fromDraft04(schema: JsonSchemaObject): JsonSchemaObject {
  const dialect = schema.$schema
    ?.replace(/^http:\/\//, "https://")
    .replace(/#$/, "");

  if (dialect !== "https://json-schema.org/draft-04/schema") {
    return schema;
  }

  return {
    ...(withDollarIds(
      withNumericBounds(schema),
      // A pointer from the root resolves without the root's own `id`.
      refersToId({ ...schema, id: undefined }),
    ) as JsonSchemaObject),
    $schema: "http://json-schema.org/draft-07/schema#",
  };
}

/**
 * Whether a `$ref` in a schema position needs an `id`: it names one, or it is a
 * pointer (`#` or `#/...`) to something in `base`, the nearest subschema around
 * it that has an `id`. Walks the same schema positions as `withDollarIds` so
 * data and extension keywords (such as `default`, `enum`, or `x-examples`)
 * cannot make an unused `id` look referenced.
 */
function refersToId(
  value: unknown,
  base?: object,
  isSchemaMap = false,
): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => refersToId(item, base));
  }

  if (!value || typeof value !== "object") {
    return false;
  }

  if (!isSchemaMap) {
    const { $ref, id } = value as Record<string, unknown>;

    if (typeof $ref === "string") {
      if ($ref !== "#" && !$ref.startsWith("#/")) {
        return true;
      }

      try {
        const target =
          base &&
          decodeURIComponent($ref)
            .split("/")
            .slice(1)
            // JSON Pointer escapes, per RFC 6901.
            .map((segment) =>
              segment.replaceAll("~1", "/").replaceAll("~0", "~"),
            )
            .reduce<unknown>(
              (node, key) =>
                Object.hasOwn(Object(node), key)
                  ? (node as Record<string, unknown>)[key]
                  : undefined,
              base,
            );

        if (target !== undefined) {
          return true;
        }
      } catch {
        // A pointer that cannot be decoded, such as `#/100%`, leads to nothing.
      }
    } else if (typeof id === "string" && !id.startsWith("#")) {
      base = value;
    }
  }

  return Object.entries(value).some(([key, child]) => {
    if (isSchemaMap || SUBSCHEMA_KEYS.has(key)) {
      return refersToId(child, base);
    }

    return (
      (key === "dependencies" || SCHEMA_MAP_KEYS.has(key)) &&
      refersToId(child, base, true)
    );
  });
}

function toIssue(error: AjvErrorObject): StandardSchemaV1.Issue {
  const path = error.instancePath
    .split("/")
    .slice(1)
    // JSON Pointer escapes, per RFC 6901.
    .map((segment) => segment.replaceAll("~1", "/").replaceAll("~0", "~"))
    .map((segment): number | string => {
      const index = Number(segment);
      return /^(?:0|[1-9]\d*)$/.test(segment) && Number.isSafeInteger(index)
        ? index
        : segment;
    });

  // AJV reports a missing property against its parent object, with the name in
  // `params`. Appending it points the issue at the field the user has to fix.
  // A property that another one makes required is reported the same way, by
  // `dependentRequired` and by its draft-07 form, `dependencies`.
  const missingProperty = error.params?.missingProperty;

  if (
    (error.keyword === "required" ||
      error.keyword === "dependentRequired" ||
      error.keyword === "dependencies") &&
    typeof missingProperty === "string"
  ) {
    path.push(missingProperty);
  }

  // An extra property is reported the same way, against its parent object.
  if (
    error.keyword === "additionalProperties" ||
    error.keyword === "unevaluatedProperties"
  ) {
    const property =
      error.keyword === "additionalProperties"
        ? error.params?.additionalProperty
        : error.params?.unevaluatedProperty;
    if (typeof property === "string") {
      path.push(property);
    }
  }

  // AJV includes the rejected key in the propertyNames summary and in
  // the errors explaining which rule that name failed.
  const invalidName =
    error.propertyName ??
    (error.keyword === "propertyNames"
      ? error.params?.propertyName
      : undefined);
  if (typeof invalidName === "string") {
    path.push(invalidName);
  }

  return {
    message: error.message || "Validation error",
    path,
  };
}

function unwrapDefault(value: unknown): unknown {
  return typeof value === "object" && value !== null && "default" in value
    ? (value as { default: unknown }).default
    : value;
}

/**
 * Removes the draft-04 `id` of a schema and its subschemas, or renames it to
 * `$id` when `keepIds` is set, and returns the copy. The SDK client keeps the
 * `$id`s of all tools in one registry, so one that nothing refers to could only
 * clash. An `id` under a keyword that holds no schema, such as `x-examples`, is
 * data and stays. An `id` beside a `$ref` always goes: draft-04 ignores it, and
 * a `$id` there would change what the `$ref` means.
 */
function withDollarIds(
  value: unknown,
  keepIds: boolean,
  isSchemaMap = false,
): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => withDollarIds(item, keepIds));
  }

  if (!value || typeof value !== "object") {
    return value;
  }

  const node = Object.fromEntries(
    Object.entries(value).map(([key, child]) => {
      if (isSchemaMap || SUBSCHEMA_KEYS.has(key)) {
        return [key, withDollarIds(child, keepIds)];
      }

      return key === "dependencies" || SCHEMA_MAP_KEYS.has(key)
        ? [key, withDollarIds(child, keepIds, true)]
        : [key, child];
    }),
  );

  if (isSchemaMap || typeof node.id !== "string") {
    return node;
  }

  const { id, ...rest } = node;

  return keepIds && typeof rest.$ref !== "string" ? { ...rest, $id: id } : rest;
}

/**
 * `exclusiveMaximum: true` moves the `maximum` into the keyword, and `false`
 * is dropped, as is a flag without a bound.
 */
function withNumericBound(
  schema: Record<string, unknown>,
  exclusiveKey: "exclusiveMaximum" | "exclusiveMinimum",
  boundKey: "maximum" | "minimum",
): Record<string, unknown> {
  const { [exclusiveKey]: exclusive, ...rest } = schema;

  if (typeof exclusive !== "boolean") {
    return schema;
  }

  if (!exclusive || typeof rest[boundKey] !== "number") {
    return rest;
  }

  const { [boundKey]: bound, ...unbounded } = rest;

  return { ...unbounded, [exclusiveKey]: bound };
}

/**
 * Converts every draft-04 boolean bound in a schema and its subschemas into
 * the draft-06 number form, and returns the copy. A `dependencies` entry is a
 * schema, or a list of names that passes through as it is.
 */
function withNumericBounds(value: unknown, isSchemaMap = false): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => withNumericBounds(item));
  }

  if (!value || typeof value !== "object") {
    return value;
  }

  const schema = Object.fromEntries(
    Object.entries(value).map(([key, child]) => [
      key,
      isSchemaMap
        ? withNumericBounds(child)
        : DATA_KEYS.has(key)
          ? child
          : withNumericBounds(
              child,
              key === "dependencies" || SCHEMA_MAP_KEYS.has(key),
            ),
    ]),
  );

  return isSchemaMap
    ? schema
    : withNumericBound(
        withNumericBound(schema, "exclusiveMaximum", "maximum"),
        "exclusiveMinimum",
        "minimum",
      );
}

/** Keys whose values are name-to-schema maps rather than schema keywords. */
const SCHEMA_MAP_KEYS = new Set([
  "$defs",
  "definitions",
  "dependentSchemas",
  "patternProperties",
  "properties",
]);

/** Keys whose values are a schema or a list of schemas. */
const SUBSCHEMA_KEYS = new Set([
  "additionalItems",
  "additionalProperties",
  "allOf",
  "anyOf",
  "contains",
  "else",
  "if",
  "items",
  "not",
  "oneOf",
  "propertyNames",
  "then",
]);

/** Keys whose values are instance data rather than schemas. */
const DATA_KEYS = new Set(["const", "default", "enum", "example", "examples"]);

type UniqueMembersWalkMode =
  | "dependencies"
  | "dependentRequired"
  | "schema"
  | "schemaMap";

/**
 * Folds repeated members of `type`, `required`, `dependentRequired`, and
 * array-valued `dependencies` lists into one.
 *
 * Real-world OpenAPI documents do contain `type: ["boolean", "null", "null"]`.
 * Draft-07 never checked a schema under `$defs`, where `fromOpenAPI` puts the
 * shared ones, but the 2020-12 meta-schema checks it there and requires those
 * arrays to be unique, so validating a schema that carries no `$schema` as
 * 2020-12 would reject a document that draft-07 accepted before. A repeated
 * member carries no extra meaning, so folding it into one is lossless.
 *
 * Schema-map keys (`properties`, `$defs`, ...) are walked as maps of schemas
 * so properties or definitions named after data keywords (`default`, `enum`,
 * `const`, `examples`) are still normalized, while actual instance values
 * under those keywords are kept as declared.
 */
function withUniqueMembers(
  schema: unknown,
  mode: UniqueMembersWalkMode = "schema",
): unknown {
  if (Array.isArray(schema)) {
    return mode === "schema"
      ? schema.map((item) => withUniqueMembers(item, "schema"))
      : schema;
  }

  if (typeof schema !== "object" || schema === null) {
    return schema;
  }

  // `Object.fromEntries` keeps an own `__proto__` key; assigning it would not.
  if (mode === "schemaMap") {
    return Object.fromEntries(
      Object.entries(schema).map(([key, value]) => [
        key,
        withUniqueMembers(value, "schema"),
      ]),
    );
  }

  if (mode === "dependentRequired") {
    return Object.fromEntries(
      Object.entries(schema).map(([key, value]) => [
        key,
        Array.isArray(value) ? [...new Set(value)] : value,
      ]),
    );
  }

  if (mode === "dependencies") {
    return Object.fromEntries(
      Object.entries(schema).map(([key, value]) => [
        key,
        Array.isArray(value)
          ? [...new Set(value)]
          : withUniqueMembers(value, "schema"),
      ]),
    );
  }

  return Object.fromEntries(
    Object.entries(schema).map(([key, value]) => {
      if (DATA_KEYS.has(key)) {
        return [key, value];
      }

      if ((key === "required" || key === "type") && Array.isArray(value)) {
        return [key, [...new Set(value)]];
      }

      if (SCHEMA_MAP_KEYS.has(key)) {
        return [key, withUniqueMembers(value, "schemaMap")];
      }

      if (key === "dependentRequired") {
        return [key, withUniqueMembers(value, "dependentRequired")];
      }

      if (key === "dependencies") {
        return [key, withUniqueMembers(value, "dependencies")];
      }

      return [key, withUniqueMembers(value, "schema")];
    }),
  );
}
