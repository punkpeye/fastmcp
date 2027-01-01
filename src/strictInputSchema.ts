import type { StandardSchemaV1 } from "@standard-schema/spec";
import type { JsonSchema } from "xsschema";

import { z } from "zod";
import { ignoreOverride, zodToJsonSchema } from "zod-to-json-schema";

/**
 * Gives a tool's input or output schema the `type: "object"` MCP requires at
 * its root. A union may omit the type (bare `anyOf` or `oneOf`) or list it
 * in an array. Arguments and structured content are always objects, so keep
 * just that alternative. Leave types that exclude objects for the caller to
 * reject.
 */
export function objectRootSchema(schema: JsonSchema): JsonSchema {
  if (
    schema.type !== undefined &&
    schema.type !== "object" &&
    !hasObjectAlternative(schema.type)
  ) {
    return schema;
  }

  // A recursive reference must still reach the original alternatives. Give
  // the inner schema its own resource so that "#" resolves to it, not the
  // object-only envelope. Keep the dialect on the document root.
  if (
    Array.isArray(schema.type) &&
    schema.type.length > 1 &&
    mayReferenceRoot(schema)
  ) {
    const { $id, $schema, ...inner } = schema;
    return {
      ...($schema && { $schema }),
      allOf: [
        { ...inner, $id: $id && $id !== "#" ? $id : "urn:fastmcp:tool-schema" },
      ],
      type: "object",
    };
  }

  // The SDK requires object-valued schemas in the root properties map.
  const result: JsonSchema = { ...schema, type: "object" };
  if (schema.properties) {
    result.properties = Object.fromEntries(
      Object.entries(schema.properties).map(([key, property]) => [
        key,
        property === true ? {} : property === false ? { not: {} } : property,
      ]),
    );
  }
  return result;
}

/**
 * Closes tool input objects to undeclared keys, like xsschema's
 * `strictJsonSchema`, except for objects made only of additional properties.
 * Closing one of those advertises an object that accepts nothing but `{}`,
 * while the tool's own validation still takes any key, so it keeps whatever
 * `additionalProperties` it declared — or none:
 *
 * - a dictionary, whose `additionalProperties` is a schema (`z.record()`, an
 *   OpenAPI map), keeps its value schema;
 * - a free-form object, which declares `additionalProperties: true`, or, as an
 *   argument, is a bare `{ type: "object" }` (OpenAPI's usual spelling), stays
 *   open.
 *
 * A plain object that declares an empty `properties`, or a bare one at the
 * top of the input, is still closed: that is how a schema says "no keys" —
 * `z.object({})`, or a tool without arguments. An object with `allOf`,
 * `anyOf`, `oneOf`, `$ref`, `if`, or a dependent schema (`dependentSchemas`,
 * or a schema in draft-07 `dependencies`), at the root or nested, keeps its
 * own `additionalProperties` as declared, as do the branches of a
 * composition, the `then` and `else` of a condition, and dependent schemas:
 * `additionalProperties` only sees adjacent properties, so adding it would
 * reject keys declared by a branch, reference target, condition, or
 * dependency. The ordinary objects among their `properties` are closed like
 * any other.
 *
 * The root is given an object type (see `objectRootSchema`).
 *
 * Shared by both runtimes, so a tool's advertised input schema does not depend
 * on whether it is served by `FastMCP` or `EdgeFastMCP`.
 */
export function strictInputSchema(
  schema: JsonSchema,
  nested = false,
): JsonSchema {
  const strict = strictSchemaNode(schema, nested, false);
  return nested ? strict : objectRootSchema(strict);
}

/**
 * Converts Zod 3 tool output schemas by what a call returns.
 */
export function zod3OutputSchema(
  schema: StandardSchemaV1 | z.ZodType,
): JsonSchema {
  return zodToJsonSchema(schema as Parameters<typeof zodToJsonSchema>[0], {
    // Zod 3 cannot describe what a transform returns, so leave it
    // unconstrained rather than advertise the input it parses.
    // effectStrategy "any" would also erase refinements' types.
    override: (def) => (isZod3Transform(def) ? {} : ignoreOverride),
    pipeStrategy: "output",
  }) as JsonSchema;
}

/**
 * Converts Zod 4 tool parameters by what a call may send (`io: "input"`), so a
 * transformed field advertises the type it parses and a defaulted one is
 * optional. Close ordinary object occurrences after conversion, but leave
 * intersection operands open to each other's keys. Child values start a new
 * closure context; explicit catchalls, including .strict(), stay as declared.
 */
export function zodInputSchema(
  schema: z.ZodType,
  target?: "draft-7",
): JsonSchema {
  const jsonSchema = z.toJSONSchema(schema, {
    io: "input",
    override: dropRegistryId,
    target,
  }) as Record<string, unknown>;
  const definitionsKey = target === "draft-7" ? "definitions" : "$defs";
  const definitions: Record<string, unknown> = {};
  const operands = new Map<string, string>();

  const closeObjects = (value: unknown, operand = false): unknown => {
    if (!value || typeof value !== "object") return value;
    const result = { ...(value as Record<string, unknown>) };

    if (
      operand &&
      typeof result.$ref === "string" &&
      (result.$ref === "#" || result.$ref.startsWith("#/"))
    ) {
      const reference = result.$ref;
      let name = operands.get(reference);
      if (!name) {
        let decoded: string;
        try {
          decoded = decodeURIComponent(reference.slice(1));
        } catch {
          // A pointer with malformed percent-encoding (e.g. `#/$defs/100%`)
          // cannot be URI-decoded; fall back to the raw fragment so the
          // referenced operand can still be cloned as open.
          decoded = reference.slice(1);
        }
        const path = decoded.split("/").slice(1);
        const referenced = path.reduce<unknown>(
          (node, key) =>
            node && typeof node === "object"
              ? (node as Record<string, unknown>)[
                  key.replace(/~1/g, "/").replace(/~0/g, "~")
                ]
              : undefined,
          jsonSchema,
        );
        if (referenced && typeof referenced === "object") {
          name = `__fastmcp_operand_${operands.size}`;
          const existing = jsonSchema[definitionsKey] as object | undefined;
          while (
            Object.hasOwn(existing ?? {}, name) ||
            Object.hasOwn(definitions, name)
          )
            name += "_";
          // Reserve the reference before descending, including through child values.
          operands.set(reference, name);
          const copy = { ...(referenced as Record<string, unknown>) };
          delete copy.$schema;
          delete copy.$defs;
          delete copy.definitions;
          definitions[name] = closeObjects(copy, true);
        }
      }
      if (name) result.$ref = `#/${definitionsKey}/${name}`;
    }

    if (
      !operand &&
      result.type === "object" &&
      result.properties !== undefined &&
      result.additionalProperties === undefined
    ) {
      result.additionalProperties = false;
    }

    for (const keyword of ["allOf", "anyOf", "oneOf"]) {
      const branches = result[keyword];
      if (Array.isArray(branches)) {
        // A single allOf branch is Zod's draft-7 reference wrapper, not
        // an intersection. Only intersections introduce a new exemption.
        result[keyword] = branches.map((branch) =>
          closeObjects(
            branch,
            operand || (keyword === "allOf" && branches.length > 1),
          ),
        );
      }
    }

    for (const keyword of [
      "$defs",
      "definitions",
      "patternProperties",
      "properties",
    ]) {
      const children = result[keyword];
      if (children && typeof children === "object") {
        result[keyword] = Object.fromEntries(
          Object.entries(children).map(([key, child]) => [
            key,
            closeObjects(child),
          ]),
        );
      }
    }
    for (const keyword of [
      "additionalItems",
      "additionalProperties",
      "items",
      "prefixItems",
      "propertyNames",
    ]) {
      const child = result[keyword];
      if (child !== undefined) {
        result[keyword] = Array.isArray(child)
          ? child.map((item) => closeObjects(item))
          : closeObjects(child);
      }
    }
    return result;
  };

  const closed = closeObjects(jsonSchema) as Record<string, unknown>;
  if (operands.size > 0) {
    closed[definitionsKey] = {
      ...(closed[definitionsKey] as Record<string, unknown>),
      ...definitions,
    };
  }
  return closed as JsonSchema;
}

/**
 * Converts Zod 4 tool output schemas by what a call returns (`io: "output"`),
 * then flattens closed object intersections, because Zod before 4.2 lists the
 * operands of `a.and(b)` as `allOf` branches that each appear closed
 * (`additionalProperties: false`). Every branch then rejects the properties of
 * the other, so the advertised schema cannot be satisfied and the SDK client
 * rejects the server's own structured content with
 * `data must NOT have additional properties`. Zod 4.2 and later flatten the
 * intersection into one closed object instead; this keeps the locked floor
 * (`zod`: `^4.1.13`) advertising what later versions would.
 *
 * Only operand lists made up entirely of plain object branches are flattened.
 * A branch that references a definition, composes further, or opens its
 * additional properties is left as Zod converted it.
 */
export function zodOutputSchema(
  schema: z.ZodType,
  target?: "draft-7",
): JsonSchema {
  const jsonSchema = z.toJSONSchema(schema, {
    io: "output",
    override: dropRegistryId,
    target,
  }) as Record<string, unknown>;

  return flattenClosedIntersections(jsonSchema);
}

/**
 * `unevaluatedProperties: false` closes the object. `true` or a schema is the
 * rule for every other key, and must not be overridden by
 * `additionalProperties: false`.
 */
function allowsUnevaluatedProperties(schema: JsonSchema): boolean {
  const unevaluated = (schema as Record<string, unknown>).unevaluatedProperties;

  return (
    unevaluated === true ||
    (unevaluated !== null &&
      typeof unevaluated === "object" &&
      !Array.isArray(unevaluated))
  );
}

/**
 * Zod before 4.4 copies the `id` of `.meta({ id })` into the JSON Schema, next
 * to the definition it names. Draft-07 has no such keyword (it is `$id`), and
 * the SDK client's Ajv throws on it while it compiles output schemas, so a
 * single tool that used it would fail the whole `tools/list`. The `$ref`s point
 * at the definition's key, which stays.
 */
function dropRegistryId({
  jsonSchema,
}: {
  jsonSchema: z.core.JSONSchema.BaseSchema;
}): void {
  delete jsonSchema.id;
}

/** Merges the closed object operands of `allOf` into the object they describe. */
function flattenClosedIntersections(node: Record<string, unknown>): JsonSchema {
  const next: Record<string, unknown> = { ...node };

  for (const keyword of ["allOf", "anyOf", "oneOf"] as const) {
    const branches = next[keyword];
    if (Array.isArray(branches)) {
      next[keyword] = branches.map((branch) =>
        isSchemaRecord(branch)
          ? flattenClosedIntersections(branch as Record<string, unknown>)
          : branch,
      );
    }
  }
  for (const keyword of [
    "$defs",
    "definitions",
    "patternProperties",
    "properties",
  ] as const) {
    const children = next[keyword];
    if (isSchemaRecord(children)) {
      next[keyword] = Object.fromEntries(
        Object.entries(children as Record<string, unknown>).map(
          ([key, child]) => [
            key,
            isSchemaRecord(child)
              ? flattenClosedIntersections(child as Record<string, unknown>)
              : child,
          ],
        ),
      );
    }
  }
  for (const keyword of [
    "additionalItems",
    "additionalProperties",
    "contains",
    "else",
    "if",
    "items",
    "not",
    "prefixItems",
    "propertyNames",
    "then",
  ] as const) {
    const child = next[keyword];
    if (Array.isArray(child)) {
      next[keyword] = child.map((item) =>
        isSchemaRecord(item)
          ? flattenClosedIntersections(item as Record<string, unknown>)
          : item,
      );
    } else if (isSchemaRecord(child)) {
      next[keyword] = flattenClosedIntersections(
        child as Record<string, unknown>,
      );
    }
  }

  return mergeClosedOperands(next);
}

/**
 * Whether a schema applies another schema to the same object when one of its
 * properties is present: `dependentSchemas`, or the schema form of draft-07
 * `dependencies` (its array form only requires keys).
 */
function hasDependentSchema(schema: JsonSchema): boolean {
  return ["dependencies", "dependentSchemas"].some((keyword) => {
    const dependencies = (schema as Record<string, unknown>)[keyword];
    return (
      isSchemaRecord(dependencies) &&
      Object.values(dependencies).some(isSchemaRecord)
    );
  });
}

function hasObjectAlternative(type: unknown): type is string[] {
  return Array.isArray(type) && type.includes("object");
}

/** Keeps both declarations of a property two operands share. */
function intersectSchema(left: unknown, right: unknown): unknown {
  if (JSON.stringify(left) === JSON.stringify(right)) return left;
  if (isSchemaRecord(left) && isSchemaRecord(right)) {
    return flattenClosedIntersections({
      allOf: [left, right],
    } as Record<string, unknown>);
  }
  return { allOf: [left, right] };
}

function isSchemaRecord(value: unknown): value is JsonSchema {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Whether a Zod 3 definition is a `.transform()`, not a refine or preprocess. */
function isZod3Transform(def: unknown): boolean {
  const { effect, typeName } = def as {
    effect?: { type?: string };
    typeName?: string;
  };
  return typeName === "ZodEffects" && effect?.type === "transform";
}

// Local JSON pointers name a child. Other references can name the root
// directly or via its identifier or anchor.
function mayReferenceRoot(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  return Object.entries(value).some(([key, child]) =>
    typeof child === "string"
      ? (key === "$ref" || key === "$recursiveRef" || key === "$dynamicRef") &&
        !child.startsWith("#/")
      : mayReferenceRoot(child),
  );
}

function mergeClosedOperands(node: Record<string, unknown>): JsonSchema {
  const branches = node.allOf;
  if (!Array.isArray(branches) || branches.length < 2)
    return node as JsonSchema;
  // The node itself must describe nothing but the intersection, so that
  // moving the operands' declarations onto it preserves its meaning.
  for (const keyword of [
    "additionalProperties",
    "anyOf",
    "if",
    "oneOf",
    "patternProperties",
    "properties",
    "required",
    "$ref",
  ]) {
    if (keyword in node) return node as JsonSchema;
  }

  const properties: Record<string, unknown> = Object.create(null);
  const required: string[] = [];
  let closes = false;
  for (const branch of branches) {
    if (
      !isSchemaRecord(branch) ||
      branch.type !== "object" ||
      "$ref" in branch ||
      "allOf" in branch ||
      "anyOf" in branch ||
      "if" in branch ||
      "oneOf" in branch ||
      branch.patternProperties !== undefined
    ) {
      return node as JsonSchema;
    }
    const additionalProperties = branch.additionalProperties;
    if (additionalProperties !== false && additionalProperties !== undefined) {
      return node as JsonSchema;
    }
    if (additionalProperties === false) closes = true;
    const branchProperties = branch.properties;
    if (branchProperties !== undefined && !isSchemaRecord(branchProperties)) {
      return node as JsonSchema;
    }
    for (const [key, value] of Object.entries(
      (branchProperties ?? {}) as Record<string, unknown>,
    )) {
      const existing = properties[key];
      properties[key] =
        existing === undefined ? value : intersectSchema(existing, value);
    }
    for (const key of Array.isArray(branch.required) ? branch.required : []) {
      if (typeof key === "string" && !required.includes(key))
        required.push(key);
    }
  }

  const rest: Record<string, unknown> = { ...node };
  delete rest.allOf;
  return {
    ...rest,
    ...(required.length > 0 ? { required } : {}),
    ...(closes ? { additionalProperties: false } : {}),
    properties,
    type: "object",
  } as JsonSchema;
}

function strictSchemaNode(
  schema: JsonSchema,
  nested: boolean,
  operand: boolean,
  preserve = false,
): JsonSchema {
  const { $ref, additionalProperties, allOf, anyOf, oneOf, properties } =
    schema;
  const hasConditional = "if" in schema && schema.if !== undefined;
  const hasComposition = Boolean(
    $ref ||
    allOf ||
    anyOf ||
    oneOf ||
    hasConditional ||
    hasDependentSchema(schema),
  );
  // `additionalProperties: false` is checked before `unevaluatedProperties`,
  // so adding it would reject keys that keyword is there to accept.
  const keepsUnevaluatedProperties = allowsUnevaluatedProperties(schema);
  // OpenAPI 3.0 `nullable` objects arrive as `type: ["object", "null"]`.
  const isObjectSchema =
    schema.type === "object" ||
    hasObjectAlternative(schema.type) ||
    (!nested && schema.type === undefined);

  const keepsAdditionalProperties =
    Object.keys(properties ?? {}).length === 0 &&
    (typeof additionalProperties === "object" ||
      additionalProperties === true ||
      (nested && additionalProperties === undefined && !properties));

  // Child-value positions keep an `additionalProperties` the node declares:
  // a value schema's openness is part of what the collection means, while a
  // property's own openness is normalized like the root's.
  const closesNode =
    !operand &&
    !hasComposition &&
    isObjectSchema &&
    !keepsAdditionalProperties &&
    !keepsUnevaluatedProperties &&
    (!preserve || additionalProperties === undefined);

  // JSON Schema can require a key without listing it in properties. Closing
  // the object would forbid that key. Keep a typed additionalProperties in
  // place so it applies only where no property or pattern matches.
  const missing =
    closesNode && Array.isArray(schema.required)
      ? schema.required.filter((key) => !Object.hasOwn(properties ?? {}, key))
      : [];
  const keepCatchall =
    missing.length > 0 && isSchemaRecord(additionalProperties);
  const next: Record<string, unknown> = {
    ...schema,
    ...(closesNode && !keepCatchall ? { additionalProperties: false } : {}),
  };

  // Only add unconstrained keys the original schema allowed.
  let fields = properties;
  if (
    missing.length > 0 &&
    (additionalProperties === true ||
      (additionalProperties === undefined &&
        next.unevaluatedProperties !== false))
  ) {
    fields = {
      ...properties,
      ...Object.fromEntries(missing.map((key) => [key, {}])),
    };
  }

  if (fields) {
    next.properties = Object.fromEntries(
      Object.entries(fields).map(([key, value]) => [
        key,
        isSchemaRecord(value) ? strictSchemaNode(value, true, false) : value,
      ]),
    );
  }

  // Value positions hold ordinary object occurrences, so their nested objects
  // are closed like any property. A schema-valued `unevaluatedProperties` is
  // one, like `additionalProperties`. Matching positions (`if`, `not`,
  // `contains`, `propertyNames`) stay as declared: closing them would change
  // what the constraint matches. `$defs` and `definitions` are also left
  // alone: a definition may be referenced from a composition operand, which
  // must keep its own `additionalProperties` to accept keys declared by
  // sibling branches.
  for (const keyword of ["items", "additionalItems", "prefixItems"] as const) {
    const child = (schema as Record<string, unknown>)[keyword];
    if (Array.isArray(child)) {
      next[keyword] = child.map((item) =>
        isSchemaRecord(item) ? strictSchemaNode(item, true, false, true) : item,
      );
    } else if (isSchemaRecord(child)) {
      next[keyword] = strictSchemaNode(child, true, false, true);
    }
  }

  const patternProperties = (schema as Record<string, unknown>)
    .patternProperties;
  if (isSchemaRecord(patternProperties)) {
    next.patternProperties = Object.fromEntries(
      Object.entries(patternProperties).map(([key, value]) => [
        key,
        isSchemaRecord(value)
          ? strictSchemaNode(value, true, false, true)
          : value,
      ]),
    );
  }

  if (isSchemaRecord(next.additionalProperties)) {
    next.additionalProperties = strictSchemaNode(
      next.additionalProperties,
      true,
      false,
      true,
    );
  }

  const unevaluatedProperties = (schema as Record<string, unknown>)
    .unevaluatedProperties;
  if (isSchemaRecord(unevaluatedProperties)) {
    next.unevaluatedProperties = strictSchemaNode(
      unevaluatedProperties,
      true,
      false,
      true,
    );
  }

  for (const keyword of ["allOf", "anyOf", "oneOf"] as const) {
    const branches = (schema as Record<string, unknown>)[keyword];
    if (Array.isArray(branches)) {
      next[keyword] = branches.map((branch) =>
        isSchemaRecord(branch) ? strictSchemaNode(branch, true, true) : branch,
      );
    }
  }

  for (const keyword of ["else", "then"] as const) {
    const branch = (schema as Record<string, unknown>)[keyword];
    if (isSchemaRecord(branch)) {
      next[keyword] = strictSchemaNode(branch, true, true);
    }
  }

  // A dependent schema applies to the same object, like `then`.
  for (const keyword of ["dependencies", "dependentSchemas"] as const) {
    const dependencies = (schema as Record<string, unknown>)[keyword];
    if (isSchemaRecord(dependencies)) {
      next[keyword] = Object.fromEntries(
        Object.entries(dependencies).map(([key, value]) => [
          key,
          isSchemaRecord(value) ? strictSchemaNode(value, true, true) : value,
        ]),
      );
    }
  }

  return next as JsonSchema;
}
