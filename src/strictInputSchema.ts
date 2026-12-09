import type { JsonSchema } from "xsschema";

import { z } from "zod";

/**
 * Gives a tool's input or output schema the `type: "object"` MCP requires at
 * its root, unless it states a type of its own. A union of objects converts to
 * a bare `anyOf` or `oneOf`, and the SDK client rejects a whole `tools/list`
 * that contains one, so a single such tool would hide every other. Arguments
 * and structured content are always objects, so this only rules out values a
 * tool can never be sent or return.
 */
export function objectRootSchema(schema: JsonSchema): JsonSchema {
  return schema.type === undefined ? { ...schema, type: "object" } : schema;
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
 * `anyOf`, `oneOf`, `$ref`, `if`, or a dependent schema, at the root or nested,
 * keeps its own `additionalProperties` as declared, as do the branches of a
 * composition and the `then` and `else` of a condition: `additionalProperties`
 * only sees adjacent properties, so adding it would reject keys declared by a
 * branch, reference target, condition, or dependency.
 * Child value schemas shared with a dependency keep their declared rules.
 * Ordinary objects under property names known to be independent are closed.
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
  const strict = strictSchemaNode(
    schema,
    nested,
    false,
    schemaDependencyAnalysis(schema),
  );
  return nested ? strict : objectRootSchema(strict);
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
        const path = decodeURIComponent(reference.slice(1)).split("/").slice(1);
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
    target,
  }) as Record<string, unknown>;

  return flattenClosedIntersections(jsonSchema);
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

  const properties: Record<string, unknown> = {};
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

const sameInstanceKeywords = [
  "allOf",
  "anyOf",
  "else",
  "if",
  "not",
  "oneOf",
  "then",
];
const arrayValueKeywords = [
  "additionalItems",
  "contains",
  "items",
  "prefixItems",
  "unevaluatedItems",
];

type MappedProperty = {
  exactName?: string;
  location: string;
  matches: (name: string) => boolean;
  owner: JsonSchema;
  value: JsonSchema;
};

function dependencyScope(
  schema: JsonSchema,
  analysis: NonNullable<ReturnType<typeof schemaDependencyAnalysis>>,
) {
  const nodes = Array.from(
    schemaNodes(schema, false, { reference: analysis.reference }),
  );
  const dependencies = nodes.flatMap(schemaDependencies);
  const dependencyNodes = dependencies.flatMap((dependency) =>
    Array.from(
      schemaNodes(dependency, false, {
        includeDependencies: true,
        reference: analysis.reference,
      }),
    ),
  );
  const properties = new Set(
    dependencyNodes.flatMap((node) => Object.keys(node.properties ?? {})),
  );
  const namedValues = new Map<string, JsonSchema[]>();
  const arrayGroups: JsonSchema[][] = [];
  const mapped = nodes.flatMap(mappedProperties);
  const dependencyMapped = dependencyNodes.flatMap(mappedProperties);
  const mappedValues = new Map<JsonSchema, Set<string>>();

  for (const node of nodes) {
    const fields = node as Record<string, unknown>;
    for (const [key, value] of Object.entries(node.properties ?? {})) {
      if (isSchemaRecord(value)) {
        const previous = namedValues.get(key) ?? [];
        previous.push(value);
        namedValues.set(key, previous);
      }
    }
    for (const keyword of arrayValueKeywords) {
      const values = schemaValues(fields[keyword]);
      if (values.length > 0) arrayGroups.push(values);
    }
  }

  // At the first overlap, preserve the entire child value. Two schemas can
  // apply to the same value even when the dependency is deeper inside one.
  for (const [key, values] of namedValues) {
    const matching = mapped.filter((property) => property.matches(key));
    if (
      dependencyMapped.some((property) => property.matches(key)) ||
      (values.length + matching.length > 1 &&
        (values.some(analysis.mayHaveDependency) ||
          matching.some(({ value }) => analysis.mayHaveDependency(value))))
    ) {
      properties.add(key);
    }
  }

  const unresolvedReference = [...nodes, ...dependencyNodes].some(
    (node) => analysis.reference(node) === null,
  );
  const namedKeys = [...properties];
  for (const property of mapped) {
    if (
      unresolvedReference ||
      namedKeys.some(property.matches) ||
      dependencyMapped.some((dependency) =>
        mappedPropertiesOverlap(property, dependency),
      ) ||
      mapped.some(
        (other) =>
          other !== property &&
          (analysis.mayHaveDependency(property.value) ||
            analysis.mayHaveDependency(other.value)) &&
          mappedPropertiesOverlap(property, other),
      )
    ) {
      const locations = mappedValues.get(property.owner) ?? new Set<string>();
      locations.add(property.location);
      mappedValues.set(property.owner, locations);
    }
  }

  return {
    hasDependency: dependencies.length > 0 || unresolvedReference,
    mappedValues,
    mayConstrainArrayValues:
      arrayGroups.length > 1 &&
      arrayGroups.some((values) => values.some(analysis.mayHaveDependency)),
    mayConstrainOtherProperties: unresolvedReference,
    properties,
  };
}

function localReference(
  schema: JsonSchema,
  resources: WeakMap<JsonSchema, JsonSchema | null>,
) {
  const fields = schema as Record<string, unknown>;
  if (
    typeof fields.$dynamicRef === "string" ||
    typeof fields.$recursiveRef === "string"
  )
    return null;
  if (typeof fields.$ref !== "string") return undefined;
  const resource = resources.get(schema);
  if (!resource || !fields.$ref.startsWith("#")) return null;

  try {
    const pointer = decodeURIComponent(fields.$ref.slice(1));
    let target: unknown = resource;
    if (pointer) {
      if (!pointer.startsWith("/")) return null;
      for (const segment of pointer.slice(1).split("/")) {
        const key = segment.replaceAll("~1", "/").replaceAll("~0", "~");
        if (
          !target ||
          typeof target !== "object" ||
          !Object.hasOwn(target, key)
        )
          return null;
        target = (target as Record<string, unknown>)[key];
      }
    }
    if (typeof target === "boolean") return undefined;
    return isSchemaRecord(target) ? target : null;
  } catch {
    return null;
  }
}

function mappedProperties(schema: JsonSchema): MappedProperty[] {
  const { patternProperties, unevaluatedProperties } = schema as Record<
    string,
    unknown
  >;
  const entries = isSchemaRecord(patternProperties)
    ? Object.entries(patternProperties)
    : [];
  const patterns = entries.map(([pattern, value]) => ({
    exactName: /^\^([a-zA-Z0-9_-]+)\$$/.exec(pattern)?.[1],
    location: `patternProperties:${pattern}`,
    matches: propertyPattern(pattern),
    value,
  }));
  const mapped: MappedProperty[] = [];
  for (const { exactName, location, matches, value } of patterns) {
    if (isSchemaRecord(value)) {
      mapped.push({ exactName, location, matches, owner: schema, value });
    }
  }
  if (isSchemaRecord(schema.additionalProperties)) {
    mapped.push({
      location: "additionalProperties",
      matches: (name) =>
        !Object.hasOwn(schema.properties ?? {}, name) &&
        !patterns.some((property) => property.matches(name)),
      owner: schema,
      value: schema.additionalProperties,
    });
  }
  if (isSchemaRecord(unevaluatedProperties)) {
    mapped.push({
      location: "unevaluatedProperties",
      matches: () => true,
      owner: schema,
      value: unevaluatedProperties,
    });
  }
  return mapped;
}

function mappedPropertiesOverlap(left: MappedProperty, right: MappedProperty) {
  if (left.exactName !== undefined) return right.matches(left.exactName);
  if (right.exactName !== undefined) return left.matches(right.exactName);
  return true;
}

function propertyPattern(pattern: string) {
  try {
    const expression = new RegExp(pattern, "u");
    return (name: string) => expression.test(name);
  } catch {
    return () => true;
  }
}

function schemaDependencies(schema: JsonSchema): JsonSchema[] {
  const { dependencies, dependentSchemas } = schema as Record<string, unknown>;

  // The array form of draft-07 dependencies only requires existing keys.
  return [dependencies, dependentSchemas].flatMap((dependencyMap) =>
    isSchemaRecord(dependencyMap)
      ? Object.values(dependencyMap).filter(isSchemaRecord)
      : [],
  );
}

function schemaDependencyAnalysis(root: JsonSchema) {
  const resources = new WeakMap<JsonSchema, JsonSchema | null>();
  let hasDependencies = false;
  for (const schema of schemaNodes(root, true, { resources })) {
    hasDependencies ||= schemaDependencies(schema).length > 0;
  }
  if (!hasDependencies) return undefined;

  const cache = new WeakMap<JsonSchema, boolean>();
  const reference = (schema: JsonSchema) => localReference(schema, resources);
  const mayHaveDependency = (schema: JsonSchema) => {
    const cached = cache.get(schema);
    if (cached !== undefined) return cached;

    for (const node of schemaNodes(schema, true, { reference })) {
      if (schemaDependencies(node).length > 0 || reference(node) === null) {
        cache.set(schema, true);
        return true;
      }
    }
    cache.set(schema, false);
    return false;
  };
  return { mayHaveDependency, reference };
}

/** Walk either the same instance or the whole schema, including local definitions. */
function* schemaNodes(
  root: JsonSchema,
  includeChildValues: boolean,
  options: {
    includeDependencies?: boolean;
    reference?: (schema: JsonSchema) => JsonSchema | null | undefined;
    resources?: WeakMap<JsonSchema, JsonSchema | null>;
  },
): Iterable<JsonSchema> {
  const keywords = includeChildValues
    ? [
        ...sameInstanceKeywords,
        ...arrayValueKeywords,
        "additionalProperties",
        "propertyNames",
        "unevaluatedProperties",
      ]
    : sameInstanceKeywords;
  const pending = [{ resource: root, schema: root }];
  const seen = new Map<JsonSchema, Set<JsonSchema>>();
  for (const { resource, schema } of pending) {
    const fields = schema as Record<string, unknown>;
    const resourceRoot =
      typeof fields.$id === "string" && !fields.$id.startsWith("#")
        ? schema
        : resource;
    const visitScope = options.resources ? resourceRoot : root;
    const visited = seen.get(schema) ?? new Set<JsonSchema>();
    if (visited.has(visitScope)) continue;
    visited.add(visitScope);
    seen.set(schema, visited);

    if (options.resources) {
      // One JavaScript object may occur under multiple resource IDs. A
      // reference in that object cannot be tied to just one of those bases.
      const previous = options.resources.get(schema);
      options.resources.set(
        schema,
        previous === undefined || previous === resourceRoot
          ? resourceRoot
          : null,
      );
    }
    yield schema;

    const target = options.reference?.(schema);
    if (target) pending.push({ resource: resourceRoot, schema: target });
    if (options.includeDependencies) {
      for (const dependency of schemaDependencies(schema)) {
        pending.push({ resource: resourceRoot, schema: dependency });
      }
    }
    for (const keyword of keywords) {
      for (const child of schemaValues(fields[keyword])) {
        pending.push({ resource: resourceRoot, schema: child });
      }
    }
    if (includeChildValues) {
      for (const keyword of [
        "$defs",
        "definitions",
        "dependencies",
        "dependentSchemas",
        "patternProperties",
        "properties",
      ]) {
        const children = fields[keyword];
        if (isSchemaRecord(children)) {
          for (const child of Object.values(children)) {
            if (isSchemaRecord(child))
              pending.push({ resource: resourceRoot, schema: child });
          }
        }
      }
    }
  }
}

function schemaValues(value: unknown) {
  return (Array.isArray(value) ? value : [value]).filter(isSchemaRecord);
}

function strictSchemaNode(
  schema: JsonSchema,
  nested: boolean,
  operand: boolean,
  analysis: ReturnType<typeof schemaDependencyAnalysis>,
  preserve = false,
  scope = analysis ? dependencyScope(schema, analysis) : undefined,
): JsonSchema {
  const { $ref, additionalProperties, allOf, anyOf, oneOf, properties } =
    schema;
  const hasConditional = "if" in schema && schema.if !== undefined;
  const hasComposition = Boolean(
    $ref || allOf || anyOf || oneOf || hasConditional || scope?.hasDependency,
  );
  const isObjectSchema = nested
    ? schema.type === "object"
    : schema.type === undefined || schema.type === "object";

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
    (!preserve || additionalProperties === undefined);

  const next: Record<string, unknown> = {
    ...schema,
    ...(closesNode ? { additionalProperties: false } : {}),
  };

  if (properties && !scope?.mayConstrainOtherProperties) {
    next.properties = Object.fromEntries(
      Object.entries(properties).map(([key, value]) => [
        key,
        !scope?.properties.has(key) && isSchemaRecord(value)
          ? strictSchemaNode(value, true, false, analysis)
          : value,
      ]),
    );
  }

  // Value positions hold ordinary object occurrences, so their nested objects
  // are closed like any property. Matching positions (`if`, `not`, `contains`,
  // `propertyNames`, `unevaluated*`) stay as declared: closing them would
  // change what the constraint matches. `$defs` and `definitions` are also
  // left alone: a definition may be referenced from a composition operand,
  // which must keep its own `additionalProperties` to accept keys declared by
  // sibling branches.
  for (const keyword of ["items", "additionalItems", "prefixItems"] as const) {
    if (scope?.mayConstrainArrayValues) break;
    const child = (schema as Record<string, unknown>)[keyword];
    if (Array.isArray(child)) {
      next[keyword] = child.map((item) =>
        isSchemaRecord(item)
          ? strictSchemaNode(item, true, false, analysis, true)
          : item,
      );
    } else if (isSchemaRecord(child)) {
      next[keyword] = strictSchemaNode(child, true, false, analysis, true);
    }
  }

  const patternProperties = (schema as Record<string, unknown>)
    .patternProperties;
  if (isSchemaRecord(patternProperties)) {
    next.patternProperties = Object.fromEntries(
      Object.entries(patternProperties).map(([key, value]) => [
        key,
        isSchemaRecord(value) &&
        !scope?.mappedValues.get(schema)?.has(`patternProperties:${key}`)
          ? strictSchemaNode(value, true, false, analysis, true)
          : value,
      ]),
    );
  }

  if (
    isSchemaRecord(next.additionalProperties) &&
    !scope?.mappedValues.get(schema)?.has("additionalProperties")
  ) {
    next.additionalProperties = strictSchemaNode(
      next.additionalProperties,
      true,
      false,
      analysis,
      true,
    );
  }

  for (const keyword of ["allOf", "anyOf", "oneOf"] as const) {
    const branches = (schema as Record<string, unknown>)[keyword];
    if (Array.isArray(branches)) {
      next[keyword] = branches.map((branch) =>
        isSchemaRecord(branch)
          ? strictSchemaNode(branch, true, true, analysis, false, scope)
          : branch,
      );
    }
  }

  for (const keyword of ["else", "then"] as const) {
    const branch = (schema as Record<string, unknown>)[keyword];
    if (isSchemaRecord(branch)) {
      next[keyword] = strictSchemaNode(
        branch,
        true,
        true,
        analysis,
        false,
        scope,
      );
    }
  }

  return next as JsonSchema;
}
