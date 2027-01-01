import type { JsonSchemaObject } from "../jsonSchemaAdapter.js";
import type {
  BundledOpenApiDocument,
  HttpRoute,
  OpenApiEncoding,
  OpenApiParameter,
  OpenApiRequestBody,
  OpenApiSchema,
  ParameterLocation,
} from "./types.js";

import { withUnicodePattern } from "../unicodePatterns.js";

/**
 * Keys whose values are name-to-schema maps: their child keys are
 * author-chosen names rather than JSON Schema keywords.
 */
export const SCHEMA_MAP_KEYS = new Set([
  "$defs",
  "definitions",
  "dependentSchemas",
  "patternProperties",
  "properties",
]);

/**
 * Keys whose values are arbitrary instance data rather than schemas. A
 * sample payload may well contain a "$ref" or "nullable" key of its own.
 */
export const DATA_KEYS = new Set([
  "const",
  "default",
  "enum",
  "example",
  "examples",
]);

/**
 * Keywords whose subschemas apply to the same instance as the schema holding
 * them, so a `required` list inside one can name a property of that schema.
 * Not `oneOf`: a branch left requiring nothing matches every instance, so an
 * instance that another branch matches would then match two and fail.
 */
const SAME_OBJECT_SUBSCHEMA_KEYS = new Set(["allOf", "anyOf", "else", "then"]);

/**
 * Keys whose values are dropped entirely — not just left unwalked as
 * `DATA_KEYS` are — when building a schema that gets handed to AJV. Real
 * specs (Box) embed full, realistic sample objects under `example`, which
 * can coincidentally contain fields shaped like JSON Schema keywords (e.g.
 * Box's own `$id` concept on a metadata object, reusing the same example
 * value across multiple schemas). AJV's `$id`-discovery pass doesn't know
 * these are documentation rather than schema, and throws
 * ("reference ... resolves to more than one schema") on the collision.
 * These keys carry zero validation meaning, so dropping them removes the
 * only thing AJV could misinterpret this way.
 *
 * Stripping is opt-in (`stripExamples`) and only `buildOutputSchema` opts
 * in. Tool *input* schemas keep their examples: they are useful signal for
 * a model filling in arguments, and the collision has never been observed
 * on that path — Box's input schemas compile fine on `main` today.
 */
const STRIP_KEYS = new Set(["example", "examples"]);

export interface FlatSchemaResult {
  /** How the request body (if any properties were extracted) must be serialized. */
  bodyEncoding?: "form" | "json";
  /**
   * The JSON `Content-Type` to send, as the document declared it, including a
   * `+json` suffix or parameters. Absent for a form body.
   */
  bodyMediaType?: string;
  flatSchema: JsonSchemaObject;
  /**
   * Form-body fields whose media type `encoding` object sets `style`,
   * `explode` or a JSON `contentType`. Absent fields keep the default bracket
   * expansion.
   */
  formFields?: Record<string, FormFieldRule>;
  parameterMap: Record<string, ParameterMapping>;
  /**
   * Set when `route.requestBody` declares a body this module can't carry:
   * either only in content type(s) it doesn't support (e.g.
   * `multipart/form-data`, `application/octet-stream`,
   * `application/x-ndjson`), or as `application/x-www-form-urlencoded`
   * with a schema that isn't a flat object, which form encoding can't
   * represent. Holds the content type the body was declared in. The caller
   * should not turn this route into a tool with a payload it can never
   * carry — see `fromOpenAPI.ts`.
   */
  unsupportedBodyContentType?: string;
  /**
   * Set when the request body's schema is not a flat object (e.g. an array,
   * a dictionary, a composition, or a bare `$ref`) — the whole body is exposed
   * as a single property under this key, rather than flattened into individual
   * properties.
   */
  wholeBodyKey?: string;
}

/** How one form-body field is serialized, from its `encoding` object. */
export interface FormFieldRule {
  /** Set when `contentType` is JSON: an object is sent as JSON text. */
  encoding?: "json";
  explode?: boolean;
  style?: string;
}

export interface ParameterMapping {
  /** Only meaningful for `in: "query"` — see `OpenApiParameter.allowReserved`. */
  allowReserved?: boolean;
  /**
   * Set when the parameter is declared with JSON `content` (`application/json`
   * or a `+json` suffix) instead of `schema`. The value is one JSON string;
   * `style` and `explode` do not apply.
   */
  encoding?: "json";
  explode?: boolean;
  in: "body" | ParameterLocation;
  name: string;
  /** Query/cookie serialization, simple, label and matrix path values, and header objects — see `OpenApiParameter.style`. */
  style?: string;
}

type WalkMode = "data" | "dependencyMap" | "schema" | "schemaMap";

/**
 * Flattens a route's path/query/header/cookie parameters and request body
 * into a single tool input schema.
 *
 * Collision precedence ports the Python implementation's rule
 * (`utilities/openapi/schemas.py:_combine_schemas_and_map_params`): a name
 * that collides across path/query/header/cookie gets suffixed
 * `{name}__{location}`; a request body property keeps its bare name except
 * `__proto__`, which is also aliased for validator compatibility.
 * Generated aliases that still collide get `_2`, `_3`,
 * ... appended without displacing any bare parameter or body property.
 *
 * `GET` and `HEAD` never contribute a request body: `fetch` (and the Fetch spec in
 * general) rejects a body on either method, so a tool built from a spec's
 * (legal, if unusual) `GET`/`HEAD` + `requestBody` operation would be permanently
 * broken. The request body is simply not flattened into the schema for such
 * a route, rather than surfacing a schema that can never actually be called.
 */
export function buildFlatSchema(
  route: HttpRoute,
  sharedDefs: Record<string, OpenApiSchema> | undefined,
  openapiVersion?: string,
): FlatSchemaResult {
  const byName = new Map<string, OpenApiParameter[]>();

  for (const param of route.parameters) {
    const list = byName.get(param.name) ?? [];
    list.push(param);
    byName.set(param.name, list);
  }

  const {
    bodyEncoding,
    bodyMediaType,
    formFields,
    properties: bodyProperties,
    unsupportedBodyContentType,
    wholeBodyKey,
  } = extractBodyProperties(
    route.method === "get" || route.method === "head"
      ? undefined
      : route.requestBody,
    sharedDefs,
    openapiVersion,
  );

  const wholeBody = wholeBodyKey && bodyProperties.get(wholeBodyKey);
  // Check the original schema before it can become a $ref, but put the
  // request body's description on the argument itself.
  const bodyDescription =
    wholeBody && wholeBody.schema.description === undefined
      ? route.requestBody?.description
      : undefined;
  if (
    wholeBody &&
    (hasPatternProperties(wholeBody.schema) ||
      hasPropertyNameConstraint(wholeBody.schema) ||
      allowsUnevaluatedProperties(wholeBody.schema) ||
      (wholeBody.schema.type === "object" &&
        Object.keys(wholeBody.schema.properties ?? {}).length > 0 &&
        wholeBody.schema.additionalProperties))
  ) {
    // Named tool-input objects are closed when advertised. Keep the HTTP
    // body's dynamic property rules in a definition, as for a referenced body.
    let name = "RequestBody";
    let suffix = 1;
    while (Object.hasOwn(sharedDefs ?? {}, name))
      name = `RequestBody_${++suffix}`;
    sharedDefs = {
      ...sharedDefs,
      [name]: rewriteComponentRefs(
        allowNullBesideComposition(wholeBody.schema),
      ),
    };
    wholeBody.schema = { $ref: `#/$defs/${name}` };
  }
  if (
    wholeBody &&
    typeof bodyDescription === "string" &&
    bodyDescription.trim()
  ) {
    wholeBody.schema = { ...wholeBody.schema, description: bodyDescription };
  }

  const properties: Record<string, OpenApiSchema> = Object.create(null);
  const required: string[] = [];
  const parameterMap: Record<string, ParameterMapping> = Object.create(null);
  const used = new Set(bodyProperties.keys());

  // Reserve names that will stay bare before assigning any generated aliases,
  // including parameters that appear later in the operation.
  for (const [name, occurrences] of byName) {
    if (occurrences.length === 1 && !bodyProperties.has(name)) {
      used.add(name);
    }
  }

  const allocateAlias = (base: string): string => {
    let key = base;
    let suffix = 1;
    while (used.has(key)) {
      suffix += 1;
      key = `${base}_${suffix}`;
    }
    used.add(key);
    return key;
  };
  for (const [name, occurrences] of byName) {
    // AJV skips a literal __proto__ property; expose a normal argument alias
    // while retaining the original HTTP field name in parameterMap.
    const collides =
      name === "__proto__" ||
      occurrences.length > 1 ||
      bodyProperties.has(name);

    for (const param of occurrences) {
      const base = collides ? `${name}__${param.in}` : name;
      const key = collides ? allocateAlias(base) : name;

      const input = parameterInput(param);
      const schema = omitRequiredByAnnotation(
        rewriteComponentRefs(allowNullBesideComposition(input.schema)),
        "schema",
        "readOnly",
        sharedDefs,
      ) as OpenApiSchema;

      // Specs usually describe a parameter on the parameter itself, not on its
      // schema; a description the schema states stays.
      properties[key] =
        typeof param.description === "string" &&
        param.description.trim() &&
        schema.description === undefined
          ? { ...schema, description: param.description }
          : schema;
      parameterMap[key] = {
        allowReserved: param.allowReserved,
        ...(input.encoding ? { encoding: input.encoding } : {}),
        explode: param.explode,
        in: param.in,
        name,
        style: param.style,
      };

      if (param.in === "path" || param.required) {
        required.push(key);
      }
    }
  }

  const bodyKeys: string[] = [];
  const requiredBodyKeys: string[] = [];
  for (const [name, { required: isRequired, schema }] of bodyProperties) {
    const key = name === "__proto__" ? allocateAlias(`${name}__body`) : name;
    properties[key] = omitRequiredByAnnotation(
      rewriteComponentRefs(allowNullBesideComposition(schema)),
      "schema",
      "readOnly",
      sharedDefs,
    ) as OpenApiSchema;
    parameterMap[key] = { in: "body", name };
    bodyKeys.push(key);

    if (isRequired && !declaresAnnotation(schema, "readOnly", sharedDefs)) {
      requiredBodyKeys.push(key);
    }
  }

  if (route.requestBody?.required) {
    required.push(...requiredBodyKeys);
  }

  const flatSchema: JsonSchemaObject = {
    additionalProperties: false,
    properties,
    type: "object",
    ...(required.length > 0 ? { required } : {}),
  };

  // An optional body may be absent, but supplying any of its flattened fields
  // must still satisfy the body's required properties. Use the aliased keys.
  if (!route.requestBody?.required && requiredBodyKeys.length > 0) {
    flatSchema.if = { anyOf: bodyKeys.map((key) => ({ required: [key] })) };
    flatSchema.then = { required: requiredBodyKeys };
  }

  // Only the definitions this tool's own schema actually (transitively)
  // references — embedding the whole document's components.schemas into
  // every single tool would multiply the tools/list payload size by the
  // tool count for no benefit.
  const usedDefs = sharedDefs && filterReferencedDefs(properties, sharedDefs);

  if (usedDefs) {
    flatSchema.$defs = allowNullInNullableDefs(
      omitRequiredByAnnotation(
        usedDefs,
        "schemaMap",
        "readOnly",
        sharedDefs,
      ) as Record<string, OpenApiSchema>,
      usedDefs,
    );
  }

  return {
    bodyEncoding,
    bodyMediaType,
    flatSchema,
    formFields,
    parameterMap,
    unsupportedBodyContentType,
    wholeBodyKey,
  };
}

/**
 * The document's component schemas, rewritten for use as `$defs`. A nullable
 * composition or reference keeps its `nullable` here, so that code following
 * a `$ref` still sees the schema itself; `allowNullInNullableDefs` turns it
 * into a null branch when the definition is added to a tool's schema.
 */
export function buildSharedDefs(
  document: BundledOpenApiDocument,
): Record<string, OpenApiSchema> | undefined {
  const schemas = document.components?.schemas;

  if (!schemas || Object.keys(schemas).length === 0) {
    return undefined;
  }

  const sharedDefs = rewriteNode(schemas, "schemaMap") as Record<
    string,
    OpenApiSchema
  >;

  return Object.fromEntries(
    Object.entries(sharedDefs).map(([name, schema]) => [
      name,
      allowNullBesideComposition(schemas[name]) === schemas[name]
        ? schema
        : { ...schema, nullable: true },
    ]),
  );
}

const SUCCESS_STATUS_PATTERN = /^2(?:\d\d|XX)$/;

const MAX_OUTPUT_SCHEMA_DEFS = 50;

/**
 * Builds a tool's `outputSchema` from all JSON media types of all success
 * responses (explicit status codes and the `2XX` range), combining object
 * schemas with `anyOf`. If a success has no JSON representation or one of
 * its JSON representations lacks a usable object schema, keep plain text.
 *
 * Requires the schema to resolve to an explicit `type: "object"` — a bare
 * `$ref` (very common; a response schema is often just
 * `{ $ref: "#/components/schemas/Pet" }`) is followed via the same
 * `resolveComponentRef` chain-following already used for form-body `$ref`s,
 * so this still covers the common case without needing the schema to spell
 * out `type` inline. A composition (`allOf` or `anyOf`) is an object when
 * every branch is, including a branch reached through a component `$ref`. A
 * branch that is an array, a string, or an unresolved reference keeps the
 * response as plain text, as does a schema that only lists `properties` and
 * never says it is an object. So does `oneOf`: a response that matches more
 * than one branch fails it, and the branches of a discriminated union often
 * overlap, which would turn a valid response into a tool error. This is
 * deliberately **not** "anything not explicitly non-object": the MCP SDK's
 * client-side `tools/list` response validation
 * requires an advertised `outputSchema.type` to literally be the *string*
 * `"object"` — a bare, unresolved `$ref` (no top-level `type` at all) fails
 * that validation and breaks `tools/list` for *every* tool in the response,
 * not just the one with the bad schema. Confirmed the hard way: an earlier,
 * more permissive version of this function did exactly that against a real
 * spec.
 *
 * The object-shape check happens on the schema *after* `rewriteComponentRefs`
 * (which folds `nullable: true` into `type: ["object", "null"]`), not
 * before — checking beforehand would miss that an inline `{ type: "object",
 * nullable: true }` response schema turns into an *array*-valued `type`
 * post-rewrite, which fails that same literal-string protocol requirement
 * just as a bare `$ref` does. When the resolved type is `["object", "null"]`
 * (or any array containing `"object"`), the advertised type is normalized
 * back down to the literal string `"object"` — dropping the `"null"`
 * alternative is safe because a genuinely `null` response then simply fails
 * the runtime pre-validation safety net below and falls back to plain text,
 * rather than the *type declaration itself* breaking the whole tool list.
 * `fromOpenAPI.ts`'s pre-validation against the *actual* response is what
 * that safety net is for; getting the static shape right here is purely
 * about protocol validity.
 *
 * Unlike `buildFlatSchema`'s tool input schema, this does **not** set
 * `additionalProperties: false` — an undocumented extra field in a real
 * response is the most common form of spec/API drift, and forcing strict
 * mode here would make that safety net reject constantly.
 *
 * Also skips wiring when the schema transitively references more than
 * `MAX_OUTPUT_SCHEMA_DEFS` definitions. This isn't rare: real "core"
 * response objects (Stripe's `Charge`, `Customer`, `PaymentIntent`, ...)
 * routinely embed dozens of other resource types, which themselves embed
 * more — measured directly against Stripe's real spec, the *median*
 * operation's output schema pulled in 868 definitions, and the full
 * tools/list response across all 588 operations would have been ~320MB.
 * A schema this large is also of limited practical use as structured
 * output regardless of size — an LLM isn't better served by a 900-type
 * validation schema than by the same data as text. Skipped operations
 * keep today's plain-text-only behavior; nothing breaks, they just don't
 * get `structuredContent`.
 */
export function buildOutputSchema(
  route: HttpRoute,
  sharedDefs: Record<string, OpenApiSchema> | undefined,
): JsonSchemaObject | undefined {
  // HEAD responses have no body, even when they reuse a GET response schema.
  if (route.method === "head") {
    return undefined;
  }

  const successEntries = Object.entries(route.responses ?? {}).filter(
    ([code]) => SUCCESS_STATUS_PATTERN.test(code),
  );

  if (successEntries.length === 0) {
    return undefined;
  }

  const schemas: OpenApiSchema[] = [];
  for (const [code, response] of successEntries) {
    // Like HEAD, 204 and 205 cannot carry content (RFC 9110 §§ 15.3.5–6),
    // even if the spec reuses a JSON response schema for them.
    if (code === "204" || code === "205") {
      return undefined;
    }

    // A request sends one media type, but the server can return any declared
    // JSON representation. Keep the exact-key preference for the same type.
    const jsonTypes = new Set(
      Object.keys(response.content ?? {})
        .filter(isJsonMediaType)
        .map(mediaTypeEssence),
    );
    if (jsonTypes.size === 0) {
      return undefined;
    }

    // Several media types can point to the same component. Follow bare `$ref`s
    // only, so OpenAPI 3.1 sibling keywords on a response `$ref` (or on an
    // intermediate ref in the chain) are kept.
    const seenRepresentations = new Set<string>();
    const representations: OpenApiSchema[] = [];
    for (const type of jsonTypes) {
      const schema = findMediaType(response.content, type)?.schema;
      if (!schema) {
        return undefined;
      }
      const rewritten = resolveOutputSchema(schema, sharedDefs);
      const key = JSON.stringify(rewritten);
      if (seenRepresentations.has(key)) {
        continue;
      }
      seenRepresentations.add(key);
      representations.push(rewritten);
    }

    for (const rewritten of representations) {
      if (!isAdvertisedObject(rewritten, sharedDefs, new Set())) {
        return undefined;
      }

      // Draft-07 (which the MCP SDK client compiles output schemas with)
      // ignores sibling keywords next to `$ref`. Moving the reference into
      // `allOf` keeps both the target schema and its siblings enforced in
      // draft-07 and 2020-12.
      if (
        typeof rewritten.$ref === "string" &&
        Object.keys(rewritten).length > 1
      ) {
        const { $ref, allOf, ...rest } = rewritten;
        schemas.push({
          ...rest,
          allOf: [{ $ref }, ...(Array.isArray(allOf) ? allOf : [])],
          type: "object",
        });
      } else {
        // The protocol requires the literal string "object", not an array — see
        // the doc comment above for why dropping "null" here is safe.
        schemas.push({ ...rewritten, type: "object" });
      }
    }
  }

  const normalized =
    schemas.length === 1 ? schemas[0] : { anyOf: schemas, type: "object" };
  const usedDefs = sharedDefs && filterReferencedDefs(normalized, sharedDefs);

  if (usedDefs && Object.keys(usedDefs).length > MAX_OUTPUT_SCHEMA_DEFS) {
    return undefined;
  }

  const outputSchema = {
    ...normalized,
    ...(usedDefs
      ? {
          $defs: rewriteNode(usedDefs, "schemaMap", true) as Record<
            string,
            OpenApiSchema
          >,
        }
      : {}),
  };

  const result = omitRequiredByAnnotation(
    outputSchema,
    "schema",
    "writeOnly",
    sharedDefs,
  ) as JsonSchemaObject;

  if (usedDefs) {
    result.$defs = allowNullInNullableDefs(
      result.$defs as Record<string, OpenApiSchema>,
      usedDefs,
    );
  }

  return result;
}

/**
 * Whether `value` is one JSON document: `application/json`, or a media type
 * whose subtype ends in the `+json` structured suffix (RFC 6838), such as
 * `application/vnd.api+json`. Parameters are ignored. `application/x-ndjson`
 * is not one document, and a range such as `application/*+json` is not a type
 * a request can send, so neither matches.
 */
export function isJsonMediaType(value: string): boolean {
  const essence = mediaTypeEssence(value);

  return (
    essence === "application/json" ||
    (essence.endsWith("+json") && !essence.includes("*"))
  );
}

/**
 * Follows a bare `$ref` into `components.schemas` — or its rewritten
 * `#/$defs/` form, which is what `sharedDefs` entries themselves carry —
 * until it reaches a concrete schema. A dangling or cyclic reference is
 * returned as-is rather than failing the whole conversion. Pass `references`
 * to inspect the schemas along the way for fields declared beside a `$ref`.
 */
export function resolveComponentRef(
  schema: OpenApiSchema,
  sharedDefs: Record<string, OpenApiSchema> | undefined,
  references?: OpenApiSchema[],
): OpenApiSchema {
  const seen = new Set<string>();
  let current = schema;
  let ref = current.$ref;

  while (typeof ref === "string") {
    const name = componentSchemaName(ref);
    const target = getSharedDef(sharedDefs, name);

    if (name === undefined || target === undefined || seen.has(name)) {
      break;
    }

    references?.push(current);
    seen.add(name);
    current = target;
    ref = current.$ref;
  }

  return current;
}

/**
 * Rewrites `$ref`s pointing at `#/components/schemas/...` to `#/$defs/...`,
 * so a per-tool schema that contains one can be handed to AJV standalone,
 * alongside a `$defs` object built from the document's `components.schemas`
 * (see `buildSharedDefs`). Ports the equivalent rewrite from the Python
 * implementation (`utilities/openapi/schemas.py:_replace_ref_with_defs`).
 *
 * Also normalizes OpenAPI 3.0's `nullable` keyword (see `normalizeNullable`)
 * and its boolean exclusive bounds (see `normalizeExclusiveBounds`), since
 * real specs carry both.
 */
export function rewriteComponentRefs<TValue>(
  value: TValue,
  stripExamples = false,
): TValue {
  return rewriteNode(value, "schema", stripExamples) as TValue;
}

/**
 * OpenAPI 3.0 specs often spell a nullable reference as `nullable: true`
 * next to `allOf`, `anyOf`, `oneOf` or `$ref`. Widening `type` cannot express
 * that, because the composition still rejects null, so it moves into one branch
 * of an `anyOf` beside a null one. The other keywords stay where they are.
 */
function allowNullBesideComposition<TValue>(value: TValue): TValue {
  if (
    !value ||
    typeof value !== "object" ||
    (value as OpenApiSchema).nullable !== true
  ) {
    return value;
  }

  const composition: [string, unknown][] = [];
  const rest: [string, unknown][] = [];

  for (const entry of Object.entries(value)) {
    const isComposition = ["$ref", "allOf", "anyOf", "oneOf"].includes(
      entry[0],
    );
    (isComposition ? composition : rest).push(entry);
  }

  if (composition.length === 0) {
    return value;
  }

  return {
    ...Object.fromEntries(rest),
    anyOf: [Object.fromEntries(composition), { type: "null" }],
  } as TValue;
}

/**
 * Lets the definitions that `buildSharedDefs` left marked `nullable` accept
 * null. Runs last, because the steps before it look for `required` names in
 * the `allOf` that this moves into a branch.
 */
function allowNullInNullableDefs(
  defs: Record<string, OpenApiSchema>,
  sharedDefs: Record<string, OpenApiSchema>,
): Record<string, OpenApiSchema> {
  return Object.fromEntries(
    Object.entries(defs).map(([name, schema]) => [
      name,
      sharedDefs[name].nullable === true
        ? normalizeNullable(
            allowNullBesideComposition({ ...schema, nullable: true }),
          )
        : schema,
    ]),
  );
}

/**
 * `unevaluatedProperties: false` closes the object the way
 * `additionalProperties: false` does, so named properties can still be
 * flattened. `true` or a schema accepts further fields and has to stay whole.
 */
function allowsUnevaluatedProperties(schema: OpenApiSchema): boolean {
  const unevaluated = schema.unevaluatedProperties;

  return (
    unevaluated === true ||
    (unevaluated !== null &&
      typeof unevaluated === "object" &&
      !Array.isArray(unevaluated))
  );
}

function childMode(key: string): WalkMode {
  if (DATA_KEYS.has(key)) {
    return "data";
  }

  return SCHEMA_MAP_KEYS.has(key) ? "schemaMap" : "schema";
}

function componentSchemaName(ref: string): string | undefined {
  for (const prefix of ["#/components/schemas/", "#/$defs/"]) {
    if (ref.startsWith(prefix)) {
      return decodePointerSegment(ref.slice(prefix.length));
    }
  }

  return undefined;
}

/**
 * Whether a property schema is marked `readOnly`/`writeOnly: true`. The
 * annotation can sit on a `$ref`'d component rather than on the property
 * itself: a spec that shares a field like `id` or `createdAt` writes it once,
 * on the definition, and every request and response schema points at it.
 * Generated specs also wrap that reference in `allOf`. A branch that carries
 * the annotation makes the composed schema carry it too, because every
 * `allOf` branch applies. `oneOf` and `anyOf` do not: another branch can
 * still be readable or writable. Such a property is left out of a `required`
 * list it does not belong in only if the reference and those branches are
 * followed, which is what this does.
 */
function declaresAnnotation(
  schema: OpenApiSchema | undefined,
  annotation: "readOnly" | "writeOnly",
  sharedDefs: Record<string, OpenApiSchema> | undefined,
  seen = new Set<string>(),
): boolean {
  if (!schema) {
    return false;
  }

  if (schema[annotation] === true) {
    return true;
  }

  if (typeof schema.$ref === "string") {
    const name = componentSchemaName(schema.$ref);
    const target = getSharedDef(sharedDefs, name);

    if (name !== undefined && target !== undefined && !seen.has(name)) {
      seen.add(name);

      try {
        if (declaresAnnotation(target, annotation, sharedDefs, seen)) {
          return true;
        }
      } finally {
        seen.delete(name);
      }
    }
  }

  // The null branch of a nullable reference is not another way to write the
  // property, so its one other branch applies as an `allOf` branch does.
  const alternatives = Array.isArray(schema.anyOf)
    ? schema.anyOf.filter((branch) => branch?.type !== "null")
    : [];
  const branches = [
    ...(Array.isArray(schema.allOf) ? schema.allOf : []),
    ...(alternatives.length === 1 ? alternatives : []),
  ];

  return branches.some(
    (branch) =>
      branch !== null &&
      typeof branch === "object" &&
      !Array.isArray(branch) &&
      declaresAnnotation(branch as OpenApiSchema, annotation, sharedDefs, seen),
  );
}

/**
 * Decodes one URI-fragment JSON Pointer segment per RFC 6901 §6:
 * percent-decoding runs before "~1"/"~0" unescaping.
 */
function decodePointerSegment(segment: string): string {
  let decoded = segment;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    // Malformed percent-encoding: keep the raw segment so lookup simply misses.
  }

  return decoded.replaceAll("~1", "/").replaceAll("~0", "~");
}

/**
 * Picks the request body's content type and flattens its schema.
 *
 * `application/json` wins if a route declares both it and
 * `application/x-www-form-urlencoded` (a fixed preference, not declaration
 * order — the latter isn't a reliable signal). A `+json` media type, such as
 * `application/vnd.github+json` or `application/json-patch+json`, is JSON too.
 * A route whose body is only declared under a content type this module
 * doesn't handle at all (e.g. `multipart/form-data`, `application/x-ndjson`)
 * reports `unsupportedBodyContentType` instead of
 * silently returning an empty property map — that emptiness is exactly what
 * a real Stripe/Twilio operation (both form-urlencoded-only) looked like
 * before this function read anything but JSON, and it produced a tool with
 * no way to carry its actual payload. A bare `content: {}` (no content
 * types at all) still means "no body," not "unsupported" — and so does a
 * supported content type with no `schema` at all (a legal, if unusual,
 * "any JSON body" declaration): the content type itself is fine, there's
 * just nothing to flatten.
 *
 * A form-urlencoded body is very often declared as a bare `$ref` to a
 * component schema rather than inline — FastAPI emits
 * `#/components/schemas/Body_<operation>` for every form endpoint, and
 * Box's OAuth token/refresh/revoke operations do the same. The document is
 * bundled, not dereferenced (see `loadSpec.ts`), so that `$ref` is resolved
 * here against `sharedDefs` before deciding whether the body is a flat
 * object. Only the form path needs this: a JSON body that isn't a flat
 * object falls back to a single whole-body property, which a `$ref`
 * satisfies as-is.
 *
 * A non-object body (array, `$ref` to a scalar/array, etc.) can't be
 * form-urlencoded at all — form encoding is inherently flat key/value pairs
 * — so that combination is also reported as unsupported, rather than
 * `encodeFormBody` (requestBuilder.ts) silently sending an empty body for
 * data it has no way to represent.
 */
function extractBodyProperties(
  requestBody: OpenApiRequestBody | undefined,
  sharedDefs: Record<string, OpenApiSchema> | undefined,
  openapiVersion: string | undefined,
): {
  bodyEncoding?: "form" | "json";
  bodyMediaType?: string;
  formFields?: Record<string, FormFieldRule>;
  properties: Map<string, { required: boolean; schema: OpenApiSchema }>;
  unsupportedBodyContentType?: string;
  wholeBodyKey?: string;
} {
  const properties = new Map<
    string,
    { required: boolean; schema: OpenApiSchema }
  >();

  const content = requestBody?.content;

  if (!content) {
    return { properties };
  }

  const json = findJsonContent(content);
  const form = findMediaType(content, "application/x-www-form-urlencoded");

  if (json === undefined && form === undefined) {
    const contentTypes = Object.keys(content);

    return contentTypes.length > 0
      ? { properties, unsupportedBodyContentType: contentTypes[0] }
      : { properties };
  }

  const bodyEncoding: "form" | "json" = json === undefined ? "form" : "json";
  const bodyMediaType = json?.key;
  const declaredSchema =
    bodyEncoding === "json" ? json?.mediaType.schema : form?.schema;

  if (!declaredSchema) {
    // The content type is declared and supported; it just has no schema
    // (an unconstrained body) — nothing to flatten, but not unsupported.
    return { bodyEncoding, bodyMediaType, properties };
  }

  const formFields =
    bodyEncoding === "form" ? readFormFields(form?.encoding) : undefined;
  const formRefs: OpenApiSchema[] = [];
  const schema =
    bodyEncoding === "form"
      ? resolveComponentRef(declaredSchema, sharedDefs, formRefs)
      : declaredSchema;

  const schemaProperties = schema.properties as
    | Record<string, OpenApiSchema>
    | undefined;
  const isObject =
    bodyEncoding === "form" ? isFormObject(schema) : schema.type === "object";
  // OpenAPI 3.1 applies fields next to a $ref as well as the target's.
  // Flattening just the target would lose them, even on an intermediate ref.
  const wholeFormBody =
    !openapiVersion?.startsWith("3.0.") &&
    isObject &&
    schema.$ref === undefined &&
    formRefs.some(
      (ref) =>
        hasSchemaMap(ref.properties) ||
        (Array.isArray(ref.required) && ref.required.length > 0),
    );

  // Flattening only properties/required would discard a reference's or composition's
  // constraints, explicitly allowed extra fields, or the keys a condition or
  // dependent schema declares. Keep the whole JSON body. OpenAPI 3.0 writes
  // those dependencies as `dependencies`; 3.1 also uses `dependentRequired`
  // and `unevaluatedProperties`. A `not` schema applies to the same object.
  const wholeJsonBody =
    bodyEncoding === "json" &&
    (typeof schema.$ref === "string" ||
      ["allOf", "anyOf", "oneOf"].some((key) => Array.isArray(schema[key])) ||
      hasPatternProperties(schema) ||
      hasPropertyNameConstraint(schema) ||
      hasSchemaMap(schema.dependencies) ||
      hasSchemaMap(schema.dependentRequired) ||
      hasSchemaMap(schema.dependentSchemas) ||
      allowsUnevaluatedProperties(schema) ||
      // Flattened fields cannot distinguish a JSON null from an omitted body.
      schema.nullable === true ||
      // Count body fields independently of path, query and header arguments.
      schema.minProperties !== undefined ||
      schema.maxProperties !== undefined ||
      schema.if !== undefined ||
      schema.not !== undefined ||
      schema.additionalProperties === true ||
      (schema.additionalProperties !== null &&
        typeof schema.additionalProperties === "object"));

  // An empty properties map doesn't close a JSON object: dictionary entries
  // still need the whole-body path when additional properties are allowed.
  if (
    !wholeJsonBody &&
    !wholeFormBody &&
    isObject &&
    schemaProperties &&
    (bodyEncoding === "form" ||
      schema.additionalProperties === false ||
      Object.keys(schemaProperties).length > 0)
  ) {
    const requiredNames = new Set(
      (schema.required as string[] | undefined) ?? [],
    );

    for (const [name, propertySchema] of Object.entries(schemaProperties)) {
      properties.set(name, {
        required: requiredNames.has(name),
        schema: propertySchema,
      });
    }

    return { bodyEncoding, bodyMediaType, formFields, properties };
  }

  if (bodyEncoding === "form" && !wholeFormBody) {
    return {
      properties,
      unsupportedBodyContentType: "application/x-www-form-urlencoded",
    };
  }

  // Keep the declared schema intact when flattening would lose constraints.
  // `properties` alone also accepts a string or null, which a form can't carry
  // and `encodeFormBody` would send as an empty body, so allow only an object.
  properties.set("body", {
    required: requestBody?.required ?? false,
    schema:
      wholeFormBody && schema.type !== "object"
        ? { ...declaredSchema, nullable: false, type: "object" }
        : declaredSchema,
  });

  return {
    bodyEncoding,
    bodyMediaType,
    formFields,
    properties,
    wholeBodyKey: "body",
  };
}

/**
 * Walks a schema fragment for `#/$defs/Name` refs and returns just those
 * definitions (transitively — a referenced def may itself reference
 * others), or `undefined` if none are referenced.
 */
function filterReferencedDefs(
  node: unknown,
  allDefs: Record<string, OpenApiSchema>,
): Record<string, OpenApiSchema> | undefined {
  const referenced = new Set<string>();
  const stack: unknown[] = [node];

  while (stack.length > 0) {
    const current = stack.pop();

    if (Array.isArray(current)) {
      stack.push(...current);
      continue;
    }

    if (!current || typeof current !== "object") {
      continue;
    }

    for (const [key, value] of Object.entries(
      current as Record<string, unknown>,
    )) {
      if (
        key === "$ref" &&
        typeof value === "string" &&
        value.startsWith("#/$defs/")
      ) {
        // A ref may point into a definition (`#/$defs/Pet/properties/name`),
        // not just at its root, so the definition is the first pointer segment
        // — split before unescaping, since an escaped segment cannot contain a
        // literal "/" of its own.
        const [first = ""] = value.slice("#/$defs/".length).split("/");
        const name = decodePointerSegment(first);

        const def = getSharedDef(allDefs, name);

        if (def && !referenced.has(name)) {
          referenced.add(name);
          stack.push(def);
        }

        continue;
      }

      stack.push(value);
    }
  }

  if (referenced.size === 0) {
    return undefined;
  }

  return Object.fromEntries(
    [...referenced].map((name) => [name, allDefs[name]]),
  );
}

/**
 * The JSON entry in an OpenAPI `content` map. An exact `application/json`
 * key wins, then any other spelling of that type, then the first `+json`
 * type. The key is kept as declared so the request can send it.
 */
function findJsonContent<TMediaType>(
  content: Record<string, TMediaType> | undefined,
): { key: string; mediaType: TMediaType } | undefined {
  if (!content) {
    return undefined;
  }

  if (Object.hasOwn(content, "application/json")) {
    return { key: "application/json", mediaType: content["application/json"] };
  }

  const jsonKey = Object.keys(content).find(
    (candidate) => mediaTypeEssence(candidate) === "application/json",
  );

  if (jsonKey !== undefined) {
    return { key: jsonKey, mediaType: content[jsonKey] };
  }

  const suffixKey = Object.keys(content).find(isJsonMediaType);

  return suffixKey === undefined
    ? undefined
    : { key: suffixKey, mediaType: content[suffixKey] };
}

/**
 * Looks `mediaType` up in an OpenAPI `content` map. Media types are
 * case-insensitive and may carry parameters (RFC 9110, section 8.3.1), so a
 * spec can declare `application/json` as `Application/JSON` or
 * `application/json; charset=utf-8`. An exact key wins.
 */
function findMediaType<TMediaType>(
  content: Record<string, TMediaType> | undefined,
  mediaType: string,
): TMediaType | undefined {
  if (!content) {
    return undefined;
  }

  const key = Object.hasOwn(content, mediaType)
    ? mediaType
    : Object.keys(content).find(
        (candidate) => mediaTypeEssence(candidate) === mediaType,
      );

  return key === undefined ? undefined : content[key];
}

function getSharedDef(
  defs: Record<string, OpenApiSchema> | undefined,
  name: string | undefined,
): OpenApiSchema | undefined {
  if (!defs || name === undefined || !Object.hasOwn(defs, name)) {
    return undefined;
  }

  return defs[name];
}

function hasPatternProperties(schema: OpenApiSchema): boolean {
  return Object.keys(schema.patternProperties ?? {}).length > 0;
}

function hasPropertyNameConstraint(schema: OpenApiSchema): boolean {
  return schema.propertyNames === false || hasSchemaMap(schema.propertyNames);
}

/** A nonempty object keyword, such as `dependencies` or `dependentRequired`. */
function hasSchemaMap(value: unknown): boolean {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length > 0
  );
}

/**
 * Whether a response schema can be advertised as MCP `outputSchema`, which
 * requires the literal type `"object"`. An explicit object type qualifies,
 * and so does an `allOf` or `anyOf` whose every branch does. A schema that
 * only declares `properties` does not: without `type` it also matches
 * non-objects. Nor does `oneOf`, which a response matching two overlapping
 * branches fails.
 */
function isAdvertisedObject(
  schema: OpenApiSchema,
  sharedDefs: Record<string, OpenApiSchema> | undefined,
  seen: Set<string>,
): boolean {
  const { type } = schema;

  if (type === "object" || (Array.isArray(type) && type.includes("object"))) {
    return true;
  }

  if (typeof type === "string" || Array.isArray(type)) {
    return false;
  }

  if (typeof schema.$ref === "string") {
    const name = componentSchemaName(schema.$ref);
    const target = getSharedDef(sharedDefs, name);

    if (name === undefined || target === undefined || seen.has(name)) {
      return false;
    }

    seen.add(name);

    try {
      return isAdvertisedObject(target, sharedDefs, seen);
    } finally {
      seen.delete(name);
    }
  }

  if (schema.oneOf !== undefined) {
    return false;
  }

  let sawComposition = false;

  for (const keyword of ["allOf", "anyOf"] as const) {
    const branches = schema[keyword];

    if (!Array.isArray(branches)) {
      continue;
    }

    if (branches.length === 0) {
      return false;
    }

    sawComposition = true;

    if (
      !branches.every(
        (branch) =>
          branch !== null &&
          typeof branch === "object" &&
          !Array.isArray(branch) &&
          isAdvertisedObject(branch as OpenApiSchema, sharedDefs, seen),
      )
    ) {
      return false;
    }
  }

  return sawComposition;
}

/**
 * Whether a form body's schema describes an object. A form is always a set of
 * fields, so `type` may be left out next to `properties`, or also allow null.
 * A composed schema without the plain type is not one: flattening it would
 * lose the fields its branches declare.
 */
function isFormObject(schema: OpenApiSchema): boolean {
  const { type } = schema;

  if (type === "object") {
    return true;
  }

  return (
    (Array.isArray(type)
      ? type.includes("object")
      : type === undefined && schema.properties !== undefined) &&
    schema.$ref === undefined &&
    !["allOf", "anyOf", "oneOf"].some((key) => Array.isArray(schema[key]))
  );
}

function mediaTypeEssence(value: string): string {
  return value.split(";")[0].trim().toLowerCase();
}

function normalizeExclusiveBound(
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
 * OpenAPI 3.0 inherits JSON Schema draft 4's boolean `exclusiveMinimum` /
 * `exclusiveMaximum`, which only mark the sibling `minimum` / `maximum` as
 * exclusive. From draft 6 on — and so in OpenAPI 3.1, and in the AJV that
 * validates tool arguments and that the MCP SDK client compiles output
 * schemas with — they are numbers carrying the bound themselves, and a
 * boolean is rejected outright: in an input schema it fails every call to
 * the tool, and in an output schema it makes the client's `tools/list`
 * throw for every tool. Real specs mix the two forms (PostHog's declares
 * `openapi: 3.1.0` yet emits the boolean one), so a boolean is converted
 * wherever it appears: `true` moves the bound into the keyword, while
 * `false` — or `true` with no numeric bound to qualify — is dropped.
 */
function normalizeExclusiveBounds(
  schema: Record<string, unknown>,
): Record<string, unknown> {
  return normalizeExclusiveBound(
    normalizeExclusiveBound(schema, "exclusiveMinimum", "minimum"),
    "exclusiveMaximum",
    "maximum",
  );
}

/**
 * OpenAPI 3.0's `nullable` keyword only makes sense alongside a sibling
 * `type`, which it widens (`nullable: true` + `type: "string"` means
 * "string or null") — but it is not itself standard JSON Schema. AJV
 * recognizes the keyword and throws ('"nullable" cannot be used without
 * "type"') if it finds one with no `type` on the same node, which real
 * specs do produce (e.g. `nullable` sibling to `oneOf`/`allOf`/`$ref`
 * instead of `type`, as in Box's API). Folded into `type` where there is
 * one to widen, dropped otherwise.
 */
function normalizeNullable(
  schema: Record<string, unknown>,
): Record<string, unknown> {
  if (!("nullable" in schema)) {
    return schema;
  }

  const { nullable, ...rest } = schema;

  if (nullable !== true) {
    return rest;
  }

  const { type } = rest;

  if (typeof type === "string") {
    return { ...rest, type: [type, "null"] };
  }

  if (Array.isArray(type)) {
    return { ...rest, type: [...new Set(["null", ...type])] };
  }

  return rest;
}

/**
 * `dependentRequired`, or draft-07 `dependencies`, without the names that
 * `omitRequiredByAnnotation` drops from `required`. An entry left with no
 * names is dropped, and so is the keyword once no entry is left. A schema in
 * `dependencies` is walked with the properties of the object in scope.
 */
function omitDependentRequiredEntries(
  entriesMap: Record<string, unknown>,
  scopes: OpenApiSchema[],
  annotation: "readOnly" | "writeOnly",
  sharedDefs?: Record<string, OpenApiSchema>,
): Record<string, unknown> | undefined {
  const entries = Object.entries(entriesMap);
  const kept: [string, unknown][] = [];

  for (const [trigger, dependent] of entries) {
    if (Array.isArray(dependent)) {
      const remaining = dependent.filter(
        (name) =>
          typeof name !== "string" ||
          !scopes.some((scope) =>
            requiredNameHasAnnotation(scope, name, annotation, sharedDefs),
          ),
      );

      if (remaining.length > 0 || dependent.length === 0) {
        kept.push([trigger, remaining]);
      }

      continue;
    }

    if (dependent !== null && typeof dependent === "object") {
      kept.push([
        trigger,
        omitRequiredByAnnotation(
          dependent,
          "schema",
          annotation,
          sharedDefs,
          scopes,
        ),
      ]);
      continue;
    }

    kept.push([trigger, dependent]);
  }

  if (kept.length === 0 && entries.length > 0) {
    return undefined;
  }

  return Object.fromEntries(kept);
}

/**
 * OpenAPI's required read-only properties apply only to responses; required
 * write-only properties apply only to requests. Drop the matching annotation's
 * names from required lists in the opposite direction. The `required` entry
 * and the property may sit on different nodes: the list on the schema, the
 * property inside an `allOf` branch or a `$ref`. Build new nodes rather than
 * editing shared definitions, which serve both input and output schemas.
 */
function omitRequiredByAnnotation(
  value: unknown,
  mode: WalkMode,
  annotation: "readOnly" | "writeOnly",
  sharedDefs?: Record<string, OpenApiSchema>,
  enclosing: OpenApiSchema[] = [],
): unknown {
  if (mode === "data" || !value || typeof value !== "object") {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) =>
      omitRequiredByAnnotation(
        item,
        "schema",
        annotation,
        sharedDefs,
        enclosing,
      ),
    );
  }

  const scopes =
    mode === "schema" ? [value as OpenApiSchema, ...enclosing] : enclosing;
  const entries: [string, unknown][] = [];

  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (mode === "schemaMap") {
      entries.push([
        key,
        omitRequiredByAnnotation(
          child,
          "schema",
          annotation,
          sharedDefs,
          enclosing,
        ),
      ]);
      continue;
    }

    if (
      mode === "schema" &&
      (key === "dependencies" || key === "dependentRequired") &&
      child !== null &&
      typeof child === "object" &&
      !Array.isArray(child)
    ) {
      const filtered = omitDependentRequiredEntries(
        child as Record<string, unknown>,
        scopes,
        annotation,
        sharedDefs,
      );

      if (filtered !== undefined) {
        entries.push([key, filtered]);
      }

      continue;
    }

    if (mode === "schema" && key === "required" && Array.isArray(child)) {
      const remaining = child.filter(
        (name) =>
          typeof name !== "string" ||
          !scopes.some((scope) =>
            requiredNameHasAnnotation(scope, name, annotation, sharedDefs),
          ),
      );

      if (remaining.length > 0) {
        entries.push([key, remaining]);
      }

      continue;
    }

    const nextEnclosing =
      mode === "schema" &&
      (key === "dependentSchemas" || SAME_OBJECT_SUBSCHEMA_KEYS.has(key))
        ? scopes
        : [];

    entries.push([
      key,
      omitRequiredByAnnotation(
        child,
        childMode(key),
        annotation,
        sharedDefs,
        nextEnclosing,
      ),
    ]);
  }

  return Object.fromEntries(entries);
}

/**
 * The schema a parameter contributes to the tool, and how its value is
 * serialized.
 *
 * `schema` and `content` are mutually exclusive. A parameter that only has
 * JSON content — `application/json`, or a media type with a `+json` suffix —
 * takes that media type's schema and is sent as one JSON value (not form or
 * `deepObject` expansion). Any other media type keeps the plain string input
 * it always had, sent as given: a string can carry text such as XML, so the
 * operation stays usable instead of being skipped. A `schema` wins when both
 * are present: that document is not a valid parameter, and this keeps the
 * shape the module already carried.
 */
function parameterInput(param: OpenApiParameter): {
  encoding?: "json";
  schema: OpenApiSchema;
} {
  const json =
    param.schema === undefined
      ? findJsonContent(param.content)?.mediaType
      : undefined;

  if (!json) {
    return { schema: param.schema ?? { type: "string" } };
  }

  // No schema means any JSON value, which an empty schema accepts.
  return { encoding: "json", schema: json.schema ?? {} };
}

/**
 * The `encoding` entries of a form body that set `style`, `explode` or a JSON
 * `contentType`, keyed by field name. OpenAPI ignores `contentType` once
 * `style`, `explode` or `allowReserved` is set. Other entries are not used.
 */
function readFormFields(
  encoding: Record<string, OpenApiEncoding> | undefined,
): Record<string, FormFieldRule> | undefined {
  if (!encoding) {
    return undefined;
  }

  const fields: Record<string, FormFieldRule> = Object.create(null);

  for (const [name, rule] of Object.entries(encoding)) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
      continue;
    }

    const style = typeof rule.style === "string" ? rule.style : undefined;
    const explode =
      typeof rule.explode === "boolean" ? rule.explode : undefined;

    if (style === undefined && explode === undefined) {
      if (
        rule.allowReserved === undefined &&
        typeof rule.contentType === "string" &&
        isJsonMediaType(rule.contentType)
      ) {
        fields[name] = { encoding: "json" };
      }

      continue;
    }

    fields[name] = {
      ...(explode === undefined ? {} : { explode }),
      ...(style === undefined ? {} : { style }),
    };
  }

  return Object.keys(fields).length > 0 ? fields : undefined;
}

/**
 * Whether `name` is a property of `schema`, or of an `allOf` branch or `$ref`
 * target, and that property carries `annotation`. `oneOf` and `anyOf` are not
 * followed: another branch can omit the annotation.
 */
function requiredNameHasAnnotation(
  schema: OpenApiSchema,
  name: string,
  annotation: "readOnly" | "writeOnly",
  sharedDefs: Record<string, OpenApiSchema> | undefined,
  seen = new Set<string>(),
): boolean {
  const properties = schema.properties;

  if (
    properties !== null &&
    typeof properties === "object" &&
    !Array.isArray(properties) &&
    Object.hasOwn(properties, name) &&
    declaresAnnotation(
      (properties as Record<string, OpenApiSchema>)[name],
      annotation,
      sharedDefs,
    )
  ) {
    return true;
  }

  if (typeof schema.$ref === "string") {
    const refName = componentSchemaName(schema.$ref);
    const target = getSharedDef(sharedDefs, refName);

    if (refName !== undefined && target !== undefined && !seen.has(refName)) {
      seen.add(refName);

      try {
        if (
          requiredNameHasAnnotation(target, name, annotation, sharedDefs, seen)
        ) {
          return true;
        }
      } finally {
        seen.delete(refName);
      }
    }
  }

  const branches = schema.allOf;

  return (
    Array.isArray(branches) &&
    branches.some(
      (branch) =>
        branch !== null &&
        typeof branch === "object" &&
        !Array.isArray(branch) &&
        requiredNameHasAnnotation(
          branch as OpenApiSchema,
          name,
          annotation,
          sharedDefs,
          seen,
        ),
    )
  );
}

/**
 * Follows bare `$ref`s in a response schema chain, stopping at the first node
 * that carries sibling keywords (after rewriting drops `nullable` and
 * `example`/`examples`).
 */
function resolveOutputSchema(
  schema: OpenApiSchema,
  sharedDefs: Record<string, OpenApiSchema> | undefined,
): OpenApiSchema {
  const seen = new Set<string>();
  let current = rewriteComponentRefs(schema, true) as OpenApiSchema;

  while (
    typeof current.$ref === "string" &&
    Object.keys(current).length === 1
  ) {
    const name = componentSchemaName(current.$ref);
    const target = getSharedDef(sharedDefs, name);

    if (name === undefined || target === undefined || seen.has(name)) {
      break;
    }

    seen.add(name);
    current = rewriteComponentRefs(target, true) as OpenApiSchema;
  }

  return current;
}

/**
 * Walks a schema fragment, distinguishing the three kinds of node it can
 * reach — because only one of them is a schema whose keys are JSON Schema
 * keywords:
 *
 * - `"schema"` — a schema object. `$ref`/`nullable` here are keywords.
 * - `"schemaMap"` — a name-to-schema map (`properties`, `$defs`, ...). Its
 *   keys are author-chosen names, so a property literally named `nullable`
 *   or `$ref` is a field, not a keyword, and must survive untouched.
 * - `"dependencyMap"` — `dependencies` or `dependentRequired`. Keys are
 *   property names. A schema value is rewritten; a name list is data.
 * - `"data"` — arbitrary values (`default`, `enum`, `example`, ...). Not
 *   schemas at all; passed through verbatim.
 *
 * Walking every node as a schema (as this originally did) silently deletes
 * a property named `nullable` from the generated tool schema, since
 * `normalizeNullable` cannot tell the keyword from a same-named field.
 */
function rewriteNode(
  value: unknown,
  mode: WalkMode,
  stripExamples = false,
): unknown {
  if (mode === "data") {
    return value;
  }

  if (mode === "dependencyMap") {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return value;
    }

    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(
        ([key, entryValue]) => [
          key,
          entryValue !== null &&
          typeof entryValue === "object" &&
          !Array.isArray(entryValue)
            ? rewriteNode(entryValue, "schema", stripExamples)
            : entryValue,
        ],
      ),
    );
  }

  if (Array.isArray(value)) {
    return value.map((item) => rewriteNode(item, "schema", stripExamples));
  }

  if (!value || typeof value !== "object") {
    return value;
  }

  const entries = Object.entries(value as Record<string, unknown>)
    .filter(
      ([key]) => !stripExamples || mode !== "schema" || !STRIP_KEYS.has(key),
    )
    .map(([key, entryValue]): [string, unknown] => {
      if (mode === "schemaMap") {
        return [key, rewriteNode(entryValue, "schema", stripExamples)];
      }

      if (
        key === "$ref" &&
        typeof entryValue === "string" &&
        entryValue.startsWith("#/components/schemas/")
      ) {
        return [key, entryValue.replace("#/components/schemas/", "#/$defs/")];
      }

      if (key === "dependencies" || key === "dependentRequired") {
        return [key, rewriteNode(entryValue, "dependencyMap", stripExamples)];
      }

      if (
        key === "additionalItems" ||
        key === "additionalProperties" ||
        key === "contains" ||
        key === "items" ||
        key === "prefixItems" ||
        key === "unevaluatedProperties"
      ) {
        entryValue = Array.isArray(entryValue)
          ? entryValue.map((item) => allowNullBesideComposition(item))
          : allowNullBesideComposition(entryValue);
      } else if (
        (key === "dependentSchemas" ||
          key === "patternProperties" ||
          key === "properties") &&
        entryValue !== null &&
        typeof entryValue === "object" &&
        !Array.isArray(entryValue)
      ) {
        entryValue = Object.fromEntries(
          Object.entries(entryValue).map(([name, property]) => [
            name,
            allowNullBesideComposition(property),
          ]),
        );
      }

      return [key, rewriteNode(entryValue, childMode(key), stripExamples)];
    });

  const rewritten = Object.fromEntries(entries) as Record<string, unknown>;

  return mode === "schemaMap"
    ? rewritten
    : withUnicodePattern(
        normalizeExclusiveBounds(normalizeNullable(rewritten)),
      );
}
