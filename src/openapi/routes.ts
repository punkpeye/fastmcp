import type {
  BundledOpenApiDocument,
  HttpMethod,
  HttpRoute,
  OpenApiParameter,
  OpenApiParameterRef,
  OpenApiRequestBody,
  OpenApiResponse,
  RawPathItem,
} from "./types.js";

const HTTP_METHODS: HttpMethod[] = [
  "get",
  "head",
  "put",
  "post",
  "delete",
  "patch",
];

/**
 * Walks a bundled document's `paths` into a flat list of routes, resolving
 * any structural (non-schema) `$ref`s on path items, parameters and request bodies —
 * e.g. `#/components/parameters/Limit` — against the same document.
 *
 * Bundling (see `loadSpec.ts`) guarantees every remaining `$ref` here is
 * local, so a plain JSON-pointer lookup is enough.
 */
export function extractRoutes(document: BundledOpenApiDocument): HttpRoute[] {
  const routes: HttpRoute[] = [];

  for (const [path, rawPathItem] of Object.entries(document.paths ?? {})) {
    // OpenAPI Paths Object permits specification extensions (`x-*`) alongside
    // templated paths; only `/`-prefixed entries are actual path items.
    if (!path.startsWith("/")) {
      continue;
    }

    const pathItem = resolveRef<RawPathItem>(document, rawPathItem);

    if (!isPlainObject(pathItem)) {
      continue;
    }

    const pathLevelParams = Array.isArray(pathItem.parameters)
      ? pathItem.parameters
          .map((param) => resolveRef<OpenApiParameter>(document, param))
          .filter((param): param is OpenApiParameter => isPlainObject(param))
      : [];

    for (const method of HTTP_METHODS) {
      const operation = pathItem[method];

      if (!operation || !isPlainObject(operation)) {
        continue;
      }

      const operationParams = Array.isArray(operation.parameters)
        ? operation.parameters
            .map((param) => resolveRef<OpenApiParameter>(document, param))
            .filter((param): param is OpenApiParameter => isPlainObject(param))
        : [];

      routes.push({
        deprecated: operation.deprecated ?? false,
        description: operation.description,
        method,
        operationId: operation.operationId,
        parameters: mergeParameters(pathLevelParams, operationParams),
        path,
        requestBody: operation.requestBody
          ? resolveRef<OpenApiRequestBody>(document, operation.requestBody)
          : undefined,
        responses: resolveResponses(document, operation.responses),
        servers: [operation.servers, pathItem.servers, document.servers].find(
          (servers) => servers?.length,
        ),
        summary: operation.summary,
        tags: Array.isArray(operation.tags) ? operation.tags : [],
      });
    }
  }

  return routes;
}

/**
 * OpenAPI says a header parameter named `Accept`, `Content-Type` or
 * `Authorization` "SHALL be ignored": the request body, the response and the
 * security scheme own those headers. Kept as a tool argument, it would let the
 * model replace the `Authorization` header configured through `headers`.
 */
const IGNORED_HEADER_PARAMETERS = new Set([
  "accept",
  "authorization",
  "content-type",
]);

function isIgnoredParameter(param: OpenApiParameter): boolean {
  // Specs are bundled, not validated, so a parameter may lack a `name`.
  return (
    param.in === "header" &&
    typeof param.name === "string" &&
    IGNORED_HEADER_PARAMETERS.has(param.name.toLowerCase())
  );
}

function isPlainObject(value: unknown): boolean {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function lookupPointer(
  document: BundledOpenApiDocument,
  pointer: string,
): unknown {
  if (!pointer.startsWith("#/")) {
    // Bundling should have already turned every external ref into a local
    // one — if this fires, swagger-parser's output shape has changed.
    throw new Error(`Unexpected external $ref after bundling: ${pointer}`);
  }

  // swagger-parser synthesizes these pointers as URI fragments (e.g. a path
  // like "/pets/{petId}" becomes "~1pets~1%7BpetId%7D"). Per RFC 6901 §6,
  // percent-decoding runs before JSON Pointer "~1"/"~0" unescaping.
  let segments: string[];
  try {
    segments = pointer
      .slice(2)
      .split("/")
      .map((segment) =>
        decodeURIComponent(segment).replaceAll("~1", "/").replaceAll("~0", "~"),
      );
  } catch {
    return undefined;
  }

  let node: unknown = document;

  for (const segment of segments) {
    if (!node || typeof node !== "object" || !Object.hasOwn(node, segment)) {
      return undefined;
    }

    node = (node as Record<string, unknown>)[segment];
  }

  return node;
}

function mergeParameters(
  pathLevel: OpenApiParameter[],
  operationLevel: OpenApiParameter[],
): OpenApiParameter[] {
  const overridden = new Set(operationLevel.map(parameterKey));

  return [
    ...pathLevel.filter((param) => !overridden.has(parameterKey(param))),
    ...operationLevel,
  ].filter((param) => !isIgnoredParameter(param));
}

/**
 * A parameter is identified by its name and location, except that header
 * names are case-insensitive: a path-level `X-Api-Version` and an
 * operation-level `x-api-version` are the same parameter, so the operation
 * one replaces it instead of both becoming tool arguments for one header.
 * Query, path, and cookie names stay case-sensitive.
 */
function parameterKey(param: OpenApiParameter): string {
  const name =
    param.in === "header" && typeof param.name === "string"
      ? param.name.toLowerCase()
      : param.name;
  return `${param.in}:${name}`;
}

/**
 * Resolves a structural `$ref`, following chains of them — bundling leaves
 * shared path items and OpenAPI 3.1 reference objects with sibling fields
 * (e.g. `summary`, `description`, `parameters`) as local refs and does not
 * collapse a chain whose intermediate items carry siblings.
 *
 * A referring object's sibling fields replace the referenced target's rather
 * than merging deeply: bundling inlines a shared target at one referrer with
 * that referrer's siblings folded in, so mutating or deep-merging would leak
 * them into other referrers sharing the target.
 */
function resolveRef<TValue>(
  document: BundledOpenApiDocument,
  value: OpenApiParameterRef | TValue,
): TValue {
  const visited = new Set<string>();
  let resolved: unknown = value;

  while (
    resolved !== null &&
    typeof resolved === "object" &&
    "$ref" in resolved &&
    typeof (resolved as { $ref?: unknown }).$ref === "string"
  ) {
    const { $ref: pointer, ...siblings } = resolved as {
      $ref: string;
    } & Record<string, unknown>;

    if (visited.has(pointer)) {
      break;
    }

    visited.add(pointer);
    const target = lookupPointer(document, pointer);

    if (
      target === null ||
      typeof target !== "object" ||
      Array.isArray(target)
    ) {
      break;
    }

    const hasSiblings = Object.keys(siblings).length > 0;
    resolved = hasSiblings
      ? { ...(target as Record<string, unknown>), ...siblings }
      : target;
  }

  return resolved as TValue;
}

/** A response object can itself be `$ref`'d to `#/components/responses/X`. */
function resolveResponses(
  document: BundledOpenApiDocument,
  rawResponses:
    | Record<string, OpenApiParameterRef | OpenApiResponse>
    | undefined,
): Record<string, OpenApiResponse> | undefined {
  if (!rawResponses) {
    return undefined;
  }

  return Object.fromEntries(
    Object.entries(rawResponses).map(([code, response]) => [
      code,
      resolveRef<OpenApiResponse>(document, response),
    ]),
  );
}
