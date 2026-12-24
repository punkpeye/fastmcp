import type { FastMCP, FastMCPSessionAuth, LoadContext } from "../FastMCP.js";

/**
 * A minimal, hand-typed slice of a bundled OpenAPI 3.x document — just the
 * parts this module reads. Deliberately not the full `openapi-types` shape,
 * to avoid taking on that dependency for typing alone.
 */
export interface BundledOpenApiDocument {
  components?: {
    schemas?: Record<string, OpenApiSchema>;
  };
  info?: {
    title?: string;
  };
  openapi?: string;
  paths?: Record<string, RawPathItem>;
  servers?: OpenApiServer[];
  swagger?: string;
}

export interface FromOpenAPIOptions {
  /**
   * Overrides the selected server URL for every operation. Required when
   * the spec was not loaded from an http(s) URL and the selected URL is
   * relative, including the OpenAPI default `/` that applies when no
   * `servers` entry does.
   */
  baseUrl?: string;

  /**
   * Excludes operations for which this returns `true`. Applied after
   * `include`.
   */
  exclude?: (operation: OperationSummary) => boolean;

  /**
   * HTTP client used to execute generated tool calls. Defaults to the global
   * `fetch`.
   */
  fetch?: typeof fetch;

  /**
   * Static or dynamically-resolved headers (e.g. an auth token) sent with
   * every generated tool call.
   *
   * A function is called once per HTTP request with the context of the MCP
   * call that caused it, so a header can depend on `context.session`. When a
   * resource is read through `server.embedded()`, it is the context passed as
   * its second argument, and `undefined` when none is passed.
   */
  headers?:
    | ((
        context?: LoadContext<FastMCPSessionAuth>,
      ) => Promise<Record<string, string>> | Record<string, string>)
    | Record<string, string>;

  /**
   * Only keeps operations for which this returns `true`.
   */
  include?: (operation: OperationSummary) => boolean;

  /**
   * Hard cap on the number of generated tools. `fromOpenAPI` throws rather
   * than silently truncating if the operation count (after `include`/
   * `exclude`) exceeds this — or a default threshold, if neither this nor
   * `include`/`exclude` was provided.
   */
  maxTools?: number;

  /**
   * Overrides the generated tool name for a given `operationId`.
   */
  mcpNames?: Record<string, string>;

  /**
   * Name for a newly-created server. Ignored when `server` is provided.
   * @default the spec's `info.title`, or "OpenAPI Server"
   */
  name?: string;

  /**
   * When `true`, an eligible `GET` operation becomes an MCP resource (no
   * path/query parameters) or resource template (path and/or query
   * parameters) instead of a tool. A `GET` with any `header`/`cookie`
   * parameter, or any array- or object-typed path/query parameter, stays a tool
   * regardless — see docs/openapi.md "GET → resources".
   * @default false
   */
  resources?: boolean;

  /**
   * An existing `FastMCP` server to register the generated tools onto,
   * instead of creating a new one.
   */
  server?: FastMCP<FastMCPSessionAuth>;

  /**
   * A URL, a file path, or an already-parsed OpenAPI document.
   *
   * Passing a URL or file path (rather than a parsed object) is what lets
   * external `$ref`s and a relative `servers[0].url` resolve correctly — both
   * are resolved relative to this value.
   */
  spec: Record<string, unknown> | string;

  /**
   * Version for a newly-created server. Ignored when `server` is provided.
   * @default "1.0.0"
   */
  version?: `${number}.${number}.${number}`;
}

export type HttpMethod = "delete" | "get" | "head" | "patch" | "post" | "put";

export interface HttpRoute {
  deprecated: boolean;
  description?: string;
  method: HttpMethod;
  operationId?: string;
  parameters: OpenApiParameter[];
  path: string;
  requestBody?: OpenApiRequestBody;
  /**
   * Keyed by HTTP status code (e.g. `"200"`), as declared in the spec.
   * Populated regardless of `method`. HEAD response metadata does not
   * produce a tool output schema, since HEAD responses have no body.
   */
  responses?: Record<string, OpenApiResponse>;
  /** The first non-empty server list at operation, path, or document level. */
  servers?: OpenApiServer[];
  summary?: string;
  tags: string[];
}

/** Per-field serialization for a form request body. */
export interface OpenApiEncoding {
  allowReserved?: boolean;
  contentType?: string;
  explode?: boolean;
  style?: string;
}

export interface OpenApiMediaType {
  encoding?: Record<string, OpenApiEncoding>;
  schema?: OpenApiSchema;
}

export interface OpenApiParameter {
  /** Preserve query-safe reserved characters and percent-encoded triples. */
  allowReserved?: boolean;
  /**
   * Alternative to {@link schema}. A parameter uses one or the other. When
   * this is set and `schema` is absent, an `application/json` argument keeps
   * that media type's schema and is sent as one JSON value; `style` and
   * `explode` do not apply. Any other media type stays a plain string
   * argument, sent as given.
   */
  content?: Record<string, { schema?: OpenApiSchema }>;
  deprecated?: boolean;
  description?: string;
  /**
   * Form-style query arrays/objects use separate parameters (default: true).
   * Simple-style path/header objects use key=value pairs (default: false).
   */
  explode?: boolean;
  in: ParameterLocation;
  name: string;
  required?: boolean;
  schema?: OpenApiSchema;
  /**
   * Query parameters support `"deepObject"`, `"spaceDelimited"`, and
   * `"pipeDelimited"`; `"form"` (the query default) uses repeated keys for
   * arrays and property pairs for objects unless `explode: false` requests
   * a single comma-separated value. `"simple"` (the path default) serializes
   * flat path arrays as comma-separated items, and flat path objects as
   * comma-separated keys/values or, when exploded, key=value pairs. Flat
   * header objects use the same layout (the header default) but are sent as
   * given, without percent-encoding. Cookies are percent-encoded under
   * `"form"` (the cookie default) and sent as given under OAS 3.2 `"cookie"`.
   * `"label"` and `"matrix"` path values follow the OpenAPI style examples,
   * e.g. `.blue` and `;color=blue`.
   */
  style?: string;
}

export interface OpenApiParameterRef {
  $ref: string;
}

export interface OpenApiRequestBody {
  content?: Record<string, OpenApiMediaType>;
  description?: string;
  required?: boolean;
}

export interface OpenApiResponse {
  content?: Record<string, OpenApiMediaType>;
}

/**
 * A raw OpenAPI/JSON Schema fragment as it appears inside the document
 * (a parameter's `schema`, a `components.schemas` entry, etc.). Unlike
 * `JsonSchemaObject` (jsonSchemaAdapter.ts), these are not required to carry
 * a top-level `type` — a bare `$ref`, `allOf`, or `enum`-only node is valid
 * JSON Schema and shows up constantly in real specs. Only the final,
 * assembled per-tool schema needs to satisfy `JsonSchemaObject` (see
 * `schemas.ts`).
 */
export type OpenApiSchema = Record<string, unknown>;

export interface OpenApiServer {
  url: string;
  variables?: Record<string, OpenApiServerVariable>;
}

export interface OpenApiServerVariable {
  default: string;
}

/**
 * The subset of a route's shape exposed to `include`/`exclude` predicates.
 */
export interface OperationSummary {
  deprecated: boolean;
  method: HttpMethod;
  operationId?: string;
  path: string;
  tags: string[];
}

export type ParameterLocation = "cookie" | "header" | "path" | "query";

export interface RawOperation {
  deprecated?: boolean;
  description?: string;
  operationId?: string;
  parameters?: (OpenApiParameter | OpenApiParameterRef)[];
  requestBody?: OpenApiParameterRef | OpenApiRequestBody;
  responses?: Record<string, OpenApiParameterRef | OpenApiResponse>;
  servers?: OpenApiServer[];
  summary?: string;
  tags?: string[];
}

export type RawPathItem = {
  $ref?: string;
  parameters?: (OpenApiParameter | OpenApiParameterRef)[];
  servers?: OpenApiServer[];
} & Partial<Record<HttpMethod, RawOperation>>;
