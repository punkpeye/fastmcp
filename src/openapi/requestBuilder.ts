import type {
  FastMCPSessionAuth,
  LoadContext,
  ResourceResult,
} from "../FastMCP.js";
import type { FormFieldRule, ParameterMapping } from "./schemas.js";
import type { FromOpenAPIOptions, HttpRoute, OpenApiServer } from "./types.js";

import { UserError } from "../FastMCP.js";

export interface ExecuteRequestOptions {
  args: Record<string, unknown>;
  baseUrlOverride?: string;
  /** Selected body encoding, including an empty required body. */
  bodyEncoding?: "form" | "json";
  /** JSON `Content-Type` as the OpenAPI document declared it. */
  bodyMediaType?: string;
  /** The MCP call's context, passed to a `headers` function. */
  context?: LoadContext<FastMCPSessionAuth>;
  fetchImpl: typeof fetch;
  /** Form fields with an OpenAPI `encoding` rule. Other fields stay bracket-expanded. */
  formFields?: Record<string, FormFieldRule>;
  headers?: FromOpenAPIOptions["headers"];
  origin?: string;
  parameterMap: Record<string, ParameterMapping>;
  route: HttpRoute;
  servers: OpenApiServer[] | undefined;
  signal?: AbortSignal;
  wholeBodyKey?: string;
}

export interface ExecuteRequestResult {
  /** The response body, parsed, when the response's content-type indicated JSON and it parsed successfully. */
  json?: unknown;
  /**
   * The response body as text — pretty-printed if `json` is set, unless that
   * would round a number (see `losesIntegerDigits`).
   */
  text: string;
}

export async function executeRequest(
  options: ExecuteRequestOptions,
): Promise<ExecuteRequestResult> {
  return readTextResponse(await fetchResponse(options));
}

/** Resources can carry bytes directly, unlike the tool's text response path. */
export async function executeResourceRequest(
  options: ExecuteRequestOptions,
): Promise<ResourceResult> {
  const response = await fetchResponse(options);
  const mimeType = response.headers
    .get("content-type")
    ?.split(";")[0]
    .trim()
    .toLowerCase();

  if (
    mimeType &&
    !mimeType.startsWith("text/") &&
    !mimeType.includes("json") &&
    !/(?:\/|\+)(?:x-)?(?:xml|yaml|javascript|ecmascript)$/.test(mimeType) &&
    mimeType !== "application/x-www-form-urlencoded"
  ) {
    return {
      blob: Buffer.from(await response.arrayBuffer()).toString("base64"),
      mimeType,
    };
  }

  const { text } = await readTextResponse(response);
  // Keep content sniffing for textual responses, including JSON returned
  // without a matching Content-Type, as on the existing resource path.
  try {
    JSON.parse(text);
    return { mimeType: "application/json", text };
  } catch {
    return { mimeType: "text/plain", text };
  }
}

/**
 * Whether parsing `json` and writing it back spells an integer differently, as
 * happens to most 64-bit IDs: a JavaScript number holds integers exactly only
 * up to 2^53, so `1234567890123456789` comes back as `1234567890123456800`.
 * Digits inside a string do not count, and a number written with an exponent
 * is not checked.
 */
export function losesIntegerDigits(json: string): boolean {
  if (!/\d{16}/.test(json)) {
    return false;
  }

  let inString = false;

  for (const [token] of json.matchAll(
    /\\.|"|-?\d+(?:\.\d+)?(?:e[+-]?\d+)?/gi,
  )) {
    if (token === '"') {
      inString = !inString;
    } else if (
      !inString &&
      /^-?\d{16,}$/.test(token) &&
      String(Number(token)) !== token
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Resolves `servers[0].url` the way a real HTTP client needs it resolved,
 * not just the way a schema validator would accept it: a relative URL (e.g.
 * Petstore's own `"/api/v3"`) is joined against the document's own origin,
 * not passed through verbatim.
 */
export function resolveBaseUrl(
  servers: OpenApiServer[] | undefined,
  origin: string | undefined,
  overrideUrl: string | undefined,
): string {
  if (overrideUrl) {
    return stripTrailingPathSlash(overrideUrl);
  }

  const server = servers?.[0];

  if (!server) {
    if (origin) {
      return stripTrailingPathSlash(new URL("/", origin).toString());
    }

    throw new Error(
      "The OpenAPI document has no `servers` entry. Pass `baseUrl` to fromOpenAPI() explicitly.",
    );
  }

  // Substitute each template placeholder once. A default is a literal, so a
  // value such as `files/{id}` must not be scanned again when `{id}` is
  // another variable. The replacement function also keeps `$&` and `$$`
  // literal, which `String.replaceAll` would otherwise treat as patterns.
  const variables = server.variables ?? {};
  const url = server.url.replace(
    /\{([^{}]+)\}/g,
    (placeholder, name: string) =>
      Object.hasOwn(variables, name) ? variables[name].default : placeholder,
  );

  try {
    return stripTrailingPathSlash(new URL(url).toString());
  } catch {
    if (!origin) {
      throw new Error(
        `The OpenAPI document's servers[0].url ("${url}") is relative, and the spec was not loaded from an http(s) URL, so it cannot be resolved to an absolute address. Pass \`baseUrl\` to fromOpenAPI() explicitly.`,
      );
    }

    return stripTrailingPathSlash(new URL(url, origin).toString());
  }
}

/**
 * Appends `value` under `key`, expanding nested structure with bracket
 * notation rather than JSON-encoding it:
 *
 * - a plain object → `key[subkey]=...` recursively;
 * - an array of scalars → repeated `key=...` entries (the existing,
 *   unchanged convention for both query arrays and form arrays);
 * - an array containing an object → each such item bracket-expands under
 *   `key[]` (PHP/Rails-style, and what Stripe's own list-of-objects form
 *   fields expect);
 * - anything else (including a scalar where an object/array was expected —
 *   e.g. a caller passing a plain value for a `deepObject`-styled query
 *   param) → `key=value` directly, rather than assuming a shape that isn't
 *   there.
 *
 * Shared between `encodeFormBody` (request bodies) and `deepObject` values
 * (`appendDeepObject`) — both need the same expansion.
 */
function appendBracketPairs(
  params: URLSearchParams,
  key: string,
  value: unknown,
): void {
  if (Array.isArray(value)) {
    for (const item of value) {
      if (item !== null && typeof item === "object") {
        appendBracketPairs(params, `${key}[]`, item);
      } else {
        params.append(key, String(item));
      }
    }

    return;
  }

  if (value !== null && typeof value === "object") {
    for (const [subKey, subValue] of Object.entries(
      value as Record<string, unknown>,
    )) {
      if (subValue !== undefined) {
        appendBracketPairs(params, `${key}[${subKey}]`, subValue);
      }
    }

    return;
  }

  params.append(key, String(value));
}

/**
 * Appends a `deepObject` value. The brackets of an object hold a property
 * name. An array has none, so each item goes under `key[]`, the way APIs that
 * declare the style for an array read it (Stripe's `expand[]=customer`).
 */
function appendDeepObject(
  params: URLSearchParams,
  key: string,
  value: unknown,
): void {
  if (!Array.isArray(value)) {
    appendBracketPairs(params, key, value);
    return;
  }

  for (const item of value) {
    appendBracketPairs(params, `${key}[]`, item);
  }
}

/**
 * Appends a query parameter's value using the serialization its declared
 * `style` requires. `deepObject` and `spaceDelimited`/`pipeDelimited` are
 * real, if less common, OpenAPI styles — Stripe alone uses `deepObject` 354
 * times across its filter/expand-style query params. The default `form`
 * style uses repeated keys for arrays and property pairs for objects unless
 * `explode: false` requests a single comma-separated value, returned as its
 * own query string so the separator comma is not encoded again. Empty
 * form-style arrays and objects remain omitted. An array's object items are
 * sent as JSON (see `serializeItem`).
 */
function appendQueryValue(
  query: URLSearchParams,
  name: string,
  style: string | undefined,
  value: unknown,
  explode: boolean | undefined,
  allowReserved: boolean | undefined,
): string | undefined {
  value = withoutNullMembers(value);

  if (style === "deepObject") {
    appendDeepObject(query, name, value);
    return undefined;
  }

  if (style === "spaceDelimited" || style === "pipeDelimited") {
    // OpenAPI's style examples serialize an object as its keys and values in
    // turn, `R|100|G|200`, the way `form` does with `explode: false`.
    const items = Array.isArray(value)
      ? value
      : value !== null && typeof value === "object"
        ? Object.entries(value as Record<string, unknown>).flat()
        : [value];
    // An empty array or object expands to nothing, as it does for the
    // form style below, instead of sending a bare `name=`.
    if (items.length === 0) {
      return undefined;
    }

    const separator = style === "spaceDelimited" ? " " : "|";
    query.append(name, items.map(serializeItem).join(separator));
    return undefined;
  }

  if (
    (style === undefined || style === "form") &&
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value)
  ) {
    const entries = Object.entries(value as Record<string, unknown>);

    if (explode === false) {
      return entries.length > 0
        ? commaSeparatedQuery(
            name,
            entries.flatMap(([key, item]) => [key, item]),
            allowReserved,
          )
        : undefined;
    }

    // OpenAPI leaves nested values in an exploded form object undefined, so
    // expand each property under its own name just like `encodeFormField`,
    // e.g. `range: { gte: 2 }` -> `range[gte]=2` and `tags: ["a", "b"]` ->
    // `tags=a&tags=b`.
    for (const [key, item] of entries) {
      if (item !== undefined) {
        appendBracketPairs(query, key, item);
      }
    }

    return undefined;
  }

  if (
    (style === undefined || style === "form") &&
    explode === false &&
    Array.isArray(value) &&
    value.length > 0
  ) {
    return commaSeparatedQuery(name, value, allowReserved);
  }

  for (const item of Array.isArray(value) ? value : [value]) {
    query.append(name, serializeItem(item));
  }

  return undefined;
}

/**
 * `encodeURIComponent` leaves `.` alone, and `new URL()` collapses `.` and `..`
 * path segments, so a path parameter that fills a whole segment with `.` or
 * `..` would drop path segments from the request URL instead of being sent as
 * a value. Percent-encoding can't prevent this (the URL parser treats `%2e` as
 * a dot too, and `encodeURIComponent` already escapes the `%` of any such
 * input), so reject it. A segment the template itself spells as `.` or `..` is
 * the spec author's own and is left alone.
 */
function assertNoSubstitutedDotSegments(
  route: HttpRoute,
  resolvedPath: string,
): void {
  // Strip any fixed query or fragment attached to the operation path before
  // splitting segments: `new URL()` strips them too and still collapses a
  // trailing `.` or `..` immediately before `?` or `#` (e.g.
  // `/files/{file_id}#get_shared_link` with `file_id: ".."`). Compare
  // position-by-position so a literal dot segment written by the spec author
  // only permits that slot, not a dot segment substituted elsewhere.
  const templateSegments = route.path.split(/[?#]/, 1)[0].split("/");
  const resolvedSegments = resolvedPath.split(/[?#]/, 1)[0].split("/");

  for (const [index, segment] of resolvedSegments.entries()) {
    if (
      (segment === "." || segment === "..") &&
      templateSegments[index] !== segment
    ) {
      throw new UserError(
        `${route.method.toUpperCase()} ${route.path}: path parameter values must not produce a "${segment}" path segment.`,
      );
    }
  }
}

/**
 * Form `explode: false`: encode each key, value, or array item, then join
 * with a raw comma. `URLSearchParams` would encode that comma too, so a
 * comma inside an item (`x,y`) could not be told from the separator.
 */
function commaSeparatedQuery(
  name: string,
  parts: unknown[],
  allowReserved: boolean | undefined,
): string {
  const value = parts
    .map((part) => encodeQueryComponent(serializeItem(part)))
    .join(",");

  return `${encodeQueryComponent(name)}=${
    allowReserved ? expandReservedQueryValue(value) : value
  }`;
}

/**
 * The `Cookie` header text for one parameter, or nothing when it expands to
 * no values.
 *
 * `explode` defaults to true for both cookie styles: an array is repeated
 * `name=value` pairs and an object is one pair per property, separated by
 * `; ` (RFC 6570's `&` does not separate cookies). `explode: false` joins
 * either into one comma-separated value. Empty arrays and objects are
 * omitted, and a null member is left out.
 *
 * Form style (the default) percent-encodes like RFC 6570, so `"; "` in a
 * value cannot add cookies of its own. OAS 3.2 `style: cookie` sends a value
 * as given, already escaped by the caller, so one holding `;` or `,` is
 * refused instead. Items, keys and values are encoded or checked one at a
 * time, so a comma inside one stays distinct from the separator.
 */
function encodeCookieValue(
  mapping: ParameterMapping,
  value: unknown,
): string | undefined {
  const encode = (text: string): string => {
    if (mapping.style !== "cookie") {
      return encodePathComponent(text);
    }

    if (/[;,]/.test(text)) {
      throw new UserError(
        `Cookie parameter "${mapping.name}" uses style "cookie" and its value contains ";" or ","`,
      );
    }

    return text;
  };
  const explode = mapping.explode !== false;
  const expanded = withoutNullMembers(value);

  if (Array.isArray(expanded)) {
    const items = expanded.map((item) => encode(serializeItem(item)));

    if (items.length === 0) {
      return undefined;
    }

    return explode
      ? items.map((item) => `${mapping.name}=${item}`).join("; ")
      : `${mapping.name}=${items.join(",")}`;
  }

  if (expanded !== null && typeof expanded === "object") {
    const entries = Object.entries(expanded as Record<string, unknown>).map(
      ([key, item]) => [encode(key), encode(serializeItem(item))],
    );

    if (entries.length === 0) {
      return undefined;
    }

    return explode
      ? entries.map(([key, item]) => `${key}=${item}`).join("; ")
      : `${mapping.name}=${entries.flat().join(",")}`;
  }

  return `${mapping.name}=${encode(String(expanded))}`;
}

/**
 * Serializes a flattened body payload as `application/x-www-form-urlencoded`,
 * bracket-expanding nested objects/arrays (e.g. Stripe's own
 * `metadata[key]=value` style) via `appendBracketPairs` — the same helper
 * used for `deepObject`-styled query parameters, since both are the same
 * underlying problem: serializing non-scalar values into a position that
 * expects flat key/value pairs, not a JSON blob. `URLSearchParams` handles
 * percent-encoding for free.
 */
function encodeFormBody(
  payload: unknown,
  formFields?: Record<string, FormFieldRule>,
): string {
  const params = new URLSearchParams();
  const delimited: string[] = [];

  if (payload && typeof payload === "object" && !Array.isArray(payload)) {
    for (const [key, value] of Object.entries(
      payload as Record<string, unknown>,
    )) {
      // Form encoding follows RFC 6570 form expansion, as a query does, so a
      // null field or member is left out rather than sent as "null".
      if (value === undefined || value === null) {
        continue;
      }

      const rule = formFields?.[key];

      // One value per array item, as OpenAPI encodes an array field. A null
      // inside an object is part of its JSON and stays.
      if (rule?.encoding === "json") {
        for (const item of Array.isArray(value) ? value : [value]) {
          if (item !== null) {
            params.append(key, serializeItem(item));
          }
        }

        continue;
      }

      const expanded = withoutNullMembers(value);
      const encoded = encodeFormField(key, expanded, rule);

      if (rule?.style === "deepObject") {
        appendDeepObject(params, key, expanded);
      } else if (encoded === undefined) {
        appendBracketPairs(params, key, expanded);
      } else if (encoded !== "") {
        delimited.push(encoded);
      }
    }
  }

  return [params.toString(), ...delimited].filter(Boolean).join("&");
}

/**
 * A form field whose `encoding` object names a style. `undefined` keeps the
 * default bracket expansion. An empty string omits a field that expands to
 * nothing.
 */
function encodeFormField(
  name: string,
  value: unknown,
  rule: FormFieldRule | undefined,
): string | undefined {
  if (!rule) {
    return undefined;
  }

  const style = rule.style ?? "form";

  if (style === "deepObject") {
    return undefined;
  }

  if (
    style !== "form" &&
    style !== "spaceDelimited" &&
    style !== "pipeDelimited"
  ) {
    return undefined;
  }

  const explode = rule.explode ?? style === "form";

  if (style === "form" && explode) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      return undefined;
    }

    // As in a form query, each property becomes its own field. OpenAPI
    // leaves nested values undefined, so one is expanded under its own name
    // the way a field of its own would be, such as `range[gte]=2`.
    const pairs = new URLSearchParams();

    for (const [key, item] of Object.entries(
      value as Record<string, unknown>,
    )) {
      if (item !== undefined) {
        appendBracketPairs(pairs, key, item);
      }
    }

    return pairs.toString();
  }

  const parts = Array.isArray(value)
    ? value
    : value !== null && typeof value === "object"
      ? Object.entries(value as Record<string, unknown>).flat()
      : [value];

  if (parts.length === 0) {
    return "";
  }

  const separator =
    style === "spaceDelimited"
      ? "%20"
      : style === "pipeDelimited"
        ? "%7C"
        : ",";

  return `${encodeQueryComponent(name)}=${parts
    .map((part) => encodeQueryComponent(serializeItem(part)))
    .join(separator)}`;
}

/** RFC 6570 simple and form expansion escape everything except RFC 3986 unreserved characters. */
function encodePathComponent(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Simple-style arrays use comma-separated items, an object item as JSON (see
 * `serializeItem`); flat objects use alternating keys/values, or key=value
 * pairs when exploded. Label and matrix styles add
 * their `.` or `;name=` prefixes (see `encodePrefixedPathValue`). Encode each
 * component before adding separators so commas, equals signs and slashes in
 * the data cannot become serialization structure.
 * Other styles/shapes retain their existing whole-value encoding.
 */
function encodePathValue(
  name: string,
  value: unknown,
  style: string | undefined,
  explode: boolean | undefined,
): string {
  if (style === "label" || style === "matrix") {
    const prefixed = encodePrefixedPathValue(name, value, style, explode);

    if (prefixed !== undefined) {
      return prefixed;
    }
  }

  if ((style === undefined || style === "simple") && Array.isArray(value)) {
    return value
      .map((item) => encodePathComponent(serializeItem(item)))
      .join(",");
  }

  if (
    (style === undefined || style === "simple") &&
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value)
  ) {
    const entries = Object.entries(value as Record<string, unknown>);

    if (
      entries.every(([, item]) => item === null || typeof item !== "object")
    ) {
      return entries
        .map(([key, item]) => {
          const encodedKey = encodePathComponent(key);
          const encodedValue = encodePathComponent(String(item));
          return explode === true
            ? `${encodedKey}=${encodedValue}`
            : `${encodedKey},${encodedValue}`;
        })
        .join(",");
    }
  }

  return encodeURIComponent(String(value));
}

/**
 * RFC 6570 label (`{.name}`) and path-style (`{;name}`) expansion, which the
 * OpenAPI `label` and `matrix` path styles follow. A string, number or boolean
 * becomes `.blue` or `;color=blue` (`;color` when empty). A flat array becomes
 * `.blue,black` or `;color=blue,black`, and with `explode: true` `.blue.black`
 * or `;color=blue;color=black`. A flat object becomes `.R,100,G,200` or
 * `;color=R,100,G,200`, and with `explode: true` `.R=100.G=200` or
 * `;R=100;G=200`. An array's object items are sent as JSON (see
 * `serializeItem`). An empty array or object expands to nothing. Returns
 * `undefined` for null and for an object with nested values, which keep the
 * whole-value fallback.
 */
function encodePrefixedPathValue(
  name: string,
  value: unknown,
  style: "label" | "matrix",
  explode: boolean | undefined,
): string | undefined {
  const isFlat = (item: unknown) => item === null || typeof item !== "object";
  const encodedName = encodePathComponent(name);
  const named = (key: string, encoded: string) =>
    encoded === "" ? key : `${key}=${encoded}`;

  if (value === null) {
    return undefined;
  }

  if (typeof value !== "object") {
    const encoded = encodePathComponent(String(value));
    return style === "label"
      ? `.${encoded}`
      : `;${named(encodedName, encoded)}`;
  }

  let items: string[];
  let pairs: [string, string][] | undefined;

  if (Array.isArray(value)) {
    items = value.map((item) => encodePathComponent(serializeItem(item)));
  } else {
    const entries = Object.entries(value as Record<string, unknown>);

    if (!entries.every(([, item]) => isFlat(item))) {
      return undefined;
    }

    pairs = entries.map(([key, item]) => [
      encodePathComponent(key),
      encodePathComponent(String(item)),
    ]);
    items = pairs.flat();
  }

  if (items.length === 0) {
    return "";
  }

  if (explode !== true) {
    const joined = items.join(",");
    return style === "label" ? `.${joined}` : `;${encodedName}=${joined}`;
  }

  if (pairs) {
    return pairs
      .map(([key, encoded]) =>
        style === "label" ? `.${key}=${encoded}` : `;${named(key, encoded)}`,
      )
      .join("");
  }

  return items
    .map((encoded) =>
      style === "label" ? `.${encoded}` : `;${named(encodedName, encoded)}`,
    )
    .join("");
}

/**
 * One query or form-body component, encoded the way `URLSearchParams` encodes
 * a value.
 */
function encodeQueryComponent(value: string): string {
  const params = new URLSearchParams();
  params.set("v", value);
  return params.toString().slice(2);
}

/**
 * Reserved expansion applies to one already-encoded query value. `+` is a
 * space. A `%25XX` triple stays escaped. The listed reserved bytes are
 * decoded; delimiters that would split the query stay encoded.
 */
function expandReservedQueryValue(value: string): string {
  return value.replace(
    /\+|%25([\da-f]{2})|%(21|24|27|28|29|2c|2f|3a|3b|3f|40|7e)/gi,
    (match, triple: string | undefined) =>
      triple ? `%${triple}` : match === "+" ? "%20" : decodeURIComponent(match),
  );
}

async function fetchResponse(
  options: ExecuteRequestOptions,
): Promise<Response> {
  const baseUrl = resolveBaseUrl(
    options.servers,
    options.origin,
    options.baseUrlOverride,
  );

  const pathParams: Record<string, string> = Object.create(null);
  const queryParts: string[] = [];
  // A plain object keys headers case-sensitively, so a caller-supplied
  // header (e.g. "Content-Type") wouldn't be recognized as the same header
  // as one this function sets internally (e.g. "content-type") — `Headers`
  // normalizes casing, so `.set()` correctly overrides rather than
  // combining into a comma-joined, malformed value.
  const headers = new Headers(
    await resolveHeaders(options.headers, options.context),
  );
  const bodyProps: Record<string, unknown> = Object.create(null);

  for (const [key, value] of Object.entries(options.args)) {
    const mapping = options.parameterMap[key];

    if (!mapping || value === undefined) {
      continue;
    }

    // RFC 6570, which OpenAPI's parameter styles follow, treats null as
    // undefined, so a null query, header or cookie value is left out rather
    // than sent as the string "null". A JSON body property keeps its null
    // (`encodeFormBody` drops it from a form-urlencoded body), and so does a
    // `content: application/json` parameter: null is a JSON value, not an
    // omitted style expansion.
    if (
      value === null &&
      mapping.encoding !== "json" &&
      (mapping.in === "query" ||
        mapping.in === "header" ||
        mapping.in === "cookie")
    ) {
      continue;
    }

    switch (mapping.in) {
      case "body":
        bodyProps[mapping.name] = value;
        break;
      case "cookie": {
        const encoded =
          mapping.encoding === "json"
            ? `${mapping.name}=${encodePathComponent(JSON.stringify(value))}`
            : encodeCookieValue(mapping, value);

        if (!encoded) {
          break;
        }

        const existing = headers.get("cookie");
        headers.set("cookie", existing ? `${existing}; ${encoded}` : encoded);
        break;
      }
      case "header":
        headers.set(
          mapping.name,
          mapping.encoding === "json"
            ? serializeJsonHeader(value)
            : serializeHeaderValue(
                withoutNullMembers(value),
                mapping.style,
                mapping.explode,
              ),
        );
        break;
      case "path":
        pathParams[mapping.name] =
          mapping.encoding === "json"
            ? encodePathComponent(JSON.stringify(value))
            : encodePathValue(
                mapping.name,
                value,
                mapping.style,
                mapping.explode,
              );
        break;
      case "query": {
        const query = new URLSearchParams();

        if (mapping.encoding === "json") {
          // The media type owns this value. `style`, `explode`, and
          // `allowReserved` would split or decode the JSON.
          query.append(mapping.name, JSON.stringify(value));
          queryParts.push(serializeQuery(query, false));
          break;
        }

        const commaSeparated = appendQueryValue(
          query,
          mapping.name,
          mapping.style,
          value,
          mapping.explode,
          mapping.allowReserved,
        );

        if (commaSeparated) {
          queryParts.push(commaSeparated);
        } else if (query.size > 0) {
          queryParts.push(
            serializeQuery(query, mapping.allowReserved, mapping.style),
          );
        }
        break;
      }
    }
  }

  let path = options.route.path;

  for (const [name, value] of Object.entries(pathParams)) {
    path = path.replaceAll(`{${name}}`, value);
  }

  assertNoSubstitutedDotSegments(options.route, path);

  const url = requestUrl(baseUrl, path, queryParts.join("&"));

  let body: string | undefined;

  const requiredFlatBody =
    options.bodyEncoding !== undefined &&
    options.route.requestBody?.required === true &&
    !options.wholeBodyKey;

  if (Object.keys(bodyProps).length > 0 || requiredFlatBody) {
    const payload = options.wholeBodyKey
      ? bodyProps[options.wholeBodyKey]
      : bodyProps;

    if (options.bodyEncoding === "form") {
      if (!headers.has("content-type")) {
        headers.set("content-type", "application/x-www-form-urlencoded");
      }

      body = encodeFormBody(payload, options.formFields);
    } else {
      if (!headers.has("content-type")) {
        headers.set(
          "content-type",
          options.bodyMediaType ?? "application/json",
        );
      }

      body = JSON.stringify(payload);
    }
  }

  const response = await options.fetchImpl(url.toString(), {
    body,
    headers,
    method: options.route.method.toUpperCase(),
    signal: options.signal,
  });

  if (!response.ok) {
    const text = await readBodyText(response);
    throw new UserError(
      `${options.route.method.toUpperCase()} ${path} failed with ${response.status}: ${text.slice(0, 2000)}`,
    );
  }

  return response;
}

/**
 * Decodes a body with the charset its `content-type` names: `Response.text()`
 * always decodes UTF-8. A charset `TextDecoder` does not know falls back to
 * UTF-8.
 */
async function readBodyText(response: Response): Promise<string> {
  const contentType = response.headers.get("content-type") ?? "";
  const charset = /;\s*charset\s*=\s*"?([^";\s]+)/i.exec(contentType)?.[1];
  if (charset === undefined) {
    return response.text();
  }

  let decoder: InstanceType<typeof TextDecoder>;
  try {
    decoder = new TextDecoder(charset);
  } catch {
    return response.text();
  }

  return decoder.decode(await response.arrayBuffer());
}

async function readTextResponse(
  response: Response,
): Promise<ExecuteRequestResult> {
  const text = await readBodyText(response);
  const mediaType = response.headers.get("content-type")?.split(";")[0];

  if (mediaType?.toLowerCase().includes("json")) {
    try {
      const json: unknown = JSON.parse(text);
      return {
        json,
        text: losesIntegerDigits(text) ? text : JSON.stringify(json, null, 2),
      };
    } catch {
      return { text };
    }
  }

  return { text };
}

/**
 * Appends an OpenAPI path to a resolved server URL. The path joins the URL's
 * path: concatenating it onto the whole string lets a query or fragment
 * swallow the operation. The server's query is kept and combined with the
 * operation query. A fragment is not part of the request.
 */
function requestUrl(baseUrl: string, path: string, query: string): URL {
  const server = new URL(baseUrl);
  const serverQuery = server.search.slice(1);
  server.search = "";
  server.hash = "";
  // Parse the path rather than assign it to `pathname`, which would encode a
  // `#` in it: Box's spec has paths like `/files/{file_id}#get_shared_link`.
  // A path may also have a query of its own, as in `/?Action=DescribeUsers`.
  const url = new URL(server.href.replace(/\/$/, "") + path);
  url.search = [serverQuery, url.search.slice(1), query]
    .filter(Boolean)
    .join("&");
  url.hash = "";

  return url;
}

async function resolveHeaders(
  headers: FromOpenAPIOptions["headers"],
  context: LoadContext<FastMCPSessionAuth> | undefined,
): Promise<Record<string, string>> {
  if (!headers) {
    return {};
  }

  return typeof headers === "function"
    ? await headers(context)
    : { ...headers };
}

/**
 * Flat simple-style header objects use alternating keys/values, or key=value
 * pairs when exploded, and arrays comma-separated items, an object item as
 * JSON (see `serializeItem`). A null item or member is left out, as it is
 * for a query or cookie value (see `withoutNullMembers`). Unlike a path value,
 * a header is sent as given:
 * OpenAPI 3.2 rules out percent-encoding one, and scalar and array headers
 * are not encoded either. Other styles/shapes retain their existing string
 * conversion.
 */
function serializeHeaderValue(
  value: unknown,
  style: string | undefined,
  explode: boolean | undefined,
): string {
  if (
    (style === undefined || style === "simple") &&
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value)
  ) {
    const entries = Object.entries(value as Record<string, unknown>);

    if (
      entries.every(([, item]) => item === null || typeof item !== "object")
    ) {
      const separator = explode === true ? "=" : ",";

      return entries
        .map(([key, item]) => `${key}${separator}${String(item)}`)
        .join(",");
    }
  }

  if (Array.isArray(value)) {
    return value
      .map((item) =>
        item !== null && typeof item === "object"
          ? serializeJsonHeader(item)
          : String(item),
      )
      .join(",");
  }

  return String(value);
}

/**
 * An array item as text. OpenAPI defines no style serialization for an array
 * of objects, and `String()` would send each object as `[object Object]`, so
 * an object or array item is sent as JSON, as Swagger UI does.
 */
function serializeItem(item: unknown): string {
  return item !== null && typeof item === "object"
    ? JSON.stringify(item)
    : String(item);
}

/**
 * Fetch headers take byte strings. Escape each non-ASCII UTF-16 code unit
 * in JSON so even a surrogate pair survives a round trip through the header.
 */
function serializeJsonHeader(value: unknown): string {
  return JSON.stringify(value).replace(
    /[^\x20-\x7e]/g,
    (unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

/**
 * Reserved expansion applies only to values. Keep query/form delimiters and
 * RFC3986-illegal query characters encoded, while preserving existing percent
 * triples. URL serialization may still encode the apostrophe in HTTP(S) URLs.
 */
function serializeQuery(
  query: URLSearchParams,
  allowReserved: boolean | undefined,
  style?: string,
): string {
  const encoded = query.toString();

  if (!allowReserved && style !== "spaceDelimited") {
    return encoded;
  }

  return encoded
    .split("&")
    .map((pair) => {
      const [name, value] = pair.split("=");
      // OpenAPI requires %20 for spaceDelimited separators. URLSearchParams
      // uses + for spaces and has already escaped literal plus signs as %2B.
      const serialized = allowReserved
        ? expandReservedQueryValue(value)
        : value.replaceAll("+", "%20");
      return `${name}=${serialized}`;
    })
    .join("&");
}

/**
 * Drops one trailing slash from the URL path so an operation path can be
 * appended. A slash at the end of the query is part of that value: stripping
 * the whole string would turn `?q=foo/` into `?q=foo`. A root URL
 * (`https://host/`) still loses its slash; one with a query does not.
 */
function stripTrailingPathSlash(value: string): string {
  let url: URL;

  try {
    url = new URL(value);
  } catch {
    return value.endsWith("/") ? value.slice(0, -1) : value;
  }

  if (url.pathname.length > 1 && url.pathname.endsWith("/")) {
    url.pathname = url.pathname.slice(0, -1);
  }

  const serialized = url.toString();

  if (url.pathname === "/" && url.search === "" && url.hash === "") {
    return serialized.replace(/\/$/, "");
  }

  return serialized;
}

/**
 * RFC 6570 treats a null list item or object member as undefined and leaves it
 * out of the expansion, as `executeRequest` does for a null query value.
 */
function withoutNullMembers(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value
      .filter((item) => item !== null)
      .map((item) => withoutNullMembers(item));
  }

  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .filter(([, item]) => item !== null)
        .map(([key, item]) => [key, withoutNullMembers(item)]),
    );
  }

  return value;
}
