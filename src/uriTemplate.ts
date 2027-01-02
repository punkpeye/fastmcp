import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import parseURITemplate from "uri-templates";

type TemplateArgumentList = {
  arguments?: ReadonlyArray<{
    description?: string;
    name: string;
    required?: boolean;
  }>;
  name: string;
};

/**
 * Rejects a template match that leaves out a `required` argument, as a prompt
 * call does: a query expression such as `{?status}` also matches a URI
 * without `status`. An empty `?status=` still counts as given.
 */
export function assertTemplateArguments(
  template: TemplateArgumentList,
  match: object,
): void {
  const missing = missingRequiredTemplateArgument(template, match);

  if (missing) {
    throw new McpError(
      ErrorCode.InvalidParams,
      `Resource template '${template.name}' requires argument '${missing.name}': ${
        missing.description || "No description provided"
      }`,
    );
  }
}

/**
 * Whether `match` includes every `required` argument. A query expression such
 * as `{?status}` still matches a URI without `status`, so a later template
 * may be the one that can actually serve that URI.
 */
export function hasRequiredTemplateArguments(
  template: TemplateArgumentList,
  match: object,
): boolean {
  return missingRequiredTemplateArgument(template, match) === undefined;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * `uri-templates` ends a variable at the first occurrence of the literal that
 * follows it, so `file:///{+path}/{name}.md` reads `file:///a/b/c.md` as
 * `path: "a"`, `name: "b/c"`. That is a split no expansion produces, because
 * `{name}` percent-encodes its "/", so the read is refused although
 * `path: "a/b"`, `name: "c"` expands to exactly this URI. For a template made
 * of `{name}` and `{+name}` expressions only, look for the split by matching
 * each `{name}` within one segment and each `{+name}` across segments.
 */
function matchSplitByExpansion(
  template: ReturnType<typeof parseURITemplate>,
  uri: string,
): Record<string, string> | undefined {
  // Matching backtracks, and each further expression multiplies the work, so
  // bound it: a long URI or a template with more than two expressions is left
  // to the first answer.
  if (uri.length > MAX_SPLIT_MATCH_URI_LENGTH) {
    return undefined;
  }

  const names: string[] = [];
  const reservedNames = new Set<string>();
  let pattern = "";
  let last = 0;

  for (const expression of template.template.matchAll(/\{([^}]*)\}/g)) {
    const body = expression[1];
    const reserved = body.startsWith("+");
    const name = reserved ? body.slice(1) : body;

    if (!/^\w+$/.test(name) || names.includes(name)) {
      return undefined;
    }

    if (names.length === MAX_SPLIT_MATCH_EXPRESSIONS) {
      return undefined;
    }

    pattern += escapeRegExp(template.template.slice(last, expression.index));
    pattern += reserved ? "([^?#]*)" : "([^/?#]*)";
    names.push(name);

    if (reserved) {
      reservedNames.add(name);
    }

    last = expression.index + expression[0].length;
  }

  pattern += escapeRegExp(template.template.slice(last));

  const found = new RegExp(`^${pattern}$`).exec(uri);

  if (!found) {
    return undefined;
  }

  const match: Record<string, string> = {};

  try {
    names.forEach((name, index) => {
      const value = found[index + 1];
      // As in the first answer, a `{+name}` value is kept as written:
      // reserved expansion passes percent-encoded triples through.
      setCapture(
        match,
        name,
        reservedNames.has(name) ? value : decodeURIComponent(value),
      );
    });
  } catch {
    return undefined;
  }

  // Only a split that expands back to this URI's segments counts.
  return template.fill(match).split(/[?#]/, 1)[0].split("/").length ===
    uri.split(/[?#]/, 1)[0].split("/").length
    ? match
    : undefined;
}

function missingRequiredTemplateArgument(
  template: TemplateArgumentList,
  match: object,
):
  | {
      description?: string;
      name: string;
      required?: boolean;
    }
  | undefined {
  return template.arguments?.find(
    (argument) =>
      argument.required === true && !Object.hasOwn(match, argument.name),
  );
}

const MAX_SPLIT_MATCH_EXPRESSIONS = 2;
const MAX_SPLIT_MATCH_URI_LENGTH = 2048;

type QueryPair = {
  name: string;
  value: string;
};

type TemplateParts = {
  fragmentTemplate: string;
  pathTemplate: string;
  queryTemplate: string;
};

type UriParts = {
  fragment?: string;
  path: string;
  query?: string;
};

/**
 * Matches `uri` against a parsed resource template. `uri-templates` matches
 * greedily, so `{id}` in `docs://{id}` also takes `x/history`, `x?a=1` or
 * `x#f`: values that simple expansion would percent-encode and so can never
 * produce that URI. Accept a match only if expanding it back yields the same
 * shape as `uri`: as many path segments, and a query and a fragment only where
 * `uri` has them. A template with a query (`{?q}`, `{&q}`) or fragment
 * (`{#f}`) expression may still meet one it doesn't fill, such as extra query
 * parameters, so that part is only compared when the template has none.
 * Query order and percent-encoding may differ. A malformed percent-escape
 * (`%ZZ`) can't come from expanding a template either, so it doesn't match.
 */
export function matchUriTemplate(
  template: ReturnType<typeof parseURITemplate>,
  uri: string,
): Record<string, string> | undefined {
  let match: Record<string, string> | undefined;

  try {
    match = template.fromUri(uri);
    // `uri-templates` looks for `?` before a fragment. When the URI has a
    // fragment and no query, `{id}` in `docs://{id}{?q}{#f}` therefore takes
    // `x#frag` and `{#f}` is left empty. A literal `#public` fails the match
    // instead, which is the case the retry already covered. Retry without the
    // optional query expression in both cases. `{#a,b}` read from `#frag`
    // leaves `b` out, so only a match with none of the fragment's variables
    // has lost the fragment.
    if (uri.includes("#") && !uri.split("#", 1)[0].includes("?")) {
      const fragmentNames = [
        ...template.template.matchAll(/\{#([^{}]+)\}/g),
      ].flatMap(
        (expression) => parseURITemplate(`{#${expression[1]}}`).varNames,
      );
      const currentMatch = match;
      const swallowedFragment =
        currentMatch !== undefined &&
        fragmentNames.length > 0 &&
        fragmentNames.every((name) => !Object.hasOwn(currentMatch, name));

      if (!match || swallowedFragment) {
        const withoutQuery = template.template.replace(
          /\{[?&][^{}]+\}((?:\{#[^{}]+\}|#[^{}]*))$/,
          "$1",
        );
        if (withoutQuery !== template.template) {
          match = parseURITemplate(withoutQuery).fromUri(uri);
        } else if (swallowedFragment) {
          match = undefined;
        }
      }
    }
  } catch (error) {
    // `fromUri` decodes values with `decodeURIComponent`, which throws on it.
    if (error instanceof URIError) {
      return undefined;
    }

    throw error;
  }

  if (!match) {
    return undefined;
  }

  // `uri-templates` assigns captured keys directly onto plain objects, so an
  // input parameter named `__proto__` can mutate the prototype of `match` (or
  // an exploded query object). Rebuild into clean plain objects before use.
  match = clonePlainCaptures(match);

  // Normalize scalar captures without changing query lists or exploded values.
  const scalarNames = scalarVariableNames(template);
  normalizeScalarCaptures(match, scalarNames);

  if (!correctQueryCaptures(template, uri, match, scalarNames)) {
    return undefined;
  }

  // RFC 6570 truncates a prefixed value before expansion, so a capture longer
  // than `:N` cannot have produced this URI. The shape check below only
  // compares path segments, so `docs://{id:3}` would otherwise accept
  // `docs://abcdef` and pass `abcdef` to `load`.
  if (!capturesFitPrefixModifiers(template.template, match)) {
    return undefined;
  }

  const checksQuery = !/\{[?&]/.test(template.template);
  const checksFragment = !template.template.includes("{#");
  const shape = (value: string) =>
    [
      value.split(/[?#]/, 1)[0].split("/").length,
      checksQuery && value.includes("?"),
      checksFragment && value.includes("#"),
    ].join();

  return shape(template.fill(match)) === shape(uri)
    ? match
    : matchSplitByExpansion(template, uri);
}

function applyPartCaptures(
  captures: Record<string, unknown>,
  part: { match: Record<string, string>; varNames: string[] },
  skipNames: ReadonlySet<string>,
): void {
  for (const name of part.varNames) {
    if (skipNames.has(name)) {
      continue;
    }

    if (Object.hasOwn(part.match, name)) {
      setCapture(captures, name, part.match[name]);
    } else {
      delete captures[name];
    }
  }
}

function captureExplodedQueryValue(
  pairs: QueryPair[],
  varName: string,
): Record<string, unknown> | string | string[] {
  const objectValue: Record<string, unknown> = {};
  let keyCount = 0;

  for (const pair of pairs) {
    if (Object.hasOwn(objectValue, pair.name)) {
      const existing = objectValue[pair.name];
      setCapture(
        objectValue,
        pair.name,
        Array.isArray(existing)
          ? [...existing, pair.value]
          : [existing, pair.value],
      );
    } else {
      keyCount++;
      setCapture(objectValue, pair.name, pair.value);
    }
  }

  if (keyCount === 1 && Object.hasOwn(objectValue, varName)) {
    return objectValue[varName] as string | string[];
  }

  return objectValue;
}

function captureQueryValue(values: string[]): string | string[] {
  const parts = values.flatMap((value) => value.split(","));

  return parts.length === 1 ? parts[0] : parts;
}

/**
 * Whether every prefixed capture is short enough to have expanded to this URI.
 * `uri-templates` `fill` uses `substring(0, maxLength)`, so the same length
 * check rejects a value the prefix would have cut.
 */
function capturesFitPrefixModifiers(
  template: string,
  match: Record<string, unknown>,
): boolean {
  for (const [name, maxLength] of prefixModifierLimits(template)) {
    const value = match[name];

    if (value === undefined) {
      continue;
    }

    const parts = Array.isArray(value) ? value : [value];

    for (const part of parts) {
      if (typeof part === "string" && part.length > maxLength) {
        return false;
      }
    }
  }

  return true;
}

function clonePlainCaptures(
  source: Record<string, unknown>,
): Record<string, string> {
  const copy: Record<string, unknown> = {};

  for (const [name, value] of Object.entries(source)) {
    const normalizedValue =
      typeof value === "object" && value !== null && !Array.isArray(value)
        ? clonePlainCaptures(value as Record<string, unknown>)
        : value;
    setCapture(copy, name, normalizedValue);
  }

  return copy as Record<string, string>;
}

/**
 * `uri-templates` treats a query expression with a single variable as the rest
 * of the query string, so `{?q}` reads `?q=hello&lang=en` as
 * `q: "hello&lang=en"` and `?lang=en&q=hello` as a match with no `q` at all.
 * Extra parameters are allowed; they must not rewrite a declared value or
 * hide it behind parameter order.
 */
function correctQueryCaptures(
  template: ReturnType<typeof parseURITemplate>,
  uri: string,
  match: Record<string, string>,
  scalarNames: ReadonlySet<string>,
): boolean {
  const queryVariables = queryVariableNames(template.template);
  const { fragment, path, query } = splitUri(uri);

  // Without a `?` there is no query to re-read, and `{&q}` still reads
  // `&q=1` from one. Multi-variable exploded queries (e.g. `{?a*,b*}`) split
  // keys across variables in ways only `uri-templates` decides; a single
  // exploded variable (`{?keys*}`) owns the whole query object safely here.
  const explodedVar = singleExplodedQueryVariable(template.template);
  const hasExplodedQuery = /\{[?&][^}]*\*/.test(template.template);

  if (
    queryVariables.size === 0 ||
    query === undefined ||
    (hasExplodedQuery && explodedVar === undefined)
  ) {
    return true;
  }

  const captures = match as Record<string, unknown>;
  const { fragmentTemplate, pathTemplate, queryTemplate } = splitTemplateParts(
    template.template,
  );

  // Re-match path, fragment, and any literal-query variables on their already-
  // split URI components so percent-encoded `%3F`/`%23` in path or literal
  // query values survive while raw `#fragment` cannot leak into path/query
  // captures (including `{+path}` or literal `#sec`).
  const pathResult = matchTemplatePart(pathTemplate, path, scalarNames);

  if (!pathResult) {
    return false;
  }

  applyPartCaptures(captures, pathResult, queryVariables);

  if (fragmentTemplate === "") {
    if (fragment !== undefined) {
      return false;
    }
  } else {
    const fragmentUri = fragment === undefined ? "" : `#${fragment}`;
    const fragmentResult = matchTemplatePart(
      fragmentTemplate,
      fragmentUri,
      scalarNames,
    );

    if (!fragmentResult) {
      return false;
    }

    applyPartCaptures(captures, fragmentResult, queryVariables);
  }

  if (queryTemplate !== "") {
    const parsedQuery = parseURITemplate(queryTemplate);

    if (parsedQuery.varNames.some((name) => !queryVariables.has(name))) {
      const queryResult = matchTemplatePart(
        queryTemplate,
        `?${query}`,
        scalarNames,
      );

      if (!queryResult) {
        return false;
      }

      applyPartCaptures(captures, queryResult, queryVariables);
    }
  }

  let pairs: QueryPair[];

  try {
    pairs = parseQueryPairs(query);
  } catch (error) {
    if (error instanceof URIError) {
      return false;
    }

    throw error;
  }

  if (explodedVar !== undefined) {
    setCapture(
      captures,
      explodedVar,
      captureExplodedQueryValue(pairs, explodedVar),
    );
    return true;
  }

  const valuesByName = new Map<string, string[]>();

  for (const pair of pairs) {
    const values = valuesByName.get(pair.name) ?? [];
    values.push(pair.value);
    valuesByName.set(pair.name, values);
  }

  for (const name of queryVariables) {
    const values = valuesByName.get(name);

    if (!values) {
      delete captures[name];
      continue;
    }

    setCapture(captures, name, captureQueryValue(values));
  }

  const declared = new Set(template.varNames);
  const literals = literalQueryParameterNames(template.template);

  for (const key of Object.keys(captures)) {
    if (!declared.has(key)) {
      delete captures[key];
    }
  }

  for (const [name, values] of valuesByName) {
    if (
      declared.has(name) ||
      literals.has(name) ||
      Object.hasOwn(captures, name)
    ) {
      continue;
    }

    setCapture(captures, name, captureQueryValue(values));
  }

  return true;
}

function literalQueryParameterNames(template: string): Set<string> {
  const { query } = splitUri(template.replace(/\{[^}]*\}/g, ""));

  if (query === undefined) {
    return new Set();
  }

  return new Set(
    query
      .split("&")
      .filter(Boolean)
      .map((pair) => pair.split("=", 1)[0]),
  );
}

function matchTemplatePart(
  partTemplate: string,
  partUri: string,
  scalarNames: ReadonlySet<string>,
): { match: Record<string, string>; varNames: string[] } | undefined {
  const parsed = parseURITemplate(partTemplate);
  let matched: Record<string, string> | undefined;

  try {
    matched = parsed.fromUri(partUri);
  } catch (error) {
    if (error instanceof URIError) {
      return undefined;
    }

    throw error;
  }

  if (!matched) {
    return undefined;
  }

  const plain = clonePlainCaptures(matched);
  normalizeScalarCaptures(plain, scalarNames);
  return { match: plain, varNames: parsed.varNames };
}

function normalizeScalarCaptures(
  match: Record<string, string>,
  scalarNames: ReadonlySet<string>,
): void {
  for (const [name, value] of Object.entries(match)) {
    if (scalarNames.has(name) && Array.isArray(value)) {
      setCapture(match, name, value.join(","));
    }
  }
}

function parseQueryPairs(query: string): QueryPair[] {
  if (query === "") {
    return [];
  }

  return query
    .split("&")
    .filter(Boolean)
    .map((pair) => {
      const separator = pair.indexOf("=");
      const rawName = separator === -1 ? pair : pair.slice(0, separator);
      const rawValue = separator === -1 ? "" : pair.slice(separator + 1);

      return {
        name: decodeURIComponent(rawName),
        value: decodeURIComponent(rawValue),
      };
    });
}

/**
 * The longest value each `:N`-prefixed variable can expand from. A variable
 * that also appears whole, as `term` does in RFC 6570's `{term:1}/{term}`, has
 * no limit. Neither has one in a `{+path:5}` or `{#f:3}` expression: reserved
 * expansion keeps percent-encoded triples as written, so its capture can be
 * longer than the value, as `a%20bcd` is for `a bcd`.
 */
function prefixModifierLimits(template: string): Map<string, number> {
  const limits = new Map<string, number>();
  const unlimited = new Set<string>();

  for (const expression of template.matchAll(/\{([^}]*)\}/g)) {
    const reserved = /^[+#]/.test(expression[1]);
    const body = expression[1].replace(/^[+#./;?&]/, "");

    for (const part of body.split(",")) {
      const withoutExplode = part.endsWith("*") ? part.slice(0, -1) : part;
      const colon = withoutExplode.indexOf(":");
      const name =
        colon === -1 ? withoutExplode : withoutExplode.slice(0, colon);
      const maxLength =
        colon === -1 ? NaN : Number(withoutExplode.slice(colon + 1));

      if (!reserved && Number.isInteger(maxLength) && maxLength > 0) {
        limits.set(name, Math.max(limits.get(name) ?? 0, maxLength));
      } else {
        unlimited.add(name);
      }
    }
  }

  for (const name of unlimited) {
    limits.delete(name);
  }

  return limits;
}

function queryVariableNames(template: string): Set<string> {
  const variables = new Set<string>();

  for (const expression of template.matchAll(/\{[?&]([^{}]+)\}/g)) {
    for (const part of expression[1].split(",")) {
      const withoutExplode = part.endsWith("*") ? part.slice(0, -1) : part;
      const name = withoutExplode.split(":", 1)[0];

      if (name) {
        variables.add(name);
      }
    }
  }

  return variables;
}

function scalarVariableNames(
  template: ReturnType<typeof parseURITemplate>,
): Set<string> {
  const scalarNames = new Set(template.varNames);

  for (const [expression] of template.template.matchAll(/\{[^}]*\}/g)) {
    if (/^\{[?&]/.test(expression) || expression.includes("*")) {
      for (const name of parseURITemplate(expression).varNames) {
        scalarNames.delete(name);
      }
    }
  }

  return scalarNames;
}

function setCapture(
  target: Record<string, unknown>,
  name: string,
  value: unknown,
): void {
  if (name === "__proto__") {
    Object.defineProperty(target, name, {
      configurable: true,
      enumerable: true,
      value,
      writable: true,
    });
    return;
  }

  target[name] = value;
}

function singleExplodedQueryVariable(template: string): string | undefined {
  const { queryTemplate } = splitTemplateParts(template);
  const match = /^\{[?&]([A-Za-z0-9_]+)\*\}$/.exec(queryTemplate);
  return match?.[1];
}

function splitTemplateParts(template: string): TemplateParts {
  let queryStart = -1;
  let fragmentStart = template.length;

  for (let i = 0; i < template.length; i++) {
    const ch = template[i];

    if (ch === "{") {
      const close = template.indexOf("}", i + 1);
      const operator = template[i + 1];

      if (queryStart === -1 && (operator === "?" || operator === "&")) {
        queryStart = i;
      } else if (operator === "#") {
        fragmentStart = i;
        break;
      }

      if (close === -1) {
        break;
      }
      i = close;
      continue;
    }

    if (queryStart === -1 && ch === "?") {
      queryStart = i;
    } else if (ch === "#") {
      fragmentStart = i;
      break;
    }
  }

  const pathEnd = queryStart === -1 ? fragmentStart : queryStart;
  const queryTemplate =
    queryStart === -1 ? "" : template.slice(queryStart, fragmentStart);

  return {
    fragmentTemplate: template.slice(fragmentStart),
    pathTemplate: template.slice(0, pathEnd),
    queryTemplate,
  };
}

function splitUri(uri: string): UriParts {
  const hashIndex = uri.indexOf("#");
  const withoutFragment = hashIndex === -1 ? uri : uri.slice(0, hashIndex);
  const fragment = hashIndex === -1 ? undefined : uri.slice(hashIndex + 1);
  const queryIndex = withoutFragment.indexOf("?");

  if (queryIndex === -1) {
    return { fragment, path: withoutFragment };
  }

  return {
    fragment,
    path: withoutFragment.slice(0, queryIndex),
    query: withoutFragment.slice(queryIndex + 1),
  };
}
