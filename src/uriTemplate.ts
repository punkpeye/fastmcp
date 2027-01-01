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
      match[name] = reservedNames.has(name) ? value : decodeURIComponent(value);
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

  // Normalize scalar captures without changing query lists or exploded values.
  const scalarNames = new Set(template.varNames);
  for (const [expression] of template.template.matchAll(/\{[^}]*\}/g)) {
    if (/^\{[?&]/.test(expression) || expression.includes("*")) {
      for (const name of parseURITemplate(expression).varNames) {
        scalarNames.delete(name);
      }
    }
  }
  for (const [name, value] of Object.entries(match)) {
    if (scalarNames.has(name) && Array.isArray(value)) {
      match[name] = value.join(",");
    }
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
