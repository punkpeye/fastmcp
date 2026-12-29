/** Keys whose values are instance data rather than schemas. */
const DATA_KEYS = new Set(["const", "default", "enum", "example", "examples"]);

/** Keys whose values are name-to-schema maps rather than schema keywords. */
const SCHEMA_MAP_KEYS = new Set([
  "$defs",
  "definitions",
  "dependencies",
  "dependentSchemas",
  "patternProperties",
  "properties",
]);

/**
 * AJV compiles the regular expressions of a schema with the `u` flag, which
 * rejects an escape that is not needed, as in `\d{2}\:\d{2}`, and so does the
 * MCP SDK client: in an output schema, one makes the client's `tools/list`
 * throw for every tool. Unneeded escapes are removed from `pattern` and from
 * the keys of `patternProperties`. A `pattern` that is still not valid, such as
 * one that starts with Python's `(?i)`, is dropped. A key like that could match
 * any property, so it is replaced by one that accepts them all.
 */
export function withUnicodePattern(
  schema: Record<string, unknown>,
): Record<string, unknown> {
  const { pattern, patternProperties } = schema;
  const result = { ...schema };

  if (typeof pattern === "string") {
    const unicodePattern = toUnicodePattern(pattern);

    if (unicodePattern === undefined) {
      delete result.pattern;
    } else {
      result.pattern = unicodePattern;
    }
  }

  if (
    patternProperties !== null &&
    typeof patternProperties === "object" &&
    !Array.isArray(patternProperties)
  ) {
    const schemas = new Map<string, unknown>();

    for (const [key, value] of Object.entries(patternProperties)) {
      const unicodePattern = toUnicodePattern(key);
      const name = unicodePattern ?? ".*";
      const child: unknown = unicodePattern === undefined ? {} : value;

      // Two keys can become the same one, and both rules still apply.
      schemas.set(
        name,
        schemas.has(name) ? { allOf: [schemas.get(name), child] } : child,
      );
    }

    result.patternProperties = Object.fromEntries(schemas);
  }

  return result;
}

/** Applies `withUnicodePattern` to a schema and all its subschemas. */
export function withUnicodePatterns<T>(value: T, isSchemaMap = false): T {
  if (Array.isArray(value)) {
    return value.map((item: unknown) => withUnicodePatterns(item)) as T;
  }

  if (!value || typeof value !== "object") {
    return value;
  }

  const node = Object.fromEntries(
    Object.entries(value).map(([key, child]: [string, unknown]) => {
      if (isSchemaMap) {
        return [key, withUnicodePatterns(child)];
      }

      return DATA_KEYS.has(key)
        ? [key, child]
        : [key, withUnicodePatterns(child, SCHEMA_MAP_KEYS.has(key))];
    }),
  );

  return (isSchemaMap ? node : withUnicodePattern(node)) as T;
}

function isUnicodePattern(pattern: string): boolean {
  try {
    new RegExp(pattern, "u");
    return true;
  } catch {
    return false;
  }
}

/**
 * Removes the backslash from punctuation that has no special meaning, which
 * does not change what the pattern matches. Letters and digits are kept: they
 * are character classes, back-references, or syntax of another language, such
 * as Python's `\Z`. A hyphen needs its backslash only inside a class.
 */
function removeUnneededEscapes(pattern: string): string {
  let inClass = false;

  return pattern.replace(/\\(.)|[[\]]/gsu, (token, escaped?: string) => {
    if (escaped === undefined) {
      inClass = token === "[";
      return token;
    }

    const isNeeded =
      /[\dA-Za-z^$\\.*+?()[\]{}|/]/.test(escaped) ||
      (inClass && escaped === "-");

    return isNeeded ? token : escaped;
  });
}

/** The pattern as AJV accepts it, or `undefined` when it has no such form. */
function toUnicodePattern(pattern: string): string | undefined {
  return [pattern, removeUnneededEscapes(pattern)].find(isUnicodePattern);
}
