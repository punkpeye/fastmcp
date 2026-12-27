import type { ParameterMapping } from "./schemas.js";
import type { HttpRoute } from "./types.js";
import type { FromOpenAPIOptions } from "./types.js";

import { FastMCP } from "../FastMCP.js";
import { jsonSchemaAdapter } from "../jsonSchemaAdapter.js";
import { loadSpec } from "./loadSpec.js";
import { generateNames, uniqueName } from "./naming.js";
import {
  executeRequest,
  type ExecuteRequestResult,
  executeResourceRequest,
  losesIntegerDigits,
} from "./requestBuilder.js";
import {
  buildResourceMapping,
  isEligibleForResource,
} from "./resourceMapping.js";
import { extractRoutes } from "./routes.js";
import {
  buildFlatSchema,
  buildOutputSchema,
  buildSharedDefs,
} from "./schemas.js";
import { selectRoutes } from "./selection.js";

// A name that URI template syntax would read cannot be a template variable:
// `{`, `}`, `,`, `*` and `:` end, split or modify a variable, `=`, `&` and
// `#` break up the expanded query, a leading operator changes how a path
// variable expands, and the MCP SDK trims whitespace from names. Other
// names, such as `api-version` or `page[size]`, expand and match as is.
const TEMPLATE_SYNTAX = /[\s{},*:=&#]|^[+./;?!@|]/;

/**
 * Converts an OpenAPI 3.x document into an MCP server, one tool (or, with
 * `resources: true`, resource/resource template for an eligible `GET`) per
 * operation.
 *
 * See docs/openapi.md for the full option reference and known limitations.
 */
export async function fromOpenAPI(
  options: FromOpenAPIOptions,
): Promise<FastMCP> {
  const { document, origin } = await loadSpec(options.spec);
  const routes = extractRoutes(document);
  const selected = selectRoutes(routes, options);
  const names = generateNames(selected, options.mcpNames);
  const sharedDefs = buildSharedDefs(document);

  const server =
    options.server ??
    new FastMCP({
      name: options.name ?? document.info?.title ?? "OpenAPI Server",
      version: options.version ?? "1.0.0",
    });

  const skippedOperations: {
    contentType: string;
    method: string;
    path: string;
  }[] = [];

  // Names registered as tools by this call, in order. Kept alongside
  // `server.hasTool` (which sees the pre-existing tools) so a generated name
  // colliding with either gets a suffix instead of silently replacing the
  // existing tool (see #589).
  const registeredToolNames = new Set<string>();
  // Every name this call generated. A renamed tool skips them too, so a
  // collision renames only the tool that collided, never a later one.
  const generatedNames = new Set(names.values());
  const renamedTools: { from: string; to: string }[] = [];
  const renamedResources: { from: string; to: string }[] = [];

  for (const route of selected) {
    const name = names.get(route);

    if (!name) {
      continue;
    }

    const {
      bodyEncoding,
      bodyMediaType,
      flatSchema,
      formFields,
      parameterMap,
      unsupportedBodyContentType,
      wholeBodyKey,
    } = buildFlatSchema(route, sharedDefs, document.openapi);

    const execOptions = {
      baseUrlOverride: options.baseUrl,
      fetchImpl: options.fetch ?? fetch,
      formFields,
      headers: options.headers,
      origin,
      parameterMap,
      route,
      servers: route.servers,
    };

    if (
      options.resources &&
      route.method === "get" &&
      isEligibleForResource(route, sharedDefs) &&
      Object.keys(parameterMap).every((key) => !TEMPLATE_SYNTAX.test(key))
    ) {
      const finalName = registerResource(
        server,
        route,
        name,
        parameterMap,
        flatSchema.required,
        execOptions,
        generatedNames,
      );
      if (finalName !== name) {
        renamedResources.push({ from: name, to: finalName });
      }
      continue;
    }

    if (unsupportedBodyContentType) {
      skippedOperations.push({
        contentType: unsupportedBodyContentType,
        method: route.method,
        path: route.path,
      });
      continue;
    }

    const outputSchemaJson = buildOutputSchema(route, sharedDefs);
    const outputSchema = outputSchemaJson
      ? jsonSchemaAdapter(outputSchemaJson)
      : undefined;

    // Suffix at registration time only: a generated name colliding with a
    // tool already on the server — or with one registered earlier in this
    // call — becomes `name_2`, `name_3`, ... instead of silently replacing
    // it (see #589). Routes that never reach this branch (a `GET` mapped to
    // a resource, or a skipped operation) never touch the taken names, so
    // they are never renamed and never consume a suffix.
    const finalName = uniqueName(
      name,
      (candidate) =>
        registeredToolNames.has(candidate) ||
        server.hasTool(candidate) ||
        (candidate !== name && generatedNames.has(candidate)),
    );
    registeredToolNames.add(finalName);
    if (finalName !== name) {
      renamedTools.push({ from: name, to: finalName });
    }

    server.addTool({
      description: describeRoute(route),
      execute: async (args, context) => {
        const result = await executeRequest({
          ...execOptions,
          args: args as Record<string, unknown>,
          bodyEncoding,
          bodyMediaType,
          context,
          signal: context.signal,
          wholeBodyKey,
        });

        return resolveToolResult(result, outputSchema);
      },
      name: finalName,
      parameters: jsonSchemaAdapter(flatSchema),
      ...(outputSchema ? { outputSchema } : {}),
    });
  }

  if (skippedOperations.length > 0) {
    console.warn(
      "fromOpenAPI: skipped " +
        `${skippedOperations.length} operation(s) whose request body can't be turned into tool parameters ` +
        "(supported: application/json or a +json media type, or application/x-www-form-urlencoded with a flat object schema): " +
        skippedOperations
          .map(
            (op) => `${op.method.toUpperCase()} ${op.path} (${op.contentType})`,
          )
          .join(", "),
    );
  }

  if (renamedResources.length > 0) {
    console.warn(
      `fromOpenAPI: renamed ${renamedResources.length} resource(s) whose name was already taken on the server: ` +
        renamedResources.map(({ from, to }) => `${from} -> ${to}`).join(", "),
    );
  }

  if (renamedTools.length > 0) {
    console.warn(
      `fromOpenAPI: renamed ${renamedTools.length} tool(s) whose name was already taken on the server: ` +
        renamedTools.map(({ from, to }) => `${from} -> ${to}`).join(", "),
    );
  }

  return server;
}

function describeRoute(route: HttpRoute): string {
  return (
    [route.summary, route.description].find(
      (text) => typeof text === "string" && text.trim(),
    ) ?? `${route.method.toUpperCase()} ${route.path}`
  );
}

/**
 * A bare `content` list that passed the output schema is structured data,
 * even when the items are valid MCP blocks. Only leave it to FastMCP to
 * decide when another result field is present.
 */
function mayBeContentResult(payload: object): boolean {
  if (!("content" in payload) || !Array.isArray(payload.content)) {
    return false;
  }

  const keys = Object.keys(payload);
  return (
    keys.length > 1 &&
    keys.every((key) =>
      ["_meta", "content", "isError", "structuredContent"].includes(key),
    )
  );
}

function registerResource(
  server: FastMCP,
  route: HttpRoute,
  name: string,
  parameterMap: Record<string, ParameterMapping>,
  requiredKeys: string[] | undefined,
  execOptions: Omit<
    Parameters<typeof executeRequest>[0],
    "args" | "bodyEncoding" | "wholeBodyKey"
  >,
  generatedNames: Set<string>,
): string {
  const { kind } = buildResourceMapping(
    route,
    name,
    parameterMap,
    requiredKeys,
  );
  // A generated name colliding with a resource or template already on the
  // server becomes `name_2`, `name_3`, ... instead of silently replacing it,
  // as tools do (see #589). The URI follows the final name.
  const finalName = uniqueName(
    name,
    (candidate) =>
      (kind === "resource"
        ? server.hasResource(candidate)
        : server.hasResourceTemplate(candidate)) ||
      (candidate !== name && generatedNames.has(candidate)),
  );
  const mapping = buildResourceMapping(
    route,
    finalName,
    parameterMap,
    requiredKeys,
  );
  const description = describeRoute(route);

  if (mapping.kind === "resource") {
    server.addResource({
      description,
      load: async (_auth, context) =>
        executeResourceRequest({
          ...execOptions,
          args: {},
          context,
          signal: context?.signal,
        }),
      name: finalName,
      uri: mapping.uri,
    });

    return finalName;
  }

  server.addResourceTemplate({
    arguments: mapping.args,
    description,
    load: async (args, _auth, context) => {
      // Every parameter of a resource template is a scalar, but a query
      // capture comes back as a list when its value has a comma: rejoin it.
      const scalarArgs: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(args)) {
        scalarArgs[key] = Array.isArray(value) ? value.join(",") : value;
      }

      return executeResourceRequest({
        ...execOptions,
        args: scalarArgs,
        context,
        signal: context?.signal,
      });
    },
    name: finalName,
    uriTemplate: mapping.uriTemplate,
  });

  return finalName;
}

/**
 * Returns the parsed response object when it matches the advertised output
 * schema, letting FastMCP populate `structuredContent`. Otherwise, preserves
 * the response text in a tool error so clients that have listed the tool can
 * accept the result without structured content. Tools without an output
 * schema keep their plain-text success result.
 *
 * Pre-validation uses the same schema instance as `Tool.outputSchema` so it
 * agrees with FastMCP's own validation. Arrays are excluded independently
 * because MCP structured content must be an object.
 */
async function resolveToolResult(
  result: ExecuteRequestResult,
  outputSchema: ReturnType<typeof jsonSchemaAdapter> | undefined,
): Promise<unknown> {
  const { json, text } = result;

  if (!outputSchema) {
    return text;
  }

  if (json !== null && typeof json === "object" && !Array.isArray(json)) {
    const validation = await outputSchema["~standard"].validate(json);

    if (!validation.issues) {
      // FastMCP would write the text block from the parsed object, whose large
      // integers are rounded. Send the text as the API wrote it instead.
      return losesIntegerDigits(text) && !mayBeContentResult(json)
        ? { content: [{ text, type: "text" }], structuredContent: json }
        : json;
    }
  }

  return { content: [{ text, type: "text" }], isError: true };
}
