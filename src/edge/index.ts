/**
 * FastMCP Edge Runtime Support
 *
 * This module provides edge runtime compatibility for FastMCP, enabling
 * deployment to Cloudflare Workers, Deno Deploy, and other edge platforms.
 *
 * @example
 * ```typescript
 * // Cloudflare Workers
 * import { EdgeFastMCP } from "fastmcp/edge";
 * import { z } from "zod";
 *
 * const server = new EdgeFastMCP({ name: "MyMCP", version: "1.0.0" });
 *
 * server.addTool({
 *   name: "hello",
 *   description: "Say hello",
 *   parameters: z.object({ name: z.string() }),
 *   execute: async ({ name }) => `Hello, ${name}!`,
 * });
 *
 * export default server;
 * ```
 */

import type { JsonSchema } from "xsschema";

import {
  AudioContentSchema,
  CompleteRequestParamsSchema,
  EmbeddedResourceSchema,
  ErrorCode,
  Icon,
  ImageContentSchema,
  isInitializeRequest,
  JSONRPCMessage,
  LATEST_PROTOCOL_VERSION,
  McpError,
  ResourceLinkSchema,
  SUPPORTED_PROTOCOL_VERSIONS,
  TextContentSchema,
  ToolAnnotations,
} from "@modelcontextprotocol/sdk/types.js";
import { StandardSchemaV1 } from "@standard-schema/spec";
import { type Context, Hono, type MiddlewareHandler } from "hono";
import { matchedRoutes } from "hono/route";
import parseURITemplate from "uri-templates";
import { z } from "zod";
import { zodToJsonSchema } from "zod-to-json-schema";

import {
  capCompletionValues,
  type Completion,
  CompletionZodSchema,
} from "../completion.js";
import {
  objectRootSchema,
  strictInputSchema,
  zod3OutputSchema,
  zodInputSchema,
  zodOutputSchema,
} from "../strictInputSchema.js";
import { withUnicodePatterns } from "../unicodePatterns.js";
import {
  assertTemplateArguments,
  hasRequiredTemplateArguments,
  matchUriTemplate,
} from "../uriTemplate.js";
import {
  listsMediaType,
  MAXIMUM_BATCH_SIZE,
  MAXIMUM_MESSAGE_SIZE,
  readBodyWithLimit,
  unsupportedProtocolVersion,
} from "./WebStreamableHTTPServerTransport.js";

export { WebStreamableHTTPServerTransport } from "./WebStreamableHTTPServerTransport.js";
export type {
  EventStore,
  WebStreamableHTTPServerTransportOptions,
} from "./WebStreamableHTTPServerTransport.js";

/**
 * An argument of a prompt or resource template
 */
export interface EdgeArgument<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  /**
   * Suggests values while the user types. Receives what was typed so far, and
   * the context with the `arguments` that are already filled in.
   */
  complete?: (
    value: string,
    context: EdgeCompletionContext<TEnv, TSession>,
  ) => Promise<Completion>;
  description?: string;
  name: string;
  required?: boolean;
}

/**
 * The context of `complete`
 */
export interface EdgeCompletionContext<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> extends EdgeContext<TEnv, TSession> {
  /**
   * The values of the other arguments, as far as the client sent them
   */
  arguments: Record<string, string>;
}

/**
 * What the runtime passed along with the request, given to `execute` of a tool
 * and `load` of a prompt or resource.
 */
export interface EdgeContext<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  /**
   * The runtime's bindings. On Cloudflare Workers these are the KV namespaces,
   * D1 databases, R2 buckets, variables and secrets of the Worker.
   */
  env: TEnv;
  /**
   * The runtime's execution context, for work that outlives the response.
   * Undefined where the runtime has none.
   */
  executionContext: EdgeExecutionContext | undefined;
  /**
   * What `authenticate` returned for the request. Undefined on a server
   * without `authenticate`.
   */
  session: TSession | undefined;
}

/**
 * The part of an edge runtime's execution context that tools can use
 */
export interface EdgeExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

/**
 * Options for EdgeFastMCP
 */
export interface EdgeFastMCPOptions<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  /**
   * Checks every request to the MCP endpoint before it is handled. What it
   * returns is the `session` of the tool, prompt or resource that runs.
   *
   * As in `FastMCP`, a nullish value, `{ authenticated: false }` or an error
   * answers the request with a 401, and a thrown `Response` is sent as it is.
   * The health endpoint and routes added with `getApp()` stay public.
   *
   * The endpoint reads the body of the request afterwards, so a check that
   * needs the body has to read it from `request.clone()`.
   */
  authenticate?: (
    request: Request,
    context: Omit<EdgeContext<TEnv>, "session">,
  ) => Promise<null | TSession | undefined>;
  /**
   * Human-readable description of the server, advertised to clients in
   * `serverInfo.description` during `initialize`.
   */
  description?: string;
  /**
   * Icons for this server, advertised to clients in `serverInfo.icons` during
   * `initialize`.
   */
  icons?: Icon[];
  /**
   * How to use the server and its features, sent to clients in the
   * `initialize` result.
   */
  instructions?: string;
  logger?: EdgeLogger;
  /**
   * Base path for MCP endpoints (default: "/mcp")
   */
  mcpPath?: string;
  name: string;
  /**
   * Human-readable display name, advertised to clients in `serverInfo.title`
   * during `initialize`.
   */
  title?: string;
  version: string;
  /**
   * URL of the website for this server, advertised to clients in
   * `serverInfo.websiteUrl` during `initialize`.
   */
  websiteUrl?: string;
}

/**
 * Type for edge runtime fetch handler
 */
export type EdgeFetchHandler = (request: Request) => Promise<Response>;

/**
 * Logger interface for edge environments
 */
export interface EdgeLogger {
  debug(...args: unknown[]): void;
  error(...args: unknown[]): void;
  info(...args: unknown[]): void;
  log(...args: unknown[]): void;
  warn(...args: unknown[]): void;
}

/**
 * Prompt definition for EdgeFastMCP
 */
export interface EdgePrompt<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  arguments?: EdgeArgument<TEnv, TSession>[];
  description?: string;
  load: (
    args: Record<string, string>,
    context: EdgeContext<TEnv, TSession>,
  ) => Promise<
    | {
        _meta?: Record<string, unknown>;
        messages: Array<{
          content: { text: string; type: string };
          role: string;
        }>;
      }
    | string
  >;
  name: string;
}

/**
 * Resource definition for EdgeFastMCP
 */
export interface EdgeResource<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  description?: string;
  load: (context: EdgeContext<TEnv, TSession>) => Promise<EdgeResourceResult>;
  mimeType?: string;
  name: string;
  uri: string;
}

/**
 * Resource template definition for EdgeFastMCP: a family of resources whose
 * URIs follow an RFC 6570 template, such as `docs://{section}/{page}`
 */
export interface EdgeResourceTemplate<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  arguments?: EdgeArgument<TEnv, TSession>[];
  description?: string;
  /**
   * Receives the values that the requested URI has for the template's
   * variables, and the context.
   */
  load: (
    args: Record<string, string>,
    context: EdgeContext<TEnv, TSession>,
  ) => Promise<EdgeResourceResult>;
  mimeType?: string;
  name: string;
  uriTemplate: string;
}

/**
 * What `authenticate` can return for a request that may pass
 */
export type EdgeSessionAuth = Record<string, unknown> | undefined;

/**
 * Tool definition for EdgeFastMCP
 */
export interface EdgeTool<
  TParams = unknown,
  TOutput = never,
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  /**
   * Metadata passed through to `tools/list`, such as the MCP ext-apps link to
   * an interactive UI component.
   * @see https://modelcontextprotocol.github.io/ext-apps/
   */
  _meta?: {
    /** Additional metadata fields */
    [key: string]: unknown;
    /** UI component configuration */
    ui?: {
      /** URI of the resource serving the UI (e.g., "ui://my-tool/app.html") */
      resourceUri?: string;
    };
  };
  /**
   * Hints about the tool's behavior, advertised to clients in `tools/list`.
   */
  annotations?: ToolAnnotations;
  description: string;
  /**
   * May return a string, a single content block, or a result with a `content`
   * list. A tool with an `outputSchema` may return its structured payload
   * directly.
   */
  execute: (
    params: TParams,
    context: EdgeContext<TEnv, TSession>,
  ) => Promise<EdgeContentBlock | EdgeToolResult | NoInfer<TOutput> | string>;
  name: string;
  /**
   * Describes the tool's `structuredContent`. It is advertised in
   * `tools/list`, and the content is validated before it is sent.
   */
  outputSchema?: StandardSchemaV1<unknown, TOutput> | z.ZodType<TOutput>;
  parameters?: StandardSchemaV1<TParams> | z.ZodType<TParams>;
}

/**
 * The fields of every MCP content block. `type` stays a plain string, so a
 * block that is built outside of `execute` needs no `as const`.
 */
type EdgeContentBlock = {
  data?: string;
  description?: string;
  mimeType?: string;
  name?: string;
  resource?: { blob?: string; mimeType?: string; text?: string; uri: string };
  text?: string;
  title?: string;
  type: string;
  uri?: string;
};

type EdgeResourceContent = {
  _meta?: Record<string, unknown>;
  blob?: string;
  mimeType?: string;
  text?: string;
  /** The URI that was read, unless this is given */
  uri?: string;
};

type EdgeResourceResult = EdgeResourceContent | EdgeResourceContent[] | string;

type EdgeToolResult = {
  _meta?: Record<string, unknown>;
  content: EdgeContentBlock[];
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
};

/**
 * A tool result as FastMCP reads one: result fields only, with MCP content
 * blocks in `content`. A payload with a list of its own there, such as a page
 * of `{ type: "paragraph" }` entries, is not one.
 */
const ToolResultSchema = z
  .object({
    _meta: z.record(z.string(), z.unknown()).optional(),
    content: z.array(
      z.discriminatedUnion("type", [
        TextContentSchema.strict(),
        ImageContentSchema.extend({ data: z.string().base64() }).strict(),
        AudioContentSchema.extend({ data: z.string().base64() }).strict(),
        EmbeddedResourceSchema.strict(),
        ResourceLinkSchema,
      ]),
    ),
    isError: z.boolean().optional(),
    structuredContent: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

/**
 * Edge-compatible FastMCP server for Cloudflare Workers, Deno, and Bun
 *
 * This is a simplified implementation optimized for stateless edge environments.
 * It uses web-standard APIs only (no Node.js dependencies).
 *
 * `TEnv` is the type of the runtime's bindings, which tools, prompts and
 * resources receive as `context.env`. `TSession` is the type of what
 * `authenticate` returns, which they receive as `context.session`.
 */
export class EdgeFastMCP<
  TEnv = unknown,
  TSession extends EdgeSessionAuth = EdgeSessionAuth,
> {
  #authenticate: EdgeFastMCPOptions<TEnv, TSession>["authenticate"];
  #description: string | undefined;
  #honoApp = new Hono();
  #icons: Icon[] | undefined;
  #instructions: string | undefined;
  #logger: EdgeLogger;
  #mcpPath: string;
  #name: string;
  #prompts: EdgePrompt<TEnv, TSession>[] = [];
  #resources: EdgeResource<TEnv, TSession>[] = [];
  #resourceTemplates: EdgeResourceTemplate<TEnv, TSession>[] = [];
  #title: string | undefined;
  #tools: EdgeTool<unknown, never, TEnv, TSession>[] = [];
  #version: string;
  #websiteUrl: string | undefined;

  constructor(options: EdgeFastMCPOptions<TEnv, TSession>) {
    this.#authenticate = options.authenticate;
    this.#description = options.description;
    this.#icons = options.icons;
    this.#instructions = options.instructions;
    this.#name = options.name;
    this.#title = options.title;
    this.#version = options.version;
    this.#websiteUrl = options.websiteUrl;
    this.#logger = options.logger ?? console;
    this.#mcpPath = options.mcpPath ?? "/mcp";

    this.#setupRoutes();
  }

  /**
   * Add a prompt to the server
   */
  addPrompt(prompt: EdgePrompt<TEnv, TSession>): this {
    this.#prompts = this.#prompts.filter((p) => p.name !== prompt.name);
    this.#prompts.push(prompt);
    return this;
  }

  /**
   * Add a resource to the server
   */
  addResource(resource: EdgeResource<TEnv, TSession>): this {
    this.#resources = this.#resources.filter((r) => r.uri !== resource.uri);
    this.#resources.push(resource);
    return this;
  }

  /**
   * Add a resource template to the server
   */
  addResourceTemplate(
    resourceTemplate: EdgeResourceTemplate<TEnv, TSession>,
  ): this {
    this.#resourceTemplates = this.#resourceTemplates.filter(
      (t) => t.name !== resourceTemplate.name,
    );
    this.#resourceTemplates.push(resourceTemplate);
    return this;
  }

  /**
   * Add a tool to the server
   */
  addTool<TParams, TOutput = never>(
    tool: EdgeTool<TParams, TOutput, TEnv, TSession>,
  ): this {
    this.#tools = this.#tools.filter((t) => t.name !== tool.name);
    this.#tools.push(
      tool as unknown as EdgeTool<unknown, never, TEnv, TSession>,
    );
    return this;
  }

  /**
   * Handle an incoming request (main entry point for edge runtimes)
   *
   * The runtime's bindings and execution context are passed on to the app, so
   * middleware can read them: on Cloudflare Workers `c.env` is where a secret
   * to check a request against comes from. Tools, prompts and resources
   * receive them as their `context`.
   */
  async fetch(
    request: Request,
    env?: TEnv,
    executionContext?: unknown,
  ): Promise<Response> {
    return this.#honoApp.fetch(
      request,
      env as Parameters<Hono["fetch"]>[1],
      executionContext as Parameters<Hono["fetch"]>[2],
    );
  }

  /**
   * Get the Hono app for adding custom routes and middleware. Middleware runs
   * in front of the MCP endpoint as well.
   */
  getApp(): Hono {
    return this.#honoApp;
  }

  /**
   * Wraps an MCP route so that `authenticate` runs in front of it. A request it
   * turns away is answered as FastMCP answers it.
   */
  #behindAuthentication(
    respond: (
      request: Request,
      context: EdgeContext<TEnv, TSession>,
    ) => Promise<Response> | Response,
  ): (request: Request, c: Context) => Promise<Response> {
    return async (request, c) => {
      const context = edgeContext<TEnv>(c);

      if (!this.#authenticate) {
        return respond(request, { ...context, session: undefined });
      }

      let session: null | TSession | undefined;

      try {
        session = await this.#authenticate(request, context);
      } catch (error) {
        if (isResponse(error)) {
          return error;
        }

        this.#logger.error("Authentication error:", error);

        return this.#unauthorizedResponse(
          error instanceof Error
            ? error.message
            : "Unauthorized: Authentication error",
        );
      }

      // A handler refuses a request by returning a Response, so one that is
      // returned here is the answer too. It must not pass as a session.
      if (isResponse(session)) {
        return session;
      }

      if (
        !session ||
        (typeof session === "object" &&
          "authenticated" in session &&
          !session.authenticated)
      ) {
        return this.#unauthorizedResponse(
          typeof session?.error === "string"
            ? session.error
            : "Unauthorized: Authentication failed",
        );
      }

      return respond(request, { ...context, session });
    };
  }

  /**
   * Wraps an MCP route so that middleware registered on the app runs in front
   * of it.
   *
   * Hono runs what matches a request in the order it was registered, and the
   * MCP routes are registered in the constructor, before `getApp()` can be
   * called. They answer without calling `next()`, so middleware registered
   * afterwards never ran for them: an auth check on the MCP path let every
   * request through. The route runs that middleware itself instead, with the
   * MCP response where the rest of the chain would be.
   */
  #behindMiddleware(
    respond: (request: Request, c: Context) => Promise<Response> | Response,
  ): (c: Context) => Promise<Response> {
    return async (c) => {
      const middleware = laterMiddleware(c);

      if (middleware.length === 0) {
        return respond(c.req.raw, c);
      }

      const routeIndex = c.req.routeIndex;
      let reached = -1;

      // As Hono's own compose runs a chain, ending in the MCP response.
      const dispatch = async (position: number): Promise<void> => {
        if (position <= reached) {
          throw new Error("next() called multiple times");
        }

        reached = position;

        if (position === middleware.length) {
          // Middleware that answered and called next() all the same keeps its
          // answer, as it would in front of any route. The request it turned
          // away is not run.
          if (!c.finalized) {
            c.res = await respond(await readableRequest(c), c);
          }

          return;
        }

        const { handler, index } = middleware[position];

        c.req.routeIndex = index;

        const response = await handler(c, () => dispatch(position + 1));

        if (response && !c.finalized) {
          c.res = response;
        }
      };

      try {
        await dispatch(0);
      } finally {
        c.req.routeIndex = routeIndex;
      }

      if (!c.finalized) {
        throw new Error(
          "Context is not finalized. Did you forget to return a Response object or `await next()`?",
        );
      }

      return c.res;
    };
  }

  /**
   * Create an error HTTP response
   */
  #errorResponse(
    status: number,
    code: number,
    message: string,
    headers: Record<string, string> = {},
  ): Response {
    return new Response(
      JSON.stringify({
        error: { code, message },
        id: null,
        jsonrpc: "2.0",
      }),
      {
        headers: { "Content-Type": "application/json", ...headers },
        status,
      },
    );
  }

  /**
   * The resource at a URI, or else the first template that matches it
   */
  #findResource(
    uri: string,
  ): Pick<EdgeResource<TEnv, TSession>, "load" | "mimeType"> | undefined {
    const resource = this.#resources.find((r) => r.uri === uri);
    if (resource || typeof uri !== "string") {
      return resource;
    }

    let incomplete:
      | {
          args: Record<string, string>;
          template: EdgeResourceTemplate<TEnv, TSession>;
        }
      | undefined;

    for (const template of this.#resourceTemplates) {
      const args = matchUriTemplate(
        parseURITemplate(template.uriTemplate),
        uri,
      );

      if (!args) {
        continue;
      }

      if (!hasRequiredTemplateArguments(template, args)) {
        incomplete ??= { args, template };
        continue;
      }

      return {
        load: async (context) => template.load(args, context),
        mimeType: template.mimeType,
      };
    }

    if (incomplete) {
      const { args, template } = incomplete;

      return {
        load: async (context) => {
          assertTemplateArguments(template, args);
          return template.load(args, context);
        },
        mimeType: template.mimeType,
      };
    }

    return undefined;
  }

  /**
   * Handle completion/complete request
   */
  async #handleComplete(
    id: number | string,
    params: Record<string, unknown> | undefined,
    context: EdgeContext<TEnv, TSession>,
  ): Promise<JSONRPCMessage> {
    const request = CompleteRequestParamsSchema.safeParse(params);
    if (!request.success) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        "Completion requires a ref and an argument with a name and a string value",
      );
    }

    const { argument, context: given, ref } = request.data;
    const item =
      ref.type === "ref/prompt"
        ? this.#prompts.find((p) => p.name === ref.name)
        : this.#resourceTemplates.find((t) => t.uriTemplate === ref.uri);
    if (!item) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        ref.type === "ref/prompt"
          ? `Prompt not found: ${ref.name}`
          : `Resource template not found: ${ref.uri}`,
      );
    }

    const complete = item.arguments?.find(
      (a) => a.name === argument.name,
    )?.complete;

    try {
      const completion = complete
        ? capCompletionValues(
            CompletionZodSchema.parse(
              await complete(argument.value, {
                ...context,
                arguments: given?.arguments ?? {},
              }),
            ),
          )
        : { values: [] };

      return { id, jsonrpc: "2.0", result: { completion } } as JSONRPCMessage;
    } catch (error) {
      if (error instanceof McpError) {
        return this.#rpcError(id, error.code, error.message, error.data);
      }

      return this.#rpcError(
        id,
        ErrorCode.InternalError,
        `Completion failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  /**
   * Handle initialize request
   */
  #handleInitialize(
    id: number | string,
    params?: Record<string, unknown>,
  ): JSONRPCMessage {
    // Answer with the client's version when we support it, as the SDK's
    // Server does. A client refuses any version it does not know, so always
    // answering with the latest one locks out every older client.
    const requestedVersion = params?.protocolVersion;
    const protocolVersion =
      typeof requestedVersion === "string" &&
      SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
        ? requestedVersion
        : LATEST_PROTOCOL_VERSION;

    return {
      id,
      jsonrpc: "2.0",
      result: {
        capabilities: {
          completions: [...this.#prompts, ...this.#resourceTemplates].some(
            (item) => item.arguments?.some((argument) => argument.complete),
          )
            ? {}
            : undefined,
          prompts: this.#prompts.length > 0 ? {} : undefined,
          resources:
            this.#resources.length > 0 || this.#resourceTemplates.length > 0
              ? {}
              : undefined,
          tools: this.#tools.length > 0 ? {} : undefined,
        },
        protocolVersion,
        serverInfo: {
          ...(this.#description !== undefined && {
            description: this.#description,
          }),
          ...(this.#icons !== undefined && { icons: this.#icons }),
          name: this.#name,
          ...(this.#title !== undefined && { title: this.#title }),
          version: this.#version,
          ...(this.#websiteUrl !== undefined && {
            websiteUrl: this.#websiteUrl,
          }),
        },
        // Left out when empty, as the SDK's Server does.
        ...(this.#instructions && { instructions: this.#instructions }),
      },
    } as JSONRPCMessage;
  }

  /**
   * Handle MCP POST requests
   */
  async #handleMcpRequest(
    request: Request,
    context: EdgeContext<TEnv, TSession>,
  ): Promise<Response> {
    // Validate headers
    const acceptHeader = request.headers.get("accept");
    if (
      !listsMediaType(acceptHeader, "application/json") &&
      !listsMediaType(acceptHeader, "text/event-stream")
    ) {
      return this.#errorResponse(
        406,
        -32000,
        "Not Acceptable: Client must accept application/json or text/event-stream",
      );
    }

    const contentType = request.headers.get("content-type");
    if (!listsMediaType(contentType, "application/json")) {
      return this.#errorResponse(
        415,
        -32000,
        "Unsupported Media Type: Content-Type must be application/json",
      );
    }

    // Parse request body, capped as the edge transport caps it. The
    // Content-Length check answers early; a chunked body has none, so the
    // bytes actually read are counted as well.
    const tooLarge = `Request body too large. Maximum size is ${MAXIMUM_MESSAGE_SIZE} bytes`;
    const contentLength = Number(request.headers.get("content-length") ?? "0");
    if (contentLength > MAXIMUM_MESSAGE_SIZE) {
      return this.#errorResponse(413, -32000, tooLarge);
    }
    let body: unknown;
    try {
      const text = await readBodyWithLimit(request);
      if (text === null) {
        return this.#errorResponse(413, -32000, tooLarge);
      }
      body = JSON.parse(text);
    } catch {
      return this.#errorResponse(400, -32700, "Parse error: Invalid JSON");
    }

    // Handle single or batch requests
    const isBatch = Array.isArray(body);
    const messages = Array.isArray(body) ? body : [body];

    if (isBatch && messages.length === 0) {
      return this.#errorResponse(
        400,
        ErrorCode.InvalidRequest,
        "Invalid Request: Batch must contain at least one message",
      );
    }

    if (messages.length > MAXIMUM_BATCH_SIZE) {
      return this.#errorResponse(
        400,
        ErrorCode.InvalidRequest,
        `Invalid Request: Batch must not exceed ${MAXIMUM_BATCH_SIZE} messages`,
      );
    }

    // The protocol forbids batching `initialize` with other messages, and the
    // transport refuses such a batch rather than negotiate in the middle of an
    // array. A one-message batch is still answered, as it is there.
    if (isBatch && messages.length > 1 && messages.some(isInitializeRequest)) {
      return this.#errorResponse(
        400,
        ErrorCode.InvalidRequest,
        "Invalid Request: The initialize request must not be part of a batch",
      );
    }

    // initialize negotiates the version in its body, as in the SDK's transport.
    const unsupported = messages.some((message) => isInitializeRequest(message))
      ? undefined
      : unsupportedProtocolVersion(request);
    if (unsupported) {
      return this.#errorResponse(400, -32000, unsupported);
    }

    const responses: JSONRPCMessage[] = [];

    for (const message of messages) {
      const response = await this.#handleMessage(message, context);
      if (response) {
        responses.push(response);
      }
    }

    // Return appropriate response format
    if (responses.length === 0) {
      return new Response(null, { status: 202 });
    }

    // Encode each reply once. A non-JSON tool result must not discard
    // successful replies from the same batch.
    const payloads = responses.map((response) => {
      try {
        return JSON.stringify(response);
      } catch {
        return JSON.stringify(
          this.#rpcError(
            "id" in response ? (response.id ?? null) : null,
            ErrorCode.InternalError,
            "Failed to serialize response",
          ),
        );
      }
    });

    // A client that accepts only text/event-stream is entitled to a stream,
    // and may reject a JSON body outright. The transport answers it as an SSE
    // stream, one `data:` frame per message, so do the same here rather than
    // ignore the Accept header.
    if (!listsMediaType(acceptHeader, "application/json")) {
      return new Response(
        payloads.map((payload) => `data: ${payload}\n\n`).join(""),
        {
          headers: {
            "Cache-Control": "no-cache, no-transform",
            Connection: "keep-alive",
            "Content-Type": "text/event-stream",
          },
          status: 200,
        },
      );
    }

    const responseBody = isBatch ? `[${payloads.join(",")}]` : payloads[0];

    return new Response(responseBody, {
      headers: {
        "Content-Type": "application/json",
      },
      status: 200,
    });
  }

  /**
   * Handle SSE GET requests
   */
  async #handleMcpSseRequest(request: Request): Promise<Response> {
    const acceptHeader = request.headers.get("accept");
    if (!listsMediaType(acceptHeader, "text/event-stream")) {
      return this.#errorResponse(
        406,
        -32000,
        "Not Acceptable: Client must accept text/event-stream",
      );
    }

    const unsupported = unsupportedProtocolVersion(request);
    if (unsupported) {
      return this.#errorResponse(400, -32000, unsupported);
    }

    // In stateless mode, GET requests are not supported (no server-initiated messages)
    // RFC 9110 requires a 405 to list the methods the resource supports;
    // DELETE is one, answered with 204.
    return this.#errorResponse(
      405,
      -32000,
      "Method Not Allowed: SSE streams not supported in stateless mode",
      { Allow: "POST, DELETE" },
    );
  }

  /**
   * Handle individual MCP messages
   */
  async #handleMessage(
    message: unknown,
    context: EdgeContext<TEnv, TSession>,
  ): Promise<JSONRPCMessage | null> {
    // The body already parsed as JSON, so a value that is not a request
    // object is an invalid request (-32600), not a parse error (-32700).
    if (!message || typeof message !== "object" || Array.isArray(message)) {
      return this.#rpcError(
        null,
        -32600,
        "Invalid Request: message must be a JSON-RPC object",
      );
    }

    const msg = message as {
      error?: unknown;
      id?: unknown;
      jsonrpc?: unknown;
      method?: unknown;
      params?: unknown;
      result?: unknown;
    };

    const hasValidId = typeof msg.id === "string" || typeof msg.id === "number";
    const responseId: null | number | string = hasValidId
      ? (msg.id as number | string)
      : null;

    if (msg.jsonrpc !== "2.0") {
      return this.#rpcError(
        responseId,
        -32600,
        "Invalid Request: jsonrpc must be 2.0",
      );
    }

    // A response to a server request carries result or error (never both) and
    // no method. A result needs a string or number id; an error may leave it
    // out. The transport accepts valid client responses with 202 and no body,
    // matching JSONRPCMessageSchema.
    if (!("method" in msg) && ("result" in msg || "error" in msg)) {
      const hasResult = "result" in msg;
      const hasError = "error" in msg;
      const idAllowed = hasValidId || (!hasResult && msg.id === undefined);

      if (!idAllowed || (hasResult && hasError)) {
        return this.#rpcError(
          responseId,
          -32600,
          "Invalid Request: invalid JSON-RPC response",
        );
      }

      if (
        hasResult &&
        (msg.result === null ||
          typeof msg.result !== "object" ||
          Array.isArray(msg.result))
      ) {
        return this.#rpcError(
          responseId,
          -32600,
          "Invalid Request: response result must be an object",
        );
      }

      if (hasError) {
        const err = msg.error as null | Record<string, unknown>;
        if (
          err === null ||
          typeof err !== "object" ||
          Array.isArray(err) ||
          !Number.isInteger(err.code) ||
          typeof err.message !== "string"
        ) {
          return this.#rpcError(
            responseId,
            -32600,
            "Invalid Request: response error must be an object with integer code and string message",
          );
        }
      }

      return null;
    }

    const hasId = "id" in msg && msg.id !== undefined;

    // MCP request IDs are strings or numbers, never null.
    if (hasId && !hasValidId) {
      return this.#rpcError(
        null,
        -32600,
        "Invalid Request: id must be a string or number",
      );
    }

    // Every request and notification names its method, and JSON-RPC makes that
    // a string. Checking before returning for notifications rejects `{jsonrpc:
    // "2.0"}` or non-string methods instead of answering 202.
    if (typeof msg.method !== "string") {
      return this.#rpcError(
        responseId,
        -32600,
        "Invalid Request: method must be a string",
      );
    }

    // MCP params, when present on requests or notifications, are an object. A
    // primitive, null or an array (JSON-RPC's positional params) is an invalid
    // request, as the SDK's transport also decides when it parses the message.
    if (
      msg.params !== undefined &&
      (msg.params === null ||
        typeof msg.params !== "object" ||
        Array.isArray(msg.params))
    ) {
      return this.#rpcError(
        responseId,
        -32600,
        "Invalid Request: params must be an object",
      );
    }

    // Handle valid notifications (no response expected)
    if (!hasId) {
      return null;
    }

    const method = msg.method;
    const id = msg.id as number | string;
    const params = msg.params as Record<string, unknown> | undefined;

    try {
      switch (method) {
        case "completion/complete":
          return this.#handleComplete(id, params, context);

        case "initialize":
          return this.#handleInitialize(id, params);

        case "ping":
          return { id, jsonrpc: "2.0", result: {} } as JSONRPCMessage;

        case "prompts/get":
          return this.#handlePromptsGet(id, params, context);

        case "prompts/list":
          return this.#handlePromptsList(id);

        case "resources/list":
          return this.#handleResourcesList(id);

        case "resources/read":
          return this.#handleResourcesRead(id, params, context);

        case "resources/templates/list":
          return this.#handleResourceTemplatesList(id);

        case "tools/call":
          return this.#handleToolsCall(id, params, context);

        case "tools/list":
          return this.#handleToolsList(id);

        default:
          return this.#rpcError(id, -32601, `Method not found: ${method}`);
      }
    } catch (error) {
      this.#logger.error(`Error handling ${method}:`, error);
      return this.#rpcError(
        id,
        -32603,
        `Internal error: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  /**
   * Handle prompts/get request
   */
  async #handlePromptsGet(
    id: number | string,
    params: Record<string, unknown> | undefined,
    context: EdgeContext<TEnv, TSession>,
  ): Promise<JSONRPCMessage> {
    const promptName = params?.name as string;
    const promptArgs = params?.arguments as Record<string, string> | undefined;

    if (
      promptArgs !== undefined &&
      (promptArgs === null ||
        typeof promptArgs !== "object" ||
        Array.isArray(promptArgs) ||
        Object.values(promptArgs).some((value) => typeof value !== "string"))
    ) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        "Prompt arguments must be an object with string values",
      );
    }

    const prompt = this.#prompts.find((p) => p.name === promptName);
    if (!prompt) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        `Prompt not found: ${promptName}`,
      );
    }

    for (const arg of prompt.arguments ?? []) {
      if (
        arg.required &&
        !(promptArgs && Object.hasOwn(promptArgs, arg.name))
      ) {
        return this.#rpcError(
          id,
          ErrorCode.InvalidParams,
          `Prompt '${promptName}' requires argument '${arg.name}': ${
            arg.description || "No description provided"
          }`,
        );
      }
    }

    try {
      const result = await prompt.load(promptArgs ?? {}, context);
      const promptResult =
        typeof result === "string"
          ? {
              messages: [
                { content: { text: result, type: "text" }, role: "user" },
              ],
            }
          : { _meta: result._meta, messages: result.messages };

      return {
        id,
        jsonrpc: "2.0",
        result: { ...promptResult, description: prompt.description },
      } as JSONRPCMessage;
    } catch (error) {
      if (error instanceof McpError) {
        return this.#rpcError(id, error.code, error.message, error.data);
      }

      return this.#rpcError(
        id,
        ErrorCode.InternalError,
        `Prompt load failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  /**
   * Handle prompts/list request
   */
  #handlePromptsList(id: number | string): JSONRPCMessage {
    return {
      id,
      jsonrpc: "2.0",
      result: {
        prompts: this.#prompts.map((p) => ({
          arguments: p.arguments,
          description: p.description,
          name: p.name,
        })),
      },
    } as JSONRPCMessage;
  }

  /**
   * Handle resources/list request
   */
  #handleResourcesList(id: number | string): JSONRPCMessage {
    return {
      id,
      jsonrpc: "2.0",
      result: {
        resources: this.#resources.map((r) => ({
          description: r.description,
          mimeType: r.mimeType,
          name: r.name,
          uri: r.uri,
        })),
      },
    } as JSONRPCMessage;
  }

  /**
   * Handle resources/read request
   */
  async #handleResourcesRead(
    id: number | string,
    params: Record<string, unknown> | undefined,
    context: EdgeContext<TEnv, TSession>,
  ): Promise<JSONRPCMessage> {
    const uri = params?.uri as string;
    const resource = this.#findResource(uri);

    // SEP-2164: a missing resource is -32602 with the requested URI in `data`.
    if (!resource) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        `Resource not found: ${uri}`,
        typeof uri === "string" ? { uri } : undefined,
      );
    }

    try {
      const result = await resource.load(context);
      const contents =
        typeof result === "string"
          ? [{ mimeType: resource.mimeType ?? "text/plain", text: result, uri }]
          : (Array.isArray(result) ? result : [result]).map((content) => ({
              ...content,
              mimeType: content.mimeType ?? resource.mimeType,
              uri: content.uri ?? uri,
            }));

      return {
        id,
        jsonrpc: "2.0",
        result: { contents },
      } as JSONRPCMessage;
    } catch (error) {
      if (error instanceof McpError) {
        return this.#rpcError(id, error.code, error.message, error.data);
      }

      return this.#rpcError(
        id,
        ErrorCode.InternalError,
        `Resource load failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  /**
   * Handle resources/templates/list request
   */
  #handleResourceTemplatesList(id: number | string): JSONRPCMessage {
    return {
      id,
      jsonrpc: "2.0",
      result: {
        resourceTemplates: this.#resourceTemplates.map((t) => ({
          description: t.description,
          mimeType: t.mimeType,
          name: t.name,
          uriTemplate: t.uriTemplate,
        })),
      },
    } as JSONRPCMessage;
  }

  /**
   * Handle tools/call request
   */
  async #handleToolsCall(
    id: number | string,
    params: Record<string, unknown> | undefined,
    context: EdgeContext<TEnv, TSession>,
  ): Promise<JSONRPCMessage> {
    const toolName = params?.name as string;
    const toolArgs = params?.arguments;

    // The MCP schema types arguments as an object. Passing a string or an
    // array through to the tool hides the mistake: the tool reads fields from
    // a value that has none, and answers as if the caller had sent nothing.
    if (
      toolArgs !== undefined &&
      (toolArgs === null ||
        typeof toolArgs !== "object" ||
        Array.isArray(toolArgs))
    ) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        "Tool arguments must be an object",
      );
    }

    const tool = this.#tools.find((t) => t.name === toolName);
    if (!tool) {
      return this.#rpcError(
        id,
        ErrorCode.InvalidParams,
        `Tool not found: ${toolName}`,
      );
    }

    let args: unknown = toolArgs ?? {};

    if (tool.parameters) {
      let parsed: StandardSchemaV1.Result<unknown>;

      try {
        parsed = await tool.parameters["~standard"].validate(args);
      } catch (error) {
        return this.#rpcError(
          id,
          ErrorCode.InternalError,
          `Tool '${toolName}' parameter validation failed: ${error instanceof Error ? error.message : String(error)}`,
        );
      }

      if (parsed.issues) {
        const friendlyErrors = formatIssues(parsed.issues);

        // A tool execution error, not a protocol error, as in the Node path.
        return {
          id,
          jsonrpc: "2.0",
          result: {
            content: [
              {
                text: `Tool '${toolName}' parameter validation failed: ${friendlyErrors}. Please check the parameter types and values according to the tool's schema.`,
                type: "text",
              },
            ],
            isError: true,
          },
        } as JSONRPCMessage;
      }

      args = parsed.value;
    }

    try {
      const result = await tool.execute(args, context);

      const toolResult = tool.outputSchema
        ? await structuredResult(tool.name, tool.outputSchema, result)
        : contentResult(tool.name, result);

      return {
        id,
        jsonrpc: "2.0",
        result: toolResult,
      } as JSONRPCMessage;
    } catch (error) {
      // As in the Node path, the client needs the code and the elicitations.
      if (
        error instanceof McpError &&
        error.code === ErrorCode.UrlElicitationRequired
      ) {
        return this.#rpcError(id, error.code, error.message, error.data);
      }

      // A tool that throws is a tool execution error: the MCP specification
      // reports it in the result with `isError`, so the model can read it,
      // as the Node FastMCP path does.
      return {
        id,
        jsonrpc: "2.0",
        result: {
          content: [
            {
              text: `Tool execution failed: ${error instanceof Error ? error.message : String(error)}`,
              type: "text",
            },
          ],
          isError: true,
        },
      } as JSONRPCMessage;
    }
  }

  /**
   * Handle tools/list request
   */
  #handleToolsList(id: number | string): JSONRPCMessage {
    return {
      id,
      jsonrpc: "2.0",
      result: {
        tools: this.#tools.flatMap((tool) => {
          const inputSchema = tool.parameters
            ? this.#schemaToJsonSchema(tool.parameters)
            : { additionalProperties: false, properties: {}, type: "object" };

          // Arguments are always an object, so a tool whose parameters
          // describe anything else could never be called, and the SDK client
          // rejects a whole tools/list that advertises one. Omitted as in
          // FastMCP.
          if (inputSchema.type !== "object") {
            this.#logger.warn(
              `[FastMCP warning] Tool '${tool.name}' parameters must describe an object. Omitting the tool from tools/list.`,
            );
            return [];
          }

          const outputSchema =
            tool.outputSchema &&
            this.#outputJsonSchema(tool.name, tool.outputSchema);

          if (outputSchema && outputSchema.type !== "object") {
            this.#logger.warn(
              `[FastMCP warning] Tool '${tool.name}' outputSchema must describe an object. Omitting the tool from tools/list.`,
            );
            return [];
          }

          return [
            {
              annotations: tool.annotations,
              description: tool.description,
              inputSchema,
              name: tool.name,
              ...(outputSchema && { outputSchema }),
              ...(tool._meta && { _meta: tool._meta }),
            },
          ];
        }),
      },
    } as JSONRPCMessage;
  }

  /**
   * Convert a tool's outputSchema to JSON Schema, by what the tool returns.
   * One that has no JSON Schema form is left out, as in FastMCP.
   */
  #outputJsonSchema(
    toolName: string,
    schema: StandardSchemaV1 | z.ZodType,
  ): JsonSchema | undefined {
    try {
      if (schema["~standard"].vendor === "zod") {
        return objectRootSchema(
          withUnicodePatterns(
            "_zod" in schema
              ? zodOutputSchema(schema as z.ZodType, "draft-7")
              : zod3OutputSchema(schema),
          ),
        );
      }
      const standard = schema["~standard"] as {
        jsonSchema?: {
          output: (options: { target: "draft-07" }) => JsonSchema;
        };
      } & StandardSchemaV1.Props;
      if (standard.jsonSchema) {
        return objectRootSchema(
          withUnicodePatterns(
            standard.jsonSchema.output({ target: "draft-07" }),
          ),
        );
      }
    } catch (error) {
      this.#logger.warn(
        `[FastMCP warning] Tool '${toolName}' outputSchema cannot be converted to JSON Schema; advertising the tool without it.`,
        error,
      );
      return undefined;
    }
    this.#logger.warn(
      `[FastMCP warning] Tool '${toolName}' outputSchema does not provide a JSON Schema; advertising the tool without it.`,
    );
    return undefined;
  }

  /**
   * Create an RPC error message
   */
  #rpcError(
    id: null | number | string,
    code: number,
    message: string,
    data?: unknown,
  ): JSONRPCMessage {
    return {
      error: { code, ...(data !== undefined && { data }), message },
      id,
      jsonrpc: "2.0",
    } as JSONRPCMessage;
  }

  /**
   * Convert schema to JSON Schema
   */
  #schemaToJsonSchema(
    schema: StandardSchemaV1 | z.ZodType,
  ): Record<string, unknown> {
    try {
      if (schema["~standard"].vendor === "zod") {
        // Zod 3 goes straight to zod-to-json-schema, as xsschema does for
        // FastMCP. Importing xsschema here would put its optional peers
        // (effect, sury, ...) into edge bundles, which then fail to build.
        const jsonSchema =
          "_zod" in schema
            ? zodInputSchema(schema as z.ZodType)
            : zodToJsonSchema(schema as Parameters<typeof zodToJsonSchema>[0]);
        return strictInputSchema(jsonSchema as JsonSchema) as Record<
          string,
          unknown
        >;
      }
      // Standard Schema 1.0's types predate the JSON Schema extension.
      const standard = schema["~standard"] as {
        jsonSchema?: {
          input: (options: { target: "draft-07" }) => JsonSchema;
        };
      } & StandardSchemaV1.Props;
      if (standard.jsonSchema) {
        return strictInputSchema(
          standard.jsonSchema.input({ target: "draft-07" }),
        ) as Record<string, unknown>;
      }
      // For StandardSchema, fall back to a generic object schema
      return { type: "object" };
    } catch {
      return { type: "object" };
    }
  }

  /**
   * Set up MCP and health routes
   */
  #setupRoutes(): void {
    // Health endpoint
    this.#honoApp.get("/health", (c) => c.text("✓ Ok"));

    // MCP endpoint - handles all MCP protocol messages
    this.#honoApp.post(
      this.#mcpPath,
      this.#behindMiddleware(
        this.#behindAuthentication((request, context) =>
          this.#handleMcpRequest(request, context),
        ),
      ),
    );

    // MCP GET endpoint for SSE streams (server-initiated messages)
    this.#honoApp.get(
      this.#mcpPath,
      this.#behindMiddleware(
        this.#behindAuthentication((request) =>
          this.#handleMcpSseRequest(request),
        ),
      ),
    );

    // MCP DELETE endpoint for session termination
    this.#honoApp.delete(
      this.#mcpPath,
      this.#behindMiddleware(
        this.#behindAuthentication((request) => {
          const unsupported = unsupportedProtocolVersion(request);
          if (unsupported) {
            return this.#errorResponse(400, -32000, unsupported);
          }

          return new Response(null, { status: 204 });
        }),
      ),
    );

    // Any other method on the MCP path gets a 405, not Hono's 404: the
    // resource exists and only the method does not, so RFC 9110 asks for a
    // 405 that lists the methods it supports. This is the not-found handler
    // rather than a route, so a route the app adds for another method on
    // this path, such as a CORS preflight, still answers.
    this.#honoApp.notFound((c) =>
      c.req.path === this.#mcpPath
        ? this.#errorResponse(
            405,
            -32000,
            "Method Not Allowed: the MCP endpoint answers GET, POST and DELETE",
            { Allow: "GET, POST, DELETE" },
          )
        : c.text("404 Not Found", 404),
    );
  }

  /**
   * The 401 for a request that `authenticate` turned away. The message can be
   * that of any error, so the header leaves out what it cannot carry.
   */
  #unauthorizedResponse(message: string): Response {
    const description = message
      .replace(/[^\x20-\x7E]/g, "")
      .replace(/["\\]/g, "\\$&");

    return this.#errorResponse(401, -32000, message, {
      "WWW-Authenticate":
        'Bearer error="invalid_token"' +
        (description && `, error_description="${description}"`),
    });
  }
}

/**
 * The result of a tool without an outputSchema. A string or a single content
 * block is wrapped, as in FastMCP. Anything else without a `content` list has
 * nothing the client could show, so it is reported as a tool error rather than
 * answered with an empty success.
 */
function contentResult(
  toolName: string,
  result: EdgeContentBlock | EdgeToolResult | string,
): EdgeToolResult {
  if (typeof result === "string") {
    return { content: [{ text: result, type: "text" }] };
  }

  // A tool in plain JavaScript may return nothing, which fails below.
  const { _meta, content, isError, structuredContent } = (result ??
    {}) as EdgeToolResult;

  if (Array.isArray(content)) {
    return { _meta, content, isError, structuredContent };
  }

  const wrapped = ToolResultSchema.safeParse({ content: [result] });

  if (!wrapped.success) {
    throw new Error(
      `Tool '${toolName}' returned no MCP content. Please return a string, a content block or a \`content\` list, or declare an outputSchema.`,
    );
  }

  return wrapped.data as EdgeToolResult;
}

/**
 * What a tool, prompt or resource receives of the runtime. Hono throws when
 * the execution context is read where the runtime passed none.
 */
function edgeContext<TEnv>(c: Context): Omit<EdgeContext<TEnv>, "session"> {
  let executionContext: EdgeExecutionContext | undefined;

  try {
    executionContext = c.executionCtx;
  } catch {
    executionContext = undefined;
  }

  return { env: c.env as TEnv, executionContext };
}

/**
 * Spells out schema issues as `path: message`, as FastMCP does.
 */
function formatIssues(issues: readonly StandardSchemaV1.Issue[]): string {
  return issues
    .map((issue) => {
      const path =
        issue.path
          ?.map((segment) => {
            const key =
              typeof segment === "object" && segment !== null
                ? segment.key
                : segment;
            return key === "" ? '""' : String(key);
          })
          .join(".") || "root";
      return `${path}: ${issue.message}`;
    })
    .join(", ");
}

/**
 * Whether a value is a Response. It is told by its shape: `@hono/node-server`
 * can replace the global class, and `instanceof` then misses the result of
 * `Response.json()`, which would pass as a session.
 */
function isResponse(value: unknown): value is Response {
  const { arrayBuffer, status } = (value ?? {}) as Partial<Response>;

  return typeof arrayBuffer === "function" && typeof status === "number";
}

/**
 * Whether a tool that has an outputSchema returned an MCP tool result rather
 * than its structured payload, which may have a `content` list of its own.
 */
function isToolResult(result: object): result is EdgeToolResult {
  const parsed = ToolResultSchema.safeParse(result);

  return (
    parsed.success &&
    (parsed.data.content.length > 0 ||
      parsed.data.structuredContent !== undefined ||
      parsed.data.isError === true)
  );
}

/**
 * The middleware Hono matched for this request that was registered after the
 * route now running, however it was registered: with `use()`, on a route
 * group, or under a method.
 *
 * Middleware is what takes `next`. A handler that takes only the context
 * cannot let a request through, so it is a route of its own — a fallback, a
 * custom 404 — and is left out: it does not replace the MCP endpoint.
 */
function laterMiddleware(
  c: Context,
): { handler: MiddlewareHandler; index: number }[] {
  let routes: { handler: unknown }[];

  try {
    // Read from the request first. An app mounted in one that was built from
    // another copy of hono is handed that copy's request, which this copy's
    // helper cannot read.
    routes = c.req.matchedRoutes ?? matchedRoutes(c);
  } catch {
    return [];
  }

  return routes
    .map((route, index) => ({
      handler: route.handler as MiddlewareHandler,
      index,
    }))
    .filter(
      ({ handler, index }) =>
        index > c.req.routeIndex && registeredHandler(handler).length !== 1,
    );
}

/**
 * The request with a body that can still be read. Middleware that read it
 * through `c.req` used the original up, and left Hono's copy of it behind.
 */
async function readableRequest(c: Context): Promise<Request> {
  const request = c.req.raw;

  if (!request.bodyUsed) {
    return request;
  }

  return new Request(request.url, {
    body: await c.req.arrayBuffer(),
    headers: request.headers,
    method: request.method,
  });
}

/**
 * The handler a route was registered with. Mounting an app that has its own
 * error handler into another one (`route()`) wraps each of its handlers, once
 * per mount, and keeps the one it wrapped under this key.
 */
function registeredHandler(handler: MiddlewareHandler): MiddlewareHandler {
  const wrapped = (handler as { __COMPOSED_HANDLER?: MiddlewareHandler })
    .__COMPOSED_HANDLER;

  return typeof wrapped === "function" ? registeredHandler(wrapped) : handler;
}

/**
 * The result of a tool that declares an outputSchema. Clients reject a
 * successful one whose structuredContent is missing or does not match the
 * advertised schema, so both are reported as tool errors.
 */
async function structuredResult(
  toolName: string,
  outputSchema: StandardSchemaV1 | z.ZodType,
  result: unknown,
): Promise<EdgeToolResult> {
  const explicit =
    typeof result === "object" && result !== null && isToolResult(result)
      ? result
      : undefined;

  // MCP content blocks alone may be the payload itself, as in FastMCP. It is
  // when the schema accepts it and keeps `content`: an object schema could
  // strip that list and accept what is left.
  if (
    explicit &&
    explicit.structuredContent === undefined &&
    explicit.isError === undefined &&
    explicit._meta === undefined
  ) {
    const parsed = await outputSchema["~standard"].validate(explicit);

    if (
      !parsed.issues &&
      typeof parsed.value === "object" &&
      parsed.value !== null &&
      "content" in parsed.value
    ) {
      return {
        content: [{ text: JSON.stringify(parsed.value), type: "text" }],
        structuredContent: parsed.value as Record<string, unknown>,
      };
    }
  }

  const payload = explicit ? explicit.structuredContent : result;

  if (explicit?.isError && payload === undefined) {
    return {
      _meta: explicit._meta,
      content: explicit.content,
      isError: true,
    };
  }

  if (typeof payload !== "object" || payload === null) {
    throw new Error(
      `Tool '${toolName}' returned no structured content. Please return a value that matches the tool's outputSchema.`,
    );
  }

  const parsed = await outputSchema["~standard"].validate(payload);

  if (parsed.issues) {
    throw new Error(
      `Tool '${toolName}' structured output validation failed: ${formatIssues(parsed.issues)}. Please check the result matches the tool's outputSchema.`,
    );
  }

  const structuredContent = parsed.value as Record<string, unknown>;

  return {
    _meta: explicit?._meta,
    content: explicit?.content ?? [
      { text: JSON.stringify(structuredContent), type: "text" },
    ],
    isError: explicit?.isError,
    structuredContent,
  };
}
