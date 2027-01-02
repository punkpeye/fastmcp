import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { EventStore } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import { RequestHandlerExtra } from "@modelcontextprotocol/sdk/shared/protocol.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  Annotations,
  AudioContentSchema,
  CallToolRequestSchema,
  ClientCapabilities,
  CompleteRequest,
  CompleteRequestSchema,
  CreateMessageRequestSchema,
  ElicitRequestFormParams,
  ElicitRequestURLParams,
  ElicitResult,
  EmbeddedResourceSchema,
  ErrorCode,
  GetPromptRequestSchema,
  GetPromptResult,
  Icon,
  ImageContentSchema,
  ListPromptsRequestSchema,
  ListPromptsResult,
  ListResourcesRequestSchema,
  ListResourcesResult,
  ListResourceTemplatesRequestSchema,
  ListResourceTemplatesResult,
  ListToolsRequestSchema,
  ListToolsResult,
  McpError,
  ReadResourceRequestSchema,
  RequestId,
  ResourceLink,
  ResourceLinkSchema,
  Root,
  RootsListChangedNotificationSchema,
  Tool as SDKTool,
  ServerCapabilities,
  ServerNotification,
  ServerRequest,
  SetLevelRequestSchema,
  SubscribeRequestSchema,
  TextContentSchema,
  UnsubscribeRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { StandardSchemaV1 } from "@standard-schema/spec";
import { AsyncLocalStorage } from "async_hooks";
import { EventEmitter } from "events";
import { readFile } from "fs/promises";
import Fuse from "fuse.js";
import { Hono } from "hono";
import http from "http";
import { type CorsOptions, startHTTPServer } from "mcp-proxy";
import { StrictEventEmitter } from "strict-event-emitter-types";
import { setTimeout as delay } from "timers/promises";
import parseURITemplate from "uri-templates";
import { type JsonSchema, toJsonSchema } from "xsschema";
import { z } from "zod";

import type { OAuthProxy } from "./auth/OAuthProxy.js";
import type {
  AuthProvider,
  OAuthSession,
} from "./auth/providers/AuthProvider.js";

import { normalizeAbortTimeoutMs } from "./abortTimeout.js";
import { cancelResponseBody } from "./cancelResponseBody.js";
import {
  capCompletionValues,
  type Completion,
  CompletionZodSchema,
} from "./completion.js";
import {
  objectRootSchema,
  strictInputSchema,
  zod3OutputSchema,
  zodInputSchema,
  zodOutputSchema,
} from "./strictInputSchema.js";
import { withUnicodePatterns } from "./unicodePatterns.js";
import {
  assertTemplateArguments,
  hasRequiredTemplateArguments,
  matchUriTemplate,
} from "./uriTemplate.js";

export interface Logger {
  debug(...args: unknown[]): void;

  error(...args: unknown[]): void;

  info(...args: unknown[]): void;

  log(...args: unknown[]): void;

  warn(...args: unknown[]): void;
}

export type SSEServer = {
  close: () => Promise<void>;
};

type FastMCPEvents<T extends FastMCPSessionAuth> = {
  connect: (event: { session: FastMCPSession<T> }) => void;
  disconnect: (event: { session: FastMCPSession<T> }) => void;
};

type FastMCPSessionEvents = {
  error: (event: { error: Error }) => void;
  ready: () => void;
  rootsChanged: (event: { roots: Root[] }) => void;
};

/**
 * Timeout for image/audio URL fetches (in milliseconds). The OAuth upstream
 * fetches (#304) use 10s because they are short interactive exchanges; media
 * downloads can be larger and slower, so 30s is the balance between hanging
 * forever on an unresponsive server and false positives on slow connections.
 */
export const MEDIA_FETCH_TIMEOUT_MS = 30000;

type MediaContentInput =
  | { buffer: Buffer }
  | { path: string }
  | { timeoutMs?: number; url: string };

const isSvg = (buffer: Buffer): boolean => {
  // Decode only for detection. The response must preserve the original bytes.
  const bom = buffer.length >= 2 ? buffer.readUInt16BE(0) : 0;
  let text = (
    bom === 0xfeff || bom === 0xfffe
      ? new TextDecoder(bom === 0xfeff ? "utf-16be" : "utf-16le").decode(buffer)
      : buffer.toString("utf8")
  ).trimStart();
  // XML declaration or other processing instruction, comment, or doctype with
  // an optional internal subset (Illustrator declares entities there).
  const preamble =
    /^(?:<\?[\s\S]*?\?>|<!--[\s\S]*?-->|<!DOCTYPE\s[^[>]*(?:\[[\s\S]*?\]\s*)?>)/;
  let match = preamble.exec(text);

  while (match) {
    text = text.slice(match[0].length).trimStart();
    match = preamble.exec(text);
  }

  return /^<svg(?:\s|\/?>)/.test(text);
};

export const imageContent = async (
  input: MediaContentInput,
): Promise<ImageContent> => {
  let rawData: Buffer;

  try {
    if ("url" in input) {
      const timeoutMs = input.timeoutMs ?? MEDIA_FETCH_TIMEOUT_MS;

      try {
        const response = await fetch(input.url, {
          signal: AbortSignal.timeout(
            normalizeAbortTimeoutMs(timeoutMs, MEDIA_FETCH_TIMEOUT_MS),
          ),
        });

        if (!response.ok) {
          await cancelResponseBody(response);
          throw new Error(
            `Server responded with status: ${response.status} - ${response.statusText}`,
          );
        }

        rawData = Buffer.from(await response.arrayBuffer());
      } catch (error) {
        // "AbortError" is unreachable today (no caller signal); kept as insurance.
        if (
          error instanceof Error &&
          (error.name === "AbortError" || error.name === "TimeoutError")
        ) {
          throw new Error(
            `Failed to fetch image from URL (${input.url}): timed out after ${timeoutMs}ms`,
          );
        }

        throw new Error(
          `Failed to fetch image from URL (${input.url}): ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    } else if ("path" in input) {
      try {
        rawData = await readFile(input.path);
      } catch (error) {
        throw new Error(
          `Failed to read image from path (${input.path}): ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    } else if ("buffer" in input) {
      rawData = input.buffer;
    } else {
      throw new Error(
        "Invalid input: Provide a valid 'url', 'path', or 'buffer'",
      );
    }

    const { fileTypeFromBuffer } = await import("file-type");
    const fileType = await fileTypeFromBuffer(rawData);
    const mimeType =
      (!fileType || fileType.mime === "application/xml") && isSvg(rawData)
        ? "image/svg+xml"
        : fileType?.mime;

    if (!mimeType || !mimeType.startsWith("image/")) {
      console.warn(
        `Warning: Content may not be a valid image. Detected MIME: ${
          mimeType || "unknown"
        }`,
      );
    }

    const base64Data = rawData.toString("base64");

    return {
      data: base64Data,
      mimeType: mimeType ?? "image/png",
      type: "image",
    } as const;
  } catch (error) {
    if (error instanceof Error) {
      throw error;
    } else {
      throw new Error(`Unexpected error processing image: ${String(error)}`);
    }
  }
};

/**
 * Containers file-type names by their video type even when they hold only
 * audio, as a browser's MediaRecorder output does.
 */
const AUDIO_CONTAINER_TYPES = new Map([
  ["video/3gpp", "audio/3gpp"],
  ["video/3gpp2", "audio/3gpp2"],
  ["video/matroska", "audio/matroska"],
  ["video/mp4", "audio/mp4"],
  ["video/ogg", "audio/ogg"],
  ["video/webm", "audio/webm"],
]);

/**
 * Picks the MIME type for audioContent. Sniffed bytes win when they name an
 * audio type. Otherwise the type a URL's response declared is used if it is
 * `audio/*`, and then a container's audio type: file-type reports an
 * audio-only WebM as `video/webm`.
 */
const resolveAudioMimeType = (
  detected: string | undefined,
  declared: null | string,
): string | undefined => {
  if (detected?.startsWith("audio/")) {
    return detected;
  }

  const declaredMime = declared?.split(";", 1)[0].trim().toLowerCase();

  if (declaredMime?.startsWith("audio/")) {
    return declaredMime;
  }

  return (detected && AUDIO_CONTAINER_TYPES.get(detected)) ?? detected;
};

export const audioContent = async (
  input: MediaContentInput,
): Promise<AudioContent> => {
  let rawData: Buffer;
  let declaredMimeType: null | string = null;

  try {
    if ("url" in input) {
      const timeoutMs = input.timeoutMs ?? MEDIA_FETCH_TIMEOUT_MS;

      try {
        const response = await fetch(input.url, {
          signal: AbortSignal.timeout(
            normalizeAbortTimeoutMs(timeoutMs, MEDIA_FETCH_TIMEOUT_MS),
          ),
        });

        if (!response.ok) {
          await cancelResponseBody(response);
          throw new Error(
            `Server responded with status: ${response.status} - ${response.statusText}`,
          );
        }

        declaredMimeType = response.headers.get("content-type");
        rawData = Buffer.from(await response.arrayBuffer());
      } catch (error) {
        // "AbortError" is unreachable today (no caller signal); kept as insurance.
        if (
          error instanceof Error &&
          (error.name === "AbortError" || error.name === "TimeoutError")
        ) {
          throw new Error(
            `Failed to fetch audio from URL (${input.url}): timed out after ${timeoutMs}ms`,
          );
        }

        throw new Error(
          `Failed to fetch audio from URL (${input.url}): ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    } else if ("path" in input) {
      try {
        rawData = await readFile(input.path);
      } catch (error) {
        throw new Error(
          `Failed to read audio from path (${input.path}): ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    } else if ("buffer" in input) {
      rawData = input.buffer;
    } else {
      throw new Error(
        "Invalid input: Provide a valid 'url', 'path', or 'buffer'",
      );
    }

    const { fileTypeFromBuffer } = await import("file-type");
    const detected = await fileTypeFromBuffer(rawData);
    const mimeType = resolveAudioMimeType(detected?.mime, declaredMimeType);

    if (!mimeType || !mimeType.startsWith("audio/")) {
      console.warn(
        `Warning: Content may not be a valid audio file. Detected MIME: ${
          mimeType || "unknown"
        }`,
      );
    }

    const base64Data = rawData.toString("base64");

    return {
      data: base64Data,
      mimeType: mimeType ?? "audio/mpeg",
      type: "audio",
    } as const;
  } catch (error) {
    if (error instanceof Error) {
      throw error;
    } else {
      throw new Error(`Unexpected error processing audio: ${String(error)}`);
    }
  }
};

// Distribute over the tools in an array so a single tool can keep a union of schemas.
type BatchTool<T extends FastMCPSessionAuth, Item> = Item extends {
  parameters?: infer P extends ToolParameters;
}
  ? Tool<T, P>
  : Tool<T>;

type Context<T extends FastMCPSessionAuth> = {
  client: {
    version: ReturnType<Server["getClientVersion"]>;
  };
  /**
   * Requests additional information from the user via the client
   * (see https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation).
   * The client must advertise the matching `elicitation` capability mode —
   * `elicitation: { form: {} }` for form requests (the default) and/or
   * `elicitation: { url: {} }` for url requests.
   */
  elicit: (
    params: ElicitRequestFormParams | ElicitRequestURLParams,
    options?: RequestOptions,
  ) => Promise<ElicitResult>;
  log: {
    debug: (message: string, data?: SerializableValue) => void;
    error: (message: string, data?: SerializableValue) => void;
    info: (message: string, data?: SerializableValue) => void;
    warn: (message: string, data?: SerializableValue) => void;
  };
  reportProgress: (progress: Progress) => Promise<void>;
  /**
   * Request ID from the current MCP request.
   * Available for all transports when the client provides it.
   */
  requestId?: string;
  session: T | undefined;
  /**
   * Session ID assigned by the transport.
   * Only available for HTTP-based transports (SSE, HTTP Stream).
   * Can be used to track per-session state, implement session-specific
   * counters, or maintain user-specific data across multiple requests.
   */
  sessionId?: string;
  /**
   * Aborted once the tool's result can no longer reach anyone: the client
   * cancelled the call, the session went away, or `timeoutMs` elapsed.
   *
   * Nothing is killed on your behalf — FastMCP stops waiting, but the promise
   * `execute` returned keeps running until it settles. Forward this signal to
   * whatever does the real work (`fetch`, a database driver, a subprocess) so
   * the work stops with the call instead of outliving it.
   *
   * It is never aborted after a call completes normally, so it is safe to
   * attach cleanup to it.
   */
  signal: AbortSignal;
  /**
   * Streams incremental content while the tool is still executing, by emitting
   * a `notifications/tool/streamContent` notification.
   *
   * NOTE: this is a FastMCP extension, not part of the MCP specification. As of
   * revision 2025-11-25 the spec has no streaming tool output primitive (see
   * SEP-2998 for the in-progress proposal). A client only receives these
   * notifications if it registers a handler for the method or sets a
   * `fallbackNotificationHandler`; otherwise the SDK drops them silently. No
   * client is known to render them as tool output.
   *
   * Always return a final result from `execute` rather than relying on streamed
   * content alone, otherwise clients that ignore the notification see an empty
   * tool result. For incremental status that works everywhere, prefer
   * {@link Context.reportProgress} with a `message`.
   */
  streamContent: (content: Content | Content[]) => Promise<void>;
};

type Extra = unknown;

type Extras = Record<string, Extra>;

type Literal = boolean | null | number | string | undefined;

/**
 * Context passed to `load` for resources, resource templates, and prompts.
 *
 * This is a subset of the tool execution {@link Context}. `reportProgress`
 * and `streamContent` are tied to a tool call's progress token / streaming
 * notification and are not available outside of `tool.execute`.
 */
type LoadContext<T extends FastMCPSessionAuth> = {
  /**
   * Aborted when the client cancels the request or its connection closes.
   * When a tool passes its context to `embedded()`, this is the tool's signal.
   */
  signal?: AbortSignal;
} & Omit<Context<T>, "reportProgress" | "signal" | "streamContent">;

type Progress = {
  /**
   * An optional human-readable message describing the current progress.
   *
   * Part of `notifications/progress` since MCP revision 2025-03-26, so unlike
   * `streamContent` this reaches any spec-compliant client.
   */
  message?: string;
  /**
   * The progress thus far. This should increase every time progress is made, even if the total is unknown.
   */
  progress: number;
  /**
   * Total number of items to process (or total progress required), if known.
   */
  total?: number;
};

type SerializableValue =
  | { [key: string]: SerializableValue }
  | Literal
  | SerializableValue[];

type TextContent = {
  _meta?: Record<string, unknown>;
  annotations?: Annotations;
  text: string;
  type: "text";
};

type ToolParameters = StandardSchemaV1;

export abstract class FastMCPError extends Error {
  public constructor(message?: string) {
    super(message);
    this.name = new.target.name;
  }
}

/**
 * An error raised when a session encounters a problem (e.g. connection
 * failures, protocol violations).  Consumers can use this class to
 * distinguish fastmcp session errors from unrelated runtime errors:
 *
 * ```ts
 * server.on("error", ({ error }) => {
 *   if (error instanceof SessionError) { ... }
 * });
 * ```
 */
export class SessionError extends FastMCPError {}

export class UnexpectedStateError extends FastMCPError {
  public extras?: Extras;

  public constructor(message: string, extras?: Extras) {
    super(message);
    this.name = new.target.name;
    this.extras = extras;
  }
}

/**
 * An error that is meant to be surfaced to the user.
 */
export class UserError extends UnexpectedStateError {}

function assertStandardSchema(
  toolName: string,
  schemaName: "outputSchema" | "parameters",
  schema: ToolParameters,
): void {
  const standard = (schema as { "~standard"?: { validate?: unknown } })[
    "~standard"
  ];

  if (typeof standard?.validate === "function") {
    return;
  }

  throw new UserError(
    `Tool '${toolName}' ${schemaName} must implement Standard Schema. If you are using Zod, upgrade to version 3.24 or later.`,
  );
}

function assertToolSchemas(tool: {
  name: string;
  outputSchema?: ToolParameters;
  parameters?: ToolParameters;
}): void {
  if (tool.parameters) {
    assertStandardSchema(tool.name, "parameters", tool.parameters);
  }

  if (tool.outputSchema) {
    assertStandardSchema(tool.name, "outputSchema", tool.outputSchema);
  }
}

/**
 * Converts a tool's outputSchema by what the tool returns. Structured content
 * is the parsed value, so a transform or pipe advertises its output type.
 */
async function outputJsonSchema(schema: ToolParameters): Promise<JsonSchema> {
  if (schema["~standard"].vendor === "zod") {
    return "_zod" in schema
      ? zodOutputSchema(schema as z.ZodType, "draft-7")
      : zod3OutputSchema(schema);
  }
  // xsschema's toJsonSchema reads the Standard JSON Schema input side.
  const standard = schema["~standard"] as {
    jsonSchema?: {
      output: (options: { target: "draft-07" }) => JsonSchema;
    };
  } & StandardSchemaV1.Props;
  return standard.jsonSchema
    ? standard.jsonSchema.output({ target: "draft-07" })
    : toJsonSchema(schema);
}

const STREAM_KEEPALIVE_LOGGER = "fastmcp-keepalive";

const STREAM_KEEPALIVE_DEFAULT_INTERVAL_MS = 20_000;

/**
 * The longest delay a Node.js timer accepts. Node fires a longer one,
 * `Infinity` included, after 1 ms instead.
 */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/**
 * A configured interval, or `fallback` when Node would not honour it. A value
 * below 1 ms or above `MAX_TIMER_DELAY_MS` is clamped by Node to 1 ms, which
 * turns a ping or a keepalive into a tight loop instead of a long wait.
 */
function usableTimerDelay(value: number | undefined, fallback: number): number {
  return value && value >= 1 && value <= MAX_TIMER_DELAY_MS ? value : fallback;
}

const TextContentZodSchema =
  TextContentSchema.strict() satisfies z.ZodType<TextContent>;

type ImageContent = {
  _meta?: Record<string, unknown>;
  annotations?: Annotations;
  data: string;
  mimeType: string;
  type: "image";
};

const ImageContentZodSchema = ImageContentSchema.extend({
  data: z.string().base64(),
}).strict() satisfies z.ZodType<ImageContent>;

type AudioContent = {
  _meta?: Record<string, unknown>;
  annotations?: Annotations;
  data: string;
  mimeType: string;
  type: "audio";
};

const AudioContentZodSchema = AudioContentSchema.extend({
  data: z.string().base64(),
}).strict() satisfies z.ZodType<AudioContent>;

type ResourceContent = {
  _meta?: Record<string, unknown>;
  annotations?: Annotations;
  resource: {
    _meta?: Record<string, unknown>;
    blob?: string;
    mimeType?: string;
    text?: string;
    uri: string;
  };
  type: "resource";
};

const ResourceContentZodSchema =
  EmbeddedResourceSchema.strict() satisfies z.ZodType<ResourceContent>;

type Content =
  | AudioContent
  | ImageContent
  | ResourceContent
  | ResourceLink
  | TextContent;

const ContentZodSchema = z.discriminatedUnion("type", [
  TextContentZodSchema,
  ImageContentZodSchema,
  AudioContentZodSchema,
  ResourceContentZodSchema,
  ResourceLinkSchema,
]) satisfies z.ZodType<Content>;

type ContentResult = {
  _meta?: Record<string, unknown>;
  content: Content[];
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
};

const ContentResultZodSchema = z
  .object({
    _meta: z.record(z.string(), z.unknown()).optional(),
    content: ContentZodSchema.array(),
    isError: z.boolean().optional(),
    structuredContent: z.record(z.string(), z.unknown()).optional(),
  })
  .strict() satisfies z.ZodType<ContentResult>;

const structuredResult = (
  structuredContent: Record<string, unknown>,
): ContentResult =>
  ContentResultZodSchema.parse({
    content: [{ text: JSON.stringify(structuredContent), type: "text" }],
    structuredContent,
  });

type ArgumentValueCompleter<T extends FastMCPSessionAuth = FastMCPSessionAuth> =
  (value: string, auth?: T, context?: CompletionContext) => Promise<Completion>;

type CompletionContext = NonNullable<CompleteRequest["params"]["context"]>;

type InputPrompt<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
  Arguments extends InputPromptArgument<T>[] = InputPromptArgument<T>[],
  Args = PromptArgumentsToObject<Arguments>,
> = {
  arguments?: Arguments;
  complete?: ReferenceCompleter<T>;
  description?: string;
  load: (
    args: Args,
    auth?: T,
    context?: LoadContext<T>,
  ) => Promise<PromptResult>;
  name: string;
};

type InputPromptArgument<T extends FastMCPSessionAuth = FastMCPSessionAuth> =
  Readonly<{
    complete?: ArgumentValueCompleter<T>;
    description?: string;
    enum?: string[];
    name: string;
    required?: boolean;
  }>;

type InputResourceTemplate<
  T extends FastMCPSessionAuth,
  Arguments extends InputResourceTemplateArgument<T>[] =
    InputResourceTemplateArgument<T>[],
> = {
  arguments: Arguments;
  complete?: ReferenceCompleter<T>;
  description?: string;
  load: (
    args: ResourceTemplateArgumentsToObject<Arguments>,
    auth?: T,
    context?: LoadContext<T>,
  ) => Promise<ResourceResult | ResourceResult[]>;
  mimeType?: string;
  name: string;
  uriTemplate: string;
};

type InputResourceTemplateArgument<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
> = Readonly<{
  complete?: ArgumentValueCompleter<T>;
  description?: string;
  name: string;
  required?: boolean;
}>;

type LoggingLevel =
  | "alert"
  | "critical"
  | "debug"
  | "emergency"
  | "error"
  | "info"
  | "notice"
  | "warning";

type ReferenceCompleter<T extends FastMCPSessionAuth> = (
  name: string,
  value: string,
  auth?: T,
  context?: CompletionContext,
) => Promise<Completion>;

/**
 * What `session.loggingLevel` reads before the client has sent
 * `logging/setLevel`. Nothing is filtered until then: the specification sets no
 * default minimum, and a server that dropped its own `debug` messages until a
 * client asked for them would be surprising.
 */
const DEFAULT_LOGGING_LEVEL: LoggingLevel = "info";

/** The `extra.sendNotification` of the request a log call belongs to. */
type SendNotification = (notification: ServerNotification) => Promise<void>;

/**
 * The RFC 5424 severities the MCP `logging` utility uses, as ordinals. A higher
 * number is more severe, so a message is sent only when its ordinal is at least
 * the one the client asked for with `logging/setLevel`.
 */
const LOGGING_LEVEL_SEVERITY: Record<LoggingLevel, number> = {
  alert: 6,
  critical: 5,
  debug: 0,
  emergency: 7,
  error: 4,
  info: 1,
  notice: 2,
  warning: 3,
};

/**
 * JSON-RPC error code for a tool call the session's token lacks scopes for,
 * from the range MCP leaves to implementations and clear of the codes MCP and
 * its SDK use. Not -32001: the SDK uses that for a request timeout.
 */
const INSUFFICIENT_SCOPE_ERROR_CODE = -32003;

/**
 * Why a tool call may not run with the session's token, and the scopes the
 * client should re-authorize for: the ones the session already has plus the
 * ones the tool needs, so that the new token does not drop any (the approach
 * MCP recommends for scope challenges).
 */
type ScopeChallenge = {
  description: string;
  scopes: string[];
};

/**
 * RFC 6749 §3.3 `scope-token`. Only these are echoed into a challenge's
 * `WWW-Authenticate` header, which a stray quote or space would break.
 */
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

type Prompt<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
  Arguments extends PromptArgument<T>[] = PromptArgument<T>[],
  Args = PromptArgumentsToObject<Arguments>,
> = {
  arguments?: Arguments;
  complete?: ReferenceCompleter<T>;
  description?: string;
  load: (
    args: Args,
    auth?: T,
    context?: LoadContext<T>,
  ) => Promise<PromptResult>;
  name: string;
};

type PromptArgument<T extends FastMCPSessionAuth = FastMCPSessionAuth> =
  Readonly<{
    complete?: ArgumentValueCompleter<T>;
    description?: string;
    enum?: string[];
    name: string;
    required?: boolean;
  }>;

type PromptArgumentsToObject<T extends { name: string; required?: boolean }[]> =
  {
    [K in T[number]["name"]]: Extract<
      T[number],
      { name: K }
    >["required"] extends true
      ? string
      : string | undefined;
  };

type PromptResult = Pick<GetPromptResult, "_meta" | "messages"> | string;

type Resource<T extends FastMCPSessionAuth> = {
  complete?: (name: string, value: string, auth?: T) => Promise<Completion>;
  description?: string;
  load: (
    auth?: T,
    context?: LoadContext<T>,
  ) => Promise<ResourceResult | ResourceResult[]>;
  mimeType?: string;
  name: string;
  uri: string;
};

type ResourceResult =
  | {
      _meta?: Record<string, unknown>;
      blob: string;
      mimeType?: string;
      uri?: string;
    }
  | {
      _meta?: Record<string, unknown>;
      mimeType?: string;
      text: string;
      uri?: string;
    };

type ResourceTemplate<
  T extends FastMCPSessionAuth,
  Arguments extends ResourceTemplateArgument<T>[] =
    ResourceTemplateArgument<T>[],
> = {
  arguments: Arguments;
  complete?: ReferenceCompleter<T>;
  description?: string;
  load: (
    args: ResourceTemplateArgumentsToObject<Arguments>,
    auth?: T,
    context?: LoadContext<T>,
  ) => Promise<ResourceResult | ResourceResult[]>;
  mimeType?: string;
  name: string;
  uriTemplate: string;
};

type ResourceTemplateArgument<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
> = Readonly<{
  complete?: ArgumentValueCompleter<T>;
  description?: string;
  name: string;
  required?: boolean;
}>;

type ResourceTemplateArgumentsToObject<T extends { name: string }[]> = {
  [K in T[number]["name"]]: string;
};

type SamplingResponse = {
  content: AudioContent | ImageContent | TextContent;
  model: string;
  role: "assistant" | "user";
  stopReason?: "endTurn" | "maxTokens" | "stopSequence" | string;
};

type ServerOptions<T extends FastMCPSessionAuth> = {
  /**
   * Authentication provider for OAuth flows.
   * When provided, automatically configures the `authenticate` function
   * and `oauth` settings.
   *
   * For custom authentication logic, use the `authenticate` option instead.
   * If both are provided, `authenticate` takes precedence.
   *
   * @example
   * ```typescript
   * import { FastMCP, GitHubProvider } from "fastmcp";
   *
   * const server = new FastMCP({
   *   auth: new GitHubProvider({
   *     baseUrl: "http://localhost:8000",
   *     clientId: process.env.GITHUB_CLIENT_ID!,
   *     clientSecret: process.env.GITHUB_CLIENT_SECRET!,
   *   }),
   *   name: "My Server",
   *   version: "1.0.0",
   * });
   * ```
   */
  auth?: AuthProvider<T extends OAuthSession ? T : OAuthSession>;
  authenticate?: Authenticate<T>;
  /**
   * Configuration for the health-check endpoint that can be exposed when the
   * server is running using the HTTP Stream transport. When enabled, the
   * server will respond to an HTTP GET request with the configured path (by
   * default "/health") rendering a plain-text response (by default "✓ Ok") and
   * the configured status code (by default 200).
   *
   * The endpoint is only added when the server is started with
   * `transportType: "httpStream"` – it is ignored for the stdio transport.
   */
  health?: {
    /**
     * When set to `false` the health-check endpoint is disabled.
     * @default true
     */
    enabled?: boolean;

    /**
     * Plain-text body returned by the endpoint.
     * @default "✓ Ok"
     */
    message?: string;

    /**
     * HTTP path that should be handled.
     * @default "/health"
     */
    path?: string;

    /**
     * HTTP response status that will be returned.
     * @default 200
     */
    status?: number;
  };
  /**
   * Optional icons for this server.
   * Advertised to clients via MCP `initialize` (`serverInfo.icons`) so UIs can
   * show a logo next to the server name.
   */
  icons?: Icon[];
  instructions?: string;
  /**
   * Custom logger instance. Defaults to console, with stdio session diagnostics
   * written to stderr.
   * Use this to integrate with your own logging system.
   */
  logger?: Logger;
  name: string;

  /**
   * Configuration for OAuth well-known discovery endpoints that can be exposed
   * when the server is running using HTTP-based transports (SSE or HTTP Stream).
   * When enabled, the server will respond to requests for OAuth discovery endpoints
   * with the configured metadata.
   *
   * The endpoints are only added when the server is started with
   * `transportType: "httpStream"` – they are ignored for the stdio transport.
   * Both SSE and HTTP Stream transports support OAuth endpoints.
   */
  oauth?: {
    /**
     * OAuth Authorization Server metadata for /.well-known/oauth-authorization-server
     *
     * This endpoint follows RFC 8414 (OAuth 2.0 Authorization Server Metadata)
     * and provides metadata about the OAuth 2.0 authorization server.
     *
     * Required by MCP Specification 2025-03-26
     */
    authorizationServer?: {
      authorizationEndpoint: string;
      // RFC 9207: authorization responses carry `iss`
      authorizationResponseIssParameterSupported?: boolean;
      // Client ID Metadata Documents (SEP-991) accepted in place of DCR
      clientIdMetadataDocumentSupported?: boolean;
      codeChallengeMethodsSupported?: string[];
      // DPoP support
      dpopSigningAlgValuesSupported?: string[];
      grantTypesSupported?: string[];

      introspectionEndpoint?: string;
      // Required
      issuer: string;
      // Common optional
      jwksUri?: string;
      opPolicyUri?: string;
      opTosUri?: string;
      registrationEndpoint?: string;
      responseModesSupported?: string[];
      responseTypesSupported: string[];
      revocationEndpoint?: string;
      scopesSupported?: string[];
      serviceDocumentation?: string;
      tokenEndpoint: string;
      tokenEndpointAuthMethodsSupported?: string[];
      tokenEndpointAuthSigningAlgValuesSupported?: string[];

      uiLocalesSupported?: string[];
    };

    /**
     * Whether OAuth discovery endpoints should be enabled.
     */
    enabled: boolean;

    /**
     * OAuth Protected Resource metadata for `/.well-known/oauth-protected-resource`
     *
     * This endpoint follows {@link https://www.rfc-editor.org/rfc/rfc9728.html | RFC 9728}
     * and provides metadata describing how an OAuth 2.0 protected resource (in this case,
     * an MCP server) expects to be accessed.
     *
     * When configured, FastMCP will automatically serve this metadata at the
     * `/.well-known/oauth-protected-resource` endpoint. The `authorizationServers` and `resource`
     * fields are required. All others are optional and will be omitted from the published
     * metadata if not specified.
     *
     * This satisfies the requirements of the MCP Authorization specification's
     * {@link https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization#authorization-server-location | Authorization Server Location section}.
     *
     * Clients consuming this metadata MUST validate that any presented values comply with
     * RFC 9728, including strict validation of the `resource` identifier and intended audience
     * when access tokens are issued and presented (per RFC 8707 §2).
     *
     * @remarks Required by MCP Specification version 2025-06-18
     */
    protectedResource?: {
      /**
       * Allows for additional metadata fields beyond those defined in RFC 9728.
       *
       * @remarks This supports vendor-specific or experimental extensions.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2.3 | RFC 9728 §2.3}
       */
      [key: string]: unknown;

      /**
       * Supported values for the `authorization_details` parameter (RFC 9396).
       *
       * @remarks Used when fine-grained access control is in play.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.23 | RFC 9728 §2.2.23}
       */
      authorizationDetailsTypesSupported?: string[];

      /**
       * List of OAuth 2.0 authorization server issuer identifiers.
       *
       * These correspond to ASes that can issue access tokens for this protected resource.
       * MCP clients use these values to locate the relevant `/.well-known/oauth-authorization-server`
       * metadata for initiating the OAuth flow.
       *
       * @remarks Required by the MCP spec. MCP servers MUST provide at least one issuer.
       * Clients are responsible for choosing among them (see RFC 9728 §7.6).
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.3 | RFC 9728 §2.2.3}
       */
      authorizationServers: string[];

      /**
       * List of supported methods for presenting OAuth 2.0 bearer tokens.
       *
       * @remarks Valid values are `header`, `body`, and `query`.
       * If omitted, clients MAY assume only `header` is supported, per RFC 6750.
       * This is a client-side interpretation and not a serialization default.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.9 | RFC 9728 §2.2.9}
       */
      bearerMethodsSupported?: string[];

      /**
       * Whether this resource requires all access tokens to be DPoP-bound.
       *
       * @remarks If omitted, clients SHOULD assume this is `false`.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.27 | RFC 9728 §2.2.27}
       */
      dpopBoundAccessTokensRequired?: boolean;

      /**
       * Supported algorithms for verifying DPoP proofs (RFC 9449).
       *
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.25 | RFC 9728 §2.2.25}
       */
      dpopSigningAlgValuesSupported?: string[];

      /**
       * JWKS URI of this resource. Used to validate access tokens or sign responses.
       *
       * @remarks When present, this MUST be an `https:` URI pointing to a valid JWK Set (RFC 7517).
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.5 | RFC 9728 §2.2.5}
       */
      jwksUri?: string;

      /**
       * Canonical OAuth resource identifier for this protected resource (the MCP server).
       *
       * @remarks Typically the base URL of the MCP server. Clients MUST use this as the
       * `resource` parameter in authorization and token requests (per RFC 8707).
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.1 | RFC 9728 §2.2.1}
       */
      resource: string;

      /**
       * URL to developer-accessible documentation for this resource.
       *
       * @remarks This field MAY be localized.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.15 | RFC 9728 §2.2.15}
       */
      resourceDocumentation?: string;

      /**
       * Human-readable name for display purposes (e.g., in UIs).
       *
       * @remarks This field MAY be localized using language tags (`resource_name#en`, etc.).
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.13 | RFC 9728 §2.2.13}
       */
      resourceName?: string;

      /**
       * URL to a human-readable policy page describing acceptable use.
       *
       * @remarks This field MAY be localized.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.17 | RFC 9728 §2.2.17}
       */
      resourcePolicyUri?: string;

      /**
       * Supported JWS algorithms for signed responses from this resource (e.g., response signing).
       *
       * @remarks MUST NOT include `none`.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.11 | RFC 9728 §2.2.11}
       */
      resourceSigningAlgValuesSupported?: string[];

      /**
       * URL to the protected resource’s Terms of Service.
       *
       * @remarks This field MAY be localized.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.19 | RFC 9728 §2.2.19}
       */
      resourceTosUri?: string;

      /**
       * Supported OAuth scopes for requesting access to this resource.
       *
       * @remarks Useful for discovery, but clients SHOULD still request the minimal scope required.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.7 | RFC 9728 §2.2.7}
       */
      scopesSupported?: string[];

      /**
       * Developer-accessible documentation for how to use the service (not end-user docs).
       *
       * @remarks Semantically equivalent to `resourceDocumentation`, but included under its
       * alternate name for compatibility with tools or schemas expecting either.
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.15 | RFC 9728 §2.2.15}
       */
      serviceDocumentation?: string;

      /**
       * Whether mutual-TLS-bound access tokens are required.
       *
       * @remarks If omitted, clients SHOULD assume this is `false` (client-side behavior).
       * @see {@link https://www.rfc-editor.org/rfc/rfc9728.html#section-2-2.21 | RFC 9728 §2.2.21}
       */
      tlsClientCertificateBoundAccessTokens?: boolean;
    };

    /**
     * OAuth Proxy instance for automatic OAuth flow handling.
     * When provided, FastMCP will automatically register OAuth endpoints:
     * - /oauth/register (DCR)
     * - /oauth/authorize
     * - /oauth/token
     * - /oauth/callback
     * - /oauth/consent
     */
    proxy?: OAuthProxy;
  };
  /**
   * Callback invoked when a tool is called.
   * Use this to log, audit, or track tool usage.
   */
  onToolCall?: (context: {
    arguments: Record<string, unknown>;
    toolName: string;
  }) => Promise<void> | void;

  ping?: {
    /**
     * Whether ping should be enabled by default.
     * - true for SSE or HTTP Stream
     * - false for stdio
     */
    enabled?: boolean;
    /**
     * Interval. Values below 1ms, or above Node.js's largest timer delay,
     * fall back to the default.
     * @default 5000 (5s)
     */
    intervalMs?: number;
    /**
     * Logging level for ping-related messages.
     * @default 'debug'
     */
    logLevel?: LoggingLevel;
  };
  /**
   * Configuration for roots capability
   */
  roots?: {
    /**
     * Whether roots capability should be enabled
     * Set to false to completely disable roots support
     * @default true
     */
    enabled?: boolean;
  };
  /**
   * Writes periodically to an in-flight tool call's own response stream, so a
   * proxy or load balancer does not close the connection as idle while a
   * long-running tool produces no output.
   *
   * Unlike {@link ServerOptions.ping}, these messages are related to the
   * request being served, so they travel on that request's stream instead of
   * the standalone server-to-client stream. That makes them the only option
   * that works with `httpStream.stateless`, where no standing server-to-client
   * stream exists.
   */
  streamKeepalive?: {
    /**
     * Whether to write keepalives. Opt-in.
     * @default false
     */
    enabled?: boolean;
    /**
     * Interval between keepalives. Keep it comfortably below the shortest idle
     * timeout on the path (AWS ALB defaults to 60s). Values below 1ms, or above
     * Node.js's largest timer delay, fall back to the default.
     * @default 20000 (20s)
     */
    intervalMs?: number;
    /**
     * Level reported on the keepalive notification.
     * @default 'debug'
     */
    logLevel?: LoggingLevel;
  };
  /**
   * Optional human-readable title for display in client UIs.
   * Advertised via MCP `initialize` (`serverInfo.title`).
   */
  title?: string;
  /**
   * General utilities
   */
  utils?: {
    formatInvalidParamsErrorMessage?: (
      issues: readonly StandardSchemaV1.Issue[],
    ) => string;
  };
  version: `${number}.${number}.${number}`;
  /**
   * Optional URL of the website for this server.
   * Advertised via MCP `initialize` (`serverInfo.websiteUrl`).
   */
  websiteUrl?: string;
};

type Tool<
  T extends FastMCPSessionAuth,
  Params extends ToolParameters = ToolParameters,
  OutputParams extends ToolParameters = ToolParameters,
> = {
  /**
   * MCP ext-apps metadata for linking interactive UI components.
   * This field is passed through to the tool listing response.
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
  annotations?: {
    /**
     * Advisory metadata signalling that the tool streams incremental content
     * via {@link Context.streamContent}. Forwarded verbatim in `tools/list`.
     *
     * This has no effect on FastMCP's behavior: it neither enables nor is
     * required by `streamContent`. No known client interprets it today.
     */
    streamingHint?: boolean;
  } & ToolAnnotations;
  canAccess?: (auth: T) => boolean;

  description?: string;
  execute: (
    args: StandardSchemaV1.InferOutput<Params>,
    context: Context<T>,
  ) => Promise<
    | AudioContent
    | ContentResult
    | ImageContent
    | ResourceContent
    | ResourceLink
    | StandardSchemaV1.InferOutput<OutputParams>
    | string
    | TextContent
    | void
  >;
  name: string;
  outputSchema?: OutputParams;
  parameters?: Params;
  /**
   * OAuth scopes a caller needs to call this tool, checked on every call
   * against `auth.scopes` (an array or a `Set`, read as `requireScopes()`
   * reads it). Unlike `canAccess`, this does not hide the tool. A call without
   * them never runs: over HTTP it is answered with MCP's 403
   * `insufficient_scope` challenge, which tells the client which scopes to
   * re-authorize for, and on other transports with a JSON-RPC error.
   *
   * Enforced on the same terms as `canAccess`: not at all on a server without
   * `authenticate`, and as if nothing were granted for a session that ends up
   * without auth on one that has it.
   */
  scopes?: string[];
  timeoutMs?: number;
};

/**
 * Tool annotations as defined in MCP Specification (2025-03-26)
 * These provide hints about a tool's behavior.
 */
type ToolAnnotations = {
  /**
   * If true, the tool may perform destructive updates
   * Only meaningful when readOnlyHint is false
   * @default true
   */
  destructiveHint?: boolean;

  /**
   * If true, calling the tool repeatedly with the same arguments has no additional effect
   * Only meaningful when readOnlyHint is false
   * @default false
   */
  idempotentHint?: boolean;

  /**
   * If true, the tool may interact with an "open world" of external entities
   * @default true
   */
  openWorldHint?: boolean;

  /**
   * If true, indicates the tool does not modify its environment
   * @default false
   */
  readOnlyHint?: boolean;

  /**
   * A human-readable title for the tool, useful for UI display
   */
  title?: string;
};

const FastMCPSessionEventEmitterBase: {
  new (): StrictEventEmitter<EventEmitter, FastMCPSessionEvents>;
} = EventEmitter;

export enum ServerState {
  Error = "error",
  Running = "running",
  Stopped = "stopped",
}

/**
 * Enhanced request object for custom routes
 */
export interface FastMCPRequest<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
> {
  auth?: T;
  body?: unknown;
  headers: http.IncomingHttpHeaders;

  json(): Promise<unknown>;

  method: string;
  params: Record<string, string>;
  query: Record<string, string | string[]>;

  text(): Promise<string>;

  url: string;
}

/**
 * Enhanced response object for custom routes
 */
export interface FastMCPResponse {
  end(data?: Buffer | string): void;

  json(data: unknown): void;

  send(data: Buffer | string): void;

  setHeader(name: string, value: number | string | string[]): FastMCPResponse;

  status(code: number): FastMCPResponse;
}

/**
 * HTTP method types for custom routes
 */
export type HTTPMethod =
  | "DELETE"
  | "GET"
  | "OPTIONS"
  | "PATCH"
  | "POST"
  | "PUT";

/**
 * Route handler function type
 */
export type RouteHandler<T extends FastMCPSessionAuth = FastMCPSessionAuth> = (
  req: FastMCPRequest<T>,
  res: FastMCPResponse,
) => Promise<void> | void;

/**
 * Options for configuring custom routes
 */
export interface RouteOptions {
  /**
   * Whether this route should bypass authentication.
   * When true, the route handler will be called without authentication,
   * and req.auth will be undefined.
   * @default false
   */
  public?: boolean;
}

/**
 * Returning a nullish value signals that authentication failed; FastMCP turns
 * it into a 401 rather than creating a session. This is what the built-in
 * OAuth `AuthProvider` does for a missing or invalid bearer token.
 */
type Authenticate<T> = (
  request: http.IncomingMessage,
) => Promise<null | T | undefined>;

type FastMCPSessionAuth = Record<string, unknown> | undefined;

class FastMCPSessionEventEmitter extends FastMCPSessionEventEmitterBase {}

/**
 * Wraps a Node.js request body in a web stream that only starts reading the
 * request once something actually consumes the body.
 *
 * Handing the IncomingMessage itself to `new Request()` lets the runtime take
 * over the Node stream up front: on Node.js 26 its "data"/"end" events no
 * longer reach listeners attached later. Requests that Hono does not match
 * fall through to handlers (such as the OAuth proxy endpoints) that read the
 * body straight from the IncomingMessage, so it must stay untouched until a
 * Hono route reads it. `highWaterMark: 0` stops the stream from pre-pulling
 * a chunk when it is created.
 */
const lazyRequestBody = (
  req: http.IncomingMessage,
): ReadableStream<Uint8Array> => {
  let iterator: AsyncIterator<Buffer | string> | undefined;

  return new ReadableStream<Uint8Array>(
    {
      async cancel(reason) {
        await iterator?.return?.(reason);
      },
      async pull(controller) {
        iterator ??= req[Symbol.asyncIterator]();
        const { done, value } = await iterator.next();
        if (done) {
          controller.close();
          return;
        }
        controller.enqueue(
          typeof value === "string"
            ? Buffer.from(value)
            : new Uint8Array(value),
        );
      },
    },
    { highWaterMark: 0 },
  );
};

export class FastMCPSession<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
> extends FastMCPSessionEventEmitter {
  public get clientCapabilities(): ClientCapabilities | null {
    return this.#clientCapabilities ?? null;
  }

  public get isReady(): boolean {
    return this.#connectionState === "ready";
  }

  public get loggingLevel(): LoggingLevel {
    return this.#loggingLevel ?? DEFAULT_LOGGING_LEVEL;
  }

  public get roots(): Root[] {
    return this.#roots;
  }

  public get server(): Server {
    return this.#server;
  }

  /**
   * The HTTP session ID, or `undefined` for transports that do not have one.
   *
   * Resolved from the transport rather than captured when the session
   * connects: `StreamableHTTPServerTransport` assigns its `sessionId` while it
   * handles `initialize`, which happens after `connect()` resolves. A value
   * read at connect time is therefore still `undefined`.
   *
   * The first ID seen is latched, so the session keeps reporting it once the
   * transport detaches — `Protocol` drops its transport reference on close,
   * which would otherwise make the ID vanish mid-teardown. Latching is safe
   * because {@link connect} refuses a second transport, so a session never
   * sees two IDs.
   */
  public get sessionId(): string | undefined {
    if (this.#sessionId === undefined) {
      const transportSessionId = this.#server.transport?.sessionId;

      if (typeof transportSessionId === "string") {
        this.#sessionId = transportSessionId;
      }
    }

    return this.#sessionId;
  }

  public set sessionId(value: string | undefined) {
    this.#sessionId = value;
  }

  /**
   * Aborted once the session ends, and folded into the `signal` every tool
   * call receives. The MCP SDK only aborts a request's own signal for an
   * explicit `notifications/cancelled`, and neither `Protocol` nor
   * `StreamableHTTPServerTransport` touches it when the transport simply goes
   * away — so without this a tool keeps running after the client that asked
   * for it has hung up.
   */
  #abortController = new AbortController();

  #auth: T | undefined;
  #authRequired: boolean;
  #capabilities: ServerCapabilities = {};
  #clientCapabilities?: ClientCapabilities;
  #connectionState: "closed" | "connecting" | "error" | "ready" = "connecting";
  // Caller-supplied transports leave the response mode unspecified.
  #enableJsonResponse: boolean | undefined;
  #logger: Logger;
  /**
   * The minimum level the client asked for with `logging/setLevel`, or
   * `undefined` while it has not asked. See {@link DEFAULT_LOGGING_LEVEL}.
   */
  #loggingLevel?: LoggingLevel;
  #needsEventLoopFlush: boolean = false;
  #onToolCall?: ServerOptions<T>["onToolCall"];
  #pingConfig?: ServerOptions<T>["ping"];

  #pingInFlight = false;
  #pingInterval: null | ReturnType<typeof setInterval> = null;

  #prompts: Map<string, Prompt<T>> = new Map();

  /**
   * JSON-RPC id of the request whose handler is running, so a sampling or
   * elicitation call made from that handler can travel on the request's own
   * stream.
   */
  #relatedRequestIds = new AsyncLocalStorage<RequestId>();

  /**
   * Abort signal of the tool call, resource read, or prompt load that is
   * running, so a sampling or elicitation request started from that handler
   * is withdrawn when the call is cancelled or times out.
   */
  #relatedRequestSignals = new AsyncLocalStorage<AbortSignal>();

  #resources: Map<string, Resource<T>> = new Map();

  #resourceTemplates: Map<string, ResourceTemplate<T>> = new Map();

  #roots: Root[] = [];

  #rootsAppliedGeneration = 0;

  #rootsConfig?: ServerOptions<T>["roots"];

  #rootsRefreshGeneration = 0;

  #server: Server;

  /**
   * Session ID assigned by the transport (HTTP transports only), latched by
   * the {@link sessionId} getter. Used to track per-session state across
   * multiple requests.
   */
  #sessionId?: string;

  /**
   * Whether this session serves a single stateless HTTP request. The client
   * handshake belongs to a different session — potentially on a different
   * instance — so capabilities can never be inferred here.
   */
  #stateless: boolean;

  #streamKeepaliveConfig: ServerOptions<T>["streamKeepalive"];

  /**
   * Resource URIs the connected client has subscribed to via
   * `resources/subscribe`. Used to scope `notifications/resources/updated`
   * to interested clients only.
   */
  #subscriptions: Set<string> = new Set();

  #tools: Tool<T>[];

  #transportType?: "httpStream" | "stdio";

  /**
   * Capabilities this session has already warned about in `#canRefresh`, so a
   * server that registers a hundred resources at runtime logs one line rather
   * than a hundred.
   */
  #unnegotiatedWarnings: Set<string> = new Set();

  #utils?: ServerOptions<T>["utils"];

  #visibleTools: Tool<T>[] = [];

  constructor({
    auth,
    authRequired = false,
    enableJsonResponse,
    hasTools,
    icons,
    instructions,
    logger,
    name,
    onToolCall,
    ping,
    prompts,
    resources,
    resourcesTemplates,
    roots,
    sessionId,
    stateless = false,
    streamKeepalive,
    title,
    tools,
    transportType,
    utils,
    version,
    websiteUrl,
  }: {
    auth?: T;
    /**
     * Whether the server authenticates its sessions (`authenticate` is
     * configured). A session that has no auth even so sees none of the tools
     * gated by `canAccess` (see `toolsVisibleTo`).
     */
    authRequired?: boolean;
    enableJsonResponse?: boolean;
    /**
     * Whether the server has any tools at all, including ones this session's
     * `canAccess` filtering removed from `tools`. Defaults to `tools.length > 0`.
     */
    hasTools?: boolean;
    icons?: Icon[];
    instructions?: string;
    logger: Logger;
    name: string;
    onToolCall?: ServerOptions<T>["onToolCall"];
    ping?: ServerOptions<T>["ping"];
    prompts: Prompt<T>[];
    resources: Resource<T>[];
    resourcesTemplates: InputResourceTemplate<T>[];
    roots?: ServerOptions<T>["roots"];
    sessionId?: string;
    stateless?: boolean;
    streamKeepalive?: ServerOptions<T>["streamKeepalive"];
    title?: string;
    tools: Tool<T>[];
    transportType?: "httpStream" | "stdio";
    utils?: ServerOptions<T>["utils"];
    version: string;
    websiteUrl?: string;
  }) {
    super();

    this.#auth = auth;
    this.#authRequired = authRequired;
    this.#enableJsonResponse = enableJsonResponse;
    this.#logger = logger;
    this.#onToolCall = onToolCall;
    this.#pingConfig = ping;
    this.#rootsConfig = roots;
    this.#sessionId = sessionId;
    this.#stateless = stateless;
    this.#streamKeepaliveConfig = streamKeepalive;
    this.#tools = tools;
    this.#transportType = transportType;
    this.#needsEventLoopFlush = transportType === "httpStream";

    // The `tools` capability describes the server, not what this session may
    // see: a session whose `canAccess` filtering removed every tool still
    // belongs to a server that supports tools. Gating on the filtered list
    // answered `tools/list` with -32601 instead of an empty list and made
    // `addTool()` throw while such a session was connected (#370).
    const supportsTools = hasTools ?? tools.length > 0;

    if (supportsTools) {
      // `listChanged` is how a client learns that
      // `notifications/tools/list_changed` is worth listening for, and
      // `addTool()` / `removeTool()` on a running server send it. Declaring it
      // is what the specification asks of a server that emits the
      // notification, and it matches the `resources` and `prompts`
      // capabilities below, which have advertised theirs since #296.
      this.#capabilities.tools = { listChanged: true };
    }

    if (resources.length || resourcesTemplates.length) {
      this.#capabilities.resources = { listChanged: true, subscribe: true };
    }

    if (prompts.length) {
      for (const prompt of prompts) {
        this.addPrompt(prompt);
      }

      this.#capabilities.prompts = { listChanged: true };
    }

    this.#capabilities.logging = {};

    this.#capabilities.completions = {};

    this.#server = new Server(
      {
        ...(icons !== undefined ? { icons } : {}),
        name,
        ...(title !== undefined ? { title } : {}),
        version,
        ...(websiteUrl !== undefined ? { websiteUrl } : {}),
      },
      { capabilities: this.#capabilities, instructions: instructions },
    );
    mapRequestSchemaErrorsToInvalidParams(this.#server);

    this.#utils = utils;

    this.setupErrorHandling();
    this.setupLoggingHandlers();
    this.setupRootsHandlers();
    this.setupCompleteHandlers();

    if (supportsTools) {
      this.setupToolHandlers(
        toolsVisibleTo(tools, this.#auth, this.#authRequired, this.#logger),
      );
    }

    if (resources.length || resourcesTemplates.length) {
      for (const resource of resources) {
        this.addResource(resource);
      }

      for (const resourceTemplate of resourcesTemplates) {
        this.addResourceTemplate(resourceTemplate);
      }

      this.setupResourceHandlers();
      this.setupResourceSubscriptionHandlers();
      // `resources/templates/list` belongs to the `resources` capability that
      // was just advertised, so the handler has to answer even when there is
      // nothing to list - the reference SDK returns an empty array. Gating it
      // on having templates made a resources-only server reply -32601 Method
      // not found to any client that lists templates.
      this.setupResourceTemplateHandlers();
    }

    if (prompts.length) {
      this.setupPromptHandlers();
    }
  }

  public async close() {
    this.#abortSession();

    try {
      await this.#server.close();
    } catch (error) {
      this.#logger.error("[FastMCP error]", "could not close server", error);
    }
  }

  public async connect(transport: Transport) {
    if (this.#server.transport) {
      throw new UnexpectedStateError("Server is already connected");
    }

    this.#connectionState = "connecting";

    // mcp-proxy hands a Streamable HTTP session the client's initialize
    // request only after connect() resolves, so on that transport the setup
    // below, which waits for the capabilities initialize carries, has to run
    // in the background. Everywhere else it finishes before connect() returns.
    const streamableHttp =
      !this.#stateless && isStreamableHttpTransport(transport);

    try {
      await this.#server.connect(transport);

      if (!streamableHttp) {
        await this.#setUpSession(false);
      }
    } catch (error) {
      if (!this.#abortController.signal.aborted) {
        this.#connectionState = "error";
      }

      // connect() reports the failure through its rejected promise even when
      // there are no error listeners, such as after a readiness wait ends.
      if (this.listenerCount("error") > 0) {
        this.emit("error", {
          error: error instanceof Error ? error : new Error(String(error)),
        });
      }
      throw error;
    }

    if (streamableHttp) {
      this.#setUpSession(true).catch((error) => {
        if (!this.#abortController.signal.aborted) {
          this.#connectionState = "error";
        }

        // connect() has already resolved, so nobody may be listening, and an
        // "error" event without a listener throws.
        if (this.listenerCount("error") > 0) {
          this.emit("error", {
            error: error instanceof Error ? error : new Error(String(error)),
          });
        } else {
          this.#logger.error("[FastMCP error] session setup failed", error);
        }
      });
    }
  }

  promptsListChanged(prompts: Prompt<T>[]) {
    if (!this.#canRefresh("prompts")) {
      return;
    }

    this.#prompts.clear();
    for (const prompt of prompts) {
      this.addPrompt(prompt);
    }
    this.setupPromptHandlers();
    this.triggerListChangedNotification("notifications/prompts/list_changed");
  }

  public async requestElicitation(
    params: ElicitRequestFormParams | ElicitRequestURLParams,
    options?: RequestOptions,
  ): Promise<ElicitResult> {
    const routed = this.#withRelatedRequestId(options);
    const callSignal = this.#relatedRequestSignals.getStore();

    // Outside a handler there is no call to follow. A signal the caller
    // passed in `options` is left as it is.
    if (!callSignal) {
      return this.#server.elicitInput(params, routed);
    }

    const source = AbortSignal.any(
      [callSignal, routed?.signal].filter(
        (signal): signal is AbortSignal => signal !== undefined,
      ),
    );
    const elicitAbort = new AbortController();
    // Closing the session rejects the elicitation with "Connection closed",
    // and leaves no client to send a cancellation to. The SDK aborts the
    // request before it reports the close, so look once it has.
    const forwardAbort = () =>
      queueMicrotask(() => {
        if (!this.#abortController.signal.aborted) {
          elicitAbort.abort(source.reason);
        }
      });

    if (source.aborted) {
      elicitAbort.abort(source.reason);
    } else {
      source.addEventListener("abort", forwardAbort, { once: true });
    }

    try {
      // The SDK keeps listening to a signal after the request is answered, and
      // would send a cancellation for an elicitation that is already done.
      // This signal is detached once the request settles.
      return await this.#server.elicitInput(params, {
        ...routed,
        signal: elicitAbort.signal,
      });
    } finally {
      source.removeEventListener("abort", forwardAbort);
    }
  }

  public async requestSampling(
    message: z.infer<typeof CreateMessageRequestSchema>["params"],
    options?: RequestOptions,
  ): Promise<SamplingResponse> {
    const routed = this.#withRelatedRequestId(options);
    const callSignal = this.#relatedRequestSignals.getStore();

    // Outside a handler there is no call to follow. A signal the caller
    // passed in `options` is left as it is.
    if (!callSignal) {
      return this.#server.createMessage(message, routed);
    }

    const source = AbortSignal.any(
      [callSignal, routed?.signal].filter(
        (signal): signal is AbortSignal => signal !== undefined,
      ),
    );
    const samplingAbort = new AbortController();
    // Closing the session rejects the sampling request with "Connection closed",
    // and leaves no client to send a cancellation to. The SDK aborts the
    // request before it reports the close, so look once it has.
    const forwardAbort = () =>
      queueMicrotask(() => {
        if (!this.#abortController.signal.aborted) {
          samplingAbort.abort(source.reason);
        }
      });

    if (source.aborted) {
      samplingAbort.abort(source.reason);
    } else {
      source.addEventListener("abort", forwardAbort, { once: true });
    }

    try {
      // The SDK keeps listening to a signal after the request is answered, and
      // would send a cancellation for a sampling request that is already done.
      // This signal is detached once the request settles.
      return await this.#server.createMessage(message, {
        ...routed,
        signal: samplingAbort.signal,
      });
    } finally {
      source.removeEventListener("abort", forwardAbort);
    }
  }

  resourcesListChanged(resources: Resource<T>[]) {
    if (!this.#canRefresh("resources")) {
      return;
    }

    this.#resources.clear();
    for (const resource of resources) {
      this.addResource(resource);
    }
    this.setupResourceHandlers();
    this.triggerListChangedNotification("notifications/resources/list_changed");
  }

  resourceTemplatesListChanged(resourceTemplates: ResourceTemplate<T>[]) {
    // Templates live under the `resources` capability, and
    // `resources/templates/list` is the handler this would register.
    if (!this.#canRefresh("resources")) {
      return;
    }

    this.#resourceTemplates.clear();
    for (const resourceTemplate of resourceTemplates) {
      this.addResourceTemplate(resourceTemplate);
    }
    this.setupResourceTemplateHandlers();
    this.triggerListChangedNotification("notifications/resources/list_changed");
  }

  /**
   * The scope challenge one message a client sent would get, or `undefined` to
   * let it through. FastMCP's HTTP transports ask before mcp-proxy dispatches
   * each message, the last point at which the answer can still be a 403; the
   * `tools/call` handler applies the same check on every transport.
   */
  public scopeChallengeFor(message: unknown): ScopeChallenge | undefined {
    if (typeof message !== "object" || message === null) {
      return undefined;
    }

    const { method, params } = message as {
      method?: unknown;
      params?: unknown;
    };

    if (method !== "tools/call" || typeof params !== "object" || !params) {
      return undefined;
    }

    const { name } = params as { name?: unknown };

    // A tool this session may not see is left to the handler, which answers
    // "Unknown tool": a challenge would reveal that it exists.
    const tool = this.#visibleTools.find((visible) => visible.name === name);

    return tool ? this.#scopeChallenge(tool) : undefined;
  }

  /**
   * Notifies the connected client that the contents of a resource have changed.
   *
   * The `notifications/resources/updated` notification is only sent when the
   * client has subscribed to the URI via `resources/subscribe`; otherwise this
   * is a no-op.
   */
  async sendResourceUpdated(uri: string) {
    if (!this.#subscriptions.has(uri)) {
      return;
    }

    try {
      await this.#server.sendResourceUpdated({ uri });
    } catch (error) {
      this.#logger.error(
        `[FastMCP error] failed to send resources/updated notification for '${uri}'.\n\n${
          error instanceof Error ? error.stack : JSON.stringify(error)
        }`,
      );
    }
  }

  toolsListChanged(tools: Tool<T>[]) {
    if (!this.#canRefresh("tools")) {
      return;
    }

    this.#tools = tools;
    this.setupToolHandlers(
      toolsVisibleTo(tools, this.#auth, this.#authRequired, this.#logger),
    );
    this.triggerListChangedNotification("notifications/tools/list_changed");
  }

  async triggerListChangedNotification(method: string) {
    try {
      await this.#server.notification({
        method,
      });
    } catch (error) {
      this.#logger.error(
        `[FastMCP error] failed to send ${method} notification.\n\n${
          error instanceof Error ? error.stack : JSON.stringify(error)
        }`,
      );
    }
  }

  /**
   * Update the session's authentication context.
   * Called by mcp-proxy when a new token is validated on subsequent requests.
   */
  public updateAuth(auth: T): void {
    this.#auth = auth;
    const tools = toolsVisibleTo(
      this.#tools,
      auth,
      this.#authRequired,
      this.#logger,
    );

    if (
      tools.length !== this.#visibleTools.length ||
      tools.some((tool, index) => tool !== this.#visibleTools[index])
    ) {
      this.setupToolHandlers(tools);
      this.triggerListChangedNotification("notifications/tools/list_changed");
    }
  }

  public waitForReady(): Promise<void> {
    if (this.isReady) {
      return Promise.resolve();
    }

    if (
      this.#connectionState === "error" ||
      this.#connectionState === "closed"
    ) {
      return Promise.reject(
        new Error(`Connection is in ${this.#connectionState} state`),
      );
    }

    return new Promise((resolve, reject) => {
      const signal = this.#abortController.signal;

      const cleanup = () => {
        clearTimeout(timeout);
        this.off("ready", onReady);
        this.off("error", onError);
        signal.removeEventListener("abort", onClose);
      };

      const onReady = () => {
        cleanup();
        resolve();
      };

      const onError = ({ error }: { error: Error }) => {
        cleanup();
        reject(error);
      };

      const onClose = () => {
        cleanup();
        reject(new Error("Connection is in closed state"));
      };

      const timeout = setTimeout(() => {
        cleanup();
        reject(
          new Error(
            "Connection timeout: Session failed to become ready within 5 seconds",
          ),
        );
      }, 5000);

      this.once("ready", onReady);
      this.once("error", onError);
      signal.addEventListener("abort", onClose, { once: true });
    });
  }

  /**
   * Marks the session closed, stops pinging the client and cancels the
   * `signal` held by every tool still executing on this session. Idempotent,
   * so the close path and the transport's own close handler can both call it.
   */
  #abortSession() {
    this.#connectionState = "closed";

    if (this.#pingInterval) {
      clearInterval(this.#pingInterval);
      this.#pingInterval = null;
    }

    if (!this.#abortController.signal.aborted) {
      this.#abortController.abort(new SessionError("Session closed"));
    }
  }

  /**
   * Stores a `roots/list` result unless a newer refresh has already landed.
   * Replies can arrive out of order, so the generation from when the request
   * started decides which list is current.
   */
  #applyRoots(generation: number, roots: Root[], announce: boolean) {
    if (generation < this.#rootsAppliedGeneration) {
      return;
    }

    this.#rootsAppliedGeneration = generation;
    this.#roots = roots;

    if (announce) {
      this.emit("rootsChanged", { roots: this.#roots });
    }
  }

  /**
   * Whether this session can be told about a primitive added at runtime.
   *
   * A session that connected before the server had any tool, resource or prompt
   * of its own never advertised that capability, and MCP fixes capabilities
   * during `initialize` for the life of the session. Registering the handler
   * anyway makes the SDK throw `Server does not support <capability>` — out of
   * `addTool()`, `addResource()`, `addResourceTemplate()` or `addPrompt()`,
   * which are the public builder methods, and out of the middle of the loop
   * over sessions, so the sessions after this one never heard about the change
   * either. Warn once instead and let the rest of the loop run.
   */
  #canRefresh(capability: "prompts" | "resources" | "tools"): boolean {
    if (this.#capabilities[capability]) {
      return true;
    }

    if (!this.#unnegotiatedWarnings.has(capability)) {
      this.#unnegotiatedWarnings.add(capability);
      this.#logger.warn(
        `[FastMCP warning] This session advertised no '${capability}' capability, because the server had none when the client connected, so it cannot be shown the ones registered since. Register one before start(), or reconnect the client; sessions that connect from now on do see them.`,
      );
    }

    return false;
  }

  /**
   * When `start()` streams responses, an elicitation goes out on its request's
   * own SSE stream, as the SDK's `extra.sendRequest` does, so it reaches a
   * client that never opened the optional standalone GET stream. A JSON
   * response cannot carry it, and a transport passed to `connect()` does not
   * say which mode it uses, so those keep the session's standalone stream.
   *
   * It is withdrawn when `signal` aborts, or the client would keep asking the
   * user a question nobody waits on. The SDK never stops listening to the
   * signal it is given and would also cancel an elicitation that was already
   * answered, so it gets one that only follows `signal` until the answer.
   */
  #createElicit(
    requestId: RequestId,
    signal?: AbortSignal,
  ): Context<T>["elicit"] {
    return async (params, options) => {
      const source = AbortSignal.any(
        [signal, options?.signal].filter((source) => source !== undefined),
      );
      const elicitAbort = new AbortController();
      // Closing the session rejects the elicitation with "Connection closed",
      // and leaves no client to send a cancellation to. The SDK aborts the
      // request before it reports the close, so look once it has.
      const forwardAbort = () =>
        queueMicrotask(() => {
          if (!this.#abortController.signal.aborted) {
            elicitAbort.abort(source.reason);
          }
        });

      if (source.aborted) {
        elicitAbort.abort(source.reason);
      } else {
        source.addEventListener("abort", forwardAbort, { once: true });
      }

      try {
        return await this.#server.elicitInput(params, {
          ...options,
          ...(this.#enableJsonResponse === false
            ? { relatedRequestId: requestId }
            : {}),
          signal: elicitAbort.signal,
        });
      } finally {
        source.removeEventListener("abort", forwardAbort);
      }
    };
  }

  /**
   * Builds the context object passed as the third argument to
   * `resource.load` / `resourceTemplate.load` / `prompt.load`.
   *
   * This mirrors the `client`, `elicit`, `log`, `requestId`, `session`,
   * and `sessionId` fields available to `tool.execute` via {@link Context}.
   * `reportProgress` and `streamContent` are intentionally omitted: they
   * are tied to a tool call's progress token / streaming notification,
   * which resource and prompt reads do not have.
   */
  #createLoadContext(
    meta: Record<string, unknown> | undefined,
    sendNotification: SendNotification,
    requestId: RequestId,
    signal?: AbortSignal,
  ): LoadContext<T> {
    return {
      client: {
        version: this.#server.getClientVersion(),
      },
      elicit: this.#createElicit(requestId, signal),
      log: this.#createLog(sendNotification),
      requestId:
        typeof meta?.requestId === "string" ? meta.requestId : undefined,
      session: this.#auth,
      sessionId: this.sessionId,
      ...(signal ? { signal } : {}),
    };
  }

  #createLog(sendNotification: SendNotification): Context<T>["log"] {
    return {
      debug: (message: string, context?: SerializableValue) => {
        this.#sendLog(sendNotification, "debug", message, context);
      },
      error: (message: string, context?: SerializableValue) => {
        this.#sendLog(sendNotification, "error", message, context);
      },
      info: (message: string, context?: SerializableValue) => {
        this.#sendLog(sendNotification, "info", message, context);
      },
      warn: (message: string, context?: SerializableValue) => {
        this.#sendLog(sendNotification, "warning", message, context);
      },
    };
  }

  #formatSchemaIssues(issues: readonly StandardSchemaV1.Issue[]): string {
    return this.#utils?.formatInvalidParamsErrorMessage
      ? this.#utils.formatInvalidParamsErrorMessage(issues)
      : issues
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

  #getPingConfig(): {
    enabled: boolean;
    intervalMs: number;
    logLevel: LoggingLevel;
  } {
    const pingConfig = this.#pingConfig || {};

    // Enabled by default for httpStream, which also serves the SSE endpoint;
    // disabled for stdio.
    const defaultEnabled = this.#transportType === "httpStream";

    return {
      enabled:
        pingConfig.enabled !== undefined ? pingConfig.enabled : defaultEnabled,
      intervalMs: usableTimerDelay(pingConfig.intervalMs, 5000),
      logLevel: pingConfig.logLevel || "debug",
    };
  }

  /**
   * Fetches the client's roots if it advertised the `roots` capability.
   *
   * Over Streamable HTTP a server-initiated request travels on the client's
   * standalone GET stream, which the client opens only after initialization,
   * and the transport drops a request sent before that. So there each attempt
   * is bounded and retried, and the result is announced with `rootsChanged`.
   */
  async #loadRoots(streamableHttp: boolean) {
    if (
      this.#rootsConfig?.enabled === false ||
      !this.#clientCapabilities?.roots ||
      typeof this.#server.listRoots !== "function"
    ) {
      return;
    }

    const generation = ++this.#rootsRefreshGeneration;
    const maxAttempts = streamableHttp ? 5 : 1;

    for (let attempt = 1; ; attempt++) {
      try {
        const roots = await this.#server.listRoots(
          undefined,
          streamableHttp ? { timeout: 1000 } : undefined,
        );

        // Nobody awaits a load that runs after the session is ready.
        this.#applyRoots(
          generation,
          roots?.roots || [],
          streamableHttp || this.#connectionState === "ready",
        );

        return;
      } catch (e) {
        // Closing the session rejects the request still in flight, which is
        // not worth reporting.
        if (this.#connectionState === "closed") {
          return;
        }

        // A later refresh has already landed, so another retry of this one
        // cannot become the current list. One still in flight may fail: over
        // Streamable HTTP, a request sent before the client opens its GET
        // stream is dropped.
        if (generation < this.#rootsAppliedGeneration) {
          return;
        }

        if (
          attempt < maxAttempts &&
          e instanceof McpError &&
          e.code === ErrorCode.RequestTimeout
        ) {
          continue;
        }

        if (e instanceof McpError && e.code === ErrorCode.MethodNotFound) {
          this.#logger.debug(
            "[FastMCP debug] listRoots method not supported by client",
          );
        } else {
          this.#logger.error(
            `[FastMCP error] received error listing roots.\n\n${
              e instanceof Error ? e.stack : JSON.stringify(e)
            }`,
          );
        }

        return;
      }
    }
  }

  /**
   * Runs a tool, prompt, or resource handler with the request id and abort
   * signal that `requestSampling()` and `requestElicitation()` read.
   */
  #runRelatedRequest<R>(
    requestId: RequestId,
    signal: AbortSignal | undefined,
    run: () => R,
  ): R {
    return this.#relatedRequestIds.run(requestId, () =>
      signal ? this.#relatedRequestSignals.run(signal, run) : run(),
    );
  }

  /**
   * The challenge a call to `tool` gets while the session's token lacks the
   * tool's `scopes`, or `undefined` when it may run. Applied on the same terms
   * as `canAccess` (see `toolsVisibleTo`): never without auth on a server that
   * does not authenticate, and with nothing granted when a server that does
   * has no auth for this session.
   */
  #scopeChallenge(tool: Tool<T>): ScopeChallenge | undefined {
    if (!tool.scopes?.length || (!this.#auth && !this.#authRequired)) {
      return undefined;
    }

    const granted = grantedScopes(this.#auth);
    const missing = tool.scopes.filter((scope) => !granted.includes(scope));

    if (missing.length === 0) {
      return undefined;
    }

    return {
      description: `Insufficient scope for tool '${tool.name}': requires ${missing.join(" ")}`,
      scopes: [...new Set([...granted, ...tool.scopes])],
    };
  }

  /**
   * Sending rejects once the client has hung up, and these four
   * callers are synchronous, so the rejection has nowhere to go. Swallow it the
   * way every other notification sender in this class does, or a client that
   * disconnects mid-tool takes the server process down with it.
   */
  #sendLog(
    sendNotification: SendNotification,
    level: LoggingLevel,
    message: string,
    context?: SerializableValue,
  ): void {
    // A client that sent `logging/setLevel` asked for that level and above, so
    // anything less severe is dropped here rather than put on the wire. The
    // SDK's own filter cannot do it: registering our `logging/setLevel` handler
    // replaces the SDK's, which is what populates the map its
    // `isMessageIgnored` reads, so that map stays empty for the session's life.
    if (
      this.#loggingLevel &&
      LOGGING_LEVEL_SEVERITY[level] < LOGGING_LEVEL_SEVERITY[this.#loggingLevel]
    ) {
      return;
    }

    const params = {
      data: {
        context,
        message,
      },
      level,
    };

    // Request-scoped, like reportProgress: without the relatedRequestId the
    // SDK binds into `extra.sendNotification`, the message goes to the
    // standalone GET SSE stream, which stateless HTTP transports never have.
    // Once the request is answered its stream is gone and the send rejects,
    // so a message logged after that goes to the standalone stream instead.
    sendNotification({ method: "notifications/message", params })
      .catch(() => this.#server.sendLoggingMessage(params))
      .catch((error: unknown) => {
        this.#logger.error(
          `[FastMCP error] failed to send ${level} log notification.\n\n${
            error instanceof Error ? error.stack : JSON.stringify(error)
          }`,
        );
      });
  }

  /**
   * A gateway can start a stdio server long before any client connects and
   * forward the first initialize only then, after #setUpSession stopped
   * waiting for it. Finish the setup when that client initializes.
   */
  #setUpLateClient(streamableHttp: boolean) {
    const finish = () => {
      const capabilities = this.#server.getClientCapabilities();

      // A repeated initialized must not start a second ping, and one sent
      // without initialize has no capabilities to act on. Nothing would clear
      // a ping started after the session closed.
      if (
        !capabilities ||
        this.#clientCapabilities ||
        this.#connectionState === "closed"
      ) {
        return;
      }

      this.#clientCapabilities = capabilities;
      void this.#loadRoots(streamableHttp);
      this.#startPing();
    };

    const oninitialized = this.#server.oninitialized;

    this.#server.oninitialized = () => {
      oninitialized?.();
      finish();
    };

    // The client may have initialized after the poll's last check.
    finish();
  }

  async #setUpSession(streamableHttp: boolean) {
    // Skipped in stateless mode: a session there serves one request, and the
    // initialize that carried the client's capabilities was handled by a
    // different session, so polling can only ever time out and warn — once
    // per request.
    if (!this.#stateless) {
      let attempt = 0;
      const maxAttempts = 10;
      const retryDelay = 100;

      while (attempt++ < maxAttempts) {
        const capabilities = this.#server.getClientCapabilities();

        if (capabilities) {
          this.#clientCapabilities = capabilities;
          break;
        }

        await delay(retryDelay);

        // A session closed before the client initialized won't hear from it.
        if (this.#connectionState === "closed") {
          return;
        }
      }

      if (!this.#clientCapabilities) {
        this.#logger.warn(
          `[FastMCP warning] could not infer client capabilities after ${maxAttempts} attempts. Connection may be unstable.`,
        );
      }
    }

    // The session may have been closed while it waited.
    if (this.#connectionState === "closed") {
      return;
    }

    if (streamableHttp) {
      // Not awaited, so `ready` does not depend on it: see #loadRoots.
      void this.#loadRoots(true);
    } else {
      await this.#loadRoots(false);

      // The client may hang up while it is asked for its roots.
      if (this.#abortController.signal.aborted) {
        return;
      }
    }

    if (this.#clientCapabilities) {
      this.#startPing();
    }

    // Mark connection as ready and emit event
    this.#connectionState = "ready";
    this.emit("ready");

    if (!this.#stateless && !this.#clientCapabilities) {
      this.#setUpLateClient(streamableHttp);
    }
  }

  #startPing() {
    const pingConfig = this.#getPingConfig();

    if (pingConfig.enabled) {
      this.#pingInterval = setInterval(async () => {
        if (this.#pingInFlight) {
          return;
        }

        this.#pingInFlight = true;

        try {
          await this.#server.ping();
        } catch {
          // The reason we are not emitting an error here is because some clients
          // seem to not respond to the ping request, and we don't want to crash the server,
          // e.g., https://github.com/punkpeye/fastmcp/issues/38.
          const logLevel = pingConfig.logLevel;

          if (logLevel === "debug") {
            this.#logger.debug("[FastMCP debug] server ping failed");
          } else if (logLevel === "warning") {
            this.#logger.warn(
              "[FastMCP warning] server is not responding to ping",
            );
          } else if (
            LOGGING_LEVEL_SEVERITY[logLevel] >= LOGGING_LEVEL_SEVERITY.error
          ) {
            this.#logger.error(
              "[FastMCP error] server is not responding to ping",
            );
          } else {
            this.#logger.info("[FastMCP info] server ping failed");
          }
        } finally {
          this.#pingInFlight = false;
        }
      }, pingConfig.intervalMs);
    }
  }

  /**
   * Periodically writes to the response stream of an in-flight tool call, so an
   * idle-connection timeout (proxy, load balancer) does not close it while a
   * long-running tool produces no output of its own.
   *
   * The notification is related to the tool call, so it travels on that
   * request's own stream, which is the only server-to-client route that exists
   * when running stateless.
   *
   * It is deliberately not filtered against the level the client set with
   * `logging/setLevel`, unlike the `log` object a tool is handed: its job is to
   * put bytes on the stream, and a client that asked for `error` only would
   * otherwise switch off a feature the server opted into. Raise
   * `streamKeepalive.logLevel` if the level it uses matters to you.
   *
   * @returns a function that stops the keepalive.
   */
  #startStreamKeepalive(
    extra: Pick<
      RequestHandlerExtra<ServerRequest, ServerNotification>,
      "sendNotification" | "signal"
    >,
    toolName: string,
  ): () => void {
    const config = this.#streamKeepaliveConfig;

    if (!config?.enabled || extra.signal?.aborted) {
      return () => {};
    }

    const intervalMs = usableTimerDelay(
      config.intervalMs,
      STREAM_KEEPALIVE_DEFAULT_INTERVAL_MS,
    );

    const timer = setInterval(() => {
      extra
        .sendNotification({
          method: "notifications/message",
          params: {
            data: { message: `keepalive while '${toolName}' is running` },
            level: config.logLevel ?? "debug",
            logger: STREAM_KEEPALIVE_LOGGER,
          },
        })
        .catch((error: unknown) => {
          // Left running: the caller stops it when the request finishes, and a
          // transient write failure should not silence the connection.
          this.#logger.debug(
            `[FastMCP debug] stream keepalive for '${toolName}' failed:`,
            error instanceof Error ? error.message : String(error),
          );
        });
    }, intervalMs);

    timer.unref?.();

    const stop = () => {
      clearInterval(timer);
      extra.signal?.removeEventListener("abort", stop);
    };

    // A cancelled or disconnected request stops waiting for the tool, so the
    // keepalive must not outlive the abort.
    extra.signal?.addEventListener("abort", stop, { once: true });

    return stop;
  }

  async #validateStructuredContent(
    tool: Tool<T>,
    value: Record<string, unknown>,
    toolName: string,
  ): Promise<Record<string, unknown>> {
    if (!tool.outputSchema) {
      return value;
    }

    const parsed = await tool.outputSchema["~standard"].validate(value);

    if (parsed.issues) {
      throw new UserError(
        `Tool '${toolName}' structured output validation failed: ${this.#formatSchemaIssues(parsed.issues)}. Please check the result matches the tool's outputSchema.`,
      );
    }

    return parsed.value as Record<string, unknown>;
  }

  /**
   * When `start()` streams responses, a sampling or elicitation request made
   * while a tool, prompt, or resource handler is running goes out on that
   * request's own SSE stream, so it reaches a client that never opened the
   * optional standalone GET stream. A JSON response cannot carry it, and a
   * transport passed to `connect()` does not say which mode it uses, so those
   * keep the session's standalone stream. A caller-supplied `relatedRequestId`
   * is left alone.
   */
  #withRelatedRequestId(options?: RequestOptions): RequestOptions | undefined {
    if (options?.relatedRequestId !== undefined) {
      return options;
    }

    const relatedRequestId = this.#relatedRequestIds.getStore();

    if (this.#enableJsonResponse !== false || relatedRequestId === undefined) {
      return options;
    }

    return { ...options, relatedRequestId };
  }

  private addPrompt(inputPrompt: InputPrompt<T>) {
    const completers: Record<string, ArgumentValueCompleter<T>> = Object.create(
      null,
    );
    const enums: Record<string, string[]> = Object.create(null);
    const fuseInstances: Record<string, Fuse<string>> = Object.create(null);

    for (const argument of inputPrompt.arguments ?? []) {
      if (argument.complete) {
        completers[argument.name] = argument.complete;
      }

      if (argument.enum) {
        enums[argument.name] = argument.enum;
        fuseInstances[argument.name] = new Fuse(argument.enum, {
          // How far into a value a match may start: `threshold * distance`
          // characters. The default of 100 drops even an exact match after
          // character 30, such as the file name at the end of a path.
          distance: 1000,
          includeScore: true,
          threshold: 0.3, // More flexible matching!
        });
      }
    }

    const prompt: Prompt<T> = {
      ...inputPrompt,
      complete: async (name, value, auth, ...contextArgs) => {
        if (completers[name]) {
          return await completers[name](value, auth, ...contextArgs);
        }

        if (inputPrompt.complete) {
          return await inputPrompt.complete(name, value, auth, ...contextArgs);
        }

        if (fuseInstances[name]) {
          // An empty query yields no fuzzy matches, so a client asking for
          // completions before the user has typed anything would see nothing.
          // Offer the full enum instead — it is the set of valid values, and
          // the central cap trims it to the MCP limit if it is large.
          if (value === "") {
            const values = enums[name];

            return {
              total: values.length,
              values,
            };
          }

          const result = fuseInstances[name].search(value);

          return {
            total: result.length,
            values: result.map((item) => item.item),
          };
        }

        return {
          values: [],
        };
      },
    };

    this.#prompts.set(prompt.name, prompt);
  }

  private addResource(inputResource: Resource<T>) {
    this.#resources.set(inputResource.uri, inputResource);
  }

  private addResourceTemplate(inputResourceTemplate: InputResourceTemplate<T>) {
    const completers: Record<string, ArgumentValueCompleter<T>> = Object.create(
      null,
    );

    for (const argument of inputResourceTemplate.arguments ?? []) {
      if (argument.complete) {
        completers[argument.name] = argument.complete;
      }
    }

    const resourceTemplate: ResourceTemplate<T> = {
      ...inputResourceTemplate,
      complete: async (name, value, auth, ...contextArgs) => {
        if (completers[name]) {
          return await completers[name](value, auth, ...contextArgs);
        }

        if (inputResourceTemplate.complete) {
          return await inputResourceTemplate.complete(
            name,
            value,
            auth,
            ...contextArgs,
          );
        }

        return {
          values: [],
        };
      },
    };

    this.#resourceTemplates.set(resourceTemplate.name, resourceTemplate);
  }

  private setupCompleteHandlers() {
    this.#server.setRequestHandler(CompleteRequestSchema, async (request) => {
      const { context } = request.params;
      const contextArgs: [context?: CompletionContext] =
        context === undefined ? [] : [context];

      if (request.params.ref.type === "ref/prompt") {
        const ref = request.params.ref;

        const prompt = "name" in ref && this.#prompts.get(ref.name);

        if (!prompt) {
          throw new McpError(
            ErrorCode.InvalidParams,
            `Unknown prompt: ${ref.name}`,
          );
        }

        if (!prompt.complete) {
          throw new UnexpectedStateError("Prompt does not support completion", {
            request,
          });
        }

        let completed: Completion;

        try {
          completed = await prompt.complete(
            request.params.argument.name,
            request.params.argument.value,
            this.#auth,
            ...contextArgs,
          );
        } catch (error) {
          if (error instanceof McpError) {
            throw error;
          }

          // An error's own numeric `code` would otherwise become the JSON-RPC
          // error code: report it as an internal error, as a failed load is.
          const errorMessage =
            error instanceof Error ? error.message : String(error);
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to complete prompt '${ref.name}': ${errorMessage}`,
          );
        }

        const completion = capCompletionValues(
          CompletionZodSchema.parse(completed),
        );

        return {
          completion,
        };
      }

      if (request.params.ref.type === "ref/resource") {
        const ref = request.params.ref;

        const resource =
          "uri" in ref &&
          Array.from(this.#resourceTemplates.values()).find(
            (resource) => resource.uriTemplate === ref.uri,
          );

        if (!resource) {
          throw new McpError(
            ErrorCode.InvalidParams,
            `Unknown resource template: ${ref.uri}`,
          );
        }

        if (!("uriTemplate" in resource)) {
          throw new UnexpectedStateError("Unexpected resource");
        }

        if (!resource.complete) {
          throw new UnexpectedStateError(
            "Resource does not support completion",
            {
              request,
            },
          );
        }

        let completed: Completion;

        try {
          completed = await resource.complete(
            request.params.argument.name,
            request.params.argument.value,
            this.#auth,
            ...contextArgs,
          );
        } catch (error) {
          if (error instanceof McpError) {
            throw error;
          }

          // An error's own numeric `code` would otherwise become the JSON-RPC
          // error code: report it as an internal error, as a failed load is.
          const errorMessage =
            error instanceof Error ? error.message : String(error);
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to complete resource template '${ref.uri}': ${errorMessage}`,
          );
        }

        const completion = capCompletionValues(
          CompletionZodSchema.parse(completed),
        );

        return {
          completion,
        };
      }

      throw new UnexpectedStateError("Unexpected completion request", {
        request,
      });
    });
  }

  private setupErrorHandling() {
    this.#server.onerror = (error) => {
      this.#logger.error("[FastMCP error]", error);
    };

    // Covers the client that hangs up rather than closing politely: `close()`
    // never runs in that case, but the transport still reports the loss.
    this.#server.onclose = () => {
      this.#abortSession();
    };
  }

  private setupLoggingHandlers() {
    this.#server.setRequestHandler(SetLevelRequestSchema, (request) => {
      this.#loggingLevel = request.params.level;

      return {};
    });
  }

  private setupPromptHandlers() {
    let cachedPromptsList: ListPromptsResult["prompts"] | null = null;

    this.#server.setRequestHandler(ListPromptsRequestSchema, async () => {
      if (cachedPromptsList) {
        return {
          prompts: cachedPromptsList,
        };
      }

      cachedPromptsList = Array.from(this.#prompts.values()).map((prompt) => {
        return {
          arguments: prompt.arguments,
          complete: prompt.complete,
          description: prompt.description,
          name: prompt.name,
        };
      });

      return {
        prompts: cachedPromptsList,
      };
    });

    this.#server.setRequestHandler(
      GetPromptRequestSchema,
      async (request, extra) => {
        const prompt = this.#prompts.get(request.params.name);

        if (!prompt) {
          throw new McpError(
            ErrorCode.InvalidParams,
            `Unknown prompt: ${request.params.name}`,
          );
        }

        const args = request.params.arguments;

        for (const arg of prompt.arguments ?? []) {
          if (arg.required && !(args && Object.hasOwn(args, arg.name))) {
            throw new McpError(
              ErrorCode.InvalidParams,
              `Prompt '${request.params.name}' requires argument '${arg.name}': ${
                arg.description || "No description provided"
              }`,
            );
          }
        }

        let result: Awaited<ReturnType<Prompt<T>["load"]>>;

        try {
          result = await this.#runRelatedRequest(
            extra.requestId,
            extra.signal,
            () =>
              prompt.load(
                args ?? {},
                this.#auth,
                this.#createLoadContext(
                  request.params?._meta,
                  extra.sendNotification,
                  extra.requestId,
                  extra.signal,
                ),
              ),
          );
        } catch (error) {
          if (error instanceof McpError) {
            throw error;
          }

          const errorMessage =
            error instanceof Error ? error.message : String(error);
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to load prompt '${request.params.name}': ${errorMessage}`,
          );
        }

        if (typeof result === "string") {
          return {
            description: prompt.description,
            messages: [
              {
                content: { text: result, type: "text" },
                role: "user",
              },
            ],
          };
        } else {
          return {
            ...(result._meta !== undefined && { _meta: result._meta }),
            description: prompt.description,
            messages: result.messages,
          };
        }
      },
    );
  }

  private setupResourceHandlers() {
    let cachedResourcesList: ListResourcesResult["resources"] | null = null;

    this.#server.setRequestHandler(ListResourcesRequestSchema, async () => {
      if (cachedResourcesList) {
        return {
          resources: cachedResourcesList,
        };
      }

      cachedResourcesList = Array.from(this.#resources.values()).map(
        (resource) => ({
          description: resource.description,
          mimeType: resource.mimeType,
          name: resource.name,
          uri: resource.uri,
        }),
      );

      return {
        resources: cachedResourcesList,
      };
    });

    this.#server.setRequestHandler(
      ReadResourceRequestSchema,
      async (request, extra) => {
        if ("uri" in request.params) {
          const resource = this.#resources.get(request.params.uri);

          if (!resource) {
            let incompleteTemplate: ResourceTemplate<T> | undefined;
            let incompleteMatch: Record<string, string> | undefined;

            for (const resourceTemplate of this.#resourceTemplates.values()) {
              const uriTemplate = parseURITemplate(
                resourceTemplate.uriTemplate,
              );

              const match = matchUriTemplate(uriTemplate, request.params.uri);

              if (!match) {
                continue;
              }

              if (!hasRequiredTemplateArguments(resourceTemplate, match)) {
                // A query expression still matches a URI that left a required
                // argument out. Keep looking: a later template may serve it.
                incompleteTemplate ??= resourceTemplate;
                incompleteMatch ??= match;
                continue;
              }

              let result: ResourceResult | ResourceResult[];

              try {
                result = await this.#runRelatedRequest(
                  extra.requestId,
                  extra.signal,
                  () =>
                    resourceTemplate.load(
                      match,
                      this.#auth,
                      this.#createLoadContext(
                        request.params?._meta,
                        extra.sendNotification,
                        extra.requestId,
                        extra.signal,
                      ),
                    ),
                );
              } catch (error) {
                if (error instanceof McpError) {
                  throw error;
                }

                const errorMessage =
                  error instanceof Error ? error.message : String(error);
                throw new McpError(
                  ErrorCode.InternalError,
                  `Failed to load resource '${resourceTemplate.name}' (${request.params.uri}): ${errorMessage}`,
                  { uri: request.params.uri },
                );
              }

              const resources = Array.isArray(result) ? result : [result];
              return {
                contents: resources.map((resource) => ({
                  ...resource,
                  description: resourceTemplate.description,
                  mimeType: resource.mimeType ?? resourceTemplate.mimeType,
                  name: resourceTemplate.name,
                  // The URI asked for. Refilling the template from `match` can
                  // spell it differently: `{path}` refills `a,b` as `a%2Cb`.
                  uri: resource.uri ?? request.params.uri,
                })),
              };
            }

            if (incompleteTemplate && incompleteMatch) {
              assertTemplateArguments(incompleteTemplate, incompleteMatch);
            }

            // SEP-2164: a resource that does not exist is -32602 (Invalid
            // params) with the requested URI in `data`, which is what the
            // conformance suite checks for.
            throw new McpError(
              ErrorCode.InvalidParams,
              `Resource not found: '${request.params.uri}'. Available resources: ${
                Array.from(this.#resources.values())
                  .map((r) => r.uri)
                  .join(", ") || "none"
              }`,
              { uri: request.params.uri },
            );
          }

          if (!("uri" in resource)) {
            throw new UnexpectedStateError("Resource does not support reading");
          }

          let maybeArrayResult: Awaited<ReturnType<Resource<T>["load"]>>;

          try {
            maybeArrayResult = await this.#runRelatedRequest(
              extra.requestId,
              extra.signal,
              () =>
                resource.load(
                  this.#auth,
                  this.#createLoadContext(
                    request.params?._meta,
                    extra.sendNotification,
                    extra.requestId,
                    extra.signal,
                  ),
                ),
            );
          } catch (error) {
            if (error instanceof McpError) {
              throw error;
            }

            const errorMessage =
              error instanceof Error ? error.message : String(error);
            throw new McpError(
              ErrorCode.InternalError,
              `Failed to load resource '${resource.name}' (${resource.uri}): ${errorMessage}`,
              {
                uri: resource.uri,
              },
            );
          }

          const resourceResults = Array.isArray(maybeArrayResult)
            ? maybeArrayResult
            : [maybeArrayResult];

          return {
            contents: resourceResults.map((result) => ({
              ...result,
              mimeType: result.mimeType ?? resource.mimeType,
              name: resource.name,
              uri: result.uri ?? resource.uri,
            })),
          };
        }

        throw new UnexpectedStateError("Unknown resource request", {
          request,
        });
      },
    );
  }

  private setupResourceSubscriptionHandlers() {
    this.#server.setRequestHandler(SubscribeRequestSchema, (request) => {
      this.#subscriptions.add(request.params.uri);

      return {};
    });

    this.#server.setRequestHandler(UnsubscribeRequestSchema, (request) => {
      this.#subscriptions.delete(request.params.uri);

      return {};
    });
  }

  private setupResourceTemplateHandlers() {
    let cachedResourceTemplatesList:
      | ListResourceTemplatesResult["resourceTemplates"]
      | null = null;

    this.#server.setRequestHandler(
      ListResourceTemplatesRequestSchema,
      async () => {
        if (cachedResourceTemplatesList) {
          return {
            resourceTemplates: cachedResourceTemplatesList,
          };
        }

        cachedResourceTemplatesList = Array.from(
          this.#resourceTemplates.values(),
        ).map((resourceTemplate) => ({
          description: resourceTemplate.description,
          mimeType: resourceTemplate.mimeType,
          name: resourceTemplate.name,
          uriTemplate: resourceTemplate.uriTemplate,
        }));

        return {
          resourceTemplates: cachedResourceTemplatesList,
        };
      },
    );
  }

  private setupRootsHandlers() {
    if (this.#rootsConfig?.enabled === false) {
      this.#logger.debug(
        "[FastMCP debug] roots capability explicitly disabled via config",
      );
      return;
    }

    // Only set up roots notification handling if the server supports it
    if (typeof this.#server.listRoots === "function") {
      this.#server.setNotificationHandler(
        RootsListChangedNotificationSchema,
        () => {
          const generation = ++this.#rootsRefreshGeneration;

          this.#server
            .listRoots()
            .then((roots) => {
              if (this.#connectionState === "closed") {
                return;
              }

              this.#applyRoots(generation, roots.roots, true);
            })
            .catch((error) => {
              if (
                error instanceof McpError &&
                error.code === ErrorCode.MethodNotFound
              ) {
                this.#logger.debug(
                  "[FastMCP debug] listRoots method not supported by client",
                );
              } else {
                this.#logger.error(
                  `[FastMCP error] received error listing roots.\n\n${
                    error instanceof Error ? error.stack : JSON.stringify(error)
                  }`,
                );
              }
            });
        },
      );
    } else {
      this.#logger.debug(
        "[FastMCP debug] roots capability not available, not setting up notification handler",
      );
    }
  }

  private setupToolHandlers(tools: Tool<T>[]) {
    this.#visibleTools = tools;
    const toolsMap = new Map(tools.map((tool) => [tool.name, tool]));
    let cachedToolsList: ListToolsResult["tools"] | null = null;

    this.#server.setRequestHandler(ListToolsRequestSchema, async () => {
      if (cachedToolsList) {
        return {
          tools: cachedToolsList,
        };
      }
      const listedTools = await Promise.all(
        tools.map(async (tool) => {
          // A schema with no JSON Schema form (Date, BigInt, a valibot
          // transform) throws here; keep that from failing the whole list.
          let inputSchema: JsonSchema;
          try {
            inputSchema = tool.parameters
              ? strictInputSchema(
                  tool.parameters["~standard"].vendor === "zod" &&
                    "_zod" in tool.parameters
                    ? zodInputSchema(tool.parameters as z.ZodType, "draft-7")
                    : await toJsonSchema(tool.parameters),
                )
              : {
                  additionalProperties: false,
                  properties: {},
                  type: "object",
                };
          } catch (error) {
            this.#logger.warn(
              `[FastMCP warning] Tool '${tool.name}' parameters cannot be converted to JSON Schema; advertising a generic object schema.`,
              error,
            );
            inputSchema = { type: "object" };
          }
          if (inputSchema.type !== "object") {
            this.#logger.warn(
              `[FastMCP warning] Tool '${tool.name}' parameters must describe an object. Omitting the tool from tools/list.`,
            );
            return undefined;
          }

          let outputSchema: JsonSchema | undefined;
          if (tool.outputSchema) {
            try {
              outputSchema = objectRootSchema(
                withUnicodePatterns(await outputJsonSchema(tool.outputSchema)),
              );
            } catch (error) {
              this.#logger.warn(
                `[FastMCP warning] Tool '${tool.name}' outputSchema cannot be converted to JSON Schema; advertising the tool without it.`,
                error,
              );
            }
            if (outputSchema && outputSchema.type !== "object") {
              this.#logger.warn(
                `[FastMCP warning] Tool '${tool.name}' outputSchema must describe an object. Omitting the tool from tools/list.`,
              );
              return undefined;
            }
          }

          return {
            annotations: tool.annotations,
            description: tool.description,
            inputSchema: inputSchema as SDKTool["inputSchema"],
            name: tool.name,
            ...(outputSchema && {
              outputSchema: outputSchema as SDKTool["outputSchema"],
            }),
            // Pass through _meta for MCP ext-apps UI support (issue #229)
            ...(tool._meta && { _meta: tool._meta }),
          };
        }),
      );
      cachedToolsList = listedTools.filter((tool) => tool !== undefined);

      return {
        tools: cachedToolsList,
      };
    });

    this.#server.setRequestHandler(
      CallToolRequestSchema,
      async (request, extra) => {
        const tool = toolsMap.get(request.params.name);

        if (!tool) {
          // The method exists; the tool named in its params does not. The
          // specification's example for this case is a -32602 (Invalid params)
          // protocol error.
          throw new McpError(
            ErrorCode.InvalidParams,
            `Unknown tool: ${request.params.name}`,
          );
        }

        const challenge = this.#scopeChallenge(tool);

        if (challenge) {
          // Over HTTP the call was already answered with a 403 before it got
          // here (see `scopeChallengeFor`). Other transports have no status
          // to set, so the same challenge comes back as a JSON-RPC error.
          throw new McpError(
            INSUFFICIENT_SCOPE_ERROR_CODE,
            challenge.description,
            { error: "insufficient_scope", required_scopes: challenge.scopes },
          );
        }

        // `arguments` is optional in the request schema, and leaving it out
        // means no arguments: the empty object. A tool without a schema gets
        // the object as sent, as on EdgeFastMCP. A schema whose properties are
        // all optional still rejects `undefined`, so it validates this too.
        let args: unknown = request.params.arguments ?? {};

        if (tool.parameters) {
          let parsed: StandardSchemaV1.Result<unknown>;

          try {
            parsed = await tool.parameters["~standard"].validate(args);
          } catch (error) {
            if (error instanceof McpError) {
              throw error;
            }

            // An error's own numeric `code` would otherwise become the JSON-RPC
            // error code: report it as an internal error, as EdgeFastMCP does.
            const errorMessage =
              error instanceof Error ? error.message : String(error);
            throw new McpError(
              ErrorCode.InternalError,
              `Tool '${request.params.name}' parameter validation failed: ${errorMessage}`,
            );
          }

          if (parsed.issues) {
            const friendlyErrors = this.#formatSchemaIssues(parsed.issues);

            // The specification lists input validation errors as tool
            // execution errors, so the model can read them and retry.
            return {
              content: [
                {
                  text: `Tool '${request.params.name}' parameter validation failed: ${friendlyErrors}. Please check the parameter types and values according to the tool's schema.`,
                  type: "text",
                },
              ],
              isError: true,
            };
          }

          args = parsed.value;
        }

        const progressToken = request.params?._meta?.progressToken;

        let result: ContentResult;

        // Aborted when this call times out. Kept separate from the sources
        // below so the timer that drives it can still be cleared the moment
        // the tool settles — a fired-and-forgotten timeout would abort the
        // signal after a successful call and run the tool's cleanup for it.
        const timeoutAbort = new AbortController();

        // `AbortSignal.any()` avoids manual listeners on the long-lived sources.
        // Forward only while this call is active, so a completed call's signal
        // stays active when its session closes. The outer finally detaches the
        // forwarding listener even when execute throws synchronously.
        const sourceSignal = AbortSignal.any([
          timeoutAbort.signal,
          this.#abortController.signal,
          // Only ever aborted for an explicit `notifications/cancelled`; the
          // session signal above is what covers a client that simply left.
          ...(extra.signal ? [extra.signal] : []),
        ]);
        const callAbort = new AbortController();
        const forwardAbort = () => callAbort.abort(sourceSignal.reason);
        sourceSignal.addEventListener("abort", forwardAbort, { once: true });
        if (sourceSignal.aborted) {
          forwardAbort();
        }
        const signal = callAbort.signal;

        const sendNotification: typeof extra.sendNotification = async (
          notification,
        ) => {
          if (sourceSignal.aborted) {
            return;
          }

          try {
            await extra.sendNotification(notification);
          } catch (error) {
            // Do not retry a log on the standalone stream after an abort.
            if (!sourceSignal.aborted) {
              throw error;
            }
          }
        };

        let toolSettled = false;
        try {
          const reportProgress = async (progress: Progress) => {
            // Progress notifications must reference the progressToken supplied by
            // the client in the initiating request. If the client did not request
            // progress, there is nothing to associate the update with, and sending
            // a notification without a token produces an invalid message.
            if (toolSettled || progressToken === undefined) {
              return;
            }

            try {
              // Send via the request-scoped notifier so the SDK tags the message with
              // this call's relatedRequestId. Without it, the notification has no request
              // to attach to and falls back to the standalone GET SSE stream — which
              // doesn't exist for stateless HTTP transports, so it's silently dropped.
              await sendNotification({
                method: "notifications/progress",
                params: {
                  ...progress,
                  progressToken,
                },
              });

              if (this.#needsEventLoopFlush) {
                await new Promise((resolve) => setImmediate(resolve));
              }
            } catch (progressError) {
              this.#logger.warn(
                `[FastMCP warning] Failed to report progress for tool '${request.params.name}':`,
                progressError instanceof Error
                  ? progressError.message
                  : String(progressError),
              );
            }
          };

          const log = this.#createLog(sendNotification);

          // Create a promise for tool execution
          // Streams partial results while a tool is still executing
          // Enables progressive rendering and real-time feedback
          const streamContent = async (content: Content | Content[]) => {
            if (toolSettled) {
              return;
            }

            const contentArray = Array.isArray(content) ? content : [content];

            try {
              // Request-scoped for the same reason as reportProgress above:
              // without a relatedRequestId this falls back to the standalone
              // GET SSE stream, which stateless HTTP transports never have.
              await sendNotification({
                method: "notifications/tool/streamContent",
                params: {
                  content: contentArray,
                  toolName: request.params.name,
                },
              });

              if (this.#needsEventLoopFlush) {
                await new Promise((resolve) => setImmediate(resolve));
              }
            } catch (streamError) {
              this.#logger.warn(
                `[FastMCP warning] Failed to stream content for tool '${request.params.name}':`,
                streamError instanceof Error
                  ? streamError.message
                  : String(streamError),
              );
            }
          };

          if (this.#onToolCall) {
            await this.#onToolCall({
              arguments: (args ?? {}) as Record<string, unknown>,
              toolName: request.params.name,
            });
          }

          const executeToolPromise = Promise.resolve(
            this.#runRelatedRequest(extra.requestId, signal, () =>
              tool.execute(args, {
                client: {
                  version: this.#server.getClientVersion(),
                },
                elicit: this.#createElicit(extra.requestId, signal),
                log,
                reportProgress,
                requestId:
                  typeof request.params?._meta?.requestId === "string"
                    ? request.params._meta.requestId
                    : undefined,
                session: this.#auth,
                sessionId: this.sessionId,
                signal,
                streamContent,
              }),
            ),
          );

          // Started only once execute has returned a promise, so a tool that
          // throws synchronously cannot leave a timer behind.
          const stopStreamKeepalive = this.#startStreamKeepalive(
            { sendNotification, signal },
            request.params.name,
          );

          let timeoutId: ReturnType<typeof setTimeout> | undefined;

          if (tool.timeoutMs && !signal.aborted) {
            // Node turns a negative delay into 1 ms, so a tool that finishes
            // inside that window still succeeds. A negative timeoutMs is an
            // already-elapsed deadline: abort before the race, matching the
            // fetch helpers' immediate timeout.
            const timeoutMs =
              tool.timeoutMs < 0
                ? 0
                : Math.min(tool.timeoutMs, MAX_TIMER_DELAY_MS);
            const fireTimeout = () => {
              timeoutAbort.abort(
                new UserError(
                  `Tool '${request.params.name}' timed out after ${tool.timeoutMs}ms. Consider increasing timeoutMs or optimizing the tool implementation.`,
                ),
              );
            };

            if (timeoutMs === 0) {
              fireTimeout();
            } else {
              timeoutId = setTimeout(fireTimeout, timeoutMs);
            }
          }

          let stopWaitingForAbort = () => {};
          const aborted = new Promise<never>((_, reject) => {
            const onAbort = () => reject(signal.reason);
            stopWaitingForAbort = () =>
              signal.removeEventListener("abort", onAbort);
            signal.addEventListener("abort", onAbort, { once: true });
            if (signal.aborted) {
              onAbort();
            }
          });

          // When both have settled, Promise.race takes the first, so an abort
          // that landed before the wait wins over a tool that already
          // returned. The race still handles a rejection of the tool's promise.
          const maybeStringResult = (await Promise.race([
            aborted,
            executeToolPromise,
          ]).finally(() => {
            toolSettled = true;
            clearTimeout(timeoutId);
            stopWaitingForAbort();
            stopStreamKeepalive();
          })) as
            | AudioContent
            | ContentResult
            | ImageContent
            | null
            | Record<string, unknown>
            | ResourceContent
            | ResourceLink
            | string
            | TextContent
            | undefined;

          // Without this test, we are running into situations where the last progress update is not reported.
          // See the 'reports multiple progress updates without buffering' test in FastMCP.test.ts before refactoring.
          await delay(1);

          if (maybeStringResult === undefined || maybeStringResult === null) {
            result = ContentResultZodSchema.parse({
              content: [],
            });
          } else if (typeof maybeStringResult === "string") {
            result = ContentResultZodSchema.parse({
              content: [{ text: maybeStringResult, type: "text" }],
            });
          } else if (
            "content" in maybeStringResult &&
            Array.isArray(maybeStringResult.content) &&
            (!tool.outputSchema ||
              (ContentResultZodSchema.safeParse(maybeStringResult).success &&
                (maybeStringResult.content.length > 0 ||
                  maybeStringResult.structuredContent !== undefined ||
                  maybeStringResult.isError === true)))
          ) {
            // Explicit ContentResult: the tool returned MCP content directly
            // (`{ content: [...], structuredContent? }`), so it takes precedence
            // over outputSchema and a tool can ship custom content blocks
            // alongside its structured payload. When an outputSchema is
            // declared, only claim the value if it really parses as a
            // ContentResult — otherwise an array-valued `content` field in the
            // structured payload itself would be misread as content blocks.
            // An empty `content` parses as one too, but with neither
            // structuredContent nor isError it could only fail below: it is
            // the payload's own list, empty.
            result = ContentResultZodSchema.parse(maybeStringResult);
            if (result.structuredContent !== undefined && tool.outputSchema) {
              result.structuredContent = await this.#validateStructuredContent(
                tool,
                result.structuredContent,
                request.params.name,
              );
            } else if (
              tool.outputSchema &&
              result.isError === undefined &&
              result._meta === undefined
            ) {
              // A bare list of valid MCP blocks may itself be the payload.
              // Require the schema to keep `content`: an object schema can
              // silently strip it and validate the empty object instead.
              const parsed =
                await tool.outputSchema["~standard"].validate(
                  maybeStringResult,
                );
              if (
                !parsed.issues &&
                typeof parsed.value === "object" &&
                parsed.value !== null &&
                "content" in parsed.value
              ) {
                result = structuredResult(parsed.value);
              }
            }
          } else if (tool.outputSchema) {
            // A tool that declares an outputSchema returns its structured
            // payload directly, so outputSchema wins over the `type`/`content`
            // shorthands below. Without this precedence a payload whose
            // top-level shape happens to carry a `type` key (the common
            // discriminated-union case) or a `content` key would be misrouted
            // as MCP content and never surface as structuredContent.
            const structuredContent = await this.#validateStructuredContent(
              tool,
              maybeStringResult,
              request.params.name,
            );
            result = structuredResult(structuredContent);
          } else if ("type" in maybeStringResult) {
            result = ContentResultZodSchema.parse({
              content: [maybeStringResult],
            });
          } else {
            result = ContentResultZodSchema.parse(maybeStringResult);
          }

          // Clients reject a successful result without structuredContent once
          // the tool advertises an outputSchema, so report it as a tool error.
          if (
            tool.outputSchema &&
            result.structuredContent === undefined &&
            !result.isError
          ) {
            throw new UserError(
              `Tool '${request.params.name}' returned no structured content. Please return a value that matches the tool's outputSchema.`,
            );
          }
        } catch (error) {
          // A synchronous execute throw skips the race's cleanup.
          toolSettled = true;

          // The client needs the code and the elicitations in `data` to send
          // the user to the URL, and a tool error carries neither.
          if (
            error instanceof McpError &&
            error.code === ErrorCode.UrlElicitationRequired
          ) {
            throw error;
          }

          if (error instanceof UserError) {
            let structuredContent = error.extras;
            if (structuredContent && tool.outputSchema) {
              try {
                structuredContent = await this.#validateStructuredContent(
                  tool,
                  structuredContent,
                  request.params.name,
                );
              } catch {
                // Preserve the original error message if its extras cannot be
                // validated: clients validate structured content even for errors.
                structuredContent = undefined;
              }
            }

            return {
              content: [{ text: error.message, type: "text" }],
              isError: true,
              ...(structuredContent ? { structuredContent } : {}),
            };
          }

          const errorMessage =
            error instanceof Error ? error.message : String(error);
          return {
            content: [
              {
                text: `Tool '${request.params.name}' execution failed: ${errorMessage}`,
                type: "text",
              },
            ],
            isError: true,
          };
        } finally {
          sourceSignal.removeEventListener("abort", forwardAbort);
        }

        return result;
      },
    );
  }
}

/**
 * Converts camelCase to snake_case for OAuth endpoint responses
 */
function camelToSnakeCase(str: string): string {
  return str.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
}

/**
 * Converts an object with camelCase keys to snake_case keys
 */
function convertObjectToSnakeCase(
  obj: Record<string, unknown>,
): Record<string, unknown> {
  const result: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(obj)) {
    const snakeKey = camelToSnakeCase(key);
    result[snakeKey] = value;
  }

  return result;
}

/**
 * The cookies a Node request carries, as headers for the web `Request` handed
 * to the OAuth proxy: a consent request is bound to its browser by a cookie.
 */
function cookieHeaders(req: http.IncomingMessage): Record<string, string> {
  return req.headers.cookie ? { cookie: req.headers.cookie } : {};
}

/**
 * Whether the address a server is bound to is on this machine alone:
 * `localhost`, a name under it, or a loopback address, however it is spelled.
 */
function isLoopbackHost(host: string): boolean {
  let name: string;

  try {
    // The URL parser writes an address one way: `127.1` and `0x7f.0.0.1` as
    // `127.0.0.1`, `0:0:0:0:0:0:0:1` as `[::1]`.
    name = new URL(`http://${urlHost(host)}`).hostname;
  } catch {
    return false;
  }

  // A name may end with the dot of the root zone.
  return isLoopbackHostname(name.replace(/\.$/, ""));
}

/**
 * Whether a host name, as the URL parser writes it, is on this machine alone.
 */
function isLoopbackHostname(name: string): boolean {
  return (
    name === "localhost" ||
    name.endsWith(".localhost") ||
    /^127\.\d+\.\d+\.\d+$/.test(name) ||
    name === "[::1]" ||
    // `::ffff:127.0.0.1`, an IPv4 loopback address written for IPv6.
    /^\[::ffff:7f[\da-f]{2}:[\da-f]{1,4}\]$/.test(name)
  );
}

/** Whether `origin` is a page served from this machine. */
function isLoopbackOrigin(origin: string): boolean {
  try {
    return isLoopbackHostname(new URL(origin).hostname);
  } catch {
    return false;
  }
}

/**
 * Whether a handler Hono matched is a route rather than middleware: a route
 * takes the context alone, middleware also takes `next`. A sub-app mounted
 * with `route()` wraps its handlers, so look through the wrapper first.
 */
function isRouteHandler(handler: (...args: never[]) => unknown): boolean {
  const wrapped = (handler as { __COMPOSED_HANDLER?: unknown })
    .__COMPOSED_HANDLER;

  return typeof wrapped === "function"
    ? isRouteHandler(wrapped as (...args: never[]) => unknown)
    : handler.length === 1;
}

/**
 * Whether `transport` is a Streamable HTTP server transport. Duck-typed because
 * mcp-proxy bundles its own copy of the SDK, so `instanceof` would not match.
 */
function isStreamableHttpTransport(transport: Transport): boolean {
  return (
    "handleRequest" in transport &&
    typeof transport.handleRequest === "function"
  );
}

function joinPaths(basePath: "" | `/${string}`, path: string): `/${string}` {
  return `${basePath}${normalizePath(path)}` as `/${string}`;
}

function normalizeBasePath(path: string | undefined): "" | `/${string}` {
  if (!path || path === "/") {
    return "";
  }

  const withLeadingSlash = path.startsWith("/") ? path : `/${path}`;
  const withoutTrailingSlash = withLeadingSlash.replace(/\/+$/, "");

  return withoutTrailingSlash ? (withoutTrailingSlash as `/${string}`) : "";
}

function normalizePath(path: string): `/${string}` {
  return (path.startsWith("/") ? path : `/${path}`) as `/${string}`;
}

/**
 * Reads client credentials from an HTTP Basic `Authorization` header (RFC 6749
 * §2.3.1): `client_id:client_secret`, each form-urlencoded, then base64.
 *
 * Returns `null` when there is no Basic header, and `"malformed"` for one that
 * does not decode to that shape — a failed authentication, not an absent one.
 */
function parseBasicAuthHeader(
  authHeader: string | undefined,
): "malformed" | { clientId: string; clientSecret: string } | null {
  const basicMatch = authHeader?.match(/^Basic\s+(.*)$/i);
  if (!basicMatch) return null;

  const credentials = Buffer.from(basicMatch[1].trim(), "base64").toString(
    "utf-8",
  );
  const separator = credentials.indexOf(":");
  if (separator <= 0) return "malformed";

  try {
    return {
      clientId: decodeURIComponent(credentials.slice(0, separator)),
      clientSecret: decodeURIComponent(credentials.slice(separator + 1)),
    };
  } catch {
    return "malformed";
  }
}

/**
 * Reads a boolean CLI argument or environment variable. An empty value counts
 * as unset, and anything but "true" or "false" throws rather than reading as
 * false.
 */
function parseBooleanSetting(
  value: string | undefined,
  source: string,
): boolean | undefined {
  if (!value) {
    return undefined;
  }

  switch (value.toLowerCase()) {
    case "false":
      return false;
    case "true":
      return true;
    default:
      throw new Error(`${source} must be "true" or "false", got "${value}"`);
  }
}

/**
 * Reads a port from a CLI argument or environment variable. An empty value
 * counts as unset, and anything but a whole number from 0 to 65535 throws
 * rather than being cut down by parseInt, which would read "8080abc" as 8080
 * and "300O" as 300.
 */
function parsePortSetting(
  value: string | undefined,
  source: string,
): number | undefined {
  if (!value) {
    return undefined;
  }

  if (!/^\d+$/.test(value) || Number(value) > 65535) {
    throw new Error(
      `${source} must be a whole number from 0 to 65535, got "${value}"`,
    );
  }

  return Number(value);
}

/**
 * Builds the request URL against `origin` without letting the request-target
 * replace that origin.
 *
 * `new URL(req.url, origin)` reads a leading `//` or `/\` as a scheme-relative
 * reference and an absolute-form target (`http://other/path`) as its own
 * origin. Both let a caller choose `c.req.url`'s host — turning
 * `trimTrailingSlash()` into an open redirect and letting a cross-site request
 * satisfy `csrf()`'s same-origin check — and shift the leading segment off
 * `url.pathname`.
 */
function parseRequestUrl(rawUrl: string | undefined, origin: string): URL {
  const target = rawUrl || "/";

  if (target.startsWith("/")) {
    return new URL(`${origin}${target}`);
  }

  // RFC 9112 §3.2.2: HTTP/1.1 servers accept absolute-form targets, but the
  // request still belongs to `origin`; keep only its path and query.
  if (/^https?:\/\//i.test(target)) {
    const parsed = new URL(target);
    return new URL(`${origin}${parsed.pathname}${parsed.search}`);
  }

  return new URL(`${origin}/${target}`);
}

/**
 * Reads the transport from a CLI argument or environment variable. An empty
 * value counts as unset, and an unknown one throws rather than falling back
 * to stdio.
 */
function parseTransportSetting(
  value: string | undefined,
  source: string,
): "httpStream" | "stdio" | undefined {
  if (!value) {
    return undefined;
  }

  switch (value.toLowerCase()) {
    case "http-stream":
    case "httpstream":
      return "httpStream";
    case "stdio":
      return "stdio";
    default:
      throw new Error(
        `${source} must be "stdio", "httpStream" or "http-stream", got "${value}"`,
      );
  }
}

/**
 * RFC 9728 §3.1: the well-known path goes between the host and the resource's
 * path, so `https://host/mcp` is described at
 * `https://host/.well-known/oauth-protected-resource/mcp`.
 *
 * Matches mcp-proxy's challenge link, which answers most 401s: the scheme is
 * kept for non-http resources such as `mcp://my-server`, whose `origin` is
 * `"null"`, and an unparseable resource falls back instead of throwing.
 */
function protectedResourceMetadataUrl(resource: string): string {
  let url: URL;
  try {
    url = new URL(resource);
  } catch {
    return `${resource}/.well-known/oauth-protected-resource`;
  }
  const path = url.pathname === "/" ? "" : url.pathname;
  url.pathname = `/.well-known/oauth-protected-resource${path}`;
  return url.toString();
}

/**
 * Maximum request body size (in bytes) accepted by the OAuth proxy endpoints
 * (registration, consent and token). These endpoints receive small JSON or
 * form-urlencoded payloads, so 1 MiB is a generous bound that prevents
 * unbounded memory growth from slow or malicious clients.
 */
const OAUTH_PROXY_MAX_BODY_SIZE = 1024 * 1024; // 1 MiB

/**
 * RFC 6749 §5.1 requires `Cache-Control: no-store` and `Pragma: no-cache` on
 * token endpoint responses, and RFC 7591 §3.2.1 requires the same for a
 * registration response carrying `client_secret`. Without them an intermediary
 * proxy or the browser may retain the credential.
 */
const OAUTH_CREDENTIAL_RESPONSE_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Type": "application/json",
  Pragma: "no-cache",
} as const;

/**
 * RFC 6749 §5.2: a client authentication failure is a 401 when the client
 * tried the Authorization header, and RFC 9110 §15.5.2 requires every 401 to
 * carry a challenge. Sent for every `invalid_client` from the token endpoint,
 * which the spec allows, so the status does not depend on where the
 * credentials were.
 */
const OAUTH_INVALID_CLIENT_RESPONSE_HEADERS = {
  ...OAUTH_CREDENTIAL_RESPONSE_HEADERS,
  "WWW-Authenticate": 'Basic realm="oauth", charset="UTF-8"',
} as const;

/**
 * Which browser origins an HTTP server answers, and the CORS setting that
 * goes with it.
 */
interface OriginPolicy {
  /** Whether pages of `origin` are answered. Absent when every one is. */
  allows?: (origin: string) => boolean;
  cors: boolean | CorsOptions | undefined;
  /** Why an origin is refused, for the log. */
  refusal?: string;
}

/**
 * The scopes an auth object was granted, read from `auth.scopes` the way
 * `requireScopes()` reads it: an array or a `Set`, of which only the strings
 * count.
 */
function grantedScopes(auth: FastMCPSessionAuth): string[] {
  const scopes = auth?.scopes;
  const values: unknown[] = Array.isArray(scopes)
    ? scopes
    : scopes instanceof Set
      ? [...scopes]
      : [];

  return values.filter((scope): scope is string => typeof scope === "string");
}

/**
 * Text from a request, made safe to write to a log: anything but printable
 * ASCII is escaped, so that it cannot pose as other output or steer a
 * terminal.
 */
function printable(text: string): string {
  return text.replace(
    /[^\x20-\x7e]/g,
    (character) =>
      `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

/**
 * The policy for the browser origins an HTTP server answers.
 *
 * A server bound to a loopback address is out of the network's reach, but not
 * out of a browser's: any page the user has open can send it requests, and a
 * page whose host name is re-pointed at 127.0.0.1 is same-origin with it. So
 * unless `cors` says which origins the server means to answer, one bound to
 * loopback answers pages served from loopback and no others. A server bound
 * to another address is open to whoever can reach it, and is left as it was.
 *
 * Pages from `ownOrigin`, the OAuth proxy's base URL, are the server's own,
 * so they are always answered. Behind a tunnel or reverse proxy it is not a
 * loopback address, and the consent screen posts back from it.
 */
function resolveOriginPolicy(
  host: string,
  cors: boolean | CorsOptions | undefined,
  ownOrigin?: string,
): OriginPolicy {
  // `true` asks for the CORS defaults, which answer every origin.
  if (!isLoopbackHost(host) || cors === true) {
    return { cors };
  }

  // An empty origin names none, as CORS reads it.
  if (typeof cors === "object" && cors.origin) {
    const { origin } = cors;

    if (origin === "*") {
      return { cors };
    }

    const named =
      typeof origin === "function"
        ? origin
        : (candidate: string) =>
            (Array.isArray(origin) ? origin : [origin]).includes(candidate);

    return {
      allows: (candidate) => candidate === ownOrigin || named(candidate),
      cors,
      refusal: "It is not one of the origins httpStream.cors.origin allows.",
    };
  }

  return {
    allows: (candidate) =>
      candidate === ownOrigin || isLoopbackOrigin(candidate),
    cors:
      cors === false
        ? false
        : // No credentials either: as with every origin, they take one named
          // in `cors.origin`. A page on another local port is same-site, so
          // its requests would carry this server's cookies.
          { ...cors, credentials: undefined, origin: isLoopbackOrigin },
    refusal:
      "A server bound to a loopback address answers pages served from loopback only; name the origins to answer in httpStream.cors.origin.",
  };
}

/**
 * Writes an OAuth proxy response to a Node response with its headers. The
 * consent screen's cookie and its framing rules travel in them, as does the
 * redirect that ends each step.
 */
async function sendOAuthProxyResponse(
  res: http.ServerResponse,
  response: Response,
): Promise<void> {
  // Read before anything is written, so that a body that fails to read
  // leaves the response for the caller to answer with an error.
  const body = await response.text();
  const headers: Record<string, string | string[]> = {};

  response.headers.forEach((value, key) => {
    // Combining cookies with a comma changes their meaning; they are taken
    // from getSetCookie() below instead.
    if (key.toLowerCase() !== "set-cookie") {
      headers[key] = value;
    }
  });

  const setCookies = response.headers.getSetCookie();

  if (setCookies.length > 0) {
    headers["set-cookie"] = setCookies;
  }

  res.writeHead(response.status, headers).end(body);
}

/**
 * The origin an `Origin` header names, as CORS compares it. A URL of a scheme
 * whose pages have no origin of their own, such as an extension's
 * `chrome-extension://…`, stands for itself, so that it can be allowed by
 * name. A page with no origin, opened from a file or sandboxed, sends `null`.
 */
function serializeOrigin(header: string): string {
  try {
    const { origin } = new URL(header);

    return origin === "null" ? header.trim() : origin;
  } catch {
    return header.trim();
  }
}

function stripBasePath(
  path: string,
  basePath: "" | `/${string}`,
): null | string {
  if (!basePath) {
    return path;
  }

  if (path === basePath) {
    return "/";
  }

  if (path.startsWith(`${basePath}/`)) {
    return path.slice(basePath.length);
  }

  return null;
}

/**
 * Tools already reported for a `canAccess` that returned something other than
 * a boolean, so a session that is refreshed on every request logs it once.
 */
const toolsWithInvalidCanAccess = new WeakSet<object>();

type SdkRequestHandler = (request: unknown, extra: unknown) => unknown;

/**
 * The SDK parses each request against its method schema before the handler
 * runs. A parse failure is a ZodError, and Protocol reports any throw without
 * a numeric `code` as -32603. JSON-RPC and the MCP specs for `logging/setLevel`,
 * `prompts/get`, `tools/call` and `completion/complete` require -32602 for
 * invalid params, which is also what EdgeFastMCP already answers.
 */
function mapRequestSchemaErrorsToInvalidParams(server: Server) {
  const handlers = (
    server as unknown as {
      _requestHandlers: Map<string, SdkRequestHandler>;
    }
  )._requestHandlers;
  const wrapped = new WeakSet<SdkRequestHandler>();

  const wrapRegisteredHandlers = () => {
    for (const [method, registered] of handlers) {
      if (wrapped.has(registered)) {
        continue;
      }

      const mapped: SdkRequestHandler = (request, extra) => {
        try {
          return registered(request, extra);
        } catch (error) {
          // Zod 4 Mini, which the SDK uses to parse requests, names the error
          // `$ZodError` rather than `ZodError`.
          if (
            error instanceof Error &&
            (error.name === "ZodError" || error.name === "$ZodError")
          ) {
            throw new McpError(ErrorCode.InvalidParams, error.message);
          }

          throw error;
        }
      };

      wrapped.add(mapped);
      handlers.set(method, mapped);
    }
  };

  wrapRegisteredHandlers();

  const setRequestHandler = server.setRequestHandler.bind(server);
  server.setRequestHandler = ((requestSchema, handler) => {
    const result = setRequestHandler(requestSchema, handler);
    wrapRegisteredHandlers();
    return result;
  }) as typeof server.setRequestHandler;
}

/**
 * Whether a tool's `canAccess` admits `auth`. Only `true` does. `canAccess` is
 * synchronous, and an `async` one returns a Promise, which is truthy whatever
 * it resolves to: read for truthiness, it would admit every session it was
 * written to keep out. Any other non-boolean is refused the same way rather
 * than guessed at.
 */
function toolAdmits<T extends FastMCPSessionAuth>(
  tool: Tool<T>,
  auth: T,
  logger: Logger,
): boolean {
  if (!tool.canAccess) {
    return true;
  }

  let admitted: unknown;

  try {
    admitted = tool.canAccess(auth);
  } catch (error) {
    // A throw would otherwise escape session setup and addTool(), taking
    // every other tool on the session down with the one whose ACL failed.
    if (!toolsWithInvalidCanAccess.has(tool)) {
      toolsWithInvalidCanAccess.add(tool);
      logger.warn(
        `[FastMCP warning] Tool '${tool.name}' is hidden: its canAccess threw ${
          error instanceof Error ? error.message : String(error)
        }. canAccess must return a boolean synchronously.`,
      );
    }

    return false;
  }

  if (typeof admitted === "boolean") {
    return admitted;
  }

  const isPromise =
    typeof (admitted as null | PromiseLike<unknown>)?.then === "function";

  if (isPromise) {
    // Nothing awaits it, so a rejection would otherwise go unhandled.
    Promise.resolve(admitted).catch(() => {});
  }

  if (admitted && !toolsWithInvalidCanAccess.has(tool)) {
    toolsWithInvalidCanAccess.add(tool);
    logger.warn(
      `[FastMCP warning] Tool '${tool.name}' is hidden: its canAccess returned ${
        isPromise ? "a Promise" : "a non-boolean value"
      }. canAccess must return a boolean synchronously.`,
    );
  }

  return false;
}

/**
 * The tools a session may see. With auth, each tool's `canAccess` decides.
 * Without it, a server that does not authenticate at all — no `authenticate`
 * configured — shows every tool, but one that does hides every tool gated by
 * `canAccess`: a session it failed to authenticate (stdio carries on without
 * auth when `authenticate` throws or returns nothing) must not see more than
 * one it authenticated. `canAccess` is not called without auth, since it is
 * written to receive an auth object. Every transport, and the refresh after a
 * runtime tool change, goes through this one rule so they cannot drift apart.
 */
function toolsVisibleTo<T extends FastMCPSessionAuth>(
  tools: Tool<T>[],
  auth: T | undefined,
  authRequired: boolean,
  logger: Logger,
): Tool<T>[] {
  if (auth) {
    return tools.filter((tool) => toolAdmits(tool, auth, logger));
  }

  return authRequired ? tools.filter((tool) => !tool.canAccess) : tools;
}

/**
 * Writes `host` as a URL authority: an IPv6 address such as `::` or `::1`
 * goes in brackets, or the URL parser rejects it.
 */
function urlHost(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

const FastMCPEventEmitterBase: {
  new (): StrictEventEmitter<EventEmitter, FastMCPEvents<FastMCPSessionAuth>>;
} = EventEmitter;

/**
 * The lists a session is built from. Adding or removing something replaces
 * the list it is in, so two of these tell which lists changed in between by
 * comparing them by identity.
 */
type Registrations<T extends FastMCPSessionAuth> = {
  prompts: InputPrompt<T>[];
  resources: Resource<T>[];
  resourcesTemplates: InputResourceTemplate<T>[];
  tools: Tool<T>[];
};

class FastMCPEventEmitter extends FastMCPEventEmitterBase {}

export class FastMCP<
  T extends FastMCPSessionAuth = FastMCPSessionAuth,
> extends FastMCPEventEmitter {
  public get serverState(): ServerState {
    return this.#serverState;
  }

  public get sessions(): FastMCPSession<T>[] {
    return this.#sessions;
  }

  #authenticate: Authenticate<T> | undefined;
  #honoApp = new Hono();
  #httpStreamLifecycle: Promise<void> = Promise.resolve();
  #httpStreamServer: null | SSEServer = null;
  #logger: Logger;
  /** The status that a handler set with `notFound()` answered a request with. */
  #notFoundStatuses = new WeakMap<http.IncomingMessage, number>();
  #options: ServerOptions<T>;
  #prompts: InputPrompt<T>[] = [];
  /** The auth provider's base URL, when it supplied the OAuth config. */
  #providerResourceBase: string | undefined;
  /**
   * Origins already reported as refused, so that a page retrying does not
   * fill the log. Capped, since the origin is whatever the request says.
   */
  #refusedOrigins = new Set<string>();
  #resources: Resource<T>[] = [];
  #resourcesTemplates: InputResourceTemplate<T>[] = [];
  #serverState: ServerState = ServerState.Stopped;
  /**
   * What each session was built from, until it is listed in `#sessions`. Only
   * listed sessions hear about a registration, so one made while a session is
   * still connecting is passed on when it is listed.
   */
  #sessionRegistrations = new WeakMap<FastMCPSession<T>, Registrations<T>>();
  #sessions: FastMCPSession<T>[] = [];
  #stdioSessions = new Set<FastMCPSession<T>>();

  #tools: Tool<T>[] = [];

  /** Requests that Hono's default not-found handler answered. */
  #unmatchedRequests = new WeakSet<http.IncomingMessage>();

  constructor(public options: ServerOptions<T>) {
    super();

    this.#options = options;
    this.#logger = options.logger || console;

    // Answers as Hono does by default, and records that it did, so that such a
    // 404 can be told from one the app chose. `getApp().notFound()` replaces it.
    this.#honoApp.notFound((c) => {
      const { incoming } = (c.env ?? {}) as { incoming?: http.IncomingMessage };

      if (incoming) {
        this.#unmatchedRequests.add(incoming);
      }

      return c.text("404 Not Found", 404);
    });

    // The built-in endpoints come before a handler the app sets, whatever it
    // answers. Its status tells its response from one that middleware put in
    // its place, such as a 401.
    const { notFound } = this.#honoApp;
    this.#honoApp.notFound = (handler) =>
      notFound((c) => {
        const { incoming } = (c.env ?? {}) as {
          incoming?: http.IncomingMessage;
        };
        const record = (response: Response) => {
          if (incoming) {
            // Hono also takes a handler that sets `c.res` and returns nothing.
            this.#notFoundStatuses.set(incoming, (response ?? c.res).status);
          }

          return response;
        };
        const response = handler(c);

        return response instanceof Promise
          ? response.then(record)
          : record(response);
      });

    // If auth provider is specified, use it to configure authenticate and oauth
    if (options.auth) {
      // Use auth provider's authenticate if not explicitly overridden
      if (!options.authenticate) {
        this.#authenticate = ((request: http.IncomingMessage | undefined) =>
          options.auth!.authenticate(request)) as Authenticate<T>;
      } else {
        this.#authenticate = options.authenticate;
      }

      // Use auth provider's oauth config if not explicitly overridden
      if (!options.oauth) {
        const oauth = options.auth.getOAuthConfig();
        this.#providerResourceBase = oauth.protectedResource.resource;
        this.#options = { ...options, oauth };
      }
    } else {
      this.#authenticate = options.authenticate;
    }
  }

  /**
   * Adds a prompt to the server.
   */
  public addPrompt<const Args extends InputPromptArgument<T>[]>(
    prompt: InputPrompt<T, Args>,
  ) {
    this.#prompts = this.#prompts.filter((p) => p.name !== prompt.name);
    this.#prompts.push(prompt);
    this.#promptsListChanged(this.#prompts);
  }

  /**
   * Adds prompts to the server.
   * An item without arguments must not widen the other items' argument lists.
   */
  public addPrompts<const Args extends unknown[]>(prompts: {
    [K in keyof Args]: InputPrompt<T, Args[K] & InputPromptArgument<T>[]>;
  }): void;
  // Preserve the existing explicit shared-argument generic.
  public addPrompts<const Args extends InputPromptArgument<T>[]>(
    prompts: InputPrompt<T, Args>[],
  ): void;
  public addPrompts(prompts: InputPrompt<T>[]) {
    const promptsByName = new Map(
      this.#prompts.map((prompt) => [prompt.name, prompt]),
    );
    for (const prompt of prompts) {
      // Match sequential addPrompt() calls, including the last occurrence's order.
      promptsByName.delete(prompt.name);
      promptsByName.set(prompt.name, prompt);
    }
    this.#prompts = Array.from(promptsByName.values());

    this.#promptsListChanged(this.#prompts);
  }

  /**
   * Adds a resource to the server.
   */
  public addResource(resource: Resource<T>) {
    this.#resources = this.#resources.filter(
      (r) => r.name !== resource.name && r.uri !== resource.uri,
    );

    this.#resources.push(resource);
    this.#resourcesListChanged(this.#resources);
  }

  /**
   * Adds resources to the server.
   */
  public addResources(resources: Resource<T>[]) {
    // Replace exactly as addResource() would, one entry at a time, so a
    // repeated name or URI within the batch also keeps only the last.
    for (const resource of resources) {
      this.#resources = this.#resources.filter(
        (r) => r.name !== resource.name && r.uri !== resource.uri,
      );
      this.#resources.push(resource);
    }

    this.#resourcesListChanged(this.#resources);
  }

  /**
   * Adds a resource template to the server.
   */
  public addResourceTemplate<
    const Args extends InputResourceTemplateArgument[],
  >(resource: InputResourceTemplate<T, Args>) {
    this.#resourcesTemplates = this.#resourcesTemplates.filter(
      (t) => t.name !== resource.name,
    );

    this.#resourcesTemplates.push(resource);
    this.#resourceTemplatesListChanged(this.#resourcesTemplates);
  }

  /**
   * Adds resource templates to the server.
   */
  public addResourceTemplates<
    const Args extends InputResourceTemplateArgument[],
  >(resources: InputResourceTemplate<T, Args>[]) {
    for (const resource of resources) {
      this.#resourcesTemplates = this.#resourcesTemplates.filter(
        (template) => template.name !== resource.name,
      );
      this.#resourcesTemplates.push(resource);
    }

    this.#resourceTemplatesListChanged(this.#resourcesTemplates);
  }

  /**
   * Adds a tool to the server.
   */
  public addTool<Params extends ToolParameters>(tool: Tool<T, Params>) {
    assertToolSchemas(tool);

    // Remove existing tool with the same name
    this.#tools = this.#tools.filter((t) => t.name !== tool.name);
    this.#tools.push(tool as unknown as Tool<T>);
    this.#toolsListChanged(this.#tools);
  }

  /**
   * Adds tools to the server.
   */
  public addTools<const Params extends readonly unknown[]>(tools: {
    [K in keyof Params]: Tool<T, Params[K] & ToolParameters>;
  }): void;
  // A predeclared array has lost the tuple positions used for inference above.
  public addTools<Items extends readonly unknown[]>(tools: {
    [K in keyof Items]: number extends Items["length"]
      ? BatchTool<T, Items[K]> & Items[K]
      : never;
  }): void;
  // Preserve the explicit shared-schema generic.
  public addTools<Params extends ToolParameters>(
    tools: Tool<T, Params>[],
  ): void;
  public addTools<Params extends ToolParameters>(tools: Tool<T, Params>[]) {
    tools.forEach(assertToolSchemas);

    const toolsByName = new Map(this.#tools.map((tool) => [tool.name, tool]));
    for (const tool of tools) {
      // Match sequential addTool() calls, including the last occurrence's order.
      toolsByName.delete(tool.name);
      toolsByName.set(tool.name, tool as unknown as Tool<T>);
    }
    this.#tools = Array.from(toolsByName.values());

    this.#toolsListChanged(this.#tools);
  }

  /**
   * Connects the server to a transport you constructed yourself, instead of
   * letting {@link FastMCP.start} create one.
   *
   * The session is built from the tools, resources and prompts registered on
   * this instance — exactly as `start()` does — so tests exercise the same
   * wiring the real server uses. The main use case is driving a server
   * in-process over `InMemoryTransport` without binding a port:
   *
   * ```ts
   * const [clientTransport, serverTransport] =
   *   InMemoryTransport.createLinkedPair();
   *
   * await Promise.all([
   *   server.connect(serverTransport),
   *   client.connect(clientTransport),
   * ]);
   * ```
   *
   * The transport's lifecycle belongs to the caller: `stop()` does not close
   * transports passed here. Close the returned session (or the transport) when
   * you are done with it. If the client hangs up before the session is set up,
   * the returned session is already closed and is not listed in `sessions`.
   *
   * @param transport - An already-constructed MCP server transport.
   * @param auth - Session auth, equivalent to what `authenticate` would return.
   * @returns The session bound to the transport.
   */
  public async connect(
    transport: Transport,
    auth?: T,
  ): Promise<FastMCPSession<T>> {
    const session = this.#createSession(auth);

    await this.#connectSession(session, transport);

    this.#serverState = ServerState.Running;

    return session;
  }

  /**
   * Embeds a resource by URI, making it easy to include resources in tool responses.
   *
   * @param uri - The URI of the resource to embed
   * @param context - The calling tool's context; its `session` reaches the loader as `auth`
   * @returns Promise<ResourceContent> - The embedded resource content
   */
  public async embedded(
    uri: string,
    context?: LoadContext<T>,
  ): Promise<ResourceContent["resource"]> {
    // First, try to find a direct resource match
    const directResource = this.#resources.find(
      (resource) => resource.uri === uri,
    );

    if (directResource) {
      const result = await directResource.load(context?.session, context);
      const results = Array.isArray(result) ? result : [result];
      const firstResult = results[0];

      if (!firstResult) {
        throw new UnexpectedStateError(
          `Resource returned no contents: ${uri}`,
          { uri },
        );
      }

      const resourceData: ResourceContent["resource"] = {
        mimeType: firstResult.mimeType ?? directResource.mimeType,
        uri: firstResult.uri ?? uri,
      };

      if ("text" in firstResult) {
        resourceData.text = firstResult.text;
      }

      if ("blob" in firstResult) {
        resourceData.blob = firstResult.blob;
      }

      if (firstResult._meta !== undefined) {
        resourceData._meta = firstResult._meta;
      }

      return resourceData;
    }

    // Try to match against resource templates
    let incompleteTemplate: InputResourceTemplate<T> | undefined;
    let incompleteMatch: Record<string, string> | undefined;

    for (const template of this.#resourcesTemplates) {
      const parsedTemplate = parseURITemplate(template.uriTemplate);
      const params = matchUriTemplate(parsedTemplate, uri);
      if (!params) {
        continue;
      }

      if (!hasRequiredTemplateArguments(template, params)) {
        incompleteTemplate ??= template;
        incompleteMatch ??= params;
        continue;
      }

      const result = await template.load(
        params as ResourceTemplateArgumentsToObject<typeof template.arguments>,
        context?.session,
        context,
      );

      const results = Array.isArray(result) ? result : [result];
      const firstResult = results[0];

      if (!firstResult) {
        throw new UnexpectedStateError(
          `Resource returned no contents: ${uri}`,
          { uri },
        );
      }

      const resourceData: ResourceContent["resource"] = {
        mimeType: firstResult.mimeType ?? template.mimeType,
        uri: firstResult.uri ?? uri,
      };

      if ("text" in firstResult) {
        resourceData.text = firstResult.text;
      }

      if ("blob" in firstResult) {
        resourceData.blob = firstResult.blob;
      }

      if (firstResult._meta !== undefined) {
        resourceData._meta = firstResult._meta;
      }

      return resourceData; // The resource we're looking for
    }

    if (incompleteTemplate && incompleteMatch) {
      assertTemplateArguments(incompleteTemplate, incompleteMatch);
    }

    throw new UnexpectedStateError(`Resource not found: ${uri}`, { uri });
  }

  /**
   * Returns the underlying Hono app instance for direct access to Hono's native API.
   * This allows you to add custom routes, middleware, and handlers using Hono's standard methods.
   *
   * @returns The Hono app instance
   *
   * @example
   * ```typescript
   * const app = server.getApp();
   *
   * // Add routes using native Hono API
   * app.get('/api/users', async (c) => {
   *   return c.json({ users: [] });
   * });
   *
   * app.post('/api/users/:id', async (c) => {
   *   const id = c.req.param('id');
   *   return c.json({ id });
   * });
   * ```
   */
  public getApp(): Hono {
    return this.#honoApp;
  }

  /**
   * Returns whether a resource with the given name is registered on the server.
   */
  public hasResource(name: string): boolean {
    return this.#resources.some((resource) => resource.name === name);
  }

  /**
   * Returns whether a resource template with the given name is registered on
   * the server.
   */
  public hasResourceTemplate(name: string): boolean {
    return this.#resourcesTemplates.some((template) => template.name === name);
  }

  /**
   * Returns whether a tool with the given name is registered on the server.
   */
  public hasTool(name: string): boolean {
    return this.#tools.some((tool) => tool.name === name);
  }

  /**
   * Removes a prompt from the server.
   */
  public removePrompt(name: string) {
    this.#prompts = this.#prompts.filter((p) => p.name !== name);
    this.#promptsListChanged(this.#prompts);
  }

  /**
   * Removes prompts from the server.
   */
  public removePrompts(names: string[]) {
    for (const name of names) {
      this.#prompts = this.#prompts.filter((p) => p.name !== name);
    }
    this.#promptsListChanged(this.#prompts);
  }

  /**
   * Removes a resource from the server.
   */
  public removeResource(name: string) {
    this.#resources = this.#resources.filter((r) => r.name !== name);
    this.#resourcesListChanged(this.#resources);
  }

  /**
   * Removes resources from the server.
   */
  public removeResources(names: string[]) {
    for (const name of names) {
      this.#resources = this.#resources.filter((r) => r.name !== name);
    }
    this.#resourcesListChanged(this.#resources);
  }

  /**
   * Removes a resource template from the server.
   */
  public removeResourceTemplate(name: string) {
    this.#resourcesTemplates = this.#resourcesTemplates.filter(
      (t) => t.name !== name,
    );
    this.#resourceTemplatesListChanged(this.#resourcesTemplates);
  }

  /**
   * Removes resource templates from the server.
   */
  public removeResourceTemplates(names: string[]) {
    for (const name of names) {
      this.#resourcesTemplates = this.#resourcesTemplates.filter(
        (t) => t.name !== name,
      );
    }
    this.#resourceTemplatesListChanged(this.#resourcesTemplates);
  }

  /**
   * Removes a tool from the server.
   */
  public removeTool(name: string) {
    // Remove existing tool with the same name
    this.#tools = this.#tools.filter((t) => t.name !== name);
    this.#toolsListChanged(this.#tools);
  }

  /**
   * Removes tools from the server.
   */
  public removeTools(names: string[]) {
    for (const name of names) {
      this.#tools = this.#tools.filter((t) => t.name !== name);
    }
    this.#toolsListChanged(this.#tools);
  }

  /**
   * Notifies subscribed clients that a resource's contents have changed.
   *
   * Sends a `notifications/resources/updated` notification to every connected
   * session that has subscribed to `uri` via `resources/subscribe`. Sessions
   * that have not subscribed to the URI are skipped, so it is safe to call this
   * whenever the underlying data changes.
   *
   * @param uri - The URI of the resource whose contents changed.
   */
  public async sendResourceUpdated(uri: string): Promise<void> {
    await Promise.all(
      this.#sessions.map((session) => session.sendResourceUpdated(uri)),
    );
  }

  /**
   * Starts the server.
   */
  public async start(
    options?: Partial<{
      httpStream: {
        basePath?: `/${string}`;
        cors?: boolean | CorsOptions;
        enableJsonResponse?: boolean;
        endpoint?: `/${string}`;
        eventStore?: EventStore;
        host?: string;
        port: number;
        sseEndpoint?: `/${string}` | null;
        sslCa?: string;
        sslCert?: string;
        sslKey?: string;
        stateless?: boolean;
      };
      transportType: "httpStream" | "stdio";
    }>,
  ) {
    const config = this.#parseRuntimeConfig(options);

    if (config.transportType === "stdio") {
      // Session construction can log, and stdout is reserved for MCP messages.
      const logger: Logger = this.#options.logger ?? {
        debug: (...args) => console.error(...args),
        error: (...args) => console.error(...args),
        info: (...args) => console.error(...args),
        log: (...args) => console.error(...args),
        warn: (...args) => console.warn(...args),
      };
      const transport = new StdioServerTransport();

      // For stdio transport, if authenticate function is provided, call it
      // with undefined request (since stdio doesn't have HTTP request context)
      let auth: T | undefined;
      const authRequired = this.#authenticate !== undefined;

      if (this.#authenticate) {
        try {
          auth =
            (await this.#authenticate(
              undefined as unknown as http.IncomingMessage,
            )) ?? undefined;
        } catch (error) {
          this.#logger.error(
            "[FastMCP error] Authentication failed for stdio transport:",
            error instanceof Error ? error.message : String(error),
          );
          // Continue without auth, which hides every tool gated by canAccess
          // (see toolsVisibleTo).
        }

        if (!auth && this.#tools.some((tool) => tool.canAccess)) {
          this.#logger.warn(
            "[FastMCP warning] The stdio session has no auth, so tools gated by canAccess are hidden from it.",
          );
        }
      }

      const session = new FastMCPSession<T>({
        auth,
        authRequired,
        hasTools: this.#tools.length > 0,
        icons: this.#options.icons,
        instructions: this.#options.instructions,
        logger,
        name: this.#options.name,
        onToolCall: this.#options.onToolCall,
        ping: this.#options.ping,
        prompts: this.#prompts,
        resources: this.#resources,
        resourcesTemplates: this.#resourcesTemplates,
        roots: this.#options.roots,
        streamKeepalive: this.#options.streamKeepalive,
        title: this.#options.title,
        tools: this.#tools,
        transportType: "stdio",
        utils: this.#options.utils,
        version: this.#options.version,
        websiteUrl: this.#options.websiteUrl,
      });
      this.#sessionRegistrations.set(session, this.#registrations());

      // Belt-and-suspenders: detect when the MCP client closes its end of
      // the stdin pipe and shut down the transport so the process doesn't
      // linger as a zombie/orphan. The upstream SDK fix (PR #2003) handles
      // this inside StdioServerTransport itself, but adding the listener here
      // means older SDK versions are also protected. Listening before the
      // session connects also catches a client that exits during setup.
      let stdinClosed = false;
      const onStdinClose = () => {
        if (stdinClosed) return;
        stdinClosed = true;
        process.stdin.off("close", onStdinClose);
        process.stdin.off("end", onStdinClose);
        transport.close().catch(() => {});
      };
      process.stdin.on("close", onStdinClose);
      process.stdin.on("end", onStdinClose);

      // Closing a stdio transport pauses stdin, and a paused stream stays
      // paused when the next transport listens to it, so a server started
      // again after stop() would never read its client. The transport starts
      // listening within this tick, before the stream emits anything.
      if (process.stdin.isPaused()) {
        process.stdin.resume();
      }

      this.#stdioSessions.add(session);
      try {
        await this.#connectSession(session, transport, () => {
          this.#stdioSessions.delete(session);
          process.stdin.off("close", onStdinClose);
          process.stdin.off("end", onStdinClose);
        });
      } catch (error) {
        await session.close();
        throw error;
      }

      if (this.#stdioSessions.has(session)) {
        this.#serverState = ServerState.Running;
      }
    } else if (config.transportType === "httpStream") {
      await this.#serializeHttpStreamLifecycle(async () => {
        if (this.#httpStreamServer) {
          throw new Error("HTTP server is already running");
        }

        const httpConfig = config.httpStream;
        const protocol =
          httpConfig.sslCert || httpConfig.sslKey ? "https" : "http";
        const streamEndpoint = joinPaths(
          httpConfig.basePath,
          httpConfig.endpoint,
        );
        this.#useEndpointAsResource(httpConfig.endpoint);

        const originPolicy = resolveOriginPolicy(
          httpConfig.host,
          httpConfig.cors,
          this.#oauthProxyOrigin(),
        );

        if (httpConfig.stateless) {
          // Stateless mode - create new server instance for each request
          this.#logger.info(
            `[FastMCP info] Starting server in stateless mode on HTTP Stream at ${protocol}://${httpConfig.host}:${httpConfig.port}${streamEndpoint}`,
          );

          // Shared per-request memo: mcp-proxy's gating call and the
          // `createServer` call below collapse into one real `authenticate`
          // invocation per request (see `#memoizedAuthenticate`).
          const authenticate = this.#authenticate
            ? this.#memoizedAuthenticate()
            : undefined;

          this.#httpStreamServer = await startHTTPServer<FastMCPSession<T>>({
            ...(authenticate ? { authenticate } : {}),
            beforeDispatch: ({ message, request, server }) =>
              this.#originRefusal(request, originPolicy) ??
              this.#answerScopeChallenge(message, server),
            cors: originPolicy.cors,
            createServer: async (request) => {
              // Before a session exists, and before `authenticate` is asked.
              const refusal = this.#originRefusal(request, originPolicy);

              if (refusal) {
                throw refusal;
              }

              let auth: T | undefined;

              if (authenticate) {
                auth = this.#requireAuthenticated(await authenticate(request));
              }

              // The transport assigns the session ID. A client-supplied
              // Mcp-Session-Id is not that ID: stateless mode has none, and
              // latching the header would hide the transport's value.
              return this.#createSession(
                auth,
                undefined,
                true,
                httpConfig.enableJsonResponse,
              );
            },
            enableJsonResponse: httpConfig.enableJsonResponse,
            eventStore: httpConfig.eventStore,
            host: httpConfig.host,
            ...this.#httpStreamOAuthConfig(),
            // In stateless mode, we don't track sessions
            onClose: async () => {
              // No session tracking in stateless mode
            },
            onConnect: async () => {
              // No persistent session tracking in stateless mode
              this.#logger.debug(
                `[FastMCP debug] Stateless HTTP Stream request handled`,
              );
            },
            onUnhandledRequest: async (req, res) => {
              await this.#handleUnhandledRequest(
                req,
                res,
                true,
                httpConfig.host,
                streamEndpoint,
                httpConfig.basePath,
                originPolicy,
              );
            },
            port: httpConfig.port,
            sseEndpoint: httpConfig.sseEndpoint,
            sslCa: httpConfig.sslCa,
            sslCert: httpConfig.sslCert,
            sslKey: httpConfig.sslKey,
            stateless: true,
            streamEndpoint,
          });
        } else {
          // Regular mode with session management
          // Shared per-request memo: mcp-proxy's gating call and the
          // `createServer` call below collapse into one real `authenticate`
          // invocation per request (see `#memoizedAuthenticate`).
          const authenticate = this.#authenticate
            ? this.#memoizedAuthenticate()
            : undefined;

          this.#httpStreamServer = await startHTTPServer<FastMCPSession<T>>({
            ...(authenticate ? { authenticate } : {}),
            beforeDispatch: ({ message, request, server }) =>
              this.#originRefusal(request, originPolicy) ??
              this.#answerScopeChallenge(message, server),
            cors: originPolicy.cors,
            createServer: async (request) => {
              // Before a session exists, and before `authenticate` is asked.
              const refusal = this.#originRefusal(request, originPolicy);

              if (refusal) {
                throw refusal;
              }

              let auth: T | undefined;

              if (authenticate) {
                auth = this.#requireAuthenticated(await authenticate(request));
              }

              // Streamable HTTP assigns the ID during initialize, after this
              // session is built; SSE assigns it on the transport. Reading
              // Mcp-Session-Id here would latch a client-chosen value, and
              // the getter would never adopt the transport ID.
              return this.#createSession(
                auth,
                undefined,
                false,
                httpConfig.enableJsonResponse,
              );
            },
            enableJsonResponse: httpConfig.enableJsonResponse,
            eventStore: httpConfig.eventStore,
            host: httpConfig.host,
            ...this.#httpStreamOAuthConfig(),
            onClose: async (session) => {
              // Also called for a session that never got to `onConnect`, such
              // as one built for a protocol revision that is then refused.
              this.#removeSession(session);
            },
            onConnect: async (session) => {
              this.#addSession(session);

              this.#logger.info(
                `[FastMCP info] HTTP Stream session established`,
              );

              this.emit("connect", {
                session: session as FastMCPSession<FastMCPSessionAuth>,
              });
            },

            onUnhandledRequest: async (req, res) => {
              await this.#handleUnhandledRequest(
                req,
                res,
                false,
                httpConfig.host,
                streamEndpoint,
                httpConfig.basePath,
                originPolicy,
              );
            },
            port: httpConfig.port,
            sseEndpoint: httpConfig.sseEndpoint,
            sslCa: httpConfig.sslCa,
            sslCert: httpConfig.sslCert,
            sslKey: httpConfig.sslKey,
            stateless: httpConfig.stateless,
            streamEndpoint,
          });

          this.#logger.info(
            `[FastMCP info] server is running on HTTP Stream at ${protocol}://${httpConfig.host}:${httpConfig.port}${streamEndpoint}`,
          );
        }
        this.#serverState = ServerState.Running;
      });
    } else {
      throw new Error("Invalid transport type");
    }
  }

  /**
   * Stops transports created by `start()`. Transports passed to `connect()`
   * remain open and belong to the caller, and continue receiving registration
   * updates until they are closed.
   */
  public async stop() {
    // Both are started before either is awaited: the httpStream transition must
    // take its place in the queue in call order, not a tick after a `start()`
    // issued right behind this `stop()`.
    const stdioClosed = Promise.all(
      [...this.#stdioSessions].map((session) => session.close()),
    );
    const httpStreamClosed = this.#serializeHttpStreamLifecycle(async () => {
      const httpStreamServer = this.#httpStreamServer;

      // Forgotten before it is awaited, so a failed close is not retried
      // against a server that already started shutting down.
      this.#httpStreamServer = null;
      try {
        await httpStreamServer?.close();
      } finally {
        // Inside the transition, not after it: a `start()` queued behind this
        // stop has already set Running by the time the caller resumes.
        this.#serverState = ServerState.Stopped;
      }
    });

    await Promise.all([stdioClosed, httpStreamClosed]);
  }

  /**
   * Lists a connected session in `sessions`, first passing on whatever was
   * registered or removed since it was built.
   */
  #addSession(session: FastMCPSession<T>): void {
    this.#sessions.push(session);

    const built = this.#sessionRegistrations.get(session);
    const current = this.#registrations();

    this.#sessionRegistrations.delete(session);

    if (!built) {
      return;
    }

    if (built.tools !== current.tools) {
      session.toolsListChanged(current.tools);
    }

    if (built.resources !== current.resources) {
      session.resourcesListChanged(current.resources);
    }

    if (built.resourcesTemplates !== current.resourcesTemplates) {
      session.resourceTemplatesListChanged(current.resourcesTemplates);
    }

    if (built.prompts !== current.prompts) {
      session.promptsListChanged(current.prompts);
    }
  }

  /**
   * mcp-proxy's `beforeDispatch`: answers a `tools/call` the session's token
   * lacks scopes for with MCP's 403 scope challenge. It runs for every message
   * POSTed over HTTP, after `authenticate` and `updateAuth`, because once a
   * message is dispatched the SDK answers it on a 200.
   */
  #answerScopeChallenge(
    message: unknown,
    session: FastMCPSession<T>,
  ): Response | undefined {
    const challenge = session.scopeChallengeFor(message);

    if (!challenge) {
      return undefined;
    }

    const { id } = message as { id?: unknown };

    return this.#createInsufficientScopeResponse(
      challenge,
      typeof id === "number" || typeof id === "string" ? id : null,
    );
  }

  /**
   * Connects `session` to `transport` and lists it in `sessions` until the
   * transport closes. The close is watched from before the session connects,
   * so a client that hangs up during setup leaves no session behind.
   */
  async #connectSession(
    session: FastMCPSession<T>,
    transport: Transport,
    onClose?: () => void,
  ): Promise<void> {
    let closed = false;
    const originalOnClose = transport.onclose;

    transport.onclose = () => {
      closed = true;
      onClose?.();
      this.#removeSession(session);
      originalOnClose?.();
    };

    await session.connect(transport);

    if (closed) {
      return;
    }

    this.#addSession(session);

    session.once("error", () => {
      this.#removeSession(session);
    });

    this.emit("connect", {
      session: session as FastMCPSession<FastMCPSessionAuth>,
    });
  }

  /**
   * Builds MCP's 403 `insufficient_scope` challenge (2025-11-25, Scope
   * Challenge Handling). `scope` lists what the client should re-authorize
   * for, and `resource_metadata` is added on the same terms as on the 401 (see
   * `#createUnauthorizedResponse`).
   *
   * Clients such as the MCP SDK pick each parameter out with a simple pattern:
   * the first match wins and a quoted value ends at the first quote. So the
   * parameters come first, the description comes last, and it keeps only the
   * characters RFC 6750 allows in it.
   */
  #createInsufficientScopeResponse(
    challenge: ScopeChallenge,
    id: null | number | string,
  ): Response {
    const oauth = this.#options.oauth;
    const resource = oauth?.enabled
      ? oauth.protectedResource?.resource
      : undefined;
    const wwwAuthenticateParts = [
      'error="insufficient_scope"',
      `scope="${challenge.scopes.filter((scope) => SCOPE_TOKEN.test(scope)).join(" ")}"`,
    ];

    if (resource) {
      wwwAuthenticateParts.push(
        `resource_metadata="${protectedResourceMetadataUrl(resource)}"`,
      );
    }

    wwwAuthenticateParts.push(
      `error_description="${challenge.description.replace(/[^\x20\x21\x23-\x5B\x5D-\x7E]/g, "")}"`,
    );

    return new Response(
      JSON.stringify({
        error: {
          code: INSUFFICIENT_SCOPE_ERROR_CODE,
          data: {
            error: "insufficient_scope",
            required_scopes: challenge.scopes,
          },
          message: challenge.description,
        },
        id,
        jsonrpc: "2.0",
      }),
      {
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer ${wwwAuthenticateParts.join(", ")}`,
        },
        status: 403,
      },
    );
  }

  /**
   * Creates a new FastMCPSession instance with the current configuration.
   * Used both for regular sessions and stateless requests.
   */
  #createSession(
    auth?: T,
    sessionId?: string,
    stateless = false,
    enableJsonResponse?: boolean,
  ): FastMCPSession<T> {
    // Check if authentication failed
    if (
      auth &&
      typeof auth === "object" &&
      "authenticated" in auth &&
      !(auth as { authenticated: unknown }).authenticated
    ) {
      const errorMessage =
        "error" in auth &&
        typeof (auth as { error: unknown }).error === "string"
          ? (auth as { error: string }).error
          : "Authentication failed";
      throw this.#createUnauthorizedResponse(errorMessage);
    }

    const authRequired = this.#authenticate !== undefined;

    const session = new FastMCPSession<T>({
      auth,
      authRequired,
      enableJsonResponse,
      hasTools: this.#tools.length > 0,
      icons: this.#options.icons,
      instructions: this.#options.instructions,
      logger: this.#logger,
      name: this.#options.name,
      onToolCall: this.#options.onToolCall,
      ping: this.#options.ping,
      prompts: this.#prompts,
      resources: this.#resources,
      resourcesTemplates: this.#resourcesTemplates,
      roots: this.#options.roots,
      sessionId,
      stateless,
      streamKeepalive: this.#options.streamKeepalive,
      title: this.#options.title,
      tools: this.#tools,
      transportType: "httpStream",
      utils: this.#options.utils,
      version: this.#options.version,
      websiteUrl: this.#options.websiteUrl,
    });
    this.#sessionRegistrations.set(session, this.#registrations());

    return session;
  }

  /**
   * Builds a 401 Unauthorized HTTP Response for authentication failures.
   *
   * Throwing a `Response` (rather than a plain `Error`) guarantees that the
   * transport (e.g. mcp-proxy) surfaces the correct status code directly,
   * instead of relying on heuristics that infer the status code from the
   * error message's text (see https://github.com/punkpeye/fastmcp/issues/180).
   *
   * The response body matches the JSON-RPC error envelope FastMCP otherwise
   * produces, and a `WWW-Authenticate` header is included per RFC 7235 (and
   * RFC 9728 when protected-resource metadata is configured), so HTTP-aware
   * clients can distinguish "unauthenticated" from a malformed request.
   */
  #createUnauthorizedResponse(message: string): Response {
    // Only advertise resource_metadata when OAuth is enabled: the
    // `/.well-known/oauth-protected-resource` endpoint is served only under
    // `oauth.enabled` (and this matches how the oauth config is forwarded to
    // mcp-proxy at the httpStream call sites), so gating here avoids pointing
    // clients at an endpoint that would 404.
    const oauth = this.#options.oauth;
    const resource = oauth?.enabled
      ? oauth.protectedResource?.resource
      : undefined;
    // The message can be that of any error, so the header keeps only the
    // characters a quoted-string can carry (the body carries it verbatim).
    const description = message
      .replace(/[^\x20-\x7E]/g, "")
      .replace(/["\\]/g, "\\$&");
    const wwwAuthenticateParts = ['error="invalid_token"'];

    if (description) {
      wwwAuthenticateParts.push(`error_description="${description}"`);
    }

    if (resource) {
      wwwAuthenticateParts.push(
        `resource_metadata="${protectedResourceMetadataUrl(resource)}"`,
      );
    }

    return new Response(
      JSON.stringify({
        error: { code: -32000, message },
        id: null,
        jsonrpc: "2.0",
      }),
      {
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer ${wwwAuthenticateParts.join(", ")}`,
        },
        status: 401,
      },
    );
  }

  /**
   * Drops a custom route's response that failed after it committed the Node
   * response, so the client sees the failure. Ending cleanly would terminate a
   * chunked body as if it were complete, or stall a Content-Length response
   * forever. end() writes nothing after destroy() but sets writableEnded,
   * which mcp-proxy checks before running its own fallback response.
   */
  #dropFailedRouteResponse(res: http.ServerResponse, error: unknown): void {
    this.#logger.error("[FastMCP error] custom route stream failed", error);
    res.destroy();
    res.end();
  }

  /**
   * Handles unhandled HTTP requests with health, readiness, OAuth endpoints, and custom routes
   */
  #handleUnhandledRequest = async (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    isStateless: boolean,
    host: string,
    streamEndpoint: string | undefined,
    basePath: "" | `/${string}`,
    originPolicy: OriginPolicy,
  ) => {
    // Health, custom routes, and the OAuth proxy never reach `beforeDispatch`.
    const refusal = this.#originRefusal(req, originPolicy);

    if (refusal) {
      await this.#writeRouteResponse(res, refusal);
      return;
    }

    // Custom routes read the address the client used from `c.req.url`, and so
    // does Hono's middleware: `trimTrailingSlash()` redirects to it, `csrf()`
    // compares it with `Origin`. Without a valid `Host` header, it is the
    // address the server listens on.
    const scheme =
      "encrypted" in req.socket && req.socket.encrypted ? "https" : "http";
    const requestOrigin = `${scheme}://${req.headers.host}`;
    const url = parseRequestUrl(
      req.url,
      /^[\w.:[\]-]+$/.test(req.headers.host ?? "") &&
        URL.canParse(requestOrigin)
        ? requestOrigin
        : `${scheme}://${urlHost(host)}`,
    );
    const basePathRelativePath = stripBasePath(url.pathname, basePath);
    // A response the app chose to send if no endpoint below answers.
    let fallbackResponse: Response | undefined;

    // Aborts `c.req.raw.signal` when the client leaves before the response is
    // complete, as Hono's Node.js server does. In a microtask, so that a body
    // being streamed is cancelled first: a route that proxies `fetch` with the
    // signal would otherwise look like one whose stream failed.
    const clientLeft = new AbortController();
    res.once("close", () => {
      if (!res.writableFinished) {
        queueMicrotask(() => clientLeft.abort());
      }
    });

    // Try Hono routes first - users may have added routes via getApp()
    try {
      // Convert Node.js IncomingMessage to Web Request
      const webRequest = this.#nodeRequestToWebRequest(
        req,
        url,
        clientLeft.signal,
      );

      // Call Hono's fetch handler
      const honoResponse = await this.#honoApp.fetch(webRequest, {
        incoming: req,
        outgoing: res,
      });

      const [matched] = this.#honoApp.router.match(
        webRequest.method === "HEAD" ? "GET" : webRequest.method,
        this.#honoApp.getPath(webRequest),
      );
      // Middleware matches any path, so matching it alone does not count.
      const isRouted = matched.some(([[handler]]) => isRouteHandler(handler));

      // The endpoints below cannot answer once the handler has written to the
      // Node response or started to read the request body, or the client has
      // gone.
      const isNotFoundHandlerResponse =
        !isRouted &&
        honoResponse.status === this.#notFoundStatuses.get(req) &&
        !res.headersSent &&
        !res.destroyed &&
        req.readableFlowing === null;

      if (honoResponse.status !== 404 && !isNotFoundHandlerResponse) {
        await this.#writeRouteResponse(res, honoResponse);
        return;
      }

      // A route that answers 404 itself (say, for an unknown id) keeps its
      // response, but the endpoints below get the request first, so a
      // catch-all route cannot hide /health. The same goes for a 404 from
      // middleware, and for any response of a handler set with `notFound()`.
      if (
        honoResponse.status !== 404 ||
        !this.#unmatchedRequests.has(req) ||
        isRouted
      ) {
        fallbackResponse = honoResponse;
        // Release a body that is not sent because an endpoint answered.
        res.once("close", () => void cancelResponseBody(honoResponse));
      }
    } catch (error) {
      // A streaming custom route may fail after its first chunk has committed
      // the Node response. At that point this request was matched: falling
      // through to the health/OAuth/default handlers would try to write a
      // second response and can throw ERR_HTTP_HEADERS_SENT. End the committed
      // response and stop routing it instead.
      if (res.headersSent) {
        this.#dropFailedRouteResponse(res, error);
        return;
      }

      // If Hono throws, log and continue to other endpoints
      this.#logger.debug("[FastMCP debug] Hono route not matched", error);
    }

    const healthConfig = this.#options.health ?? {};

    const enabled =
      healthConfig.enabled === undefined ? true : healthConfig.enabled;

    if (enabled) {
      const path = healthConfig.path ?? "/health";

      try {
        if (
          (req.method === "GET" || req.method === "HEAD") &&
          url.pathname === joinPaths(basePath, path)
        ) {
          res
            .writeHead(healthConfig.status ?? 200, {
              // The default body "✓ Ok" is not ASCII, and text/plain without a
              // charset is read as US-ASCII (RFC 2046) or Latin-1 by clients.
              "Content-Type": "text/plain; charset=utf-8",
            })
            .end(
              req.method === "HEAD"
                ? undefined
                : (healthConfig.message ?? "✓ Ok"),
            );

          return;
        }

        // Enhanced readiness check endpoint
        if (
          (req.method === "GET" || req.method === "HEAD") &&
          url.pathname === joinPaths(basePath, "/ready")
        ) {
          if (isStateless) {
            // In stateless mode, we're always ready if the server is running
            const response = {
              mode: "stateless",
              ready: 1,
              status: "ready",
              total: 1,
            };

            res
              .writeHead(200, {
                "Content-Type": "application/json",
              })
              .end(
                req.method === "HEAD" ? undefined : JSON.stringify(response),
              );
          } else {
            const readySessions = this.#sessions.filter(
              (s) => s.isReady,
            ).length;
            const totalSessions = this.#sessions.length;
            const allReady =
              readySessions === totalSessions && totalSessions > 0;

            const response = {
              ready: readySessions,
              status: allReady
                ? "ready"
                : totalSessions === 0
                  ? "no_sessions"
                  : "initializing",
              total: totalSessions,
            };

            res
              .writeHead(allReady ? 200 : 503, {
                "Content-Type": "application/json",
              })
              .end(
                req.method === "HEAD" ? undefined : JSON.stringify(response),
              );
          }

          return;
        }
      } catch (error) {
        this.#logger.error("[FastMCP error] health endpoint error", error);
      }
    }

    // Handle OAuth well-known endpoints
    const oauthConfig = this.#options.oauth;
    if (oauthConfig?.enabled && req.method === "GET") {
      const authorizationServerMetadataPath = joinPaths(
        "",
        `/.well-known/oauth-authorization-server${basePath}`,
      );

      if (
        url.pathname === authorizationServerMetadataPath &&
        oauthConfig.authorizationServer
      ) {
        const metadata = convertObjectToSnakeCase(
          oauthConfig.authorizationServer,
        );
        res
          .writeHead(200, {
            "Content-Type": "application/json",
          })
          .end(JSON.stringify(metadata));
        return;
      }

      // Handle Protected Resource Metadata with MCP 2025-11-25 compliant discovery
      // Per spec, clients should search in order:
      // 1. WWW-Authenticate header (handled by mcp-proxy)
      // 2. /.well-known/oauth-protected-resource<sub-path> (e.g., /mcp)
      // 3. /.well-known/oauth-protected-resource (root)
      if (oauthConfig.protectedResource) {
        const wellKnownBase = "/.well-known/oauth-protected-resource";
        let shouldServeMetadata = false;

        // Check for sub-path variant first (higher priority per MCP spec)
        if (
          streamEndpoint &&
          url.pathname === `${wellKnownBase}${streamEndpoint}`
        ) {
          shouldServeMetadata = true;
        }
        // Fall back to root path
        else if (url.pathname === wellKnownBase) {
          shouldServeMetadata = true;
        }

        if (shouldServeMetadata) {
          const metadata = convertObjectToSnakeCase(
            oauthConfig.protectedResource,
          );
          res
            .writeHead(200, {
              "Content-Type": "application/json",
            })
            .end(JSON.stringify(metadata));
          return;
        }
      }
    }

    // Handle OAuth Proxy endpoints
    const oauthProxy = oauthConfig?.proxy;
    if (oauthProxy && oauthConfig?.enabled) {
      const oauthPath = basePathRelativePath;

      try {
        // DCR endpoint - POST /oauth/register
        if (req.method === "POST" && oauthPath === "/oauth/register") {
          await new Promise<void>((resolve) => {
            const bodyChunks: Buffer[] = [];
            let bodySize = 0;
            let failed = false;
            const fail = () => {
              if (failed || res.headersSent) {
                resolve();
                return;
              }
              failed = true;
              res
                .writeHead(400, {
                  Connection: "close",
                  "Content-Type": "application/json",
                })
                .end(
                  JSON.stringify({
                    error: "invalid_request",
                    error_description: "Request body exceeds 1 MiB",
                  }),
                );
              resolve();
            };
            req.on("data", (chunk) => {
              if (failed) {
                return;
              }
              bodySize += chunk.length;
              if (bodySize > OAUTH_PROXY_MAX_BODY_SIZE) {
                fail();
                return;
              }
              bodyChunks.push(chunk);
            });
            // An aborted/errored request never emits "end"; settle the promise
            // instead of leaving the handler pending forever.
            req.on("aborted", fail);
            req.on("error", fail);
            req.on("end", async () => {
              if (failed) {
                return;
              }
              try {
                const request = JSON.parse(
                  Buffer.concat(bodyChunks).toString("utf8"),
                );
                const response = await oauthProxy.registerClient(request);
                res
                  .writeHead(201, OAUTH_CREDENTIAL_RESPONSE_HEADERS)
                  .end(JSON.stringify(response));
              } catch (error) {
                const statusCode =
                  (error as { statusCode?: number }).statusCode || 400;
                res
                  .writeHead(statusCode, OAUTH_CREDENTIAL_RESPONSE_HEADERS)
                  .end(
                    JSON.stringify(
                      (error as { toJSON?: () => unknown }).toJSON?.() || {
                        error: "invalid_request",
                      },
                    ),
                  );
              }
              resolve();
            });
          });
          return;
        }

        // Authorization endpoint - GET /oauth/authorize
        if (req.method === "GET" && oauthPath === "/oauth/authorize") {
          try {
            const params = Object.fromEntries(url.searchParams.entries());
            const response = await oauthProxy.authorize(
              params as {
                [key: string]: unknown;
                client_id: string;
                redirect_uri: string;
                response_type: string;
              },
              // The consent cookie this browser already holds, if any
              new Request(url, {
                headers: cookieHeaders(req),
              }),
            );

            // A redirect to the provider, or the HTML consent screen
            await sendOAuthProxyResponse(res, response);
          } catch (error) {
            res.writeHead(400, { "Content-Type": "application/json" }).end(
              JSON.stringify(
                (error as { toJSON?: () => unknown }).toJSON?.() || {
                  error: "invalid_request",
                },
              ),
            );
          }
          return;
        }

        // Callback endpoint - GET at the configured redirect path
        if (
          req.method === "GET" &&
          oauthPath === oauthProxy.getRedirectPath()
        ) {
          try {
            const mockRequest = new Request(url, {
              headers: cookieHeaders(req),
            });
            const response = await oauthProxy.handleCallback(mockRequest);

            await sendOAuthProxyResponse(res, response);
          } catch (error) {
            res.writeHead(400, { "Content-Type": "application/json" }).end(
              JSON.stringify(
                (error as { toJSON?: () => unknown }).toJSON?.() || {
                  error: "server_error",
                },
              ),
            );
          }
          return;
        }

        // Consent endpoint - POST /oauth/consent
        if (req.method === "POST" && oauthPath === "/oauth/consent") {
          await new Promise<void>((resolve) => {
            const bodyChunks: Buffer[] = [];
            let bodySize = 0;
            let failed = false;
            const fail = () => {
              if (failed || res.headersSent) {
                resolve();
                return;
              }
              failed = true;
              res
                .writeHead(400, {
                  Connection: "close",
                  "Content-Type": "application/json",
                })
                .end(
                  JSON.stringify({
                    error: "invalid_request",
                    error_description: "Request body exceeds 1 MiB",
                  }),
                );
              resolve();
            };
            req.on("data", (chunk) => {
              if (failed) {
                return;
              }
              bodySize += chunk.length;
              if (bodySize > OAUTH_PROXY_MAX_BODY_SIZE) {
                fail();
                return;
              }
              bodyChunks.push(chunk);
            });
            // An aborted/errored request never emits "end"; settle the promise
            // instead of leaving the handler pending forever.
            req.on("aborted", fail);
            req.on("error", fail);
            req.on("end", async () => {
              if (failed) {
                return;
              }
              try {
                const mockRequest = new Request(url, {
                  body: Buffer.concat(bodyChunks).toString("utf8"),
                  headers: {
                    ...cookieHeaders(req),
                    "Content-Type": "application/x-www-form-urlencoded",
                  },
                  method: "POST",
                });
                const response = await oauthProxy.handleConsent(mockRequest);

                await sendOAuthProxyResponse(res, response);
              } catch (error) {
                res.writeHead(400, { "Content-Type": "application/json" }).end(
                  JSON.stringify(
                    (error as { toJSON?: () => unknown }).toJSON?.() || {
                      error: "server_error",
                    },
                  ),
                );
              }
              resolve();
            });
          });
          return;
        }

        // Token endpoint - POST /oauth/token
        if (req.method === "POST" && oauthPath === "/oauth/token") {
          await new Promise<void>((resolve) => {
            const bodyChunks: Buffer[] = [];
            let bodySize = 0;
            let failed = false;
            const fail = () => {
              if (failed || res.headersSent) {
                resolve();
                return;
              }
              failed = true;
              res
                .writeHead(400, {
                  Connection: "close",
                  "Content-Type": "application/json",
                })
                .end(
                  JSON.stringify({
                    error: "invalid_request",
                    error_description: "Request body exceeds 1 MiB",
                  }),
                );
              resolve();
            };
            req.on("data", (chunk) => {
              if (failed) {
                return;
              }
              bodySize += chunk.length;
              if (bodySize > OAUTH_PROXY_MAX_BODY_SIZE) {
                fail();
                return;
              }
              bodyChunks.push(chunk);
            });
            // An aborted/errored request never emits "end"; settle the promise
            // instead of leaving the handler pending forever.
            req.on("aborted", fail);
            req.on("error", fail);
            req.on("end", async () => {
              if (failed) {
                return;
              }
              try {
                const params = new URLSearchParams(
                  Buffer.concat(bodyChunks).toString("utf8"),
                );
                const grantType = params.get("grant_type");

                // RFC 6749 §2.3.1: credentials may arrive via HTTP Basic
                // instead of the body. The proxy verifies whichever was sent.
                const basicAuth = parseBasicAuthHeader(
                  req.headers.authorization,
                );

                if (basicAuth === "malformed") {
                  throw {
                    toJSON: () => ({
                      error: "invalid_client",
                      error_description: "Malformed Basic Authorization header",
                    }),
                  };
                }

                if (basicAuth) {
                  // RFC 6749 §2.3: one authentication method per request.
                  // Merging the two would let the body supply a client_id
                  // the header's secret is then tried against.
                  if (params.has("client_secret")) {
                    throw {
                      statusCode: 400,
                      toJSON: () => ({
                        error: "invalid_request",
                        error_description:
                          "Send client credentials in the Authorization header or the request body, not both",
                      }),
                    };
                  }

                  const bodyClientId = params.get("client_id");

                  if (
                    bodyClientId !== null &&
                    bodyClientId !== basicAuth.clientId
                  ) {
                    throw {
                      statusCode: 400,
                      toJSON: () => ({
                        error: "invalid_request",
                        error_description:
                          "client_id in the request body does not match the Authorization header",
                      }),
                    };
                  }
                }

                const clientId = basicAuth
                  ? basicAuth.clientId
                  : params.get("client_id") || "";
                const clientSecret = basicAuth
                  ? basicAuth.clientSecret
                  : (params.get("client_secret") ?? undefined);

                let response;
                if (grantType === "authorization_code") {
                  response = await oauthProxy.exchangeAuthorizationCode({
                    client_id: clientId,
                    client_secret: clientSecret,
                    code: params.get("code") || "",
                    code_verifier: params.get("code_verifier") || undefined,
                    grant_type: "authorization_code",
                    redirect_uri: params.get("redirect_uri") || "",
                  });
                } else if (grantType === "refresh_token") {
                  response = await oauthProxy.exchangeRefreshToken({
                    client_id: clientId,
                    client_secret: clientSecret,
                    grant_type: "refresh_token",
                    refresh_token: params.get("refresh_token") || "",
                    scope: params.get("scope") || undefined,
                  });
                } else {
                  throw {
                    statusCode: 400,
                    toJSON: () => ({ error: "unsupported_grant_type" }),
                  };
                }

                res
                  .writeHead(200, OAUTH_CREDENTIAL_RESPONSE_HEADERS)
                  .end(JSON.stringify(response));
              } catch (error) {
                // Whatever is wrong with the request is thrown with a
                // `toJSON`. Anything else, such as an upstream that cannot
                // be reached, is not the client's doing.
                const body = (
                  error as { toJSON?: () => unknown }
                ).toJSON?.() || {
                  error: "server_error",
                };

                if ((body as { error?: unknown }).error === "invalid_client") {
                  res
                    .writeHead(401, OAUTH_INVALID_CLIENT_RESPONSE_HEADERS)
                    .end(JSON.stringify(body));
                } else {
                  const statusCode =
                    (error as { statusCode?: number }).statusCode || 400;
                  res
                    .writeHead(statusCode, OAUTH_CREDENTIAL_RESPONSE_HEADERS)
                    .end(JSON.stringify(body));
                }
              }
              resolve();
            });
          });
          return;
        }
      } catch (error) {
        this.#logger.error("[FastMCP error] OAuth Proxy endpoint error", error);
        res.writeHead(500).end();
        return;
      }
    }

    // No endpoint above answered: send the app's own response.
    if (fallbackResponse) {
      try {
        await this.#writeRouteResponse(res, fallbackResponse);
      } catch (error) {
        if (!res.headersSent) {
          throw error;
        }

        this.#dropFailedRouteResponse(res, error);
      }
    }
  };

  /**
   * Only advertise `resource_metadata` when OAuth is enabled: the
   * `/.well-known/oauth-protected-resource` endpoint is served only under
   * `oauth.enabled`, so gating here avoids pointing clients at a URL that
   * would 404. mcp-proxy emits the `WWW-Authenticate` challenge on every 401
   * regardless (RFC 7235), so no config is needed just to get the header.
   */
  #httpStreamOAuthConfig(): {
    oauth?: {
      protectedResource?: { resource: string };
    };
  } {
    const resource = this.#options.oauth?.enabled
      ? this.#options.oauth.protectedResource?.resource
      : undefined;
    if (!resource) {
      return {};
    }
    return {
      oauth: {
        protectedResource: {
          resource,
        },
      },
    };
  }

  /**
   * On `httpStream`, `authenticate` is handed to both mcp-proxy (which calls it
   * once per request to gate the 401) and this server's own `createServer`
   * callback (which calls it again to obtain the session auth). Both receive
   * the identical `IncomingMessage`, so a single request would otherwise be
   * authenticated twice — halving the effective budget of any non-idempotent
   * `authenticate` (see #352).
   *
   * This wraps `#authenticate` in a per-request memo keyed on the request
   * object, collapsing the two calls into one real invocation. The *promise* is
   * cached (not the resolved value) so a second call that arrives before the
   * first settles joins it rather than starting a competing attempt. Keys are
   * the request objects themselves, so each request is authenticated exactly
   * once, a distinct request is authenticated afresh, and entries are collected
   * with their requests — nothing leaks across requests. A rejected or nullish
   * result is cached as-is, so a failed authentication is never seen as a
   * success by the second caller.
   */
  #memoizedAuthenticate(): Authenticate<T> {
    const authenticate = this.#authenticate!;
    const cache = new WeakMap<
      http.IncomingMessage,
      Promise<null | T | undefined>
    >();

    return (request: http.IncomingMessage) => {
      // stdio passes `undefined`; there is nothing to key a memo on, and this
      // path is httpStream-only anyway, so fall straight through.
      if (!request) {
        return authenticate(request);
      }

      const cached = cache.get(request);

      if (cached) {
        return cached;
      }

      const result = Promise.resolve(authenticate(request));

      cache.set(request, result);

      return result;
    };
  }

  /**
   * Converts Node.js IncomingMessage to Web Request for Hono
   */
  #nodeRequestToWebRequest(
    req: http.IncomingMessage,
    url: URL,
    signal: AbortSignal,
  ): Request {
    const method = req.method || "GET";

    // Build headers
    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (value) {
        if (Array.isArray(value)) {
          for (const v of value) {
            headers.append(key, v);
          }
        } else {
          headers.set(key, value);
        }
      }
    }

    // Create Web Request
    // For methods that can have a body, we need to pass the body
    const hasBody = method !== "GET" && method !== "HEAD";

    if (hasBody) {
      return new Request(url.toString(), {
        body: lazyRequestBody(req),
        duplex: "half", // Required for streaming bodies
        headers,
        method,
        signal,
      } as RequestInit);
    } else {
      return new Request(url.toString(), {
        headers,
        method,
        signal,
      });
    }
  }

  /**
   * The origin of the OAuth proxy's base URL (its issuer), which serves the
   * consent screen.
   */
  #oauthProxyOrigin(): string | undefined {
    const oauth = this.#options.oauth;

    if (!oauth?.enabled || !oauth.proxy) {
      return undefined;
    }

    try {
      return new URL(oauth.proxy.getAuthorizationServerMetadata().issuer)
        .origin;
    } catch {
      return undefined;
    }
  }

  /**
   * The 403 MCP asks for, for a request a browser sent on behalf of a page
   * the server does not answer (see `resolveOriginPolicy`). Checked before a
   * session is created, for every message posted to one that exists, and for
   * health, custom routes, and the OAuth proxy. A request without an `Origin`
   * header does not come from a page, and passes.
   */
  #originRefusal(
    request: http.IncomingMessage,
    policy: OriginPolicy,
  ): Response | undefined {
    const header = request.headers.origin;

    // An empty header is no origin, as CORS reads it.
    if (!policy.allows || !header) {
      return undefined;
    }

    const origin = serializeOrigin(header);

    if (policy.allows(origin)) {
      return undefined;
    }

    const refused = printable(origin.slice(0, 200));

    if (!this.#refusedOrigins.has(refused) && this.#refusedOrigins.size < 50) {
      this.#refusedOrigins.add(refused);
      this.#logger.warn(
        `[FastMCP warning] Refused a request from the origin ${refused}. ${policy.refusal}`,
      );
    }

    return new Response(
      JSON.stringify({
        error: {
          code: -32000,
          message: `Forbidden: the origin ${refused} is not allowed`,
        },
        id: null,
        jsonrpc: "2.0",
      }),
      { headers: { "Content-Type": "application/json" }, status: 403 },
    );
  }

  #parseRuntimeConfig(
    overrides?: Partial<{
      httpStream: {
        basePath?: `/${string}`;
        cors?: boolean | CorsOptions;
        enableJsonResponse?: boolean;
        endpoint?: `/${string}`;
        eventStore?: EventStore;
        host?: string;
        port: number;
        sseEndpoint?: `/${string}` | null;
        sslCa?: string;
        sslCert?: string;
        sslKey?: string;
        stateless?: boolean;
      };
      transportType: "httpStream" | "stdio";
    }>,
  ):
    | {
        httpStream: {
          basePath: "" | `/${string}`;
          cors?: boolean | CorsOptions;
          enableJsonResponse?: boolean;
          endpoint: `/${string}`;
          eventStore?: EventStore;
          host: string;
          port: number;
          sseEndpoint?: `/${string}` | null;
          sslCa?: string;
          sslCert?: string;
          sslKey?: string;
          stateless?: boolean;
        };
        transportType: "httpStream";
      }
    | { transportType: "stdio" } {
    const args = process.argv.slice(2);
    // Reads `--name value` and `--name=value`. A flag with no value after it,
    // like a bare `--stateless`, reads as "".
    const getArg = (name: string) => {
      const index = args.findIndex(
        (arg) => arg === `--${name}` || arg.startsWith(`--${name}=`),
      );

      if (index === -1) {
        return undefined;
      }

      if (args[index] !== `--${name}`) {
        return args[index].slice(name.length + 3);
      }

      const value = args[index + 1];

      return value === undefined || value.startsWith("--") ? "" : value;
    };

    const transportArg = getArg("transport");
    const portArg = getArg("port");
    const endpointArg = getArg("endpoint");
    const basePathArg = getArg("base-path");
    const statelessArg = getArg("stateless");
    const hostArg = getArg("host");

    const envTransport = process.env.FASTMCP_TRANSPORT;
    const envPort = process.env.FASTMCP_PORT;
    const envEndpoint = process.env.FASTMCP_ENDPOINT;
    const envBasePath = process.env.FASTMCP_BASE_PATH;
    const envStateless = process.env.FASTMCP_STATELESS;
    const envHost = process.env.FASTMCP_HOST;
    // Overrides > CLI > env > defaults
    const transportType =
      overrides?.transportType ||
      parseTransportSetting(transportArg, "--transport") ||
      parseTransportSetting(envTransport, "FASTMCP_TRANSPORT") ||
      "stdio";

    if (transportType === "httpStream") {
      const port =
        overrides?.httpStream?.port ??
        parsePortSetting(portArg, "--port") ??
        parsePortSetting(envPort, "FASTMCP_PORT") ??
        8080;
      const host =
        overrides?.httpStream?.host || hostArg || envHost || "localhost";
      const endpoint =
        overrides?.httpStream?.endpoint || endpointArg || envEndpoint || "/mcp";
      const basePath = normalizeBasePath(
        overrides?.httpStream?.basePath || basePathArg || envBasePath,
      );
      const enableJsonResponse =
        overrides?.httpStream?.enableJsonResponse || false;
      const stateless =
        overrides?.httpStream?.stateless ??
        // A bare `--stateless` means `--stateless true`.
        (statelessArg === ""
          ? true
          : parseBooleanSetting(statelessArg, "--stateless")) ??
        parseBooleanSetting(envStateless, "FASTMCP_STATELESS") ??
        false;
      const cors = overrides?.httpStream?.cors;
      const eventStore = overrides?.httpStream?.eventStore;
      const sseEndpoint = overrides?.httpStream?.sseEndpoint;
      const sslCa = overrides?.httpStream?.sslCa;
      const sslCert = overrides?.httpStream?.sslCert;
      const sslKey = overrides?.httpStream?.sslKey;

      return {
        httpStream: {
          basePath,
          cors,
          enableJsonResponse,
          endpoint: endpoint as `/${string}`,
          eventStore,
          host,
          port,
          sseEndpoint,
          sslCa,
          sslCert,
          sslKey,
          stateless,
        },
        transportType: "httpStream" as const,
      };
    }

    return { transportType: "stdio" as const };
  }

  /**
   * Notifies all sessions that the prompts list has changed.
   */
  #promptsListChanged(prompts: Prompt<T>[]) {
    for (const session of [...this.#sessions]) {
      session.promptsListChanged(prompts);
    }
  }

  #registrations(): Registrations<T> {
    return {
      prompts: this.#prompts,
      resources: this.#resources,
      resourcesTemplates: this.#resourcesTemplates,
      tools: this.#tools,
    };
  }

  #removeSession(session: FastMCPSession<T>): void {
    const sessionIndex = this.#sessions.indexOf(session);

    if (sessionIndex !== -1) {
      this.#sessions.splice(sessionIndex, 1);
      this.emit("disconnect", {
        session: session as FastMCPSession<FastMCPSessionAuth>,
      });
    }
  }

  /**
   * Rejects a failed authentication result before it can become a session.
   *
   * Authentication is REQUIRED whenever an `authenticate` function is
   * configured. mcp-proxy answers a failed `authenticate` with a 401 before
   * `createServer` runs: on the HTTP Stream endpoint, and since 6.8.0 on the
   * SSE endpoint's `GET /sse` and every `POST /messages` too. This is the
   * second gate, so a client that `/mcp` would answer with a 401 never gets a
   * session, whichever endpoint it uses.
   *
   * The falsy test matches mcp-proxy's own check so that both endpoints agree
   * on what counts as a failed authentication. Returning a nullish value is the
   * idiomatic way to signal failure, and is what the built-in OAuth
   * `AuthProvider` does for a missing or invalid bearer token.
   */
  #requireAuthenticated<TAuth>(auth: TAuth): NonNullable<TAuth> {
    if (!auth) {
      throw this.#createUnauthorizedResponse("Authentication required");
    }

    return auth as NonNullable<TAuth>;
  }

  /**
   * Notifies all sessions that the resources list has changed.
   */
  #resourcesListChanged(resources: Resource<T>[]) {
    for (const session of [...this.#sessions]) {
      session.resourcesListChanged(resources);
    }
  }

  /**
   * Notifies all sessions that the resource templates list has changed.
   */
  #resourceTemplatesListChanged(templates: InputResourceTemplate<T>[]) {
    for (const session of [...this.#sessions]) {
      session.resourceTemplatesListChanged(templates);
    }
  }

  /**
   * Runs one httpStream start or stop at a time, in call order.
   *
   * `start()` only learns its listener once `startHTTPServer` resolves, and
   * `stop()` closes whatever it finds at that moment. Left to interleave, a
   * second `start()` passes the "already running" check and overwrites the
   * first listener's handle (leaking a server `stop()` can never reach), a
   * `stop()` issued mid-start finds nothing and returns while the listener
   * comes up behind it, and two `stop()` calls close the same server twice.
   * A failed transition does not poison the queue for the next one.
   */
  #serializeHttpStreamLifecycle<R>(transition: () => Promise<R>): Promise<R> {
    const run = this.#httpStreamLifecycle.then(transition);
    this.#httpStreamLifecycle = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * Notifies all sessions that the tools list has changed.
   */
  #toolsListChanged(tools: Tool<T>[]) {
    for (const session of [...this.#sessions]) {
      session.toolsListChanged(tools);
    }
  }

  /**
   * RFC 9728: the protected resource is the MCP endpoint clients connect to,
   * and the metadata served at `/.well-known/oauth-protected-resource<endpoint>`
   * must name it. An auth provider only knows its base URL, so the endpoint is
   * appended once the server knows it. An explicit `oauth` config is left as
   * it is.
   */
  #useEndpointAsResource(endpoint: string): void {
    const oauth = this.#options.oauth;
    if (this.#providerResourceBase === undefined || !oauth?.protectedResource)
      return;
    this.#options = {
      ...this.#options,
      oauth: {
        ...oauth,
        protectedResource: {
          ...oauth.protectedResource,
          resource: `${this.#providerResourceBase.replace(/\/+$/, "")}${normalizePath(endpoint)}`,
        },
      },
    };
  }

  /**
   * Writes a custom route's response to the Node.js response.
   */
  async #writeRouteResponse(
    res: http.ServerResponse,
    honoResponse: Response,
  ): Promise<void> {
    if (res.headersSent) {
      return;
    }

    res.statusCode = honoResponse.status;
    honoResponse.headers.forEach((value, key) => {
      // Fetch Headers exposes Set-Cookie through getSetCookie() because
      // combining multiple cookies with a comma changes their meaning
      // (notably when Expires itself contains a comma). Preserve each
      // field as a distinct Node response header below.
      if (key.toLowerCase() === "set-cookie") {
        return;
      }
      res.setHeader(key, value);
    });
    const setCookies = honoResponse.headers.getSetCookie();
    if (setCookies.length > 0) {
      res.setHeader("Set-Cookie", setCookies);
    }

    if (honoResponse.body) {
      const reader = honoResponse.body.getReader();

      // A custom route is free to return a stream that never ends on its
      // own (SSE, a proxied upstream). The client going away is then the
      // only thing that ends it, and such a stream may well be quiet at
      // that moment, so waiting on `read()` alone would keep pumping
      // until a chunk that may never arrive. Cancel the body when the
      // response closes instead, which settles a pending read. (Racing
      // every read against one promise for the close makes Node.js 24
      // hold on to every chunk until the response ends.)
      let resume = () => {};
      const stop = () => {
        reader.cancel().catch(() => {});
        resume();
      };
      res.once("close", stop);

      try {
        while (!res.writableEnded && !res.destroyed) {
          const result = await reader.read();
          if (result.done) break;
          res.write(result.value);
          // The client reads more slowly than the route produces. Wait for the
          // socket, or the rest of the body piles up in memory. Not while the
          // request is still arriving: a client may send all of it before it
          // reads, and a route that echoes it would then never finish.
          if (res.writableNeedDrain && res.req.complete) {
            await new Promise<void>((resolve) => {
              resume = resolve;
              res.once("drain", resolve);
            });
          }
        }
      } finally {
        res.off("close", stop);
        // `releaseLock` detaches this reader but leaves the body itself
        // unread and its source running; only `cancel` tells the route
        // to stop producing and release what it holds.
        await reader.cancel().catch(() => {});
        reader.releaseLock();
      }
    }
    res.end();
  }
}

// Re-export commonly used auth utilities for convenience
// Users can also import from "fastmcp/auth" for the full auth module
export {
  // Auth providers
  AuthProvider,
  AzureProvider,
  // Auth helpers for canAccess
  getAuthSession,
  GitHubProvider,
  GoogleProvider,
  OAuthProvider,
  requireAll,
  requireAny,
  requireAuth,
  requireRole,
  requireScopes,
} from "./auth/index.js";

export type {
  AuthProviderConfig,
  AzureProviderConfig,
  AzureSession,
  GenericOAuthProviderConfig,
  GitHubSession,
  GoogleSession,
  OAuthSession,
} from "./auth/index.js";

export { DiscoveryDocumentCache } from "./DiscoveryDocumentCache.js";

export {
  jsonSchemaAdapter,
  type JsonSchemaObject,
  type JsonSchemaStandardSchema,
} from "./jsonSchemaAdapter.js";

export type {
  AudioContent,
  CompletionContext,
  Content,
  ContentResult,
  Context,
  CorsOptions,
  FastMCPEvents,
  FastMCPSessionAuth,
  FastMCPSessionEvents,
  Icon,
  ImageContent,
  InputPrompt,
  InputPromptArgument,
  LoadContext,
  LoggingLevel,
  Progress,
  Prompt,
  PromptArgument,
  Resource,
  ResourceContent,
  ResourceLink,
  ResourceResult,
  ResourceTemplate,
  ResourceTemplateArgument,
  ScopeChallenge,
  SerializableValue,
  ServerOptions,
  TextContent,
  Tool,
  ToolParameters,
};
