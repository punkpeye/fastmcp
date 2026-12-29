/**
 * Web-standard Streamable HTTP Server Transport for MCP
 *
 * This transport implements the MCP Streamable HTTP specification using
 * web standard APIs (Request, Response, TransformStream) for compatibility
 * with edge runtimes like Cloudflare Workers, Deno, and Bun.
 */

import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  CancelledNotificationSchema,
  ErrorCode,
  isInitializeRequest,
  isJSONRPCError,
  isJSONRPCRequest,
  isJSONRPCResponse,
  JSONRPCMessage,
  JSONRPCMessageSchema,
  MessageExtraInfo,
  RequestId,
  SUPPORTED_PROTOCOL_VERSIONS,
} from "@modelcontextprotocol/sdk/types.js";

/**
 * Whether a header lists a media type. RFC 9110 compares type, subtype and
 * parameter names case-insensitively, so `Application/JSON` names the same
 * type as `application/json`. A non-zero weight such as `q=0.9` is ignored:
 * only the ranges matter here, and `*` stays a wildcard rather than a match.
 * A range weighted `q=0` is left out, since RFC 9110 (section 12.4.2) reads
 * that weight as "not acceptable".
 */
export const listsMediaType = (
  header: null | string,
  mediaType: string,
): boolean =>
  header !== null &&
  header
    .toLowerCase()
    .split(",")
    .some((range) => {
      const [type, ...parameters] = range.split(";");

      return (
        type.trim() === mediaType &&
        !parameters.some((parameter) => {
          const [name, value = ""] = parameter.split("=");
          return name.trim() === "q" && /^0(\.0{0,3})?$/.test(value.trim());
        })
      );
    });

/**
 * The error message for a request whose `MCP-Protocol-Version` header names a
 * version this server does not support, which the specification answers with
 * 400 Bad Request. A request without the header is accepted.
 */
export const unsupportedProtocolVersion = (
  request: Request,
): string | undefined => {
  const protocolVersion = request.headers.get("mcp-protocol-version");
  if (
    protocolVersion === null ||
    SUPPORTED_PROTOCOL_VERSIONS.includes(protocolVersion)
  ) {
    return undefined;
  }

  return `Bad Request: Unsupported protocol version: ${protocolVersion} (supported versions: ${SUPPORTED_PROTOCOL_VERSIONS.join(", ")})`;
};

export type EventId = string;
/**
 * Interface for resumability support via event storage
 */
export interface EventStore {
  getStreamIdForEventId?(eventId: EventId): Promise<StreamId | undefined>;
  replayEventsAfter(
    lastEventId: EventId,
    options: {
      send: (eventId: EventId, message: JSONRPCMessage) => Promise<void>;
    },
  ): Promise<StreamId>;
  storeEvent(streamId: StreamId, message: JSONRPCMessage): Promise<EventId>;
}

export type StreamId = string;

/**
 * Configuration options for WebStreamableHTTPServerTransport
 */
export interface WebStreamableHTTPServerTransportOptions {
  /**
   * If true, return JSON responses instead of SSE streams
   */
  enableJsonResponse?: boolean;

  /**
   * Event store for resumability support
   */
  eventStore?: EventStore;

  /**
   * Callback for session close events
   */
  onsessionclosed?: (sessionId: string) => Promise<void> | void;

  /**
   * Callback for session initialization events
   */
  onsessioninitialized?: (sessionId: string) => Promise<void> | void;

  /**
   * Function that generates a session ID for the transport.
   * Return undefined to disable session management (stateless mode).
   *
   * Request IDs must be unique among the requests in flight on one transport,
   * so stateless servers should create a transport per request: independent
   * clients sharing one are answered 400 when their IDs collide.
   */
  sessionIdGenerator: (() => string) | undefined;
}

/**
 * Collects the responses to every request that arrived on a single POST, so
 * that JSON mode can answer once all of them are in.
 */
interface PendingJsonResponse {
  expectedIds: RequestId[];
  resolve: (responses: JSONRPCMessage[]) => void;
  responses: Map<RequestId, JSONRPCMessage>;
}

const createSSEStream = () => {
  const { readable, writable } = new TransformStream<Uint8Array>();
  const reader = readable.getReader();
  const writer = writable.getWriter();
  let cancelled = false;
  let forwarding: Promise<void> | undefined;

  // Keep the transform's reader so teardown can cancel it even when the
  // runtime has locked the response body. Pull only on downstream demand.
  const body = new ReadableStream<Uint8Array>(
    {
      cancel(reason) {
        cancelled = true;
        return reader.cancel(reason);
      },
      pull(controller) {
        forwarding = reader.read().then(({ done, value }) => {
          if (!done && !cancelled) controller.enqueue(value);
        });
        return forwarding;
      },
      start(controller) {
        void reader.closed
          .then(async () => {
            // The final read may still be handing its chunk to the response.
            await forwarding;
            if (!cancelled) controller.close();
          })
          .catch((error: unknown) => controller.error(error));
      },
    },
    { highWaterMark: 0 },
  );

  return {
    readable: body,
    terminate: () => reader.cancel(new Error("SSE stream ended")),
    writer,
  };
};

type SSEStream = ReturnType<typeof createSSEStream>;

export const MAXIMUM_MESSAGE_SIZE = 4 * 1024 * 1024; // 4MB

// The SDK's web transport caps a JSON-RPC batch at the same number, so the
// edge transports answer a larger one the same way: 400 with -32600.
export const MAXIMUM_BATCH_SIZE = 100;

/**
 * Read a request body as text, giving up once it exceeds
 * `MAXIMUM_MESSAGE_SIZE`. Returns `null` when the cap is exceeded so the
 * caller can answer 413 without ever holding the whole body.
 */
export const readBodyWithLimit = async (
  request: Request,
): Promise<null | string> => {
  if (!request.body) {
    return "";
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      size += value.byteLength;
      if (size > MAXIMUM_MESSAGE_SIZE) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const joined = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(joined);
};

/**
 * Web-standard Server transport for Streamable HTTP.
 * Uses web APIs (Request, Response, TransformStream) for edge runtime compatibility.
 */
export class WebStreamableHTTPServerTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage, extra?: MessageExtraInfo) => void;
  sessionId?: string;
  private _enableJsonResponse = false;
  private _encoder = new TextEncoder();
  private _eventStore?: EventStore;
  private _jsonResponseCollectors = new Map<StreamId, PendingJsonResponse>();
  private _onsessionclosed?: (sessionId: string) => Promise<void> | void;
  private _onsessioninitialized?: (sessionId: string) => Promise<void> | void;
  private _pendingStores = new Map<Promise<EventId>, StreamId>();
  /**
   * Replays whose stream id is still being resolved. `replayEventsAfter` only
   * reveals which stream it was replaying once it settles, so a standalone
   * send during that window has nothing to test against; persist rather than
   * drop, since over-storing for the length of a replay beats losing an event.
   */
  private _replaysInFlight = new Map<SSEStream, Set<StreamId>>();

  private _requestToStreamMapping = new Map<RequestId, StreamId>();

  private _sessionClosing = false;
  /**
   * Identifies the initialization attempt that currently owns `sessionId`.
   * Session ids are caller-generated and may be reused, so comparing the id
   * alone cannot keep a late callback from rolling back a newer session.
   */
  private _sessionGeneration = 0;
  private _standaloneSseStreamId = "_GET_stream";
  /**
   * Whether a client has held the standalone GET stream during this session.
   * Latched rather than read from `_streamMapping`, so persistence survives
   * the disconnect window the store exists to cover while still telling a
   * dropped stream apart from one that was never opened. Reset with the rest
   * of the per-session state, since the next session starts with no stream.
   */
  private _standaloneStreamOpened = false;
  private _started = false;
  /**
   * Bumped by every teardown. A replay runs detached from the request that
   * started it, so its session can be gone by the time it settles: the
   * teardown already cleared `_streamMapping`, and registering the writer
   * afterwards would resurrect a stream nothing will ever close and re-latch
   * `_standaloneStreamOpened`, leaving the next session on this instance
   * writing its standalone events to the previous session's client.
   */
  private _streamGeneration = 0;

  private _streamMapping = new Map<StreamId, SSEStream>();
  private sessionIdGenerator: (() => string) | undefined;

  /**
   * The session id an incoming request may be matched against.
   *
   * A session that is tearing down is already gone as far as routing is
   * concerned, even while `sessionId` still reads as set for the benefit of an
   * `onclose` handler. Attaching to it during that window opens a stream that
   * teardown has already stopped accounting for, leaving it with nothing to
   * write to it and nobody to close it.
   */
  private get activeSessionId(): string | undefined {
    return this._sessionClosing ? undefined : this.sessionId;
  }

  constructor(options: WebStreamableHTTPServerTransportOptions) {
    this.sessionIdGenerator = options.sessionIdGenerator;
    this._enableJsonResponse = options.enableJsonResponse ?? false;
    this._eventStore = options.eventStore;
    this._onsessioninitialized = options.onsessioninitialized;
    this._onsessionclosed = options.onsessionclosed;
  }

  /**
   * Close the transport
   */
  async close(): Promise<void> {
    // The DELETE path invalidates by clearing `sessionId` outright; `close()`
    // cannot, because it carries no `onsessionclosed` and reading the id in
    // `onclose` is the only way a handler can tell which session ended. Flag
    // the teardown instead and clear the id once `onclose` has had it.
    this._sessionClosing = true;
    this._sessionGeneration += 1;
    try {
      await this.teardownStreams();
    } finally {
      this._sessionClosing = false;
    }
    this._started = false;
    this.onclose?.();
    this.sessionId = undefined;
  }

  /**
   * Handles an incoming web Request and returns a Response
   */
  async handleRequest(
    request: Request,
    parsedBody?: unknown,
  ): Promise<Response> {
    const method = request.method;

    if (method === "POST") {
      return this.handlePostRequest(request, parsedBody);
    } else if (method === "GET") {
      return this.handleGetRequest(request);
    } else if (method === "DELETE") {
      return this.handleDeleteRequest(request);
    } else {
      return this.handleUnsupportedRequest();
    }
  }

  /**
   * Send a message to connected clients
   */
  async send(
    message: JSONRPCMessage,
    options?: { relatedRequestId?: RequestId },
  ): Promise<void> {
    let requestId = options?.relatedRequestId;
    const isResponse = isJSONRPCResponse(message) || isJSONRPCError(message);
    if (isResponse) {
      // Responses are routed by the id of the request they answer
      requestId = message.id;
    }

    const streamId =
      requestId === undefined
        ? this._standaloneSseStreamId
        : this._requestToStreamMapping.get(requestId);

    if (streamId) {
      // JSON mode has no stream to write to: collect the responses instead and
      // let handlePostRequest answer once every request on this POST is done.
      const collector = this._jsonResponseCollectors.get(streamId);
      if (collector) {
        if (isResponse && requestId !== undefined) {
          collector.responses.set(requestId, message);
          this.settleJsonResponse(streamId, collector);
        }
        return;
      }

      const writer = this._streamMapping.get(streamId)?.writer;
      // With an event store the message must be persisted even if the client
      // has already disconnected, so a reconnect with Last-Event-Id can replay
      // it. The live write to the SSE stream is best-effort on top of that.
      const store = this.shouldPersist(streamId, writer)
        ? this._eventStore
        : undefined;

      if (writer || store) {
        try {
          let eventId: string | undefined;
          if (store) {
            const pending = store.storeEvent(streamId, message);
            this._pendingStores.set(pending, streamId);
            try {
              eventId = await pending;
              if (this._pendingStores.has(pending)) {
                for (const changed of this._replaysInFlight.values()) {
                  changed.add(streamId);
                }
              }
            } finally {
              this._pendingStores.delete(pending);
            }
          }
          if (writer) {
            if (eventId === undefined) {
              await this.writeSSEEvent(writer, message);
            } else {
              await this.writeSSEEventWithId(writer, eventId, message);
            }
          }
        } catch (error) {
          this.onerror?.(
            error instanceof Error ? error : new Error(String(error)),
          );
        }

        // Close the POST stream once all of its requests are answered. Drained
        // whether or not the store and the socket cooperated: with an event
        // store configured `trackStream` deliberately leaves routing entries
        // alone on disconnect, so this is the only thing that reclaims them,
        // and giving up on a failed write strands the entry until the session
        // ends.
        if (
          requestId !== undefined &&
          isResponse &&
          this._requestToStreamMapping.get(requestId) === streamId
        ) {
          this._requestToStreamMapping.delete(requestId);
          const streamInUse = Array.from(
            this._requestToStreamMapping.values(),
          ).includes(streamId);
          if (writer && !streamInUse) {
            // Keep the draining writer reachable until trackStream sees EOF.
            try {
              await writer.close();
            } catch (error) {
              this.onerror?.(
                error instanceof Error ? error : new Error(String(error)),
              );
            }
          }
        }
      }
    }
  }

  async start(): Promise<void> {
    if (this._started) {
      throw new Error("Transport already started");
    }
    this._started = true;
  }

  /**
   * Close a writer we are giving up on. The stream is already being discarded,
   * and closing one the client cancelled — or one a failed write already
   * errored — rejects; on the detached replay path that would surface as an
   * unhandled rejection rather than anything actionable.
   */
  private async closeQuietly(
    writer: WritableStreamDefaultWriter<Uint8Array>,
  ): Promise<void> {
    try {
      await writer.close();
    } catch {
      // Already closed, errored, or cancelled by the client.
    }
  }

  /**
   * Create an error response.
   *
   * Never carries `mcp-session-id`. A caller that reaches an error either
   * already knows the id it sent or has no claim to one, and the paths that
   * reject an unusable id — `Session not found`, and initialization against a
   * live or closing session — are exactly the ones someone probing for the
   * active id would use, so echoing it there hands over the only value that
   * identifies the session.
   */
  private createErrorResponse(
    status: number,
    code: number,
    message: string,
  ): Response {
    return new Response(
      JSON.stringify({
        error: { code, message },
        id: null,
        jsonrpc: "2.0",
      }),
      {
        headers: { "Content-Type": "application/json" },
        status,
      },
    );
  }

  /**
   * Get common response headers
   */
  private getResponseHeaders(): Record<string, string> {
    const headers: Record<string, string> = {};
    if (this.sessionId) {
      headers["mcp-session-id"] = this.sessionId;
    }
    return headers;
  }

  /**
   * Handles DELETE requests to terminate sessions
   */
  private async handleDeleteRequest(request: Request): Promise<Response> {
    const sessionId = request.headers.get("mcp-session-id");

    if (this.sessionIdGenerator) {
      if (!sessionId) {
        return this.createErrorResponse(
          400,
          -32000,
          "Bad Request: Mcp-Session-Id header is required",
        );
      }

      if (this.activeSessionId !== sessionId) {
        return this.createErrorResponse(404, -32001, "Session not found");
      }
    }

    const unsupported = unsupportedProtocolVersion(request);
    if (unsupported) {
      return this.createErrorResponse(400, -32000, unsupported);
    }

    this._sessionClosing = true;
    this._sessionGeneration += 1;
    const closedSessionId = this.sessionId ?? "";
    this.sessionId = undefined;
    try {
      await this.teardownStreams();
      await this._onsessionclosed?.(closedSessionId);
    } finally {
      this._sessionClosing = false;
    }

    return new Response(null, {
      headers: this.getResponseHeaders(),
      status: 204,
    });
  }

  /**
   * Handles GET requests for SSE stream
   */
  private async handleGetRequest(request: Request): Promise<Response> {
    const acceptHeader = request.headers.get("accept");
    if (!listsMediaType(acceptHeader, "text/event-stream")) {
      return this.createErrorResponse(
        406,
        -32000,
        "Not Acceptable: Client must accept text/event-stream",
      );
    }

    // Validate session
    const sessionId = request.headers.get("mcp-session-id");
    if (this.sessionIdGenerator && !sessionId) {
      return this.createErrorResponse(
        400,
        -32000,
        "Bad Request: Mcp-Session-Id header is required",
      );
    }

    if (this.sessionIdGenerator && this.activeSessionId !== sessionId) {
      return this.createErrorResponse(404, -32001, "Session not found");
    }

    const unsupported = unsupportedProtocolVersion(request);
    if (unsupported) {
      return this.createErrorResponse(400, -32000, unsupported);
    }

    // Handle resumability
    if (this._eventStore) {
      const lastEventId = request.headers.get("last-event-id");
      if (lastEventId) {
        return this.handleReplayEvents(lastEventId);
      }
    }

    // Check for existing standalone stream
    if (this._streamMapping.has(this._standaloneSseStreamId)) {
      return this.createErrorResponse(
        409,
        -32000,
        "Conflict: SSE stream already exists for this session",
      );
    }

    // Create SSE stream
    const stream = createSSEStream();
    this.trackStream(this._standaloneSseStreamId, stream);

    return new Response(stream.readable, {
      headers: {
        ...this.getResponseHeaders(),
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "Content-Type": "text/event-stream",
      },
      status: 200,
    });
  }

  /**
   * Handles POST requests containing JSON-RPC messages
   */
  private async handlePostRequest(
    request: Request,
    parsedBody?: unknown,
  ): Promise<Response> {
    // Validate Accept header
    const acceptHeader = request.headers.get("accept");
    if (
      !listsMediaType(acceptHeader, "application/json") &&
      !listsMediaType(acceptHeader, "text/event-stream")
    ) {
      return this.createErrorResponse(
        406,
        -32000,
        "Not Acceptable: Client must accept application/json or text/event-stream",
      );
    }

    // Validate Content-Type
    const contentType = request.headers.get("content-type");
    if (!listsMediaType(contentType, "application/json")) {
      return this.createErrorResponse(
        415,
        -32000,
        "Unsupported Media Type: Content-Type must be application/json",
      );
    }

    // Validate Content-Length
    const contentLength = parseInt(
      request.headers.get("content-length") ?? "0",
      10,
    );
    if (contentLength > MAXIMUM_MESSAGE_SIZE) {
      return this.createErrorResponse(
        413,
        -32000,
        `Request body too large. Maximum size is ${MAXIMUM_MESSAGE_SIZE} bytes`,
      );
    }

    // Parse body
    let rawMessage: unknown;
    try {
      if (parsedBody !== undefined && parsedBody !== null) {
        rawMessage = parsedBody;
      } else {
        // A chunked request carries no Content-Length, so the header check
        // above cannot bound it. Measure the bytes actually read and stop at
        // the cap rather than buffering the whole body into memory.
        const text = await readBodyWithLimit(request);
        if (text === null) {
          return this.createErrorResponse(
            413,
            -32000,
            `Request body too large. Maximum size is ${MAXIMUM_MESSAGE_SIZE} bytes`,
          );
        }
        rawMessage = JSON.parse(text);
      }
    } catch {
      return this.createErrorResponse(400, -32700, "Parse error: Invalid JSON");
    }

    // Handle batch or single message. The original shape decides the response
    // envelope: a batch always answers with an array, even when only one
    // response survives.
    const isBatch = Array.isArray(rawMessage);
    const arrayMessage: unknown[] = Array.isArray(rawMessage)
      ? rawMessage
      : [rawMessage];

    if (isBatch && arrayMessage.length === 0) {
      return this.createErrorResponse(
        400,
        -32600,
        "Invalid Request: Batch must contain at least one message",
      );
    }

    if (arrayMessage.length > MAXIMUM_BATCH_SIZE) {
      return this.createErrorResponse(
        400,
        -32600,
        `Invalid Request: Batch must not exceed ${MAXIMUM_BATCH_SIZE} messages`,
      );
    }

    // Validate messages. The body parsed as JSON, so a value that is not a
    // JSON-RPC message is an invalid request (-32600), not a parse error
    // (-32700): only a body that is not JSON is a parse error.
    const messages: JSONRPCMessage[] = [];
    for (const msg of arrayMessage) {
      const result = JSONRPCMessageSchema.safeParse(msg);
      if (!result.success) {
        return this.createErrorResponse(
          400,
          -32600,
          "Invalid Request: Invalid JSON-RPC message",
        );
      }
      messages.push(result.data);
    }

    // Handle session ID
    const requestSessionId = request.headers.get("mcp-session-id");
    const hasInitRequest = messages.some((msg) => isInitializeRequest(msg));

    // Validate session requirements
    if (hasInitRequest && requestSessionId) {
      return this.createErrorResponse(
        400,
        -32600,
        "Invalid Request: Initialization requests must not include a sessionId",
      );
    }

    // Ordered before the "already initialized" guard: `close()` leaves
    // `sessionId` set until `onclose` has read it, so a teardown in progress
    // satisfies both, and "is closing" is the one that describes it.
    if (hasInitRequest && this.sessionIdGenerator && this._sessionClosing) {
      return this.createErrorResponse(
        400,
        -32600,
        "Invalid Request: Session is closing",
      );
    }

    if (
      hasInitRequest &&
      this.sessionIdGenerator &&
      this.sessionId !== undefined
    ) {
      return this.createErrorResponse(
        400,
        -32600,
        "Invalid Request: Server already initialized",
      );
    }

    if (hasInitRequest && messages.length > 1) {
      return this.createErrorResponse(
        400,
        -32600,
        "Invalid Request: Only one initialization request is allowed",
      );
    }

    if (!hasInitRequest && !requestSessionId && this.sessionIdGenerator) {
      return this.createErrorResponse(
        400,
        -32000,
        "Bad Request: Mcp-Session-Id header is required",
      );
    }

    // Generate or validate session ID
    if (hasInitRequest && this.sessionIdGenerator) {
      const generatedSessionId = this.sessionIdGenerator();
      const sessionGeneration = ++this._sessionGeneration;
      this.sessionId = generatedSessionId;
      try {
        await this._onsessioninitialized?.(generatedSessionId);
        if (
          this._sessionGeneration !== sessionGeneration ||
          this.activeSessionId !== generatedSessionId
        ) {
          throw new Error("Session initialization was superseded");
        }
      } catch (error) {
        if (
          this._sessionGeneration === sessionGeneration &&
          this.sessionId === generatedSessionId
        ) {
          this.sessionId = undefined;
        }
        throw error;
      }
    } else if (requestSessionId) {
      if (
        this.sessionIdGenerator &&
        this.activeSessionId !== requestSessionId
      ) {
        return this.createErrorResponse(404, -32001, "Session not found");
      }
    }

    // initialize negotiates the version in its body, as in the SDK's transport.
    const unsupported = hasInitRequest
      ? undefined
      : unsupportedProtocolVersion(request);
    if (unsupported) {
      return this.createErrorResponse(400, -32000, unsupported);
    }

    const requestIds = messages
      .filter((msg) => isJSONRPCRequest(msg))
      .map((msg) => msg.id);

    // Reject duplicate request IDs within a single batch or colliding with an
    // already in-flight request before mutating routing state.
    const seenRequestIds = new Set<RequestId>();
    for (const id of requestIds) {
      if (seenRequestIds.has(id)) {
        return this.createErrorResponse(
          400,
          -32600,
          "Invalid Request: Duplicate request ID in batch",
        );
      }
      if (this._requestToStreamMapping.has(id)) {
        return this.createErrorResponse(
          400,
          -32600,
          "Invalid Request: Duplicate in-flight request ID",
        );
      }
      seenRequestIds.add(id);
    }
    // A client that listed only `application/json` said it cannot take a
    // stream, so answering one would hand it a body it never accepted. The
    // stream is still the default: with both listed, or when
    // `enableJsonResponse` asks for JSON, the configured form is kept.
    const acceptsJson = listsMediaType(acceptHeader, "application/json");
    const useJsonResponse =
      acceptsJson &&
      (this._enableJsonResponse ||
        !listsMediaType(acceptHeader, "text/event-stream"));

    // Register the response sink before dispatching: the SDK produces
    // responses asynchronously and send() routes them back by request id.
    let jsonResponses: Promise<JSONRPCMessage[]> | undefined;
    let sseReadable: ReadableStream<Uint8Array> | undefined;
    if (requestIds.length > 0) {
      // Must be unique: a wall-clock id collides between two POSTs issued in
      // the same millisecond, which would cross-deliver their responses.
      const streamId = crypto.randomUUID();
      for (const id of requestIds) {
        this._requestToStreamMapping.set(id, streamId);
      }

      if (useJsonResponse) {
        jsonResponses = new Promise((resolve) => {
          this._jsonResponseCollectors.set(streamId, {
            expectedIds: requestIds,
            resolve,
            responses: new Map(),
          });
        });
      } else {
        const stream = createSSEStream();
        this.trackStream(streamId, stream);
        sseReadable = stream.readable;
      }
    }

    try {
      // A cancelled request is never answered — the SDK suppresses the response
      // of a request whose abort signal fired — so send() never runs for its id
      // and nothing else would ever drop its routing entry. Release it here.
      for (const message of messages) {
        const cancelled = CancelledNotificationSchema.safeParse(message);
        if (
          cancelled.success &&
          cancelled.data.params.requestId !== undefined
        ) {
          await this.releaseAbandonedRequest(cancelled.data.params.requestId);
        }
      }

      // Process messages through the transport
      const requestInfo = { headers: Object.fromEntries(request.headers) };
      for (const message of messages) {
        this.onmessage?.(message, {
          authInfo: undefined,
          requestInfo,
        });
      }
    } catch (error) {
      // This POST fails as a whole, so nothing will answer its requests. Left
      // in place, their entries would reject every later use of the same IDs.
      for (const id of requestIds) {
        await this.releaseAbandonedRequest(id);
      }
      throw error;
    }

    // Nothing to answer: the batch was only notifications and/or responses
    if (requestIds.length === 0) {
      return new Response(null, {
        headers: this.getResponseHeaders(),
        status: 202,
      });
    }

    // Return JSON when useJsonResponse chose it
    if (jsonResponses) {
      // Wait for the handlers to actually answer, however long they take
      const responses = await jsonResponses;

      // Every request this POST carried was cancelled, so there is nothing to
      // put in the body — and an empty body is not a JSON-RPC message. Answer
      // the way a POST that carried no requests at all does.
      if (responses.length === 0) {
        return new Response(null, {
          headers: this.getResponseHeaders(),
          status: 202,
        });
      }

      const responseBody = JSON.stringify(isBatch ? responses : responses[0]);

      return new Response(responseBody, {
        headers: {
          ...this.getResponseHeaders(),
          "Content-Type": "application/json",
        },
        status: 200,
      });
    }

    // Return SSE stream
    return new Response(sseReadable ?? null, {
      headers: {
        ...this.getResponseHeaders(),
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "Content-Type": "text/event-stream",
      },
      status: 200,
    });
  }

  /**
   * Replay events for resumability
   */
  private async handleReplayEvents(lastEventId: string): Promise<Response> {
    if (!this._eventStore) {
      return this.createErrorResponse(
        400,
        -32000,
        "Resumability not supported",
      );
    }

    const generation = this._streamGeneration;
    // `getStreamIdForEventId` is optional, so this only asks stores that can
    // answer which stream the reconnect would land on before any work is done.
    // Unlike the SDK's Node transport, an event id the store does not
    // recognise is not rejected outright here: that store may still resolve it
    // in `replayEventsAfter`, and answering 400 for it would turn reconnects
    // that work today into errors.
    if (this._eventStore.getStreamIdForEventId) {
      const existingStreamId =
        await this._eventStore.getStreamIdForEventId(lastEventId);
      if (this._streamGeneration !== generation) {
        return this.createErrorResponse(404, -32001, "Session not found");
      }
      if (
        existingStreamId !== undefined &&
        this._streamMapping.has(existingStreamId)
      ) {
        return this.createErrorResponse(
          409,
          -32000,
          "Conflict: SSE stream already exists for this replay",
        );
      }
    }

    const eventStore = this._eventStore;
    const stream = createSSEStream();
    const { readable, writer } = stream;

    // The replay deliberately runs detached. Nothing reads `readable` until
    // this Response is handed back to the runtime, and a TransformStream's
    // readable side has a high-water mark of 0, so the very first
    // `writer.write()` a replay performs parks forever waiting for a reader
    // that cannot exist yet — awaiting the replay here would hang every
    // reconnect that actually has events to catch up on. The SDK's Node
    // transport has the same ordering for the same reason: it flushes the 200
    // headers before replaying. The cost is that once the headers are out,
    // nothing below can be reported as a status code.
    const changed = new Set<StreamId>();
    this._replaysInFlight.set(stream, changed);
    void (async () => {
      try {
        // A store can snapshot events before the live writer is registered.
        // Catch up from the last delivered id, including writes still pending
        // at the handoff. Never wait for writes on an unrelated stream.
        let cursor = lastEventId;
        let streamId: StreamId;
        for (;;) {
          changed.clear();
          streamId = await eventStore.replayEventsAfter(cursor, {
            send: async (eventId, message) => {
              await this.writeSSEEventWithId(writer, eventId, message);
              cursor = eventId;
            },
          });
          if (this._streamGeneration !== generation) return;

          if (this._streamMapping.has(streamId)) break;
          const pending = [...this._pendingStores]
            .filter(([, id]) => id === streamId)
            .map(([write]) => write);
          if (!pending.length && !changed.has(streamId)) break;
          if (pending.length) {
            const settled = await Promise.race([
              Promise.allSettled(pending),
              writer.closed.catch(() => undefined),
            ]);
            if (!settled || this._streamGeneration !== generation) return;
          }
        }

        // The pre-check above runs against the id the store predicts, and only
        // for stores implementing the optional lookup. This one runs against
        // the id the writer would actually be registered under, with no await
        // between it and the `set` inside `trackStream` — so it also covers
        // stores without `getStreamIdForEventId` (the common case), a store
        // whose two methods disagree, and a second reconnect that raced past
        // the pre-check while this one was replaying. Too late for a 409, but
        // ending this stream still beats orphaning the live one by overwriting
        // its writer: the client has its replayed events and can reconnect.
        if (this._streamMapping.has(streamId)) {
          this.onerror?.(
            new Error(
              `Conflict: SSE stream already exists for replayed stream ${streamId}`,
            ),
          );
          await this.closeQuietly(writer);
          return;
        }

        this.trackStream(streamId, stream);
      } catch (error) {
        this.onerror?.(
          error instanceof Error ? error : new Error(String(error)),
        );
        await this.closeQuietly(writer);
      } finally {
        this._replaysInFlight.delete(stream);
      }
    })().catch(() => {
      // Only reachable if `onerror` itself threw, so there is nowhere left to
      // report it. Swallow rather than let a detached task take the process
      // down as an unhandled rejection.
    });

    return new Response(readable, {
      headers: {
        ...this.getResponseHeaders(),
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "Content-Type": "text/event-stream",
      },
      status: 200,
    });
  }

  /**
   * Handles unsupported HTTP methods
   */
  private handleUnsupportedRequest(): Response {
    // RFC 9110 requires a 405 to list the methods the resource supports.
    const response = this.createErrorResponse(
      405,
      -32000,
      "Method not allowed",
    );
    response.headers.set("Allow", "GET, POST, DELETE");
    return response;
  }

  /**
   * Settle the routing state of a request that will never produce a response,
   * because the client cancelled it or dispatching its POST threw: the same
   * drain `send()` performs once a response has been written, minus the
   * response. Idempotent, so it is a no-op if the response won the race against
   * the cancellation.
   */
  private async releaseAbandonedRequest(requestId: RequestId): Promise<void> {
    const streamId = this._requestToStreamMapping.get(requestId);
    if (streamId === undefined) {
      return;
    }

    // A JSON-mode POST has no stream to close: it is parked on its collector,
    // which would keep waiting for a response that is never coming. Stop
    // expecting that one and answer with whatever the POST's other requests
    // produce.
    const collector = this._jsonResponseCollectors.get(streamId);
    if (collector) {
      collector.expectedIds = collector.expectedIds.filter(
        (id) => id !== requestId,
      );
      this._requestToStreamMapping.delete(requestId);
      this.settleJsonResponse(streamId, collector);
      return;
    }

    this._requestToStreamMapping.delete(requestId);
    const streamInUse = Array.from(
      this._requestToStreamMapping.values(),
    ).includes(streamId);
    if (streamInUse) {
      return;
    }

    const stream = this._streamMapping.get(streamId);
    this._streamMapping.delete(streamId);
    if (stream) {
      try {
        await stream.terminate();
      } catch (error) {
        this.onerror?.(
          error instanceof Error ? error : new Error(String(error)),
        );
      }
    }
  }

  /**
   * Drop the routing state left over once every stream is gone, answering any
   * POST still waiting on a JSON response with whatever arrived rather than
   * leaving the request hanging.
   */
  private releasePendingRequests(): void {
    for (const collector of this._jsonResponseCollectors.values()) {
      collector.resolve(
        collector.expectedIds.map(
          (id) =>
            collector.responses.get(id) ??
            // Nobody can answer this one now. Dropping it silently would leave
            // the POST with an empty body for a single request and an empty
            // array for a batch, neither of which a client can read as a
            // result.
            ({
              error: {
                code: ErrorCode.ConnectionClosed,
                message:
                  "Connection closed: the session ended before this request was answered",
              },
              id,
              jsonrpc: "2.0",
            } satisfies JSONRPCMessage),
        ),
      );
    }
    this._jsonResponseCollectors.clear();
    this._requestToStreamMapping.clear();
  }

  /**
   * Answer a JSON-mode POST once every request it carried has a response
   */
  private settleJsonResponse(
    streamId: StreamId,
    collector: PendingJsonResponse,
  ): void {
    const responses: JSONRPCMessage[] = [];
    for (const id of collector.expectedIds) {
      const response = collector.responses.get(id);
      if (!response) {
        // Still waiting on at least one of this POST's requests
        return;
      }
      responses.push(response);
    }

    this._jsonResponseCollectors.delete(streamId);
    for (const id of collector.expectedIds) {
      this._requestToStreamMapping.delete(id);
    }
    collector.resolve(responses);
  }

  /**
   * Whether an event addressed to `streamId` should go to the event store.
   *
   * Everything but the standalone stream is persisted whenever a store is
   * configured: those ids exist only because their stream did. The standalone
   * id is a constant, so it resolves whether or not a client ever opened that
   * stream, and storing before the first GET writes events nothing can reach —
   * replay is keyed off Last-Event-Id, and a client that never held the stream
   * was never handed an id to resume from.
   */
  private shouldPersist(
    streamId: StreamId,
    writer: undefined | WritableStreamDefaultWriter<Uint8Array>,
  ): boolean {
    if (this._eventStore === undefined) {
      return false;
    }

    if (streamId !== this._standaloneSseStreamId) {
      return true;
    }

    return (
      this._standaloneStreamOpened ||
      // A live writer means the stream is open now, which is stronger evidence
      // than the latch. Belt and braces: it keeps a writer reaching this point
      // without `trackStream` from producing an SSE event with no `id:`.
      writer !== undefined ||
      this._replaysInFlight.size > 0
    );
  }

  /**
   * Close and forget every stream of the current session and release whatever
   * was waiting on one. Shared by `close()` and DELETE so that a new teardown
   * path cannot forget to bump the generation detached replays check before
   * registering themselves.
   */
  private async teardownStreams(): Promise<void> {
    this._streamGeneration += 1;
    // A replay can be writing before its store has returned the stream id.
    const streams = [
      ...this._streamMapping.values(),
      ...this._replaysInFlight.keys(),
    ];
    this._replaysInFlight.clear();
    this._pendingStores.clear();
    this._streamMapping.clear();
    // Per-session, like the session id: this instance stays usable, and the
    // next session starts having opened no standalone stream of its own.
    this._standaloneStreamOpened = false;
    this.releasePendingRequests();

    for (const stream of streams) {
      try {
        await stream.terminate();
      } catch {
        // Already closed, errored, or cancelled by the client.
      }
    }
  }

  private trackStream(streamId: StreamId, stream: SSEStream): void {
    // Latched here rather than at each call site so a new way of opening the
    // standalone stream cannot forget to record it.
    if (streamId === this._standaloneSseStreamId) {
      this._standaloneStreamOpened = true;
    }
    this._streamMapping.set(streamId, stream);
    const removeStreamIfCurrent = () => {
      if (this._streamMapping.get(streamId) !== stream) {
        return;
      }
      this._streamMapping.delete(streamId);
      // With an event store, a response can still arrive after the client gave
      // up, and it must be persisted for replay. Keep the routing entry so
      // send() can resolve the stream id and store under it; send() drops the
      // entry once the response has been stored.
      if (this._eventStore) {
        return;
      }
      // No event store: nothing will be persisted for this stream, so drop the
      // routing entries now rather than leaking them. No-op for the standalone
      // GET stream, which is never a request target.
      for (const [requestId, mappedStreamId] of this._requestToStreamMapping) {
        if (mappedStreamId === streamId) {
          this._requestToStreamMapping.delete(requestId);
        }
      }
    };
    void stream.writer.closed.then(
      removeStreamIfCurrent,
      removeStreamIfCurrent,
    );
  }

  /**
   * Write an SSE event to the stream
   */
  private async writeSSEEvent(
    writer: WritableStreamDefaultWriter<Uint8Array>,
    message: JSONRPCMessage,
  ): Promise<void> {
    const data = `data: ${JSON.stringify(message)}\n\n`;
    await writer.write(this._encoder.encode(data));
  }

  /**
   * Write an SSE event with ID to the stream
   */
  private async writeSSEEventWithId(
    writer: WritableStreamDefaultWriter<Uint8Array>,
    eventId: string,
    message: JSONRPCMessage,
  ): Promise<void> {
    const data = `id: ${eventId}\ndata: ${JSON.stringify(message)}\n\n`;
    await writer.write(this._encoder.encode(data));
  }
}
