import { describe, expect, it } from "vitest";

import { EdgeFastMCP } from "./index.js";

type JsonRpcReply = {
  error?: { code: number };
  id: null | number | string;
  result?: unknown;
};

const post = (server: EdgeFastMCP, body: unknown, accept: string) =>
  server.fetch(
    new Request("http://localhost/mcp", {
      body: JSON.stringify(body),
      headers: { Accept: accept, "Content-Type": "application/json" },
      method: "POST",
    }),
  );

const frames = (body: string): JsonRpcReply[] =>
  body
    .split("\n\n")
    .filter((frame) => frame.length > 0)
    .map((frame) => {
      // Every frame is `data: <json>`, as the transport writes it.
      expect(frame.startsWith("data: ")).toBe(true);
      return JSON.parse(frame.slice("data: ".length)) as JsonRpcReply;
    });

describe("EdgeFastMCP honours the Accept header", () => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });

  it("answers a request as an SSE frame when only that is accepted", async () => {
    const response = await post(
      server,
      { id: 1, jsonrpc: "2.0", method: "ping" },
      "text/event-stream",
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/event-stream");

    // A client that asked for a stream may reject a JSON body, so the reply
    // has to arrive framed the way it asked for.
    const replies = frames(await response.text());
    expect(replies).toEqual([{ id: 1, jsonrpc: "2.0", result: {} }]);
  });

  it("answers each message of a batch in its own frame", async () => {
    const response = await post(
      server,
      [
        { id: 1, jsonrpc: "2.0", method: "ping" },
        { id: "two", jsonrpc: "2.0", method: "ping" },
      ],
      "text/event-stream",
    );

    expect(response.status).toBe(200);

    const replies = frames(await response.text());
    expect(replies.map((reply) => reply.id)).toEqual([1, "two"]);
    expect(replies.every((reply) => reply.error === undefined)).toBe(true);
  });

  it("reads the Accept header case-insensitively", async () => {
    const ping = { id: 1, jsonrpc: "2.0", method: "ping" };

    const json = await post(server, ping, "Application/JSON");
    expect(json.headers.get("content-type")).toBe("application/json");

    const stream = await post(server, ping, "TEXT/EVENT-STREAM");
    expect(stream.headers.get("content-type")).toBe("text/event-stream");
    expect(frames(await stream.text())).toEqual([
      { id: 1, jsonrpc: "2.0", result: {} },
    ]);
  });

  it("still answers JSON when the client accepts it", async () => {
    const response = await post(
      server,
      { id: 1, jsonrpc: "2.0", method: "ping" },
      "application/json, text/event-stream",
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    expect((await response.json()) as JsonRpcReply).toMatchObject({
      id: 1,
      result: {},
    });
  });

  it("streams the reply when the client weights application/json q=0", async () => {
    const response = await post(
      server,
      { id: 1, jsonrpc: "2.0", method: "ping" },
      "text/event-stream, application/json;q=0",
    );

    // RFC 9110 reads q=0 as "not acceptable", so this client asked for the
    // stream only.
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("text/event-stream");
    expect(frames(await response.text())).toEqual([
      { id: 1, jsonrpc: "2.0", result: {} },
    ]);
  });

  it("refuses a request that weights both media types q=0", async () => {
    const response = await post(
      server,
      { id: 1, jsonrpc: "2.0", method: "ping" },
      "application/json; q=0.0, text/event-stream; q=0",
    );

    expect(response.status).toBe(406);
  });

  it("keeps a media type with a non-zero weight", async () => {
    const response = await post(
      server,
      { id: 1, jsonrpc: "2.0", method: "ping" },
      "application/json;q=0.5, text/event-stream",
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
  });
});

describe("EdgeFastMCP response serialization", () => {
  const server = new EdgeFastMCP({ name: "TestServer", version: "1.0.0" });
  server.addTool({
    description: "Return a database row with a bigint id",
    execute: async () => ({
      content: [{ text: "row", type: "text" }],
      structuredContent: { id: 9007199254740993n },
    }),
    name: "row",
  });
  const row = {
    id: "row",
    jsonrpc: "2.0",
    method: "tools/call",
    params: { name: "row" },
  };

  it.each(["application/json", "text/event-stream"])(
    "keeps the other 99 replies when one result cannot be encoded as %s",
    async (accept) => {
      const pings = Array.from({ length: 99 }, (_, id) => ({
        id,
        jsonrpc: "2.0",
        method: "ping",
      }));
      const batch = [...pings.slice(0, 50), row, ...pings.slice(50)];
      const response = await post(server, batch, accept);
      expect(response.status).toBe(200);
      const replies =
        accept === "application/json"
          ? await response.json()
          : frames(await response.text());
      expect(replies).toEqual(
        batch.map(({ id }) =>
          id === "row"
            ? {
                error: { code: -32603, message: expect.any(String) },
                id,
                jsonrpc: "2.0",
              }
            : { id, jsonrpc: "2.0", result: {} },
        ),
      );
    },
  );

  it("answers a single call with its original id and no array envelope", async () => {
    const response = await post(server, row, "application/json");
    expect(await response.json()).toMatchObject({
      error: { code: -32603 },
      id: "row",
      jsonrpc: "2.0",
    });
  });
});
