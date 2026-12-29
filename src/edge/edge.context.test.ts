import { Hono } from "hono";
import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { z } from "zod";

import { EdgeFastMCP } from "./index.js";

interface Env {
  NOTES: Map<string, string>;
}

const createServer = () => {
  const server = new EdgeFastMCP<Env>({ name: "Notes", version: "1.0.0" });

  server.addTool({
    description: "Save a note",
    execute: async ({ id, text }, { env, executionContext }) => {
      expectTypeOf(env).toEqualTypeOf<Env>();
      env.NOTES.set(id, text);
      executionContext?.waitUntil(Promise.resolve(id));

      return `Saved ${id}`;
    },
    name: "save_note",
    parameters: z.object({ id: z.string(), text: z.string() }),
  });

  server.addResource({
    load: async ({ env }) => env.NOTES.get("latest") ?? "No note yet",
    name: "Latest note",
    uri: "note://latest",
  });

  server.addResourceTemplate({
    load: async ({ id }, { env }) => env.NOTES.get(id) ?? "No such note",
    name: "Note",
    uriTemplate: "note://notes/{id}",
  });

  server.addPrompt({
    arguments: [{ name: "id", required: true }],
    load: async ({ id }, { env }) => `Summarize: ${env.NOTES.get(id)}`,
    name: "summarize",
  });

  return server;
};

const request = (method: string, params: unknown) =>
  new Request("https://worker.example/mcp", {
    body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    method: "POST",
  });

const saveNote = (id: string, text: string) =>
  request("tools/call", { arguments: { id, text }, name: "save_note" });

const resultOf = async (response: Response) => {
  const { result } = (await response.json()) as { result: unknown };

  return result;
};

describe("EdgeFastMCP context", () => {
  it("passes the runtime's bindings to tools, resources, templates and prompts", async () => {
    const server = createServer();
    const env = { NOTES: new Map<string, string>() };

    expect(
      await resultOf(await server.fetch(saveNote("latest", "Buy milk"), env)),
    ).toEqual({ content: [{ text: "Saved latest", type: "text" }] });
    expect(env.NOTES.get("latest")).toBe("Buy milk");

    expect(
      await resultOf(
        await server.fetch(
          request("resources/read", { uri: "note://latest" }),
          env,
        ),
      ),
    ).toMatchObject({ contents: [{ text: "Buy milk" }] });

    expect(
      await resultOf(
        await server.fetch(
          request("prompts/get", {
            arguments: { id: "latest" },
            name: "summarize",
          }),
          env,
        ),
      ),
    ).toMatchObject({
      messages: [{ content: { text: "Summarize: Buy milk" } }],
    });

    expect(
      await resultOf(
        await server.fetch(
          request("resources/read", { uri: "note://notes/latest" }),
          env,
        ),
      ),
    ).toMatchObject({ contents: [{ text: "Buy milk" }] });
  });

  it("keeps the bindings of concurrent requests apart", async () => {
    const server = createServer();
    const envs = ["a", "b"].map(() => ({ NOTES: new Map<string, string>() }));

    await Promise.all(
      envs.map((env, index) =>
        server.fetch(saveNote("latest", `note ${index}`), env),
      ),
    );

    expect(envs.map((env) => env.NOTES.get("latest"))).toEqual([
      "note 0",
      "note 1",
    ]);
  });

  it("passes the execution context, so work can outlive the response", async () => {
    const server = createServer();
    const waitUntil = vi.fn();

    await server.fetch(
      saveNote("latest", "Buy milk"),
      { NOTES: new Map() },
      { passThroughOnException: () => {}, props: {}, waitUntil },
    );

    expect(waitUntil).toHaveBeenCalledExactlyOnceWith(expect.any(Promise));
    await expect(waitUntil.mock.calls[0][0]).resolves.toBe("latest");
  });

  it("leaves the execution context undefined where the runtime has none", async () => {
    const server = new EdgeFastMCP({ name: "Test", version: "1.0.0" });
    const execute = vi.fn(async () => "ok");

    server.addTool({ description: "Test", execute, name: "test" });
    await server.fetch(request("tools/call", { name: "test" }));

    expect(execute).toHaveBeenCalledExactlyOnceWith(
      {},
      { env: undefined, executionContext: undefined },
    );
  });

  it("passes the bindings when middleware runs in front of the endpoint", async () => {
    const server = createServer();
    const env = { NOTES: new Map<string, string>() };

    // Reading the body makes the endpoint run on a copy of the request.
    server.getApp().use("/mcp", async (c, next) => {
      await c.req.json();
      await next();
    });

    await server.fetch(saveNote("latest", "Buy milk"), env);

    expect(env.NOTES.get("latest")).toBe("Buy milk");
  });

  it("passes the bindings of the app it is mounted in", async () => {
    const env = { NOTES: new Map<string, string>() };
    const outer = new Hono().route("/", createServer().getApp());

    await outer.fetch(saveNote("latest", "Buy milk"), env);

    expect(env.NOTES.get("latest")).toBe("Buy milk");
  });
});
