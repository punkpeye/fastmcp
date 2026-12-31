import type { IncomingMessage } from "node:http";

import { Hono } from "hono";
import { cors } from "hono/cors";
import { describe, expect, expectTypeOf, it, vi } from "vitest";
import { z } from "zod";

import { FastMCP } from "../FastMCP.js";
import { getTestPort } from "../getTestPort.js";
import { EdgeFastMCP, type EdgeFastMCPOptions } from "./index.js";

interface Env {
  HR_KEY: string;
}

type Session = { role: string };

const ENV: Env = { HR_KEY: "secret" };

const quiet = {
  debug: () => {},
  error: () => {},
  info: () => {},
  log: () => {},
  warn: () => {},
};

type Authenticate = NonNullable<
  EdgeFastMCPOptions<Env, Session>["authenticate"]
>;

const checkKey: Authenticate = async (request, { env }) =>
  request.headers.get("x-api-key") === env.HR_KEY
    ? { role: "admin" }
    : undefined;

const createServer = (authenticate: Authenticate = checkKey) => {
  const ran = vi.fn();
  const server = new EdgeFastMCP<Env, Session>({
    authenticate,
    logger: quiet,
    name: "HR",
    version: "1.0.0",
  });

  server.addTool({
    description: "Delete an employee",
    execute: async ({ id }, { session }) => {
      expectTypeOf(session).toEqualTypeOf<Session | undefined>();
      ran("tool", session);

      return `Deleted ${id} as ${session?.role}`;
    },
    name: "delete_employee",
    parameters: z.object({ id: z.number() }),
  });

  server.addResource({
    load: async ({ session }) => {
      ran("resource", session);

      return "Ann, Bob";
    },
    name: "Staff",
    uri: "hr://staff",
  });

  server.addResourceTemplate({
    load: async ({ id }, { session }) => {
      ran("template", session);

      return `Employee ${id}`;
    },
    name: "Employee",
    uriTemplate: "hr://staff/{id}",
  });

  server.addPrompt({
    load: async (_args, { session }) => {
      ran("prompt", session);

      return "Write a warning";
    },
    name: "warn",
  });

  return { ran, server };
};

const message = (method: string, params?: unknown, id = 1) => ({
  id,
  jsonrpc: "2.0",
  method,
  params,
});

const deleteEmployee = message("tools/call", {
  arguments: { id: 7 },
  name: "delete_employee",
});

const everyKind = [
  deleteEmployee,
  message("resources/read", { uri: "hr://staff" }, 2),
  message("resources/read", { uri: "hr://staff/7" }, 3),
  message("prompts/get", { name: "warn" }, 4),
];

const request = (init: RequestInit = {}, path = "/mcp") =>
  new Request(`https://worker.example${path}`, {
    method: "POST",
    ...(init.method === undefined && { body: JSON.stringify(deleteEmployee) }),
    ...init,
    headers: {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      ...init.headers,
    },
  });

describe("EdgeFastMCP authenticate", () => {
  it.each([
    ["a tool call", {}],
    ["a batch", { body: JSON.stringify(everyKind) }],
    ["initialize", { body: JSON.stringify(message("initialize")) }],
    ["tools/list", { body: JSON.stringify(message("tools/list")) }],
    ["a body that is not JSON", { body: "{" }],
    ["a wrong key", { headers: { "x-api-key": "guess" } }],
    ["GET", { method: "GET" }],
    ["DELETE", { method: "DELETE" }],
  ] satisfies [string, RequestInit][])(
    "answers %s without a valid key with a 401 and runs nothing",
    async (_name, init) => {
      const { ran, server } = createServer();
      const response = await server.fetch(request(init), ENV);

      expect(response.status).toBe(401);
      expect(await response.json()).toEqual({
        error: {
          code: -32000,
          message: "Unauthorized: Authentication failed",
        },
        id: null,
        jsonrpc: "2.0",
      });
      expect(ran).not.toHaveBeenCalled();
    },
  );

  it("passes the session to tools, resources, templates and prompts", async () => {
    const authenticate = vi.fn(checkKey);
    const { ran, server } = createServer(authenticate);
    const response = await server.fetch(
      request({
        body: JSON.stringify(everyKind),
        headers: { "x-api-key": "secret" },
      }),
      ENV,
    );

    expect(response.status).toBe(200);
    expect(ran.mock.calls).toEqual(
      ["tool", "resource", "template", "prompt"].map((kind) => [
        kind,
        { role: "admin" },
      ]),
    );
    expect(authenticate).toHaveBeenCalledOnce();
  });

  it("keeps the sessions of concurrent requests apart", async () => {
    const { server } = createServer(async (request) => {
      const role = request.headers.get("x-api-key")!;
      await new Promise((resolve) => setTimeout(resolve, role === "a" ? 5 : 0));

      return { role };
    });

    const texts = await Promise.all(
      ["a", "b"].map(async (role) => {
        const response = await server.fetch(
          request({ headers: { "x-api-key": role } }),
        );

        return response.text();
      }),
    );

    expect(texts[0]).toContain("Deleted 7 as a");
    expect(texts[1]).toContain("Deleted 7 as b");
  });

  it("answers a refused request as FastMCP does", async () => {
    const outcomes: Record<string, () => unknown> = {
      error: () => {
        throw new Error('Key "x" expired');
      },
      "error without a message": () => {
        throw new Error();
      },
      false: () => false,
      "not authenticated": () => ({ authenticated: false }),
      "not authenticated, with an error": () => ({
        authenticated: false,
        error: "Key expired",
      }),
      null: () => null,
      response: () => {
        throw new Response("No entry", {
          headers: { "WWW-Authenticate": 'Basic realm="HR"' },
          status: 403,
        });
      },
      string: () => {
        throw "Key expired";
      },
      undefined: () => undefined,
    };

    const port = await getTestPort();
    const node = new FastMCP({
      authenticate: async (request: IncomingMessage) =>
        outcomes[String(request.headers["x-outcome"])]() as Session,
      logger: quiet,
      name: "HR",
      version: "1.0.0",
    });
    const { ran, server } = createServer(
      async (request) =>
        outcomes[request.headers.get("x-outcome")!]() as Session,
    );
    const consoleError = vi.spyOn(console, "error").mockReturnValue();

    const read = async (response: Response) => {
      const text = await response.text();

      return {
        body: text.startsWith("{") ? JSON.parse(text).error : text,
        challenge: response.headers.get("www-authenticate"),
        status: response.status,
      };
    };

    await node.start({
      httpStream: { port, stateless: true },
      transportType: "httpStream",
    });

    try {
      for (const outcome of Object.keys(outcomes)) {
        const init = { headers: { "x-outcome": outcome } };
        const { body, headers, method } = request(init);

        expect(
          await read(await server.fetch(request(init))),
          outcome,
        ).toStrictEqual(
          await read(
            await fetch(`http://localhost:${port}/mcp`, {
              body: await new Response(body).text(),
              headers,
              method,
            }),
          ),
        );
      }
    } finally {
      consoleError.mockRestore();
      await node.stop();
    }

    expect(ran).not.toHaveBeenCalled();
  });

  it("answers with a 401 when a header cannot carry the error's message", async () => {
    const { server } = createServer(async () => {
      throw new Error("Schlüssel\r\nungültig: \\");
    });
    const response = await server.fetch(request());

    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toBe(
      'Bearer error="invalid_token", error_description="Schlsselungltig: \\\\"',
    );
    expect(await response.json()).toMatchObject({
      error: { message: "Schlüssel\r\nungültig: \\" },
    });
  });

  it.each(["the global", "another"])(
    "does not take a returned Response of %s class for a session",
    async (name) => {
      const refusal = Response.json({ error: "No entry" }, { status: 403 });
      const { ran, server } = createServer(
        // @ts-expect-error A Response is not a session.
        async () => refusal,
      );

      if (name === "another") {
        vi.stubGlobal("Response", class extends Response {});
      }

      const response = await server.fetch(request());
      vi.unstubAllGlobals();

      expect(response).toBe(refusal);
      expect(ran).not.toHaveBeenCalled();
    },
  );

  it("does not take a session for a Response", async () => {
    const session = { headers: {}, role: "admin", status: 1, statusText: "ok" };
    const { ran, server } = createServer(async () => session);
    const response = await server.fetch(request());

    expect(response.status).toBe(200);
    expect(ran).toHaveBeenCalledWith("tool", session);
  });

  it("runs behind middleware, also in an app it is mounted in", async () => {
    const { ran, server } = createServer();
    server.getApp().use("/mcp", cors(), async (c, next) => {
      await c.req.json();
      await next();
    });
    const outer = new Hono().route("/api", server.getApp());

    const refused = await outer.fetch(request({}, "/api/mcp"), ENV);
    expect(refused.status).toBe(401);
    expect(refused.headers.get("access-control-allow-origin")).toBe("*");
    expect(ran).not.toHaveBeenCalled();

    const answered = await outer.fetch(
      request({ headers: { "x-api-key": "secret" } }, "/api/mcp"),
      ENV,
    );
    expect(await answered.text()).toContain("Deleted 7 as admin");
  });

  it("protects the MCP endpoint only", async () => {
    const { server } = createServer();
    server.getApp().get("/status", (c) => c.text("ok"));

    const statuses = await Promise.all(
      ["/mcp", "/health", "/status"].map(async (path) => {
        const response = await server.fetch(
          request({ method: "GET" }, path),
          ENV,
        );

        return response.status;
      }),
    );

    expect(statuses).toEqual([401, 200, 200]);
  });
});
