import type { Context, NotFoundHandler } from "hono";
import type { AddressInfo } from "node:net";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { csrf } from "hono/csrf";
import { proxy } from "hono/proxy";
import { trimTrailingSlash } from "hono/trailing-slash";
import { once } from "node:events";
import http from "node:http";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { setTimeout as delay } from "timers/promises";
import { expect, test, vi } from "vitest";
import { z } from "zod";

import { OAuthProxy } from "./auth/OAuthProxy.js";
import { FastMCP, FastMCPSession } from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const runWithTestServer = async ({
  run,
  server: createServer,
}: {
  run: ({
    client,
    port,
    server,
    session,
  }: {
    client: Client;
    port: number;
    server: FastMCP;
    session: FastMCPSession;
  }) => Promise<void>;
  server?: () => Promise<FastMCP>;
}) => {
  const port = await getTestPort();

  const server = createServer
    ? await createServer()
    : new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "test-client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new SSEClientTransport(
      new URL(`http://localhost:${port}/sse`),
    );

    const session = await new Promise<FastMCPSession>((resolve) => {
      server.on("connect", async (event) => {
        await event.session.waitForReady();
        resolve(event.session);
      });

      client.connect(transport);
    });

    await run({ client, port, server, session });
  } finally {
    await server.stop();
  }
};

test("custom routes handle GET requests", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/custom`);
      expect(response.status).toBe(200);

      const data = (await response.json()) as { message: string };
      expect(data).toEqual({ message: "Hello from custom route" });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/custom", async (c) => {
        return c.json({ message: "Hello from custom route" });
      });

      return server;
    },
  });
});

test("custom routes handle POST requests with JSON body", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const payload = { number: 42, test: "data" };
      const response = await fetch(`http://localhost:${port}/echo`, {
        body: JSON.stringify(payload),
        headers: {
          "Content-Type": "application/json",
        },
        method: "POST",
      });

      expect(response.status).toBe(200);
      const data = (await response.json()) as { received: unknown };
      expect(data.received).toEqual(payload);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.post("/echo", async (c) => {
        const body = await c.req.json();
        return c.json({ received: body });
      });

      return server;
    },
  });
});

test("custom routes handle path parameters", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      // Test single parameter
      const response1 = await fetch(`http://localhost:${port}/users/123`);
      expect(response1.status).toBe(200);
      const data1 = (await response1.json()) as { userId: string };
      expect(data1).toEqual({ userId: "123" });

      // Test multiple parameters
      const response2 = await fetch(
        `http://localhost:${port}/users/456/posts/789`,
      );
      expect(response2.status).toBe(200);
      const data2 = (await response2.json()) as {
        postId: string;
        userId: string;
      };
      expect(data2).toEqual({ postId: "789", userId: "456" });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/users/:id", async (c) => {
        const id = c.req.param("id");
        return c.json({ userId: id });
      });

      app.get("/users/:userId/posts/:postId", async (c) => {
        const userId = c.req.param("userId");
        const postId = c.req.param("postId");
        return c.json({ postId, userId });
      });

      return server;
    },
  });
});

test("custom routes handle query parameters", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(
        `http://localhost:${port}/search?q=test&limit=10&tags=a&tags=b`,
      );
      expect(response.status).toBe(200);

      const data = (await response.json()) as {
        query: Record<string, string | string[]>;
      };
      expect(data.query.q).toBe("test");
      expect(data.query.limit).toBe("10");
      expect(data.query.tags).toEqual(["a", "b"]);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/search", async (c) => {
        const query = c.req.query();
        // Convert single values to match old API behavior
        const processedQuery: Record<string, string | string[]> = {};
        for (const [key, value] of Object.entries(query)) {
          if (key === "tags") {
            // tags can be an array
            const allTags = c.req.queries("tags");
            processedQuery[key] = allTags || [];
          } else {
            processedQuery[key] = value;
          }
        }
        return c.json({ query: processedQuery });
      });

      return server;
    },
  });
});

test("custom routes handle different HTTP methods", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      // Note: OPTIONS is intercepted by mcp-proxy for CORS handling and returns 204
      const methods = ["GET", "POST", "PUT", "DELETE", "PATCH"];

      for (const method of methods) {
        const response = await fetch(`http://localhost:${port}/resource`, {
          method,
        });
        expect(response.status).toBe(200);

        const data = (await response.json()) as { method: string };
        expect(data.method).toBe(method);
      }

      // Test that OPTIONS returns 204 (handled by mcp-proxy for CORS)
      const optionsResponse = await fetch(`http://localhost:${port}/resource`, {
        method: "OPTIONS",
      });
      expect(optionsResponse.status).toBe(204);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();

      app.get("/resource", async (c) => {
        return c.json({ method: "GET" });
      });

      app.post("/resource", async (c) => {
        return c.json({ method: "POST" });
      });

      app.put("/resource", async (c) => {
        return c.json({ method: "PUT" });
      });

      app.delete("/resource", async (c) => {
        return c.json({ method: "DELETE" });
      });

      app.patch("/resource", async (c) => {
        return c.json({ method: "PATCH" });
      });

      // Note: OPTIONS handler won't be called due to mcp-proxy CORS handling
      app.options("/resource", async (c) => {
        return c.json({ method: "OPTIONS" });
      });

      return server;
    },
  });
});

test("custom routes return proper status codes", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response1 = await fetch(`http://localhost:${port}/created`);
      expect(response1.status).toBe(201);

      const response2 = await fetch(`http://localhost:${port}/not-found`);
      expect(response2.status).toBe(404);

      const response3 = await fetch(`http://localhost:${port}/deleted`, {
        method: "DELETE",
      });
      expect(response3.status).toBe(204);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();

      app.get("/created", async (c) => {
        return c.json({ created: true }, 201);
      });

      app.get("/not-found", async (c) => {
        return c.json({ error: "Not found" }, 404);
      });

      app.delete("/deleted", async (c) => {
        return c.body(null, 204);
      });

      return server;
    },
  });
});

test("custom routes handle HTML responses", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/page`);
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("text/html");

      const html = await response.text();
      expect(html).toContain("<h1>Hello</h1>");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/page", async (c) => {
        return c.html("<html><body><h1>Hello</h1></body></html>");
      });

      return server;
    },
  });
});

test("custom routes preserve multiple Set-Cookie response fields", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/cookies`);
      expect(response.status).toBe(200);
      expect(response.headers.getSetCookie()).toEqual([
        "session=one; Path=/; HttpOnly",
        "preference=two; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Path=/",
      ]);
    },
    server: async () => {
      const server = new FastMCP({ name: "Test", version: "1.0.0" });
      server.getApp().get(
        "/cookies",
        () =>
          new Response("ok", {
            headers: [
              ["Set-Cookie", "session=one; Path=/; HttpOnly"],
              [
                "Set-Cookie",
                "preference=two; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Path=/",
              ],
            ],
          }),
      );
      return server;
    },
  });
});

test("custom routes handle errors gracefully", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/error`);
      expect(response.status).toBe(500);

      const data = (await response.json()) as { error: string };
      expect(data.error).toBe("Something went wrong");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/error", async () => {
        throw new Error("Something went wrong");
      });

      // Add error handler to return JSON instead of HTML
      app.onError((err, c) => {
        return c.json({ error: err.message }, 500);
      });

      return server;
    },
  });
});

test("custom routes work alongside MCP endpoints", async () => {
  await runWithTestServer({
    run: async ({ client, port }) => {
      // Test custom route
      const response = await fetch(`http://localhost:${port}/api/status`);
      expect(response.status).toBe(200);
      const data = (await response.json()) as { status: string };
      expect(data.status).toBe("ok");

      // Test MCP functionality still works
      const tools = await client.listTools();
      expect(tools.tools).toHaveLength(1);
      expect(tools.tools[0].name).toBe("test_tool");

      // Health endpoint still works
      const healthResponse = await fetch(`http://localhost:${port}/health`);
      expect(healthResponse.status).toBe(200);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      // Add a custom route using Hono
      const app = server.getApp();
      app.get("/api/status", async (c) => {
        return c.json({ status: "ok" });
      });

      // Add an MCP tool
      server.addTool({
        description: "Test tool",
        execute: async () => ({
          content: [{ text: "Tool result", type: "text" }],
        }),
        name: "test_tool",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("custom routes with wildcard patterns", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(
        `http://localhost:${port}/static/css/style.css`,
      );
      expect(response.status).toBe(200);

      const data = (await response.json()) as { path: string };
      expect(data.path).toBe("/static/css/style.css");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/static/*", async (c) => {
        return c.json({ path: c.req.path });
      });

      return server;
    },
  });
});

test("custom routes respect route order", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      // Should match specific route
      const response1 = await fetch(`http://localhost:${port}/api/special`);
      const data1 = (await response1.json()) as { route: string };
      expect(data1.route).toBe("special");

      // Should match wildcard route
      const response2 = await fetch(`http://localhost:${port}/api/other`);
      const data2 = (await response2.json()) as { route: string };
      expect(data2.route).toBe("wildcard");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();

      // More specific route first
      app.get("/api/special", async (c) => {
        return c.json({ route: "special" });
      });

      // Wildcard route second
      app.get("/api/*", async (c) => {
        return c.json({ route: "wildcard" });
      });

      return server;
    },
  });
});

test("custom routes with authentication", { timeout: 10000 }, async () => {
  interface TestAuth {
    [key: string]: unknown;
    userId: string;
  }

  const port = await getTestPort();
  const server = new FastMCP<TestAuth>({
    authenticate: async (req) => {
      const authHeader = req.headers.authorization;
      if (authHeader === "Bearer valid-token") {
        return { userId: "123" };
      }
      throw new Error("Unauthorized");
    },
    name: "Test",
    version: "1.0.0",
  });

  // Helper to get auth from context
  const getAuth = async (c: Context): Promise<null | TestAuth> => {
    const req = c.env.incoming;
    const authHeader = req.headers.authorization;
    if (authHeader === "Bearer valid-token") {
      return { userId: "123" };
    }
    return null;
  };

  const app = server.getApp();
  app.get("/protected", async (c) => {
    const auth = await getAuth(c);
    if (!auth) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    return c.json({
      authenticated: true,
      userId: auth.userId,
    });
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    // Test without auth
    const response1 = await fetch(`http://localhost:${port}/protected`);
    expect(response1.status).toBe(401);

    // Test with valid auth
    const response2 = await fetch(`http://localhost:${port}/protected`, {
      headers: {
        Authorization: "Bearer valid-token",
      },
    });
    expect(response2.status).toBe(200);
    const data = (await response2.json()) as {
      authenticated: boolean;
      userId: string;
    };
    expect(data).toEqual({ authenticated: true, userId: "123" });
  } finally {
    await server.stop();
  }
});

test("routes return 404 for non-existent paths", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/does-not-exist`);
      expect(response.status).toBe(404);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/exists", async (c) => {
        return c.json({ exists: true });
      });

      return server;
    },
  });
});

test("custom routes handle text body parsing", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/text`, {
        body: "Hello, World!",
        headers: {
          "Content-Type": "text/plain",
        },
        method: "POST",
      });

      expect(response.status).toBe(200);
      const data = (await response.json()) as {
        length: number;
        received: string;
      };
      expect(data).toEqual({ length: 13, received: "Hello, World!" });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.post("/text", async (c) => {
        const text = await c.req.text();
        return c.json({ length: text.length, received: text });
      });

      return server;
    },
  });
});

test("custom routes handle concurrent requests", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      // Send multiple concurrent requests
      const promises = Array.from({ length: 5 }, () =>
        fetch(`http://localhost:${port}/counter`),
      );

      const responses = await Promise.all(promises);
      const results = await Promise.all(
        responses.map((r) => r.json() as Promise<{ count: number }>),
      );

      // Results should contain counts from 1 to 5 (not necessarily in order)
      const counts = results.map((r) => r.count).sort((a, b) => a - b);
      expect(counts).toEqual([1, 2, 3, 4, 5]);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      // Use a closure to capture the counter
      const state = { requestCount: 0 };

      const app = server.getApp();
      app.get("/counter", async (c) => {
        state.requestCount++;
        const currentCount = state.requestCount;
        // Simulate some async work
        await new Promise((resolve) => setTimeout(resolve, 10));
        return c.json({ count: currentCount });
      });

      return server;
    },
  });
});

test("public routes bypass authentication", async () => {
  interface TestAuth {
    [key: string]: unknown;
    userId: string;
  }

  const port = await getTestPort();
  const server = new FastMCP<TestAuth>({
    authenticate: async (req) => {
      const authHeader = req.headers.authorization;
      if (authHeader === "Bearer valid-token") {
        return { userId: "123" };
      }
      throw new Error("Unauthorized");
    },
    name: "Test",
    version: "1.0.0",
  });

  // Helper to get auth from context (returns null if not authenticated)
  const getAuth = async (c: Context): Promise<null | TestAuth> => {
    const req = c.env.incoming;
    const authHeader = req.headers.authorization;
    if (authHeader === "Bearer valid-token") {
      return { userId: "123" };
    }
    return null;
  };

  const app = server.getApp();

  // Add a public route - no auth check
  app.get("/public", async (c) => {
    const auth = await getAuth(c);
    return c.json({
      auth: auth || undefined,
      message: "This is public",
      public: true,
    });
  });

  // Add a private route for comparison
  app.get("/private", async (c) => {
    const auth = await getAuth(c);
    if (!auth) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    return c.json({
      auth,
      message: "This is private",
      public: false,
    });
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    // Test public route without auth - should work
    const publicResponse = await fetch(`http://localhost:${port}/public`);
    expect(publicResponse.status).toBe(200);
    const publicData = (await publicResponse.json()) as {
      auth: unknown;
      message: string;
      public: boolean;
    };
    expect(publicData).toEqual({
      auth: undefined, // No auth for public routes
      message: "This is public",
      public: true,
    });

    // Test private route without auth - should fail
    const privateResponse = await fetch(`http://localhost:${port}/private`);
    expect(privateResponse.status).toBe(401);

    // Test private route with valid auth - should work
    const privateAuthResponse = await fetch(
      `http://localhost:${port}/private`,
      {
        headers: {
          Authorization: "Bearer valid-token",
        },
      },
    );
    expect(privateAuthResponse.status).toBe(200);
    const privateAuthData = (await privateAuthResponse.json()) as {
      auth: { userId: string };
      message: string;
      public: boolean;
    };
    expect(privateAuthData).toEqual({
      auth: { userId: "123" },
      message: "This is private",
      public: false,
    });
  } finally {
    await server.stop();
  }
});

test("public routes work with OAuth discovery endpoints", async () => {
  const port = await getTestPort();
  const server = new FastMCP({
    authenticate: async () => {
      // Always reject auth to verify public routes bypass this
      throw new Error("Auth should be bypassed for public routes");
    },
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();

  // Add OAuth discovery endpoint as public route (no auth check)
  app.get("/.well-known/openid-configuration", async (c) => {
    return c.json({
      authorization_endpoint: "https://example.com/auth",
      issuer: "https://example.com",
      token_endpoint: "https://example.com/token",
    });
  });

  // Add protected resource metadata as public route (no auth check)
  app.get("/.well-known/oauth-protected-resource", async (c) => {
    return c.json({
      authorizationServers: ["https://example.com"],
      resource: "https://example.com/api",
    });
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    // Test OpenID configuration endpoint
    const oidcResponse = await fetch(
      `http://localhost:${port}/.well-known/openid-configuration`,
    );
    expect(oidcResponse.status).toBe(200);
    const oidcData = (await oidcResponse.json()) as {
      authorization_endpoint: string;
      issuer: string;
      token_endpoint: string;
    };
    expect(oidcData.issuer).toBe("https://example.com");

    // Test protected resource metadata endpoint
    const resourceResponse = await fetch(
      `http://localhost:${port}/.well-known/oauth-protected-resource`,
    );
    expect(resourceResponse.status).toBe(200);
    const resourceData = (await resourceResponse.json()) as {
      authorizationServers: string[];
      resource: string;
    };
    expect(resourceData.resource).toBe("https://example.com/api");
  } finally {
    await server.stop();
  }
});

test("public routes work with wildcards", async () => {
  const port = await getTestPort();
  const server = new FastMCP({
    authenticate: async () => {
      throw new Error("Auth should be bypassed");
    },
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();

  // Add public wildcard route for static files (no auth check)
  app.get("/public/*", async (c) => {
    return c.json({
      file: c.req.path,
      message: "Public static file",
    });
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(
      `http://localhost:${port}/public/css/style.css`,
    );
    expect(response.status).toBe(200);
    const data = (await response.json()) as {
      file: string;
      message: string;
    };
    expect(data.file).toBe("/public/css/style.css");
    expect(data.message).toBe("Public static file");
  } finally {
    await server.stop();
  }
});

test("mixed public and private routes with same path pattern", async () => {
  interface TestAuth {
    [key: string]: unknown;
    role: string;
  }

  const port = await getTestPort();
  const server = new FastMCP<TestAuth>({
    authenticate: async (req) => {
      const authHeader = req.headers.authorization;
      if (authHeader === "Bearer admin-token") {
        return { role: "admin" };
      }
      throw new Error("Unauthorized");
    },
    name: "Test",
    version: "1.0.0",
  });

  // Helper to get auth from context
  const getAuth = async (c: Context): Promise<null | TestAuth> => {
    const req = c.env.incoming;
    const authHeader = req.headers.authorization;
    if (authHeader === "Bearer admin-token") {
      return { role: "admin" };
    }
    return null;
  };

  const app = server.getApp();

  // Public GET endpoint (no auth check)
  app.get("/api/status", async (c) => {
    return c.json({ public: true, status: "ok" });
  });

  // Private POST endpoint with same path
  app.post("/api/status", async (c) => {
    const auth = await getAuth(c);
    if (!auth) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    return c.json({
      message: "Status updated",
      public: false,
      user: auth.role,
    });
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    // Test public GET - should work without auth
    const getResponse = await fetch(`http://localhost:${port}/api/status`);
    expect(getResponse.status).toBe(200);
    const getData = (await getResponse.json()) as {
      public: boolean;
      status: string;
    };
    expect(getData).toEqual({ public: true, status: "ok" });

    // Test private POST without auth - should fail
    const postResponse = await fetch(`http://localhost:${port}/api/status`, {
      method: "POST",
    });
    expect(postResponse.status).toBe(401);

    // Test private POST with auth - should work
    const postAuthResponse = await fetch(
      `http://localhost:${port}/api/status`,
      {
        headers: {
          Authorization: "Bearer admin-token",
        },
        method: "POST",
      },
    );
    expect(postAuthResponse.status).toBe(200);
    const postAuthData = (await postAuthResponse.json()) as {
      message: string;
      public: boolean;
      user: string;
    };
    expect(postAuthData).toEqual({
      message: "Status updated",
      public: false,
      user: "admin",
    });
  } finally {
    await server.stop();
  }
});

test("route options validation", async () => {
  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();

  // Test that routes can be added without throwing
  expect(() => {
    app.get("/test1", async (c) => {
      return c.json({ test: 1 });
    });
  }).not.toThrow();

  expect(() => {
    app.get("/test2", async (c) => {
      return c.json({ test: 2 });
    });
  }).not.toThrow();

  expect(() => {
    app.get("/test3", async (c) => {
      return c.json({ test: 3 });
    });
  }).not.toThrow();

  expect(() => {
    app.get("/test4", async (c) => {
      return c.json({ test: 4 });
    });
  }).not.toThrow();
});

test("custom route stream stops when the client disconnects", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();

  let cancelled = false;

  app.get("/events", () => {
    const encoder = new TextEncoder();

    const body = new ReadableStream<Uint8Array>({
      cancel() {
        cancelled = true;
      },
      async pull(controller) {
        // Never ends, like an SSE route. Throttled so the assertion below
        // observes the pump rather than a busy loop.
        await new Promise((resolve) => setTimeout(resolve, 10));
        controller.enqueue(encoder.encode(": ping\n\n"));
      },
    });

    return new Response(body, {
      headers: { "Content-Type": "text/event-stream" },
    });
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  try {
    const abortController = new AbortController();

    const response = await fetch(`http://localhost:${port}/events`, {
      signal: abortController.signal,
    });

    expect(response.status).toBe(200);

    const reader = response.body!.getReader();
    await reader.read();

    abortController.abort();

    await vi.waitFor(() => expect(cancelled).toBe(true), { timeout: 3000 });
  } finally {
    await server.stop();
  }
});

test("custom route stream stops when a quiet client disconnects", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();

  let cancelled = false;

  app.get("/quiet-events", () => {
    const encoder = new TextEncoder();
    let sent = false;

    const body = new ReadableStream<Uint8Array>({
      cancel() {
        cancelled = true;
      },
      async pull(controller) {
        if (!sent) {
          sent = true;
          controller.enqueue(encoder.encode(": ping\n\n"));
          return;
        }
        // An SSE route between heartbeats: open, but with nothing to say.
        // Nothing here can observe the disconnect, so the pump must.
        await new Promise(() => {});
      },
    });

    return new Response(body, {
      headers: { "Content-Type": "text/event-stream" },
    });
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  try {
    const abortController = new AbortController();

    const response = await fetch(`http://localhost:${port}/quiet-events`, {
      signal: abortController.signal,
    });

    expect(response.status).toBe(200);

    const reader = response.body!.getReader();
    await reader.read();

    abortController.abort();

    await vi.waitFor(() => expect(cancelled).toBe(true), { timeout: 3000 });
  } finally {
    await server.stop();
  }
});

test("custom routes see the client disconnect through the request signal", async () => {
  const signals: AbortSignal[] = [];
  const upstream = http.createServer((req, res) => {
    // Streams one chunk and goes quiet, or never answers at all.
    if (req.url === "/stream") {
      res.write("chunk");
    }
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const { port: upstreamPort } = upstream.address() as AddressInfo;

  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };

  await runWithTestServer({
    run: async ({ port }) => {
      const url = `http://localhost:${port}`;

      const completed = await fetch(`${url}/done`);
      expect(await completed.text()).toBe("done");

      for (const [method, path] of [
        ["GET", "/proxy/silent"],
        ["POST", "/proxy/silent"],
        ["GET", "/proxy/stream"],
      ]) {
        const upstreamRequest = once(upstream, "request");
        const client = http.request(`${url}${path}`, { method });
        client.on("error", () => {});
        client.end();

        const [incoming, response] = (await upstreamRequest) as [
          http.IncomingMessage,
          http.ServerResponse,
        ];
        if (incoming.url === "/stream") {
          const [message] = await once(client, "response");
          await once(message, "data");
          message.on("error", () => {});
        }
        const signal = signals.at(-1)!;
        expect(signal.aborted).toBe(false);

        client.destroy();

        await vi.waitFor(() => expect(signal.aborted).toBe(true));
        await vi.waitFor(() => expect(response.destroyed).toBe(true));
      }

      // The signal of a request that was answered never aborts.
      expect(signals.map((signal) => signal.aborted)).toEqual([
        false,
        true,
        true,
        true,
      ]);
      // A client that leaves is not a route that failed.
      expect(logger.error).not.toHaveBeenCalled();
    },
    server: async () => {
      const server = new FastMCP({
        logger,
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.onError((_error, c) => c.text("failed", 502));
      app.use(async (c, next) => {
        signals.push(c.req.raw.signal);
        await next();
      });
      app.get("/done", (c) => c.text("done"));
      app.all("/proxy/:path", (c) =>
        proxy(
          `http://127.0.0.1:${upstreamPort}/${c.req.param("path")}`,
          c.req.raw,
        ),
      );

      return server;
    },
  }).finally(() => {
    upstream.closeAllConnections();
    upstream.close();
  });
});

test("custom route stream waits for a client that is not reading", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  // 64 MiB, far more than the socket buffers between the two ends hold.
  const chunk = new Uint8Array(64 * 1024);
  const totalChunks = 1024;
  let produced = 0;

  server.getApp().get("/download", () => {
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (produced === totalChunks) {
          controller.close();
          return;
        }

        produced += 1;
        controller.enqueue(chunk);
      },
    });

    return new Response(body);
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  let response: http.IncomingMessage | undefined;

  try {
    // Node leaves the response paused until something reads it.
    response = await new Promise<http.IncomingMessage>((resolve, reject) => {
      http
        .get(`http://localhost:${port}/download`, resolve)
        .on("error", reject);
    });

    let before: number;

    do {
      before = produced;
      await delay(200);
    } while (produced !== before);

    expect(produced).toBeLessThan(totalChunks);

    // Once the client reads, the rest of the body follows.
    let received = 0;

    for await (const data of response) {
      received += (data as Buffer).length;
    }

    expect(received).toBe(totalChunks * chunk.length);
  } finally {
    response?.destroy();
    await server.stop();
  }
});

test("custom route streams a request body back to a client that sends it all first", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  server.getApp().post("/echo", (c) => new Response(c.req.raw.body));

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  // 32 MiB, far more than the socket buffers between the two ends hold.
  const upload = Buffer.alloc(32 * 1024 * 1024, 1);
  const request = http.request({
    headers: { "Content-Length": upload.length },
    host: "localhost",
    method: "POST",
    path: "/echo",
    port,
  });

  try {
    // Node leaves the response paused until something reads it.
    const responded = once(request, "response");
    const sent = once(request, "finish");
    request.end(upload);
    await sent;
    const [response] = (await responded) as [http.IncomingMessage];

    let received = 0;

    for await (const data of response) {
      received += (data as Buffer).length;
    }

    expect(received).toBe(upload.length);
  } finally {
    request.destroy();
    await server.stop();
  }
});

test("custom route stream does not keep the chunks it has sent", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const sent: WeakRef<Uint8Array>[] = [];

  server.getApp().get("/events", () => {
    const body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (sent.length === 10) {
          // Open, but with nothing more to say.
          await new Promise(() => {});
        }

        const chunk = new Uint8Array(1024);
        sent.push(new WeakRef(chunk));
        controller.enqueue(chunk);
      },
    });

    return new Response(body);
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const abortController = new AbortController();

  try {
    const response = await fetch(`http://localhost:${port}/events`, {
      signal: abortController.signal,
    });
    const reader = response.body!.getReader();
    let received = 0;

    while (received < 10 * 1024) {
      received += (await reader.read()).value!.length;
    }

    setFlagsFromString("--expose-gc");
    const gc = runInNewContext("gc") as () => void;

    // The last chunk may still be in use while the next read is pending.
    await vi.waitFor(() => {
      gc();
      const kept = sent.slice(0, -1).filter((chunk) => chunk.deref());
      expect(kept).toHaveLength(0);
    });
  } finally {
    abortController.abort();
    await server.stop();
  }
});

test("custom route stream failure after headers are sent settles the response", async () => {
  const port = await getTestPort();
  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });
  const unhandledRejections: unknown[] = [];
  const onUnhandledRejection = (reason: unknown) => {
    unhandledRejections.push(reason);
  };
  process.on("unhandledRejection", onUnhandledRejection);

  const failAfterFirstChunk = (headers: Record<string, string>) => () => {
    const encoder = new TextEncoder();
    let pulls = 0;
    return new Response(
      new ReadableStream<Uint8Array>({
        pull(controller) {
          pulls += 1;
          if (pulls === 1) {
            controller.enqueue(encoder.encode("first chunk"));
            return;
          }
          controller.error(new Error("stream failed after first chunk"));
        },
      }),
      { headers },
    );
  };

  const app = server.getApp();
  app.get(
    "/failing-stream",
    failAfterFirstChunk({
      "Content-Type": "text/plain",
    }),
  );
  // A declared length the body never reaches: ending cleanly leaves the client
  // waiting on bytes that will never arrive.
  app.get(
    "/failing-sized-stream",
    failAfterFirstChunk({
      "Content-Length": "100",
      "Content-Type": "text/plain",
    }),
  );

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    // The connection is dropped rather than ended, so the client sees the
    // failure. Ending cleanly would look like a complete chunked body here,
    // and would hang the client forever on the Content-Length route below.
    await expect(
      fetch(`http://localhost:${port}/failing-stream`).then((r) => r.text()),
    ).rejects.toThrow();

    await expect(
      fetch(`http://localhost:${port}/failing-sized-stream`).then((r) =>
        r.text(),
      ),
    ).rejects.toThrow();

    await new Promise((resolve) => setImmediate(resolve));
    expect(unhandledRejections).toEqual([]);
  } finally {
    process.off("unhandledRejection", onUnhandledRejection);
    await server.stop();
  }
});

test("keeps the body and headers of a custom route that answers 404", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const response = await fetch(`http://localhost:${port}/missing`);
      expect(response.status).toBe(404);
      expect(await response.text()).toBe('{"error":"Not found"}');
      expect(response.headers.get("content-type")).toContain(
        "application/json",
      );
      expect(response.headers.get("x-route")).toBe("1");

      // A path that no route matches still reaches the built-in endpoints.
      const health = await fetch(`http://localhost:${port}/health`);
      expect(health.status).toBe(200);
      expect(await health.text()).toBe("✓ Ok");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();

      app.use("*", async (c, next) => {
        await next();
        c.header("x-route", "1");
      });

      app.get("/missing", (c) => c.json({ error: "Not found" }, 404));

      return server;
    },
  });
});

test("a catch-all route that answers 404 does not hide the built-in endpoints", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const health = await fetch(`http://localhost:${port}/health`);
      expect(health.status).toBe(200);
      expect(await health.text()).toBe("✓ Ok");

      const missing = await fetch(`http://localhost:${port}/missing`);
      expect(missing.status).toBe(404);
      expect(await missing.json()).toEqual({ error: "Not found" });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.getApp().all("*", (c) => c.json({ error: "Not found" }, 404));

      return server;
    },
  });
});

test("sends the response of a custom notFound handler when nothing else answers", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const missing = await fetch(`http://localhost:${port}/missing`);
      expect(missing.status).toBe(404);
      expect(await missing.text()).toBe('{"error":"No /missing here"}');
      expect(missing.headers.get("content-type")).toContain("application/json");
      expect(missing.headers.get("x-app")).toBe("1");

      const head = await fetch(`http://localhost:${port}/missing`, {
        method: "HEAD",
      });
      expect(head.status).toBe(404);
      expect(head.headers.get("x-app")).toBe("1");

      // Hono knows no route for the built-in endpoints, but they still answer.
      const health = await fetch(`http://localhost:${port}/health`);
      expect(health.status).toBe(200);
      expect(await health.text()).toBe("✓ Ok");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();

      app.use("*", async (c, next) => {
        await next();
        c.header("x-app", "1");
      });

      app.notFound((c) => c.json({ error: `No ${c.req.path} here` }, 404));

      return server;
    },
  });
});

test("sends a 404 that middleware answers for a path without a route", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const blocked = await fetch(`http://localhost:${port}/tenants/other`);
      expect(blocked.status).toBe(404);
      expect(await blocked.text()).toBe('{"error":"Unknown tenant"}');

      const health = await fetch(`http://localhost:${port}/health`);
      expect(health.status).toBe(200);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.getApp().use("/tenants/*", async (c, next) => {
        if (c.req.path !== "/tenants/acme") {
          return c.json({ error: "Unknown tenant" }, 404);
        }

        await next();
      });

      return server;
    },
  });
});

test("a route that calls c.notFound() keeps its response, and an unknown path stays empty", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const item = await fetch(`http://localhost:${port}/items/7`);
      expect(item.status).toBe(404);
      expect(await item.text()).toBe("404 Not Found");

      const missing = await fetch(`http://localhost:${port}/missing`);
      expect(missing.status).toBe(404);
      expect(await missing.text()).toBe("");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.get("/items/:id", (c) => c.notFound());

      // Without a request from the HTTP server, as in the app's own tests.
      const direct = await app.request("/missing");
      expect(direct.status).toBe(404);
      expect(await direct.text()).toBe("404 Not Found");

      return server;
    },
  });
});

test("a notFound handler that answers 200 does not hide the built-in endpoints", async () => {
  let released = Promise.withResolvers<void>();
  const waiting = Promise.withResolvers<void>();

  await runWithTestServer({
    run: async ({ port }) => {
      const health = await fetch(`http://localhost:${port}/health`);
      expect(await health.text()).toBe("✓ Ok");
      // The page that was not sent does not stay open.
      await released.promise;

      // Nor does it when the client left before the handler answered.
      released = Promise.withResolvers<void>();
      const controller = new AbortController();
      const left = fetch(`http://localhost:${port}/health?wait`, {
        signal: controller.signal,
      });
      await waiting.promise;
      controller.abort();
      await expect(left).rejects.toThrow();
      await released.promise;

      const ready = await fetch(`http://localhost:${port}/ready`);
      expect(await ready.json()).toMatchObject({ status: "ready" });

      const metadata = await fetch(
        `http://localhost:${port}/.well-known/oauth-protected-resource`,
      );
      expect(await metadata.json()).toMatchObject({
        resource: "https://example.com/mcp",
      });

      const page = await fetch(`http://localhost:${port}/settings`);
      expect(page.status).toBe(200);
      expect(page.headers.get("content-type")).toBe("text/html");
      expect(await page.text()).toBe("<h1>App</h1>");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        oauth: {
          enabled: true,
          protectedResource: {
            authorizationServers: ["https://auth.example.com"],
            resource: "https://example.com/mcp",
          },
        },
        version: "1.0.0",
      });

      server.getApp().notFound(async (c) => {
        if (c.req.query("wait") !== undefined) {
          const { outgoing } = c.env as { outgoing: http.ServerResponse };
          waiting.resolve();
          await once(outgoing, "close");
        }

        const page = new ReadableStream<Uint8Array>(
          {
            cancel: () => released.resolve(),
            pull(controller) {
              controller.enqueue(new TextEncoder().encode("<h1>App</h1>"));
              controller.close();
            },
          },
          { highWaterMark: 0 },
        );

        return c.body(page, 200, { "Content-Type": "text/html" });
      });

      return server;
    },
  });
});

test.each([
  { body: "{}", name: "a body" },
  { body: undefined, name: "an empty body" },
])(
  "a notFound handler that read a request with $name still answers it",
  async ({ body }) => {
    await runWithTestServer({
      run: async ({ port }) => {
        const url = `http://localhost:${port}/oauth/register`;
        const read = await fetch(url, {
          body,
          method: "POST",
          signal: AbortSignal.timeout(3000),
        });
        expect(await read.text()).toBe(`read ${body ?? ""}`);

        // The built-in endpoint answers when the handler leaves the body alone.
        const unread = await fetch(`${url}?unread`, { body, method: "POST" });
        expect(unread.status).toBe(400);
      },
      server: async () => {
        const proxy = new OAuthProxy({
          baseUrl: "https://example.com",
          upstreamAuthorizationEndpoint: "https://auth.example.com/authorize",
          upstreamClientId: "id",
          upstreamClientSecret: "secret",
          upstreamTokenEndpoint: "https://auth.example.com/token",
        });
        const server = new FastMCP({
          name: "Test",
          oauth: {
            authorizationServer: proxy.getAuthorizationServerMetadata(),
            enabled: true,
            proxy,
          },
          version: "1.0.0",
        });

        server
          .getApp()
          .notFound(async (c) =>
            c.text(
              c.req.query("unread") === undefined
                ? `read ${await c.req.text()}`
                : "App",
            ),
          );

        return server;
      },
    });
  },
);

test("a notFound handler that sets c.res and returns nothing is sent, but not for /health", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const page = await fetch(`http://localhost:${port}/settings`);
      expect(page.status).toBe(200);
      expect(await page.text()).toBe("App");

      const health = await fetch(`http://localhost:${port}/health`);
      expect(await health.text()).toBe("✓ Ok");
    },
    server: async () => {
      const server = new FastMCP({ name: "Test", version: "1.0.0" });

      server.getApp().notFound(((c: Context) => {
        c.res = new Response("App");
      }) as unknown as NotFoundHandler);

      return server;
    },
  });
});

test("what a route, middleware or the Node response answered is sent, not the built-in endpoint", async () => {
  const error = vi.fn();
  // Too long to be sent before the handler returns.
  const written = "x".repeat(16 * 1024 * 1024);

  await runWithTestServer({
    run: async ({ port }) => {
      const url = `http://localhost:${port}`;

      const refused = await fetch(`${url}/health?refuse`);
      expect(refused.status).toBe(401);

      const removed = await fetch(`${url}/ready`);
      expect(removed.status).toBe(410);

      const response = await fetch(`${url}/health?write`);
      expect((await response.text()).length).toBe(written.length);
      expect(error).not.toHaveBeenCalled();
    },
    server: async () => {
      const server = new FastMCP({
        logger: {
          debug: vi.fn(),
          error,
          info: vi.fn(),
          log: vi.fn(),
          warn: vi.fn(),
        },
        name: "Test",
        version: "1.0.0",
      });
      const app = server.getApp();

      app.use("*", async (c, next) => {
        await next();

        if (c.req.query("refuse") !== undefined) {
          c.res = new Response("No", { status: 401 });
        }
      });
      app.get("/ready", (c) => c.notFound());
      app.notFound((c) => {
        if (c.req.query("write") !== undefined) {
          const { outgoing } = c.env as { outgoing: http.ServerResponse };
          outgoing.end(written);
        }

        return c.text("Gone", 410);
      });

      return server;
    },
  });
});

test.each([
  { name: "read part of", path: "/oauth/register" },
  { name: "started to read", path: "/oauth/register?start" },
])(
  "a notFound handler that $name a request body still answers it",
  async ({ path }) => {
    await runWithTestServer({
      run: async ({ port }) => {
        const request = http.request({ method: "POST", path, port });

        // The request does not end, so only the handler can answer it.
        if (path.endsWith("?start")) {
          request.flushHeaders();
        } else {
          request.write("{");
        }

        const [response] = await once(request, "response");
        expect(response.statusCode).toBe(200);
        request.destroy();
      },
      server: async () => {
        const proxy = new OAuthProxy({
          baseUrl: "https://example.com",
          upstreamAuthorizationEndpoint: "https://auth.example.com/authorize",
          upstreamClientId: "id",
          upstreamClientSecret: "secret",
          upstreamTokenEndpoint: "https://auth.example.com/token",
        });
        const server = new FastMCP({
          name: "Test",
          oauth: {
            authorizationServer: proxy.getAuthorizationServerMetadata(),
            enabled: true,
            proxy,
          },
          version: "1.0.0",
        });

        server.getApp().notFound(async (c) => {
          const read = c.req.raw.body?.getReader().read();

          if (c.req.query("start") === undefined) {
            await read;
          }

          return c.text("App");
        });

        return server;
      },
    });
  },
);

test("custom routes see the address the client used", async () => {
  await runWithTestServer({
    run: async ({ port }) => {
      const url = `http://localhost:${port}/where?id=1`;
      const response = await fetch(url);
      expect(await response.text()).toBe(url);

      const redirect = await fetch(`http://localhost:${port}/where/`, {
        redirect: "manual",
      });
      expect(redirect.headers.get("location")).toBe(
        `http://localhost:${port}/where`,
      );

      // `fetch` sets `Host` itself, so send it the way a reverse proxy would.
      const send = async (host: string) => {
        const request = http.get({
          headers: { host },
          hostname: "localhost",
          path: "/where",
          port,
        });
        const [message] = (await once(request, "response")) as [
          http.IncomingMessage,
        ];
        return (await message.toArray()).join("");
      };

      expect(await send("mcp.example.com")).toBe(
        "http://mcp.example.com/where",
      );
      expect(await send("[::1]:8080")).toBe("http://[::1]:8080/where");

      for (const host of [
        "not a host",
        "mcp.example.com:99999",
        "mcp.example.com/path",
        "user@mcp.example.com",
      ]) {
        expect(await send(host)).toBe("http://localhost/where");
      }
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const app = server.getApp();
      app.use(trimTrailingSlash());
      app.get("/where", (c) => c.text(c.req.url));

      return server;
    },
  });
});

const sendRawHttpRequest = async ({
  headers = {},
  method,
  path,
  port,
}: {
  headers?: Record<string, string>;
  method: string;
  path: string;
  port: number;
}) => {
  const request = http.request({
    headers: {
      host: `localhost:${port}`,
      ...headers,
    },
    hostname: "localhost",
    method,
    path,
    port,
  });
  request.end();
  const [message] = (await once(request, "response")) as [http.IncomingMessage];
  const body = (await message.toArray()).join("");
  return {
    body,
    headers: message.headers,
    status: message.statusCode,
  };
};

test("request targets cannot redirect trimTrailingSlash() to another origin", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();
  app.use(trimTrailingSlash());
  app.get("/where", (c) => c.text(c.req.url));

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  try {
    // Protocol-relative `//evil.com/...` (sent by browsers for
    // `http://localhost:<port>//evil.com/where/`), `/\evil.com/...`, and
    // absolute-form `http://evil.com/...` must never redirect to `evil.com`.
    const doubleSlashRedirect = await fetch(
      `http://localhost:${port}//evil.com/where/`,
      { redirect: "manual" },
    );
    expect(doubleSlashRedirect.status).toBe(301);
    expect(doubleSlashRedirect.headers.get("location")).toBe(
      `http://localhost:${port}//evil.com/where`,
    );

    const backslashRedirect = await sendRawHttpRequest({
      method: "GET",
      path: "/\\evil.com/where/",
      port,
    });
    expect(backslashRedirect.status).toBe(301);
    expect(backslashRedirect.headers.location).toBe(
      `http://localhost:${port}//evil.com/where`,
    );

    const absoluteFormRedirect = await sendRawHttpRequest({
      method: "GET",
      path: "http://evil.com/where/",
      port,
    });
    expect(absoluteFormRedirect.status).toBe(301);
    expect(absoluteFormRedirect.headers.location).toBe(
      `http://localhost:${port}/where`,
    );

    // Legitimate RFC 9112 §3.2.2 absolute-form requests still route normally
    // under the server's origin.
    const validAbsoluteForm = await sendRawHttpRequest({
      method: "GET",
      path: `http://localhost:${port}/where?id=1`,
      port,
    });
    expect(validAbsoluteForm.status).toBe(200);
    expect(validAbsoluteForm.body).toBe(`http://localhost:${port}/where?id=1`);
  } finally {
    await server.stop();
  }
});

test("request targets cannot bypass Hono csrf() same-origin validation", async () => {
  const port = await getTestPort();
  const actionCalls: string[] = [];

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const app = server.getApp();
  app.use(csrf());
  app.post("/action", (c) => {
    actionCalls.push(c.req.url);
    return c.text("ok");
  });

  await server.start({
    httpStream: {
      cors: true,
      port,
    },
    transportType: "httpStream",
  });

  try {
    for (const path of [
      "//evil.com/action",
      "/\\evil.com/action",
      "http://evil.com/action",
    ]) {
      const response = await sendRawHttpRequest({
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          origin: "http://evil.com",
          "sec-fetch-site": "cross-site",
        },
        method: "POST",
        path,
        port,
      });
      expect(response.status).toBe(403);
    }
    expect(actionCalls).toEqual([]);

    const sameOrigin = await sendRawHttpRequest({
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: `http://localhost:${port}`,
      },
      method: "POST",
      path: "/action",
      port,
    });
    expect(sameOrigin.status).toBe(200);
    expect(actionCalls).toEqual([`http://localhost:${port}/action`]);
  } finally {
    await server.stop();
  }
});

test("protocol-relative paths do not match built-in health or OAuth endpoints", async () => {
  const port = await getTestPort();
  const proxy = new OAuthProxy({
    allowedRedirectUriPatterns: ["http://localhost:*"],
    baseUrl: `http://localhost:${port}`,
    consentRequired: false,
    upstreamAuthorizationEndpoint: "https://provider.example/authorize",
    upstreamClientId: "upstream-client",
    upstreamClientSecret: "upstream-secret",
    upstreamTokenEndpoint: "https://provider.example/token",
  });
  const client = await proxy.registerClient({
    redirect_uris: ["http://localhost:9999/callback"],
  });

  const server = new FastMCP({
    name: "Test",
    oauth: {
      authorizationServer: proxy.getAuthorizationServerMetadata(),
      enabled: true,
      protectedResource: {
        authorizationServers: [`http://localhost:${port}`],
        resource: `http://localhost:${port}/mcp`,
      },
      proxy,
    },
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  try {
    const health = await fetch(`http://localhost:${port}//evil.com/health`);
    expect(health.status).toBe(404);

    const metadata = await fetch(
      `http://localhost:${port}//evil.com/.well-known/oauth-authorization-server`,
    );
    expect(metadata.status).toBe(404);

    const protectedResource = await fetch(
      `http://localhost:${port}//evil.com/.well-known/oauth-protected-resource/mcp`,
    );
    expect(protectedResource.status).toBe(404);

    const authorize = await fetch(
      `http://localhost:${port}//evil.com/oauth/authorize?client_id=${client.client_id}&redirect_uri=http://localhost:9999/callback&response_type=code`,
      { redirect: "manual" },
    );
    expect(authorize.status).toBe(404);

    // Absolute-form requests to OAuth proxy endpoints do not fail URL parsing.
    const absoluteAuthorize = await sendRawHttpRequest({
      method: "GET",
      path: `http://localhost:${port}/oauth/authorize?client_id=${client.client_id}&redirect_uri=http://localhost:9999/callback&response_type=code`,
      port,
    });
    expect(absoluteAuthorize.status).toBe(302);
    expect(absoluteAuthorize.headers.location).toMatch(
      /^https:\/\/provider\.example\/authorize\?/,
    );
  } finally {
    await server.stop();
    proxy.destroy();
  }
});
