import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CreateMessageRequestSchema,
  ElicitRequestSchema,
  ErrorCode,
  ListRootsRequestSchema,
  LoggingMessageNotificationSchema,
  McpError,
  PingRequestSchema,
  Root,
} from "@modelcontextprotocol/sdk/types.js";
import { createEventSource, EventSourceClient } from "eventsource-client";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import { setTimeout as delay } from "timers/promises";
import { expect, test, vi } from "vitest";
import { z } from "zod";
import { z as z4 } from "zod/v4";

import {
  audioContent,
  type ContentResult,
  FastMCP,
  FastMCPError,
  FastMCPSession,
  imageContent,
  type LoadContext,
  OAuthProvider,
  SessionError,
  type TextContent,
  UnexpectedStateError,
  UserError,
} from "./FastMCP.js";
import { getTestPort } from "./getTestPort.js";

const runWithTestServer = async ({
  client: createClient,
  run,
  server: createServer,
}: {
  client?: () => Promise<Client>;
  run: ({
    client,
    server,
  }: {
    client: Client;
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
    const client = createClient
      ? await createClient()
      : new Client(
          {
            name: "example-client",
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
        // Wait for session to be fully ready before resolving
        await event.session.waitForReady();
        resolve(event.session);
      });

      client.connect(transport);
    });

    await run({ client, server, session });
  } finally {
    await server.stop();
  }

  return port;
};

test("exposes server icons and implementation metadata on initialize", async () => {
  const icons = [
    {
      mimeType: "image/png",
      sizes: ["48x48"],
      src: "https://example.com/icon.png",
    },
  ];

  await runWithTestServer({
    run: async ({ client }) => {
      expect(client.getServerVersion()).toEqual({
        icons,
        name: "Icon Server",
        title: "Icon Server Title",
        version: "1.0.0",
        websiteUrl: "https://example.com",
      });
    },
    server: async () => {
      return new FastMCP({
        icons,
        name: "Icon Server",
        title: "Icon Server Title",
        version: "1.0.0",
        websiteUrl: "https://example.com",
      });
    },
  });
});

test("adds tools", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(await client.listTools()).toEqual({
        tools: [
          {
            description: "Add two numbers",
            inputSchema: {
              $schema: "http://json-schema.org/draft-07/schema#",
              additionalProperties: false,
              properties: {
                a: { type: "number" },
                b: { type: "number" },
              },
              required: ["a", "b"],
              type: "object",
            },
            name: "add",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("adds tools with Zod v4 schema", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(await client.listTools()).toEqual({
        tools: [
          {
            description: "Add two numbers (using Zod v4 schema)",
            inputSchema: {
              $schema: "http://json-schema.org/draft-07/schema#",
              additionalProperties: false,
              properties: {
                a: { type: "number" },
                b: { type: "number" },
              },
              required: ["a", "b"],
              type: "object",
            },
            name: "add-zod-v4",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      const AddParamsZod4 = z4.object({
        a: z4.number(),
        b: z4.number(),
      });

      server.addTool({
        description: "Add two numbers (using Zod v4 schema)",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add-zod-v4",
        parameters: AddParamsZod4,
      });

      return server;
    },
  });
});

test("health endpoint returns ok", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    health: { message: "healthy", path: "/healthz" },
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/healthz`);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("healthy");
  } finally {
    await server.stop();
  }
});

test("health endpoint sends its default body as utf-8", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/health`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe(
      "text/plain; charset=utf-8",
    );
    expect(await response.text()).toBe("✓ Ok");
  } finally {
    await server.stop();
  }
});

test("health and ready endpoints respect httpStream basePath", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    health: { message: "healthy", path: "/healthz" },
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: { basePath: "/issuer1", port, stateless: true },
    transportType: "httpStream",
  });

  try {
    const healthResponse = await fetch(
      `http://localhost:${port}/issuer1/healthz`,
    );
    expect(healthResponse.status).toBe(200);
    expect(await healthResponse.text()).toBe("healthy");

    const readyResponse = await fetch(`http://localhost:${port}/issuer1/ready`);
    expect(readyResponse.status).toBe(200);

    const rootHealthResponse = await fetch(`http://localhost:${port}/healthz`);
    expect(rootHealthResponse.status).toBe(404);
  } finally {
    await server.stop();
  }
});

test("health and ready endpoints respond to HEAD requests", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    health: { message: "healthy", path: "/healthz" },
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: { port, stateless: true },
    transportType: "httpStream",
  });

  try {
    // Load balancers and uptime probes commonly issue HEAD requests against
    // health endpoints; they must return the same status as GET with no body.
    const healthResponse = await fetch(`http://localhost:${port}/healthz`, {
      method: "HEAD",
    });
    expect(healthResponse.status).toBe(200);
    expect(await healthResponse.text()).toBe("");

    const readyResponse = await fetch(`http://localhost:${port}/ready`, {
      method: "HEAD",
    });
    expect(readyResponse.status).toBe(200);
    expect(await readyResponse.text()).toBe("");
  } finally {
    await server.stop();
  }
});

test("ready endpoint returns 503 for HEAD when not ready", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  // A non-stateless server with no connected sessions reports not-ready.
  await server.start({
    httpStream: { port },
    transportType: "httpStream",
  });

  try {
    // HEAD must preserve the 503 status (with an empty body) so load-balancer
    // probes still see the not-ready signal, not just a 200 from /health.
    const response = await fetch(`http://localhost:${port}/ready`, {
      method: "HEAD",
    });
    expect(response.status).toBe(503);
    expect(await response.text()).toBe("");
  } finally {
    await server.stop();
  }
});

test("calls a tool", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).toEqual({
        content: [{ text: "3", type: "text" }],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("returns a list", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).toEqual({
        content: [
          { text: "a", type: "text" },
          { text: "b", type: "text" },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async () => {
          return {
            content: [
              { text: "a", type: "text" },
              { text: "b", type: "text" },
            ],
          };
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("returns an image", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).toEqual({
        content: [
          {
            data: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
            mimeType: "image/png",
            type: "image",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async () => {
          return imageContent({
            buffer: Buffer.from(
              "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
              "base64",
            ),
          });
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("returns an audio", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).toEqual({
        content: [
          {
            data: "UklGRhwMAABXQVZFZm10IBAAAAABAAEAgD4AAIA+AAABAAgAZGF0Ya4LAACAgICAgICAgICAgICAgICAgICAgICAgICAf3hxeH+AfXZ1eHx6dnR5fYGFgoOKi42aloubq6GOjI2Op7ythXJ0eYF5aV1AOFFib32HmZSHhpCalIiYi4SRkZaLfnhxaWptb21qaWBea2BRYmZTVmFgWFNXVVVhaGdbYGhZbXh1gXZ1goeIlot1k6yxtKaOkaWhq7KonKCZoaCjoKWuqqmurK6ztrO7tbTAvru/vb68vbW6vLGqsLOfm5yal5KKhoyBeHt2dXBnbmljVlJWUEBBPDw9Mi4zKRwhIBYaGRQcHBURGB0XFxwhGxocJSstMjg6PTc6PUxVV1lWV2JqaXN0coCHhIyPjpOenqWppK6xu72yxMu9us7Pw83Wy9nY29ve6OPr6uvs6ezu6ejk6erm3uPj3dbT1sjBzdDFuMHAt7m1r7W6qaCupJOTkpWPgHqAd3JrbGlnY1peX1hTUk9PTFRKR0RFQkRBRUVEQkdBPjs9Pzo6NT04Njs+PTxAPzo/Ojk6PEA5PUJAQD04PkRCREZLUk1KT1BRUVdXU1VRV1tZV1xgXltcXF9hXl9eY2VmZmlna3J0b3F3eHyBfX+JgIWJiouTlZCTmpybnqSgnqyrqrO3srK2uL2/u7jAwMLFxsfEv8XLzcrIy83JzcrP0s3M0dTP0drY1dPR1dzc19za19XX2dnU1NjU0dXPzdHQy8rMysfGxMLBvLu3ta+sraeioJ2YlI+MioeFfX55cnJsaWVjXVlbVE5RTktHRUVAPDw3NC8uLyknKSIiJiUdHiEeGx4eHRwZHB8cHiAfHh8eHSEhISMoJyMnKisrLCszNy8yOTg9QEJFRUVITVFOTlJVWltaXmNfX2ZqZ21xb3R3eHqAhoeJkZKTlZmhpJ6kqKeur6yxtLW1trW4t6+us7axrbK2tLa6ury7u7u9u7vCwb+/vr7Ev7y9v8G8vby6vru4uLq+tri8ubi5t7W4uLW5uLKxs7G0tLGwt7Wvs7avr7O0tLW4trS4uLO1trW1trm1tLm0r7Kyr66wramsqaKlp52bmpeWl5KQkImEhIB8fXh3eHJrbW5mYGNcWFhUUE1LRENDQUI9ODcxLy8vMCsqLCgoKCgpKScoKCYoKygpKyssLi0sLi0uMDIwMTIuLzQ0Njg4Njc8ODlBQ0A/RUdGSU5RUVFUV1pdXWFjZGdpbG1vcXJ2eXh6fICAgIWIio2OkJGSlJWanJqbnZ2cn6Kkp6enq62srbCysrO1uLy4uL+/vL7CwMHAvb/Cvbq9vLm5uba2t7Sysq+urqyqqaalpqShoJ+enZuamZqXlZWTkpGSkpCNjpCMioqLioiHhoeGhYSGg4GDhoKDg4GBg4GBgoGBgoOChISChISChIWDg4WEgoSEgYODgYGCgYGAgICAgX99f398fX18e3p6e3t7enp7fHx4e3x6e3x7fHx9fX59fn1+fX19fH19fnx9fn19fX18fHx7fHx6fH18fXx8fHx7fH1+fXx+f319fn19fn1+gH9+f4B/fn+AgICAgH+AgICAgIGAgICAgH9+f4B+f35+fn58e3t8e3p5eXh4d3Z1dHRzcXBvb21sbmxqaWhlZmVjYmFfX2BfXV1cXFxaWVlaWVlYV1hYV1hYWVhZWFlaWllbXFpbXV5fX15fYWJhYmNiYWJhYWJjZGVmZ2hqbG1ub3Fxc3V3dnd6e3t8e3x+f3+AgICAgoGBgoKDhISFh4aHiYqKi4uMjYyOj4+QkZKUlZWXmJmbm52enqCioqSlpqeoqaqrrK2ur7CxsrGys7O0tbW2tba3t7i3uLe4t7a3t7i3tre2tba1tLSzsrKysbCvrq2sq6qop6alo6OioJ+dnJqZmJeWlJKSkI+OjoyLioiIh4WEg4GBgH9+fXt6eXh3d3V0c3JxcG9ubWxsamppaWhnZmVlZGRjYmNiYWBhYGBfYF9fXl5fXl1dXVxdXF1dXF1cXF1cXF1dXV5dXV5fXl9eX19gYGFgYWJhYmFiY2NiY2RjZGNkZWRlZGVmZmVmZmVmZ2dmZ2hnaGhnaGloZ2hpaWhpamlqaWpqa2pra2xtbGxtbm1ubm5vcG9wcXBxcnFycnN0c3N0dXV2d3d4eHh5ent6e3x9fn5/f4CAgIGCg4SEhYaGh4iIiYqLi4uMjY2Oj5CQkZGSk5OUlJWWlpeYl5iZmZqbm5ybnJ2cnZ6en56fn6ChoKChoqGio6KjpKOko6SjpKWkpaSkpKSlpKWkpaSlpKSlpKOkpKOko6KioaKhoaCfoJ+enp2dnJybmpmZmJeXlpWUk5STkZGQj4+OjYyLioqJh4eGhYSEgoKBgIB/fn59fHt7enl5eHd3dnZ1dHRzc3JycXBxcG9vbm5tbWxrbGxraWppaWhpaGdnZ2dmZ2ZlZmVmZWRlZGVkY2RjZGNkZGRkZGRkZGRkZGRjZGRkY2RjZGNkZWRlZGVmZWZmZ2ZnZ2doaWhpaWpra2xsbW5tbm9ub29wcXFycnNzdHV1dXZ2d3d4eXl6enp7fHx9fX5+f4CAgIGAgYGCgoOEhISFhoWGhoeIh4iJiImKiYqLiouLjI2MjI2OjY6Pj46PkI+QkZCRkJGQkZGSkZKRkpGSkZGRkZKRkpKRkpGSkZKRkpGSkZKRkpGSkZCRkZCRkI+Qj5CPkI+Pjo+OjY6Njo2MjYyLjIuMi4qLioqJiomJiImIh4iHh4aHhoaFhoWFhIWEg4SDg4KDgoKBgoGAgYCBgICAgICAf4CAf39+f35/fn1+fX59fHx9fH18e3x7fHt6e3p7ent6e3p5enl6enl6eXp5eXl4eXh5eHl4eXh5eHl4eXh5eHh3eHh4d3h4d3h3d3h4d3l4eHd4d3h3eHd4d3h3eHh4eXh5eHl4eHl4eXh5enl6eXp5enl6eXp5ent6ent6e3x7fHx9fH18fX19fn1+fX5/fn9+f4B/gH+Af4CAgICAgIGAgYCBgoGCgYKCgoKDgoOEg4OEg4SFhIWEhYSFhoWGhYaHhoeHhoeGh4iHiIiHiImIiImKiYqJiYqJiouKi4qLiouKi4qLiouKi4qLiouKi4qLi4qLiouKi4qLiomJiomIiYiJiImIh4iIh4iHhoeGhYWGhYaFhIWEg4OEg4KDgoOCgYKBgIGAgICAgH+Af39+f359fn18fX19fHx8e3t6e3p7enl6eXp5enl6enl5eXh5eHh5eHl4eXh5eHl4eHd5eHd3eHl4d3h3eHd4d3h3eHh4d3h4d3h3d3h5eHl4eXh5eHl5eXp5enl6eXp7ent6e3p7e3t7fHt8e3x8fHx9fH1+fX59fn9+f35/gH+AgICAgICAgYGAgYKBgoGCgoKDgoOEg4SEhIWFhIWFhoWGhYaGhoaHhoeGh4aHhoeIh4iHiIeHiIeIh4iHiIeIiIiHiIeIh4iHiIiHiIeIh4iHiIeIh4eIh4eIh4aHh4aHhoeGh4aHhoWGhYaFhoWFhIWEhYSFhIWEhISDhIOEg4OCg4OCg4KDgYKCgYKCgYCBgIGAgYCBgICAgICAgICAf4B/f4B/gH+Af35/fn9+f35/fn1+fn19fn1+fX59fn19fX19fH18fXx9fH18fXx9fH18fXx8fHt8e3x7fHt8e3x7fHt8e3x7fHt8e3x7fHt8e3x7fHt8e3x8e3x7fHt8e3x7fHx8fXx9fH18fX5+fX59fn9+f35+f35/gH+Af4B/gICAgICAgICAgICAgYCBgIGAgIGAgYGBgoGCgYKBgoGCgYKBgoGCgoKDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KCgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGBgYCBgIGAgYCBgIGAgYCBgIGAgYCBgIGAgYCBgIGAgYCAgICBgIGAgYCBgIGAgYCBgIGAgYCBgExJU1RCAAAASU5GT0lDUkQMAAAAMjAwOC0wOS0yMQAASUVORwMAAAAgAAABSVNGVBYAAABTb255IFNvdW5kIEZvcmdlIDguMAAA",
            mimeType: "audio/wav",
            type: "audio",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async () => {
          return audioContent({
            buffer: Buffer.from(
              "UklGRhwMAABXQVZFZm10IBAAAAABAAEAgD4AAIA+AAABAAgAZGF0Ya4LAACAgICAgICAgICAgICAgICAgICAgICAgICAf3hxeH+AfXZ1eHx6dnR5fYGFgoOKi42aloubq6GOjI2Op7ythXJ0eYF5aV1AOFFib32HmZSHhpCalIiYi4SRkZaLfnhxaWptb21qaWBea2BRYmZTVmFgWFNXVVVhaGdbYGhZbXh1gXZ1goeIlot1k6yxtKaOkaWhq7KonKCZoaCjoKWuqqmurK6ztrO7tbTAvru/vb68vbW6vLGqsLOfm5yal5KKhoyBeHt2dXBnbmljVlJWUEBBPDw9Mi4zKRwhIBYaGRQcHBURGB0XFxwhGxocJSstMjg6PTc6PUxVV1lWV2JqaXN0coCHhIyPjpOenqWppK6xu72yxMu9us7Pw83Wy9nY29ve6OPr6uvs6ezu6ejk6erm3uPj3dbT1sjBzdDFuMHAt7m1r7W6qaCupJOTkpWPgHqAd3JrbGlnY1peX1hTUk9PTFRKR0RFQkRBRUVEQkdBPjs9Pzo6NT04Njs+PTxAPzo/Ojk6PEA5PUJAQD04PkRCREZLUk1KT1BRUVdXU1VRV1tZV1xgXltcXF9hXl9eY2VmZmlna3J0b3F3eHyBfX+JgIWJiouTlZCTmpybnqSgnqyrqrO3srK2uL2/u7jAwMLFxsfEv8XLzcrIy83JzcrP0s3M0dTP0drY1dPR1dzc19za19XX2dnU1NjU0dXPzdHQy8rMysfGxMLBvLu3ta+sraeioJ2YlI+MioeFfX55cnJsaWVjXVlbVE5RTktHRUVAPDw3NC8uLyknKSIiJiUdHiEeGx4eHRwZHB8cHiAfHh8eHSEhISMoJyMnKisrLCszNy8yOTg9QEJFRUVITVFOTlJVWltaXmNfX2ZqZ21xb3R3eHqAhoeJkZKTlZmhpJ6kqKeur6yxtLW1trW4t6+us7axrbK2tLa6ury7u7u9u7vCwb+/vr7Ev7y9v8G8vby6vru4uLq+tri8ubi5t7W4uLW5uLKxs7G0tLGwt7Wvs7avr7O0tLW4trS4uLO1trW1trm1tLm0r7Kyr66wramsqaKlp52bmpeWl5KQkImEhIB8fXh3eHJrbW5mYGNcWFhUUE1LRENDQUI9ODcxLy8vMCsqLCgoKCgpKScoKCYoKygpKyssLi0sLi0uMDIwMTIuLzQ0Njg4Njc8ODlBQ0A/RUdGSU5RUVFUV1pdXWFjZGdpbG1vcXJ2eXh6fICAgIWIio2OkJGSlJWanJqbnZ2cn6Kkp6enq62srbCysrO1uLy4uL+/vL7CwMHAvb/Cvbq9vLm5uba2t7Sysq+urqyqqaalpqShoJ+enZuamZqXlZWTkpGSkpCNjpCMioqLioiHhoeGhYSGg4GDhoKDg4GBg4GBgoGBgoOChISChISChIWDg4WEgoSEgYODgYGCgYGAgICAgX99f398fX18e3p6e3t7enp7fHx4e3x6e3x7fHx9fX59fn1+fX19fH19fnx9fn19fX18fHx7fHx6fH18fXx8fHx7fH1+fXx+f319fn19fn1+gH9+f4B/fn+AgICAgH+AgICAgIGAgICAgH9+f4B+f35+fn58e3t8e3p5eXh4d3Z1dHRzcXBvb21sbmxqaWhlZmVjYmFfX2BfXV1cXFxaWVlaWVlYV1hYV1hYWVhZWFlaWllbXFpbXV5fX15fYWJhYmNiYWJhYWJjZGVmZ2hqbG1ub3Fxc3V3dnd6e3t8e3x+f3+AgICAgoGBgoKDhISFh4aHiYqKi4uMjYyOj4+QkZKUlZWXmJmbm52enqCioqSlpqeoqaqrrK2ur7CxsrGys7O0tbW2tba3t7i3uLe4t7a3t7i3tre2tba1tLSzsrKysbCvrq2sq6qop6alo6OioJ+dnJqZmJeWlJKSkI+OjoyLioiIh4WEg4GBgH9+fXt6eXh3d3V0c3JxcG9ubWxsamppaWhnZmVlZGRjYmNiYWBhYGBfYF9fXl5fXl1dXVxdXF1dXF1cXF1cXF1dXV5dXV5fXl9eX19gYGFgYWJhYmFiY2NiY2RjZGNkZWRlZGVmZmVmZmVmZ2dmZ2hnaGhnaGloZ2hpaWhpamlqaWpqa2pra2xtbGxtbm1ubm5vcG9wcXBxcnFycnN0c3N0dXV2d3d4eHh5ent6e3x9fn5/f4CAgIGCg4SEhYaGh4iIiYqLi4uMjY2Oj5CQkZGSk5OUlJWWlpeYl5iZmZqbm5ybnJ2cnZ6en56fn6ChoKChoqGio6KjpKOko6SjpKWkpaSkpKSlpKWkpaSlpKSlpKOkpKOko6KioaKhoaCfoJ+enp2dnJybmpmZmJeXlpWUk5STkZGQj4+OjYyLioqJh4eGhYSEgoKBgIB/fn59fHt7enl5eHd3dnZ1dHRzc3JycXBxcG9vbm5tbWxrbGxraWppaWhpaGdnZ2dmZ2ZlZmVmZWRlZGVkY2RjZGNkZGRkZGRkZGRkZGRjZGRkY2RjZGNkZWRlZGVmZWZmZ2ZnZ2doaWhpaWpra2xsbW5tbm9ub29wcXFycnNzdHV1dXZ2d3d4eXl6enp7fHx9fX5+f4CAgIGAgYGCgoOEhISFhoWGhoeIh4iJiImKiYqLiouLjI2MjI2OjY6Pj46PkI+QkZCRkJGQkZGSkZKRkpGSkZGRkZKRkpKRkpGSkZKRkpGSkZKRkpGSkZCRkZCRkI+Qj5CPkI+Pjo+OjY6Njo2MjYyLjIuMi4qLioqJiomJiImIh4iHh4aHhoaFhoWFhIWEg4SDg4KDgoKBgoGAgYCBgICAgICAf4CAf39+f35/fn1+fX59fHx9fH18e3x7fHt6e3p7ent6e3p5enl6enl6eXp5eXl4eXh5eHl4eXh5eHl4eXh5eHh3eHh4d3h4d3h3d3h4d3l4eHd4d3h3eHd4d3h3eHh4eXh5eHl4eHl4eXh5enl6eXp5enl6eXp5ent6ent6e3x7fHx9fH18fX19fn1+fX5/fn9+f4B/gH+Af4CAgICAgIGAgYCBgoGCgYKCgoKDgoOEg4OEg4SFhIWEhYSFhoWGhYaHhoeHhoeGh4iHiIiHiImIiImKiYqJiYqJiouKi4qLiouKi4qLiouKi4qLiouKi4qLi4qLiouKi4qLiomJiomIiYiJiImIh4iIh4iHhoeGhYWGhYaFhIWEg4OEg4KDgoOCgYKBgIGAgICAgH+Af39+f359fn18fX19fHx8e3t6e3p7enl6eXp5enl6enl5eXh5eHh5eHl4eXh5eHl4eHd5eHd3eHl4d3h3eHd4d3h3eHh4d3h4d3h3d3h5eHl4eXh5eHl5eXp5enl6eXp7ent6e3p7e3t7fHt8e3x8fHx9fH1+fX59fn9+f35/gH+AgICAgICAgYGAgYKBgoGCgoKDgoOEg4SEhIWFhIWFhoWGhYaGhoaHhoeGh4aHhoeIh4iHiIeHiIeIh4iHiIeIiIiHiIeIh4iHiIiHiIeIh4iHiIeIh4eIh4eIh4aHh4aHhoeGh4aHhoWGhYaFhoWFhIWEhYSFhIWEhISDhIOEg4OCg4OCg4KDgYKCgYKCgYCBgIGAgYCBgICAgICAgICAf4B/f4B/gH+Af35/fn9+f35/fn1+fn19fn1+fX59fn19fX19fH18fXx9fH18fXx9fH18fXx8fHt8e3x7fHt8e3x7fHt8e3x7fHt8e3x7fHt8e3x7fHt8e3x8e3x7fHt8e3x7fHx8fXx9fH18fX5+fX59fn9+f35+f35/gH+Af4B/gICAgICAgICAgICAgYCBgIGAgIGAgYGBgoGCgYKBgoGCgYKBgoGCgoKDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KDgoOCg4KCgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGCgYKBgoGBgYCBgIGAgYCBgIGAgYCBgIGAgYCBgIGAgYCBgIGAgYCAgICBgIGAgYCBgIGAgYCBgIGAgYCBgExJU1RCAAAASU5GT0lDUkQMAAAAMjAwOC0wOS0yMQAASUVORwMAAAAgAAABSVNGVBYAAABTb255IFNvdW5kIEZvcmdlIDguMAAA",
              "base64",
            ),
          });
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("handles UserError errors", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).toEqual({
        content: [{ text: "Something went wrong", type: "text" }],
        isError: true,
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async () => {
          throw new UserError("Something went wrong");
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("handles UserError errors with extras", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      await client.listTools();

      // Should include structuredContent if extras is present
      expect(
        await client.callTool({
          arguments: { a: 1, b: 2 },
          name: "add_with_extras",
        }),
      ).toEqual({
        content: [{ text: "Something went wrong", type: "text" }],
        isError: true,
        structuredContent: { foo: "bar", num: 42 },
      });

      // Should NOT include structuredContent if extras is not present
      expect(
        await client.callTool({
          arguments: { a: 1, b: 2 },
          name: "add_without_extras",
        }),
      ).toEqual({
        content: [{ text: "Something went wrong", type: "text" }],
        isError: true,
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Throws UserError with extras",
        execute: async () => {
          throw new UserError("Something went wrong", { foo: "bar", num: 42 });
        },
        name: "add_with_extras",
        parameters: z.object({ a: z.number(), b: z.number() }),
      });

      server.addTool({
        description: "Throws UserError without extras",
        execute: async () => {
          throw new UserError("Something went wrong");
        },
        name: "add_without_extras",
        parameters: z.object({ a: z.number(), b: z.number() }),
      });

      return server;
    },
  });
});

test.each([
  {
    extras: { code: "E1" },
    name: "incompatible extras",
    structuredContent: undefined,
  },
  {
    extras: { ok: false },
    name: "compatible extras",
    structuredContent: { ok: false },
  },
  {
    extras: undefined,
    name: "no extras",
    structuredContent: undefined,
  },
])(
  "handles UserError errors with outputSchema and $name",
  async ({ extras, structuredContent }) => {
    await runWithTestServer({
      run: async ({ client }) => {
        // Discovery installs the SDK's output-schema validator.
        await client.listTools();

        expect(
          await client.callTool({
            arguments: {},
            name: "fail",
          }),
        ).toStrictEqual({
          content: [{ text: "Something went wrong", type: "text" }],
          isError: true,
          ...(structuredContent ? { structuredContent } : {}),
        });
      },
      server: async () => {
        const server = new FastMCP({
          name: "Test",
          version: "1.0.0",
        });

        server.addTool({
          description: "Throws UserError with an output schema",
          execute: async () => {
            throw new UserError("Something went wrong", extras);
          },
          name: "fail",
          outputSchema: z.object({ ok: z.boolean() }),
          parameters: z.object({}),
        });

        return server;
      },
    });
  },
);

test("calling an unknown tool answers -32602 (Invalid params), as the specification's example does", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      await expect(
        client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).rejects.toMatchObject({
        code: ErrorCode.InvalidParams,
        message: expect.stringContaining("Unknown tool: add"),
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      // A server with a tool registers `tools/call`; the method exists, only
      // the tool named in the request does not.
      server.addTool({
        description: "Echo",
        execute: async (args) => String(args.value),
        name: "echo",
        parameters: z.object({ value: z.string() }),
      });

      return server;
    },
  });
});

test("tracks tool progress", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const onProgress = vi.fn();

      await client.callTool(
        {
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        },
        undefined,
        {
          onprogress: onProgress,
        },
      );

      expect(onProgress).toHaveBeenCalledTimes(1);
      expect(onProgress).toHaveBeenCalledWith({
        progress: 0,
        total: 10,
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args, { reportProgress }) => {
          reportProgress({
            progress: 0,
            total: 10,
          });

          await delay(100);

          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test(
  "reports multiple progress updates without buffering",
  {
    // Earlier this test was flaky because the last progress update was not reported.
    // We are now running it 10 times to make sure that future updates do not regress.
    repeats: 10,
  },
  async () => {
    await runWithTestServer({
      run: async ({ client }) => {
        const progressCalls: Array<{ progress: number; total: number }> = [];

        const onProgress = vi.fn((data) => {
          progressCalls.push(data);
        });

        await client.callTool(
          {
            arguments: {
              steps: 3,
            },
            name: "progress-test",
          },
          undefined,
          {
            onprogress: onProgress,
          },
        );

        expect(onProgress).toHaveBeenCalledTimes(4);

        expect(progressCalls).toEqual([
          { progress: 0, total: 100 },
          { progress: 50, total: 100 },
          { progress: 90, total: 100 },
          { progress: 100, total: 100 }, // This was previously lost due to buffering
        ]);
      },
      server: async () => {
        const server = new FastMCP({
          name: "Test",
          version: "1.0.0",
        });

        server.addTool({
          description: "Test tool for progress buffering fix",
          execute: async (args, { reportProgress }) => {
            const { steps } = args;

            // Initial
            await reportProgress({ progress: 0, total: 100 });

            for (let i = 1; i <= steps; i++) {
              await delay(50); // Small delay to simulate work

              if (i === 1) {
                await reportProgress({ progress: 50, total: 100 });
              } else if (i === 2) {
                await reportProgress({ progress: 90, total: 100 });
              }
            }

            // This was the critical test case that failed before the fix
            // because there's no await after it, causing it to be buffered
            await reportProgress({ progress: 100, total: 100 });

            return "Progress test completed";
          },
          name: "progress-test",
          parameters: z.object({
            steps: z.number(),
          }),
        });

        return server;
      },
    });
  },
);

test("reportProgress forwards the optional message field", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const progressCalls: Array<{
        message?: string;
        progress: number;
        total?: number;
      }> = [];

      await client.callTool(
        {
          arguments: {},
          name: "progress-message-test",
        },
        undefined,
        {
          onprogress: (data) => {
            progressCalls.push(data);
          },
        },
      );

      expect(progressCalls).toEqual([
        { message: "Downloading chunk 1 of 2", progress: 0, total: 2 },
        { progress: 2, total: 2 },
      ]);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Test tool for progress messages",
        execute: async (_args, { reportProgress }) => {
          await reportProgress({
            message: "Downloading chunk 1 of 2",
            progress: 0,
            total: 2,
          });

          // message is optional and must stay absent when not supplied.
          await reportProgress({ progress: 2, total: 2 });

          return "done";
        },
        name: "progress-message-test",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("reportProgress is a no-op when the client did not request progress", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const onError = vi.fn();
      client.onerror = onError;

      // No onprogress is passed, so the client sends no progressToken.
      const result = (await client.callTool({
        arguments: { a: 1, b: 2 },
        name: "add",
      })) as ContentResult;

      await delay(100);

      expect(onError).not.toHaveBeenCalled();
      expect(result.content).toEqual([{ text: "3", type: "text" }]);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args, { reportProgress }) => {
          await reportProgress({ progress: 0, total: 10 });

          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("sets logging levels", async () => {
  await runWithTestServer({
    run: async ({ client, session }) => {
      await client.setLoggingLevel("debug");

      expect(session.loggingLevel).toBe("debug");

      await client.setLoggingLevel("info");

      expect(session.loggingLevel).toBe("info");
    },
  });
});

test("handles tool timeout", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.callTool({
        arguments: {
          a: 1500,
          b: 2,
        },
        name: "add",
      });

      expect(result.isError).toBe(true);

      const result_typed = result as ContentResult;

      expect(Array.isArray(result_typed.content)).toBe(true);
      expect(result_typed.content.length).toBe(1);

      const firstItem = result_typed.content[0] as TextContent;

      expect(firstItem.type).toBe("text");
      expect(firstItem.text).toBeDefined();
      expect(firstItem.text).toContain("timed out");
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers with potential timeout",
        execute: async (args) => {
          console.log(`Adding ${args.a} and ${args.b}`);

          if (args.a > 1000 || args.b > 1000) {
            await new Promise((resolve) => setTimeout(resolve, 3000));
          }

          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
        timeoutMs: 1000,
      });

      return server;
    },
  });
});

test("handles UserError with timeoutMs", async () => {
  const unhandledRejections: unknown[] = [];
  const onUnhandledRejection = (reason: unknown) => {
    unhandledRejections.push(reason);
  };

  process.on("unhandledRejection", onUnhandledRejection);

  try {
    await runWithTestServer({
      run: async ({ client }) => {
        const result = await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        });

        expect(result).toEqual({
          content: [{ text: "Something went wrong", type: "text" }],
          isError: true,
        });
      },
      server: async () => {
        const server = new FastMCP({
          name: "Test",
          version: "1.0.0",
        });

        server.addTool({
          description: "Throws UserError with timeoutMs configured",
          execute: async () => {
            throw new UserError("Something went wrong");
          },
          name: "add",
          parameters: z.object({
            a: z.number(),
            b: z.number(),
          }),
          timeoutMs: 1000,
        });

        return server;
      },
    });

    await delay(0);
    expect(unhandledRejections).toEqual([]);
  } finally {
    process.off("unhandledRejection", onUnhandledRejection);
  }
});

test("sends logging messages to the client", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const onLog = vi.fn();

      client.setNotificationHandler(
        LoggingMessageNotificationSchema,
        (message) => {
          if (
            message.method === "notifications/message" &&
            typeof message.params.data === "object"
          ) {
            onLog({
              level: message.params.level,
              ...(message.params.data ?? {}),
            });
          }
        },
      );

      await client.callTool({
        arguments: {
          a: 1,
          b: 2,
        },
        name: "add",
      });

      expect(onLog.mock.calls).toEqual([
        [{ context: { foo: "bar" }, level: "debug", message: "debug message" }],
        [{ level: "error", message: "error message" }],
        [{ level: "info", message: "info message" }],
        [{ level: "warning", message: "warn message" }],
      ]);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args, { log }) => {
          log.debug("debug message", {
            foo: "bar",
          });
          log.error("error message");
          log.info("info message");
          log.warn("warn message");

          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("onToolCall callback is invoked with tool name and arguments", async () => {
  const onToolCall = vi.fn();

  await runWithTestServer({
    run: async ({ client }) => {
      await client.callTool({
        arguments: {
          a: 1,
          b: 2,
        },
        name: "add",
      });

      expect(onToolCall).toHaveBeenCalledWith({
        arguments: { a: 1, b: 2 },
        toolName: "add",
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        onToolCall,
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("adds resources", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(await client.listResources()).toEqual({
        resources: [
          {
            mimeType: "text/plain",
            name: "Application Logs",
            uri: "file:///logs/app.log",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load() {
          return {
            text: "Example log content",
          };
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uri: "file:///logs/app.log",
      });

      return server;
    },
  });
});

test("clients reads a resource", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.readResource({
          uri: "file:///logs/app.log",
        }),
      ).toEqual({
        contents: [
          {
            mimeType: "text/plain",
            text: "Example log content",
            uri: "file:///logs/app.log",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load() {
          return {
            text: "Example log content",
          };
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uri: "file:///logs/app.log",
      });

      return server;
    },
  });
});

test("clients reads a resource that returns multiple resources", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.readResource({
          uri: "file:///logs/app.log",
        }),
      ).toEqual({
        contents: [
          {
            mimeType: "text/plain",
            text: "a",
            uri: "file:///logs/app.log",
          },
          {
            mimeType: "text/plain",
            text: "b",
            uri: "file:///logs/app.log",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load() {
          return [
            {
              text: "a",
            },
            {
              text: "b",
            },
          ];
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uri: "file:///logs/app.log",
      });

      return server;
    },
  });
});

test("embedded resources work in tools", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            userId: "123",
          },
          name: "get_user_profile",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "application/json",
              text: '{"id":"123","name":"User","email":"user@example.com"}',
              uri: "user://profile/123",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            name: "userId",
            required: true,
          },
        ],
        async load(args) {
          return {
            text: `{"id":"${args.userId}","name":"User","email":"user@example.com"}`,
          };
        },
        mimeType: "application/json",
        name: "User Profile",
        uriTemplate: "user://profile/{userId}",
      });

      server.addTool({
        description: "Get user profile data",
        execute: async (args) => {
          return {
            content: [
              {
                resource: await server.embedded(
                  `user://profile/${args.userId}`,
                ),
                type: "resource",
              },
            ],
          };
        },
        name: "get_user_profile",
        parameters: z.object({
          userId: z.string(),
        }),
      });

      return server;
    },
  });
});

test("embedded resources work with direct resources", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {},
          name: "get_logs",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "text/plain",
              text: "Example log content",
              uri: "file:///logs/app.log",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load() {
          return {
            text: "Example log content",
          };
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uri: "file:///logs/app.log",
      });

      server.addTool({
        description: "Get application logs",
        execute: async () => {
          return {
            content: [
              {
                resource: await server.embedded("file:///logs/app.log"),
                type: "resource",
              },
            ],
          };
        },
        name: "get_logs",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("embedded resources work with URI templates and query parameters", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      // Test case 1: Simple query parameter extraction
      expect(
        await client.callTool({
          arguments: {
            uri: "ui://search?location=a&q=b",
          },
          name: "get_search_resource",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "application/json",
              text: '{"location":"a","query":"b","type":"search"}',
              uri: "ui://search?location=a&q=b",
            },
            type: "resource",
          },
        ],
      });

      // Test case 2: Query parameters with different order
      expect(
        await client.callTool({
          arguments: {
            uri: "ui://search?q=test&location=home",
          },
          name: "get_search_resource",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "application/json",
              text: '{"location":"home","query":"test","type":"search"}',
              uri: "ui://search?q=test&location=home",
            },
            type: "resource",
          },
        ],
      });

      // Test case 3: Query parameters with encoded values
      expect(
        await client.callTool({
          arguments: {
            uri: "ui://search?location=new%20york&q=hello%20world",
          },
          name: "get_search_resource",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "application/json",
              text: '{"location":"new york","query":"hello world","type":"search"}',
              uri: "ui://search?location=new%20york&q=hello%20world",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            name: "location",
            required: true,
          },
          {
            name: "q",
            required: true,
          },
        ],
        async load(args) {
          return {
            text: JSON.stringify({
              location: args.location,
              query: args.q,
              type: "search",
            }),
          };
        },
        mimeType: "application/json",
        name: "Search Resource",
        uriTemplate: "ui://search{?location,q}",
      });

      server.addTool({
        description:
          "Get search resource data using embedded function with query parameters",
        execute: async (args) => {
          return {
            content: [
              {
                resource: await server.embedded(args.uri),
                type: "resource",
              },
            ],
          };
        },
        name: "get_search_resource",
        parameters: z.object({
          uri: z.string(),
        }),
      });

      return server;
    },
  });
});

test("embedded resources work with complex URI template patterns", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      // Test case 1: Path and query parameters combined
      expect(
        await client.callTool({
          arguments: {
            uri: "api://users/123?fields=name,email&format=json",
          },
          name: "get_user_data",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "application/json",
              text: '{"userId":"123","fields":["name","email"],"format":"json"}',
              uri: "api://users/123?fields=name,email&format=json",
            },
            type: "resource",
          },
        ],
      });

      // Test case 2: Optional query parameters (some missing)
      expect(
        await client.callTool({
          arguments: {
            uri: "api://users/456?format=xml",
          },
          name: "get_user_data",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "application/json",
              text: '{"userId":"456","format":"xml"}',
              uri: "api://users/456?format=xml",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            name: "userId",
            required: true,
          },
          {
            name: "fields",
            required: false,
          },
          {
            name: "format",
            required: false,
          },
        ],
        async load(args) {
          const result: Record<string, string> = {
            userId: args.userId,
          };
          if (args.fields) {
            result.fields = args.fields;
          }
          if (args.format) {
            result.format = args.format;
          }
          return {
            text: JSON.stringify(result),
          };
        },
        mimeType: "application/json",
        name: "User Data API",
        uriTemplate: "api://users/{userId}{?fields,format}",
      });

      server.addTool({
        description:
          "Get user data using complex URI templates with path and query parameters",
        execute: async (args) => {
          return {
            content: [
              {
                resource: await server.embedded(args.uri),
                type: "resource",
              },
            ],
          };
        },
        name: "get_user_data",
        parameters: z.object({
          uri: z.string(),
        }),
      });

      return server;
    },
  });
});

test("embedded resources include text when a template load() returns an array", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {},
          name: "get_doc",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "text/plain",
              text: "doc 7",
              uri: "doc://7",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            name: "id",
            required: true,
          },
        ],
        async load(args) {
          return [
            {
              text: `doc ${args.id}`,
            },
          ];
        },
        mimeType: "text/plain",
        name: "Doc",
        uriTemplate: "doc://{id}",
      });

      server.addTool({
        description: "Get a doc",
        execute: async () => {
          return {
            content: [
              {
                resource: await server.embedded("doc://7"),
                type: "resource",
              },
            ],
          };
        },
        name: "get_doc",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("embedded resources use the mimeType from a template load() result", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {},
          name: "get_doc",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "text/markdown",
              text: "doc 7",
              uri: "doc://7",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            name: "id",
            required: true,
          },
        ],
        async load(args) {
          return {
            mimeType: "text/markdown",
            text: `doc ${args.id}`,
          };
        },
        mimeType: "text/plain",
        name: "Doc",
        uriTemplate: "doc://{id}",
      });

      server.addTool({
        description: "Get a doc",
        execute: async () => {
          return {
            content: [
              {
                resource: await server.embedded("doc://7"),
                type: "resource",
              },
            ],
          };
        },
        name: "get_doc",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("embedded resources use the mimeType from a direct resource load() result", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {},
          name: "get_readme",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "text/markdown",
              text: "# Readme",
              uri: "file:///readme",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load() {
          return {
            mimeType: "text/markdown",
            text: "# Readme",
          };
        },
        mimeType: "text/plain",
        name: "Readme",
        uri: "file:///readme",
      });

      server.addTool({
        description: "Get the readme",
        execute: async () => {
          return {
            content: [
              {
                resource: await server.embedded("file:///readme"),
                type: "resource",
              },
            ],
          };
        },
        name: "get_readme",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("embedded resources use the uri from a load() result", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {},
          name: "get_readme",
        }),
      ).toEqual({
        content: [
          {
            resource: {
              mimeType: "text/plain",
              text: "# Readme",
              uri: "file:///readme@v2",
            },
            type: "resource",
          },
        ],
      });
    },

    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load() {
          return {
            text: "# Readme",
            uri: "file:///readme@v2",
          };
        },
        mimeType: "text/plain",
        name: "Readme",
        uri: "file:///readme",
      });

      server.addTool({
        description: "Get the readme",
        execute: async () => {
          return {
            content: [
              {
                resource: await server.embedded("file:///readme"),
                type: "resource",
              },
            ],
          };
        },
        name: "get_readme",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("embedded resources throw when load() returns an empty array", async () => {
  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  server.addResource({
    async load() {
      return [];
    },
    mimeType: "text/plain",
    name: "Readme",
    uri: "file:///readme",
  });

  server.addResourceTemplate({
    arguments: [
      {
        name: "id",
        required: true,
      },
    ],
    async load() {
      return [];
    },
    mimeType: "text/plain",
    name: "Doc",
    uriTemplate: "doc://{id}",
  });

  await expect(server.embedded("file:///readme")).rejects.toThrow(
    UnexpectedStateError,
  );

  await expect(server.embedded("doc://7")).rejects.toThrow(
    UnexpectedStateError,
  );
});

test("adds prompts", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.getPrompt({
          arguments: {
            changes: "foo",
          },
          name: "git-commit",
        }),
      ).toEqual({
        description: "Generate a Git commit message",
        messages: [
          {
            content: {
              text: "Generate a concise but descriptive commit message for these changes:\n\nfoo",
              type: "text",
            },
            role: "user",
          },
        ],
      });

      expect(await client.listPrompts()).toEqual({
        prompts: [
          {
            arguments: [
              {
                description: "Git diff or description of changes",
                name: "changes",
                required: true,
              },
            ],
            description: "Generate a Git commit message",
            name: "git-commit",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addPrompt({
        arguments: [
          {
            description: "Git diff or description of changes",
            name: "changes",
            required: true,
          },
        ],
        description: "Generate a Git commit message",
        load: async (args) => {
          return `Generate a concise but descriptive commit message for these changes:\n\n${args.changes}`;
        },
        name: "git-commit",
      });

      return server;
    },
  });
});

test("uses events to notify server of client connect/disconnect", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const onConnect = vi.fn().mockResolvedValue(undefined);
  const onDisconnect = vi.fn().mockResolvedValue(undefined);

  server.on("connect", onConnect);
  server.on("disconnect", onDisconnect);

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
  );

  await client.connect(transport);

  await delay(100);

  expect(onConnect).toHaveBeenCalledTimes(1);
  expect(onDisconnect).toHaveBeenCalledTimes(0);

  expect(server.sessions).toEqual([expect.any(FastMCPSession)]);

  await client.close();

  await delay(100);

  expect(onConnect).toHaveBeenCalledTimes(1);
  expect(onDisconnect).toHaveBeenCalledTimes(1);

  await server.stop();
});

// A client that also speaks the 2026-07-28 revision asks for that one first,
// and connects with `initialize` once the server refuses it.
test("does not notify server of a disconnect when it refuses a newer protocol revision", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  const onConnect = vi.fn();
  const onDisconnect = vi.fn();

  server.on("connect", onConnect);
  server.on("disconnect", onDisconnect);

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const url = new URL(`http://localhost:${port}/mcp`);
  const client = new Client({ name: "example-client", version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(url);

  try {
    const response = await fetch(url, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "server/discover",
        params: {
          _meta: {
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {
              name: "example-client",
              version: "1.0.0",
            },
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          },
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Mcp-Method": "server/discover",
        "Mcp-Protocol-Version": "2026-07-28",
      },
      method: "POST",
    });

    expect(response.status).toBe(400);
    expect(onDisconnect).not.toHaveBeenCalled();

    await client.connect(transport);

    expect(onConnect).toHaveBeenCalledTimes(1);

    await transport.terminateSession();

    await vi.waitFor(() => {
      expect(onDisconnect).toHaveBeenCalledTimes(1);
    });
    expect(server.sessions).toEqual([]);
  } finally {
    await client.close();
    await server.stop();
  }
});

test("handles multiple clients", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client1 = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport1 = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
  );

  await client1.connect(transport1);

  const client2 = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport2 = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
  );

  await client2.connect(transport2);

  await delay(100);

  expect(server.sessions).toEqual([
    expect.any(FastMCPSession),
    expect.any(FastMCPSession),
  ]);

  await server.stop();
});

test("session knows about client capabilities", async () => {
  await runWithTestServer({
    client: async () => {
      const client = new Client(
        {
          name: "example-client",
          version: "1.0.0",
        },
        {
          capabilities: {
            roots: {
              listChanged: true,
            },
          },
        },
      );

      client.setRequestHandler(ListRootsRequestSchema, () => {
        return {
          roots: [
            {
              name: "Frontend Repository",
              uri: "file:///home/user/projects/frontend",
            },
          ],
        };
      });

      return client;
    },
    run: async ({ session }) => {
      expect(session.clientCapabilities).toEqual({
        roots: {
          listChanged: true,
        },
      });
    },
  });
});

test("session knows about roots", async () => {
  await runWithTestServer({
    client: async () => {
      const client = new Client(
        {
          name: "example-client",
          version: "1.0.0",
        },
        {
          capabilities: {
            roots: {
              listChanged: true,
            },
          },
        },
      );

      client.setRequestHandler(ListRootsRequestSchema, () => {
        return {
          roots: [
            {
              name: "Frontend Repository",
              uri: "file:///home/user/projects/frontend",
            },
          ],
        };
      });

      return client;
    },
    run: async ({ session }) => {
      expect(session.roots).toEqual([
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
      ]);
    },
  });
});

test.each([
  {
    capabilities: { roots: {} },
    expectedRequests: 1,
    name: "roots: {}",
    rootsEnabled: true,
  },
  {
    capabilities: { roots: { listChanged: false } },
    expectedRequests: 1,
    name: "roots: { listChanged: false }",
    rootsEnabled: true,
  },
  {
    capabilities: { roots: { listChanged: true } },
    expectedRequests: 1,
    name: "roots: { listChanged: true }",
    rootsEnabled: true,
  },
  {
    capabilities: {},
    expectedRequests: 0,
    name: "no roots capability",
    rootsEnabled: true,
  },
  {
    capabilities: { roots: { listChanged: true } },
    expectedRequests: 0,
    name: "server roots disabled",
    rootsEnabled: false,
  },
])(
  "session loads initial roots ($name)",
  async ({ capabilities, expectedRequests, rootsEnabled }) => {
    const server = new FastMCP({
      name: "Test",
      roots: { enabled: rootsEnabled },
      version: "1.0.0",
    });
    const client = new Client(
      { name: "example-client", version: "1.0.0" },
      { capabilities },
    );
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const send = vi.spyOn(serverTransport, "send");
    const roots: Root[] = [
      {
        name: "Frontend Repository",
        uri: "file:///home/user/projects/frontend",
      },
    ];

    if (capabilities.roots) {
      client.setRequestHandler(ListRootsRequestSchema, () => ({ roots }));
    }

    let session: FastMCPSession | undefined;

    try {
      [session] = await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);

      expect(
        send.mock.calls.filter(
          ([message]) => "method" in message && message.method === "roots/list",
        ),
      ).toHaveLength(expectedRequests);
      expect(session.roots).toEqual(expectedRequests === 1 ? roots : []);
    } finally {
      await client.close();
      await session?.close();
    }
  },
);

test("session listens to roots changes", async () => {
  const clientRoots: Root[] = [
    {
      name: "Frontend Repository",
      uri: "file:///home/user/projects/frontend",
    },
  ];

  await runWithTestServer({
    client: async () => {
      const client = new Client(
        {
          name: "example-client",
          version: "1.0.0",
        },
        {
          capabilities: {
            roots: {
              listChanged: true,
            },
          },
        },
      );

      client.setRequestHandler(ListRootsRequestSchema, () => {
        return {
          roots: clientRoots,
        };
      });

      return client;
    },
    run: async ({ client, session }) => {
      expect(session.roots).toEqual([
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
      ]);

      clientRoots.push({
        name: "Backend Repository",
        uri: "file:///home/user/projects/backend",
      });

      await client.sendRootsListChanged();

      const onRootsChanged = vi.fn();

      session.on("rootsChanged", onRootsChanged);

      await delay(100);

      expect(session.roots).toEqual([
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
        {
          name: "Backend Repository",
          uri: "file:///home/user/projects/backend",
        },
      ]);

      expect(onRootsChanged).toHaveBeenCalledTimes(1);
      expect(onRootsChanged).toHaveBeenCalledWith({
        roots: [
          {
            name: "Frontend Repository",
            uri: "file:///home/user/projects/frontend",
          },
          {
            name: "Backend Repository",
            uri: "file:///home/user/projects/backend",
          },
        ],
      });
    },
  });
});

test("session sends pings to the client", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const onPing = vi.fn().mockReturnValue({});

      client.setRequestHandler(PingRequestSchema, onPing);

      await delay(2000);

      expect(onPing.mock.calls.length).toBeGreaterThanOrEqual(1);
      expect(onPing.mock.calls.length).toBeLessThanOrEqual(3);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        ping: {
          enabled: true,
          intervalMs: 1000,
        },
        version: "1.0.0",
      });
      return server;
    },
  });
});

test("session does not overlap pings when the client is slow", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      let activePings = 0;
      let maxActivePings = 0;
      let pingCalls = 0;
      let releaseFirstPing!: () => void;
      const firstPingBlocked = new Promise<void>((resolve) => {
        releaseFirstPing = resolve;
      });

      client.setRequestHandler(PingRequestSchema, async () => {
        pingCalls += 1;
        activePings += 1;
        maxActivePings = Math.max(maxActivePings, activePings);

        if (pingCalls === 1) {
          await firstPingBlocked;
        }

        activePings -= 1;

        return {};
      });

      await vi.waitFor(() => {
        expect(pingCalls).toBe(1);
      });
      await delay(50);
      const callsWhileFirstPingWasBlocked = pingCalls;

      releaseFirstPing();

      expect(callsWhileFirstPingWasBlocked).toBe(1);
      await vi.waitFor(() => {
        expect(pingCalls).toBeGreaterThanOrEqual(2);
      });
      expect(maxActivePings).toBe(1);
    },
    server: async () => {
      return new FastMCP({
        name: "Test",
        ping: {
          enabled: true,
          intervalMs: 10,
        },
        version: "1.0.0",
      });
    },
  });
});

test("session enables pings by default over httpStream", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const onPing = vi.fn().mockReturnValue({});

      client.setRequestHandler(PingRequestSchema, onPing);

      await delay(2000);

      expect(onPing.mock.calls.length).toBeGreaterThanOrEqual(1);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        ping: {
          intervalMs: 500,
        },
        version: "1.0.0",
      });
      return server;
    },
  });
});

test("stateful httpStream session knows about client capabilities and roots", async () => {
  const port = await getTestPort();
  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };

  const server = new FastMCP({
    logger,
    name: "Test",
    ping: {
      intervalMs: 50,
    },
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {
        roots: {
          listChanged: true,
        },
      },
    },
  );

  client.setRequestHandler(ListRootsRequestSchema, () => {
    return {
      roots: [
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
      ],
    };
  });

  const onPing = vi.fn().mockReturnValue({});

  client.setRequestHandler(PingRequestSchema, onPing);

  try {
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
      ),
    );

    const [session] = server.sessions;

    await session.waitForReady();

    expect(session.clientCapabilities).toEqual({
      roots: {
        listChanged: true,
      },
    });
    await vi.waitFor(() => {
      expect(session.roots).toEqual([
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
      ]);
    });
    await vi.waitFor(() => {
      expect(onPing).toHaveBeenCalled();
    });
    expect(logger.warn).not.toHaveBeenCalledWith(
      expect.stringContaining("could not infer client capabilities"),
    );
  } finally {
    await client.close();
    await server.stop();
  }
});

test("stateful httpStream session gets ready and learns roots when the client opens its GET stream late", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {
        roots: {
          listChanged: true,
        },
      },
    },
  );

  client.setRequestHandler(ListRootsRequestSchema, () => {
    return {
      roots: [
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
      ],
    };
  });

  // The client opens its standalone GET stream, the only way the server can
  // send it requests, 300 ms after initialization.
  const lateGetFetch: typeof fetch = async (input, init) => {
    if ((init?.method ?? "GET") === "GET") {
      await delay(300);
    }

    return fetch(input, init);
  };

  try {
    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
        { fetch: lateGetFetch },
      ),
    );

    const [session] = server.sessions;
    const onRootsChanged = vi.fn();

    session.on("rootsChanged", onRootsChanged);

    const started = Date.now();

    await session.waitForReady();

    expect(Date.now() - started).toBeLessThan(1000);
    expect(session.clientCapabilities).toEqual({
      roots: {
        listChanged: true,
      },
    });
    await vi.waitFor(
      () => {
        expect(session.roots).toEqual([
          {
            name: "Frontend Repository",
            uri: "file:///home/user/projects/frontend",
          },
        ]);
      },
      { timeout: 4000 },
    );
    expect(onRootsChanged).toHaveBeenCalledWith({
      roots: [
        {
          name: "Frontend Repository",
          uri: "file:///home/user/projects/frontend",
        },
      ],
    });
  } finally {
    await client.close();
    await server.stop();
  }
});

test("stateful httpStream session does not log the roots request its close cuts short", async () => {
  const port = await getTestPort();
  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };

  const server = new FastMCP({
    logger,
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {
        roots: {
          listChanged: true,
        },
      },
    },
  );

  client.setRequestHandler(ListRootsRequestSchema, () => {
    return {
      roots: [],
    };
  });

  // Without a GET stream the roots request is never delivered, so it is still
  // waiting when the client ends the session.
  const transport = new StreamableHTTPClientTransport(
    new URL(`http://localhost:${port}/mcp`),
    {
      fetch: async (input, init) => {
        if ((init?.method ?? "GET") === "GET") {
          return new Response(null, { status: 405 });
        }

        return fetch(input, init);
      },
    },
  );

  try {
    await client.connect(transport);

    const [session] = server.sessions;

    await session.waitForReady();

    const onDisconnect = vi.fn();

    server.on("disconnect", onDisconnect);

    await transport.terminateSession();

    await vi.waitFor(() => {
      expect(onDisconnect).toHaveBeenCalled();
    });
    await delay(100);

    expect(logger.error).not.toHaveBeenCalled();
  } finally {
    await client.close();
    await server.stop();
  }
});

test("completes prompt arguments", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const response = await client.complete({
        argument: {
          name: "name",
          value: "Germ",
        },
        ref: {
          name: "countryPoem",
          type: "ref/prompt",
        },
      });

      expect(response).toEqual({
        completion: {
          values: ["Germany"],
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addPrompt({
        arguments: [
          {
            complete: async (value) => {
              if (value === "Germ") {
                return {
                  values: ["Germany"],
                };
              }

              return {
                values: [],
              };
            },
            description: "Name of the country",
            name: "name",
            required: true,
          },
        ],
        description: "Writes a poem about a country",
        load: async ({ name }) => {
          return `Hello, ${name}!`;
        },
        name: "countryPoem",
      });

      return server;
    },
  });
});

test("adds automatic prompt argument completion when enum is provided", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const response = await client.complete({
        argument: {
          name: "name",
          value: "Germ",
        },
        ref: {
          name: "countryPoem",
          type: "ref/prompt",
        },
      });

      expect(response).toEqual({
        completion: {
          total: 1,
          values: ["Germany"],
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addPrompt({
        arguments: [
          {
            description: "Name of the country",
            enum: ["Germany", "France", "Italy"],
            name: "name",
            required: true,
          },
        ],
        description: "Writes a poem about a country",
        load: async ({ name }) => {
          return `Hello, ${name}!`;
        },
        name: "countryPoem",
      });

      return server;
    },
  });
});

test("completes template resource arguments", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const response = await client.complete({
        argument: {
          name: "issueId",
          value: "123",
        },
        ref: {
          type: "ref/resource",
          uri: "issue:///{issueId}",
        },
      });

      expect(response).toEqual({
        completion: {
          values: ["123456"],
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            complete: async (value) => {
              if (value === "123") {
                return {
                  values: ["123456"],
                };
              }

              return {
                values: [],
              };
            },
            description: "ID of the issue",
            name: "issueId",
          },
        ],
        load: async ({ issueId }) => {
          return {
            text: `Issue ${issueId}`,
          };
        },
        mimeType: "text/plain",
        name: "Issue",
        uriTemplate: "issue:///{issueId}",
      });

      return server;
    },
  });
});

test("advertises completions capability to prevent Cursor startup error", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      // The server should advertise completions capability, allowing Cursor to start
      // Verify that completion requests are handled (capability is advertised)
      // by attempting a completion request - it should not throw "method not found"
      try {
        await client.complete({
          argument: {
            name: "test",
            value: "value",
          },
          ref: {
            name: "nonexistent-prompt",
            type: "ref/prompt",
          },
        });
      } catch (error) {
        // It's okay if it throws an error about unknown prompt
        // The important thing is it doesn't throw "method not found"
        // which would indicate the capability isn't advertised
        if (error instanceof McpError) {
          expect(error.code).not.toBe(ErrorCode.MethodNotFound);
        }
        // If it's not an McpError (e.g., UnexpectedStateError), that's fine too
        // It means the method exists and the capability is advertised
      }
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      return server;
    },
  });
});

test("lists resource templates", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(await client.listResourceTemplates()).toEqual({
        resourceTemplates: [
          {
            mimeType: "text/plain",
            name: "Application Logs",
            uriTemplate: "file:///logs/{name}.log",
          },
        ],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            description: "Name of the log",
            name: "name",
            required: true,
          },
        ],
        load: async ({ name }) => {
          return {
            text: `Example log content for ${name}`,
          };
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uriTemplate: "file:///logs/{name}.log",
      });

      return server;
    },
  });
});

test("lists an empty set of resource templates when the server only has resources", async () => {
  // Regression test: a server with a resource and no resource template
  // advertises the `resources` capability but used to register the
  // `resources/templates/list` handler only when a template existed, so the
  // method it had just advertised answered -32601 Method not found. The
  // reference SDK registers list/templates/read together and returns an empty
  // array. @wong2/mcp-cli - the client `fastmcp dev` spawns - calls
  // listResourceTemplates() whenever the capability is present, so this took
  // `npx fastmcp dev` down on any resources-only server.
  await runWithTestServer({
    run: async ({ client }) => {
      expect(client.getServerCapabilities()?.resources).toBeDefined();

      expect(await client.listResourceTemplates()).toEqual({
        resourceTemplates: [],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        load: async () => {
          return { text: "Example log content" };
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uri: "file:///logs/app.log",
      });

      return server;
    },
  });
});

test(
  "HTTP Stream: custom endpoint works with /another-mcp",
  { timeout: 20000 },
  async () => {
    const port = await getTestPort();

    // Create server with custom endpoint
    const server = new FastMCP({
      name: "Test",
      version: "1.0.0",
    });

    server.addTool({
      description: "Add two numbers",
      execute: async (args) => {
        return String(args.a + args.b);
      },
      name: "add",
      parameters: z.object({
        a: z.number(),
        b: z.number(),
      }),
    });

    await server.start({
      httpStream: {
        endpoint: "/another-mcp",
        port,
      },
      transportType: "httpStream",
    });

    try {
      // Create client
      const client = new Client(
        {
          name: "example-client",
          version: "1.0.0",
        },
        {
          capabilities: {},
        },
      );

      const transport = new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/another-mcp`),
      );

      // Connect client to server and wait for session to be ready
      const sessionPromise = new Promise<FastMCPSession>((resolve) => {
        server.on("connect", async (event) => {
          await event.session.waitForReady();
          resolve(event.session);
        });
      });

      await client.connect(transport);
      await sessionPromise;

      // Call tool
      const result = await client.callTool({
        arguments: {
          a: 5,
          b: 7,
        },
        name: "add",
      });

      // Check result
      expect(result).toEqual({
        content: [{ text: "12", type: "text" }],
      });

      // Clean up connection
      await transport.terminateSession();
      await client.close();
    } finally {
      await server.stop();
    }
  },
);

test("clients reads a resource accessed via a resource template", async () => {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const loadSpy = vi.fn((_args) => {
    return {
      text: "Example log content",
    };
  });

  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.readResource({
          uri: "file:///logs/app.log",
        }),
      ).toEqual({
        contents: [
          {
            mimeType: "text/plain",
            text: "Example log content",
            uri: "file:///logs/app.log",
          },
        ],
      });

      expect(loadSpy).toHaveBeenCalledWith({
        name: "app",
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            description: "Name of the log",
            name: "name",
          },
        ],
        async load(args) {
          return loadSpy(args);
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uriTemplate: "file:///logs/{name}.log",
      });

      return server;
    },
  });
});

test("makes a sampling request", async () => {
  const onMessageRequest = vi.fn(() => {
    return {
      content: {
        text: "The files are in the current directory.",
        type: "text",
      },
      model: "gpt-3.5-turbo",
      role: "assistant",
    };
  });

  await runWithTestServer({
    client: async () => {
      const client = new Client(
        {
          name: "example-client",
          version: "1.0.0",
        },
        {
          capabilities: {
            sampling: {},
          },
        },
      );
      return client;
    },
    run: async ({ client, session }) => {
      client.setRequestHandler(CreateMessageRequestSchema, onMessageRequest);

      const response = await session.requestSampling({
        includeContext: "thisServer",
        maxTokens: 100,
        messages: [
          {
            content: {
              text: "What files are in the current directory?",
              type: "text",
            },
            role: "user",
          },
        ],
        systemPrompt: "You are a helpful file system assistant.",
      });

      expect(response).toEqual({
        content: {
          text: "The files are in the current directory.",
          type: "text",
        },
        model: "gpt-3.5-turbo",
        role: "assistant",
      });

      expect(onMessageRequest).toHaveBeenCalledTimes(1);
    },
  });
});

const contextualRequestPaths = [
  "tool",
  "resource",
  "template",
  "prompt",
] as const;

// Exercise elicitation through the real HTTP handlers for all four contexts.
const addContextualRequestHandlers = (
  server: FastMCP,
  run: (
    context: Pick<LoadContext<undefined>, "elicit" | "requestId">,
  ) => Promise<string>,
) => {
  server.addTool({
    execute: async (_args, context) => run(context),
    name: "context",
  });
  server.addResource({
    load: async (_auth, context) => ({ text: await run(context!) }),
    name: "context",
    uri: "context://resource",
  });
  server.addResourceTemplate({
    arguments: [{ name: "id", required: true }],
    load: async (_args, _auth, context) => ({ text: await run(context!) }),
    name: "context-template",
    uriTemplate: "context://template/{id}",
  });
  server.addPrompt({
    load: async (_args, _auth, context) => await run(context!),
    name: "context",
  });
};

const callContextualRequest = async (
  client: Client,
  path: (typeof contextualRequestPaths)[number],
  requestId?: string,
) => {
  const _meta = requestId === undefined ? undefined : { requestId };
  switch (path) {
    case "prompt":
      return (await client.getPrompt({ _meta, name: "context" })).messages;
    case "resource":
      return (await client.readResource({ _meta, uri: "context://resource" }))
        .contents;
    case "template":
      return (await client.readResource({ _meta, uri: "context://template/1" }))
        .contents;
    case "tool":
      return (await client.callTool({ _meta, name: "context" })).content;
  }
};

test.each(
  contextualRequestPaths.flatMap((path) =>
    [
      { connect: false, enableJsonResponse: false, standaloneGet: false },
      { connect: false, enableJsonResponse: false, standaloneGet: true },
      { connect: false, enableJsonResponse: true, standaloneGet: true },
      { connect: true, enableJsonResponse: true, standaloneGet: true },
    ].flatMap((config) =>
      [undefined, "client-metadata-id"].map((requestId) => ({
        path,
        requestId,
        ...config,
      })),
    ),
  ),
)(
  "httpStream contextual elicitation returns the answer: $path, connect=$connect, standaloneGet=$standaloneGet, requestId=$requestId, enableJsonResponse=$enableJsonResponse",
  async ({ connect, enableJsonResponse, path, requestId, standaloneGet }) => {
    const port = await getTestPort();
    const server = new FastMCP({ name: "Test", version: "1.0.0" });
    addContextualRequestHandlers(server, async (context) => {
      expect(context.requestId).toBe(requestId);
      const result = await context.elicit(
        {
          message: "What is your name?",
          requestedSchema: {
            properties: { name: { type: "string" } },
            required: ["name"],
            type: "object",
          },
        },
        { timeout: 1000 },
      );
      return JSON.stringify(result);
    });
    const client = new Client(
      { name: "Test client", version: "1.0.0" },
      { capabilities: { elicitation: { form: {} } } },
    );
    const onElicit = vi.fn(() => ({
      action: "accept" as const,
      content: { name: "Alice" },
    }));
    client.setRequestHandler(ElicitRequestSchema, onElicit);
    // Omit the optional GET stream through the public fetch option while
    // leaving POST request streams available for contextual elicitation.
    const onStandaloneGet = vi.fn();
    const clientFetch: typeof fetch = async (input, init) => {
      if (!standaloneGet && init?.method === "GET") {
        return new Response(null, { status: 405 });
      }
      const response = await fetch(input, init);
      if (init?.method === "GET") onStandaloneGet(response);
      return response;
    };
    let httpServer: ReturnType<typeof createServer> | undefined;
    let session: FastMCPSession | undefined;
    try {
      if (connect) {
        const transport = new StreamableHTTPServerTransport({
          enableJsonResponse,
          sessionIdGenerator: () => "context-session",
        });
        session = await server.connect(transport);
        httpServer = createServer((request, response) => {
          transport.handleRequest(request, response).catch((error: Error) => {
            response.destroy(error);
          });
        });
        await new Promise<void>((resolve, reject) => {
          httpServer!.once("error", reject);
          httpServer!.listen(port, "localhost", resolve);
        });
      } else {
        await server.start({
          httpStream: { enableJsonResponse, port },
          transportType: "httpStream",
        });
      }
      await client.connect(
        new StreamableHTTPClientTransport(
          new URL(`http://localhost:${port}/mcp`),
          { fetch: clientFetch },
        ),
      );
      if (standaloneGet) {
        await vi.waitFor(() =>
          expect(onStandaloneGet).toHaveBeenCalledTimes(1),
        );
        const response: Response = onStandaloneGet.mock.calls[0][0];
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")).toContain(
          "text/event-stream",
        );
      }
      const result = await callContextualRequest(client, path, requestId);
      const text = JSON.stringify({
        action: "accept",
        content: { name: "Alice" },
      });
      expect(result).toMatchObject(
        path === "prompt" ? [{ content: { text, type: "text" } }] : [{ text }],
      );
      expect(onElicit).toHaveBeenCalledTimes(1);
      if (!standaloneGet) expect(onStandaloneGet).not.toHaveBeenCalled();
    } finally {
      await client.close();
      await session?.close();
      if (httpServer) {
        await new Promise<void>((resolve, reject) => {
          httpServer!.close((error) => (error ? reject(error) : resolve()));
        });
      }
      await server.stop();
    }
  },
);

const elicitationTestClient = async () => {
  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {
        elicitation: { form: {} },
      },
    },
  );
  return client;
};

const elicitationTestServer = async () => {
  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  server.addTool({
    description: "Greets the user by the name collected via elicitation",
    async execute(_args, { elicit }) {
      const response = await elicit({
        message: "What is your name?",
        requestedSchema: {
          properties: {
            name: { type: "string" },
          },
          required: ["name"],
          type: "object",
        },
      });

      if (response.action !== "accept") {
        return `No name provided (${response.action})`;
      }

      return `Hello, ${response.content?.name}!`;
    },
    name: "greet-user",
  });

  return server;
};

test("makes an elicitation request from a tool", async () => {
  const onElicitRequest = vi.fn(
    (request: z.infer<typeof ElicitRequestSchema>) => {
      expect(request.params.message).toBe("What is your name?");

      return {
        action: "accept" as const,
        content: {
          name: "Alice",
        },
      };
    },
  );

  await runWithTestServer({
    client: elicitationTestClient,
    run: async ({ client }) => {
      client.setRequestHandler(ElicitRequestSchema, onElicitRequest);

      const result = await client.callTool({
        arguments: {},
        name: "greet-user",
      });

      expect(result.content).toEqual([
        {
          text: "Hello, Alice!",
          type: "text",
        },
      ]);

      expect(onElicitRequest).toHaveBeenCalledTimes(1);
    },
    server: elicitationTestServer,
  });
});

test("handles a declined elicitation request", async () => {
  await runWithTestServer({
    client: elicitationTestClient,
    run: async ({ client }) => {
      client.setRequestHandler(ElicitRequestSchema, () => {
        return {
          action: "decline" as const,
        };
      });

      const result = await client.callTool({
        arguments: {},
        name: "greet-user",
      });

      expect(result.content).toEqual([
        {
          text: "No name provided (decline)",
          type: "text",
        },
      ]);
    },
    server: elicitationTestServer,
  });
});

test("makes an elicitation request via session.requestElicitation", async () => {
  await runWithTestServer({
    client: elicitationTestClient,
    run: async ({ client, session }) => {
      client.setRequestHandler(ElicitRequestSchema, () => {
        return {
          action: "accept" as const,
          content: {
            name: "Alice",
          },
        };
      });

      const response = await session.requestElicitation({
        message: "What is your name?",
        requestedSchema: {
          properties: {
            name: { type: "string" },
          },
          required: ["name"],
          type: "object",
        },
      });

      expect(response).toEqual({
        action: "accept",
        content: {
          name: "Alice",
        },
      });
    },
  });
});

test("rejects elicitation when the client does not declare the capability", async () => {
  await runWithTestServer({
    run: async ({ session }) => {
      await expect(
        session.requestElicitation({
          message: "What is your name?",
          requestedSchema: {
            properties: {
              name: { type: "string" },
            },
            required: ["name"],
            type: "object",
          },
        }),
      ).rejects.toThrow("Client does not support form elicitation");
    },
  });
});

test("returns isError result if tool parameters do not match zod schema", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.callTool({
        arguments: {
          a: 1,
          b: "invalid",
        },
        name: "add",
      });

      expect(result).toEqual({
        content: [
          {
            text: "Tool 'add' parameter validation failed: b: Invalid input: expected number, received string. Please check the parameter types and values according to the tool's schema.",
            type: "text",
          },
        ],
        isError: true,
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("server remains usable after an input validation error", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const invalidResult = await client.callTool({
        arguments: {
          a: 1,
          b: "invalid",
        },
        name: "add",
      });

      expect(invalidResult).toMatchObject({
        isError: true,
      });

      expect(
        await client.callTool({
          arguments: {
            a: 1,
            b: 2,
          },
          name: "add",
        }),
      ).toEqual({
        content: [{ text: "3", type: "text" }],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test("allows new clients to connect after a client disconnects", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  server.addTool({
    description: "Add two numbers",
    execute: async (args) => {
      return String(args.a + args.b);
    },
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client1 = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport1 = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
  );

  await client1.connect(transport1);

  expect(
    await client1.callTool({
      arguments: {
        a: 1,
        b: 2,
      },
      name: "add",
    }),
  ).toEqual({
    content: [{ text: "3", type: "text" }],
  });

  await client1.close();

  const client2 = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport2 = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
  );

  await client2.connect(transport2);

  expect(
    await client2.callTool({
      arguments: {
        a: 1,
        b: 2,
      },
      name: "add",
    }),
  ).toEqual({
    content: [{ text: "3", type: "text" }],
  });

  await client2.close();

  await server.stop();
});

test("able to close server immediately after starting it", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  // We were previously not waiting for the server to start.
  // Therefore, this would have caused error 'Server is not running.'.
  await server.stop();
});

test.each([false, true])(
  "HTTP lifecycle: double stop resolves (stateless=%s)",
  async (stateless) => {
    const server = new FastMCP({ name: "Test", version: "1.0.0" });
    const port = await getTestPort();
    await server.start({
      httpStream: { host: "127.0.0.1", port, stateless },
      transportType: "httpStream",
    });

    await server.stop();
    await expect(server.stop()).resolves.toBeUndefined();
  },
);

test.each([false, true])(
  "HTTP lifecycle: rejects a second start and closes all listeners (stateless=%s)",
  async (stateless) => {
    const isListening = (port: number) =>
      new Promise<boolean>((resolve) => {
        const socket = createConnection({ host: "127.0.0.1", port });
        socket.once("connect", () => {
          socket.destroy();
          resolve(true);
        });
        socket.once("error", () => resolve(false));
      });
    const server = new FastMCP({ name: "Test", version: "1.0.0" });
    const firstPort = await getTestPort();
    await server.start({
      httpStream: { host: "127.0.0.1", port: firstPort, stateless },
      transportType: "httpStream",
    });
    const secondPort = await getTestPort();

    try {
      expect(await isListening(firstPort)).toBe(true);
      const startError = await server
        .start({
          httpStream: { host: "127.0.0.1", port: secondPort, stateless },
          transportType: "httpStream",
        })
        .then(
          () => undefined,
          (error: unknown) => error,
        );
      expect
        .soft(startError)
        .toEqual(new Error("HTTP server is already running"));
    } finally {
      await server.stop();
    }

    expect.soft(await isListening(firstPort)).toBe(false);
    expect.soft(await isListening(secondPort)).toBe(false);
  },
);

test.each([false, true])(
  "HTTP lifecycle: restarts and preserves caller-owned transports (stateless=%s)",
  async (stateless) => {
    const server = new FastMCP({ name: "Test", version: "1.0.0" });
    server.addTool({ execute: async () => "hello", name: "greet" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const externalClient = new Client({ name: "external", version: "1.0.0" });
    const [externalSession] = await Promise.all([
      server.connect(serverTransport),
      externalClient.connect(clientTransport),
    ]);
    const port = await getTestPort();

    try {
      for (let run = 0; run < 2; run++) {
        const client = new Client({ name: "http-client", version: "1.0.0" });
        await server.start({
          httpStream: { host: "127.0.0.1", port, stateless },
          transportType: "httpStream",
        });

        try {
          await client.connect(
            new StreamableHTTPClientTransport(
              new URL(`http://127.0.0.1:${port}/mcp`),
              { requestInit: { headers: { Connection: "close" } } },
            ),
          );
          await expect(client.callTool({ name: "greet" })).resolves.toEqual({
            content: [{ text: "hello", type: "text" }],
          });
        } finally {
          await client.close();
          await server.stop();
        }

        await expect(externalClient.ping()).resolves.toEqual({});
      }
    } finally {
      await externalSession.close();
      await externalClient.close();
    }
  },
);

test("closing event source does not produce error", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  server.addTool({
    description: "Add two numbers",
    execute: async (args) => {
      return String(args.a + args.b);
    },
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      host: "127.0.0.1",
      port,
    },
    transportType: "httpStream",
  });

  const eventSource = await new Promise<EventSourceClient>((onMessage) => {
    const eventSource = createEventSource({
      onConnect: () => {
        console.info("connected");
      },
      onDisconnect: () => {
        console.info("disconnected");
      },
      onMessage: () => {
        onMessage(eventSource);
      },
      url: `http://127.0.0.1:${port}/sse`,
    });
  });

  expect(eventSource.readyState).toBe("open");

  eventSource.close();

  // We were getting unhandled error 'Not connected'
  // https://github.com/punkpeye/mcp-proxy/commit/62cf27d5e3dfcbc353e8d03c7714a62c37177b52
  await delay(1000);

  await server.stop();
});

test("provides auth to tools", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      id: 1,
    };
  });

  const server = new FastMCP<{ id: number }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const execute = vi.fn(async (args) => {
    return String(args.a + args.b);
  });

  server.addTool({
    description: "Add two numbers",
    execute,
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  // Once per HTTP request: the SSE GET, then the initialize and the
  // notifications/initialized POSTs.
  expect(
    authenticate,
    "authenticate should run on every SSE request",
  ).toHaveBeenCalledTimes(3);

  expect(
    await client.callTool({
      arguments: {
        a: 1,
        b: 2,
      },
      name: "add",
    }),
  ).toEqual({
    content: [{ text: "3", type: "text" }],
  });

  expect(execute, "execute should have been called").toHaveBeenCalledTimes(1);

  expect(execute).toHaveBeenCalledWith(
    {
      a: 1,
      b: 2,
    },
    {
      client: expect.any(Object),
      elicit: expect.any(Function),
      log: {
        debug: expect.any(Function),
        error: expect.any(Function),
        info: expect.any(Function),
        warn: expect.any(Function),
      },
      reportProgress: expect.any(Function),
      requestId: undefined,
      session: { id: 1 },
      sessionId: expect.any(String),
      signal: expect.any(AbortSignal),
      streamContent: expect.any(Function),
    },
  );
});

test("provides auth to resources", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      role: "admin",
      userId: 42,
    };
  });

  const server = new FastMCP<{ role: string; userId: number }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const resourceLoad = vi.fn(async (auth) => {
    return {
      text: `User ${auth?.userId} with role ${auth?.role} loaded this resource`,
    };
  });

  server.addResource({
    load: resourceLoad,
    mimeType: "text/plain",
    name: "Auth Resource",
    uri: "auth://resource",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  const result = await client.readResource({
    uri: "auth://resource",
  });

  expect(resourceLoad).toHaveBeenCalledTimes(1);
  expect(resourceLoad).toHaveBeenCalledWith(
    {
      role: "admin",
      userId: 42,
    },
    expect.anything(),
  );

  expect(result).toEqual({
    contents: [
      {
        mimeType: "text/plain",
        text: "User 42 with role admin loaded this resource",
        uri: "auth://resource",
      },
    ],
  });
});

test("provides auth to resource templates", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      permissions: ["read", "write"],
      userId: 99,
    };
  });

  const server = new FastMCP<{ permissions: string[]; userId: number }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const templateLoad = vi.fn(async (args, auth) => {
    return {
      text: `Resource ${args.resourceId} accessed by user ${auth?.userId} with permissions: ${auth?.permissions?.join(", ")}`,
    };
  });

  server.addResourceTemplate({
    arguments: [
      {
        name: "resourceId",
        required: true,
      },
    ],
    load: templateLoad,
    mimeType: "text/plain",
    name: "Auth Template",
    uriTemplate: "auth://template/{resourceId}",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  const result = await client.readResource({
    uri: "auth://template/resource-123",
  });

  expect(templateLoad).toHaveBeenCalledTimes(1);
  expect(templateLoad).toHaveBeenCalledWith(
    { resourceId: "resource-123" },
    { permissions: ["read", "write"], userId: 99 },
    expect.anything(),
  );

  expect(result).toEqual({
    contents: [
      {
        mimeType: "text/plain",
        text: "Resource resource-123 accessed by user 99 with permissions: read, write",
        uri: "auth://template/resource-123",
      },
    ],
  });
});

test("provides auth to resource templates returning arrays", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      accessLevel: 3,
      teamId: "team-alpha",
    };
  });

  const server = new FastMCP<{ accessLevel: number; teamId: string }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const templateLoad = vi.fn(async (args, auth) => {
    return [
      {
        text: `Document 1 for ${args.category} - Team: ${auth?.teamId}`,
      },
      {
        text: `Document 2 for ${args.category} - Access Level: ${auth?.accessLevel}`,
      },
    ];
  });

  server.addResourceTemplate({
    arguments: [
      {
        name: "category",
        required: true,
      },
    ],
    load: templateLoad,
    mimeType: "text/plain",
    name: "Multi Doc Template",
    uriTemplate: "docs://category/{category}",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  const result = await client.readResource({
    uri: "docs://category/reports",
  });

  expect(templateLoad).toHaveBeenCalledTimes(1);
  expect(templateLoad).toHaveBeenCalledWith(
    { category: "reports" },
    { accessLevel: 3, teamId: "team-alpha" },
    expect.anything(),
  );

  expect(result).toEqual({
    contents: [
      {
        mimeType: "text/plain",
        text: "Document 1 for reports - Team: team-alpha",
        uri: "docs://category/reports",
      },
      {
        mimeType: "text/plain",
        text: "Document 2 for reports - Access Level: 3",
        uri: "docs://category/reports",
      },
    ],
  });
});

test("provides auth to prompt argument completion", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      department: "engineering",
      userId: 100,
    };
  });

  const server = new FastMCP<{ department: string; userId: number }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const promptCompleter = vi.fn(async (value: string, auth) => {
    return {
      values: [
        `${value}_user${auth?.userId}`,
        `${value}_dept${auth?.department}`,
      ],
    };
  });

  server.addPrompt({
    arguments: [
      {
        complete: promptCompleter,
        description: "Project name",
        name: "project",
        required: true,
      },
    ],
    async load(args) {
      return `Loading project: ${args.project}`;
    },
    name: "load-project",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  const completionResult = await client.complete({
    argument: {
      name: "project",
      value: "test",
    },
    ref: {
      name: "load-project",
      type: "ref/prompt",
    },
  });

  expect(promptCompleter).toHaveBeenCalledTimes(1);
  expect(promptCompleter).toHaveBeenCalledWith("test", {
    department: "engineering",
    userId: 100,
  });

  expect(completionResult).toEqual({
    completion: {
      values: ["test_user100", "test_deptengineering"],
    },
  });
});

test("provides auth to prompt load function", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      level: "admin",
      username: "testuser",
    };
  });

  const server = new FastMCP<{ level: string; username: string }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const promptLoad = vi.fn(async (args, auth) => {
    return `Welcome ${auth?.username} (${auth?.level}): You selected ${args.option}`;
  });

  server.addPrompt({
    arguments: [
      {
        description: "Option to select",
        name: "option",
        required: true,
      },
    ],
    load: promptLoad,
    name: "auth-prompt",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  const result = await client.getPrompt({
    arguments: { option: "dashboard" },
    name: "auth-prompt",
  });

  expect(promptLoad).toHaveBeenCalledTimes(1);
  expect(promptLoad).toHaveBeenCalledWith(
    { option: "dashboard" },
    { level: "admin", username: "testuser" },
    expect.anything(),
  );

  expect(result).toEqual({
    messages: [
      {
        content: {
          text: "Welcome testuser (admin): You selected dashboard",
          type: "text",
        },
        role: "user",
      },
    ],
  });
});

test("provides auth to resource template argument completion", async () => {
  const port = await getTestPort();

  const authenticate = vi.fn(async () => {
    return {
      region: "us-west",
      teamId: "alpha",
    };
  });

  const server = new FastMCP<{ region: string; teamId: string }>({
    authenticate,
    name: "Test",
    version: "1.0.0",
  });

  const resourceCompleter = vi.fn(async (value: string, auth) => {
    return {
      values: [`${value}_${auth?.region}`, `${value}_team_${auth?.teamId}`],
    };
  });

  server.addResourceTemplate({
    arguments: [
      {
        complete: resourceCompleter,
        description: "Service ID",
        name: "serviceId",
        required: true,
      },
    ],
    async load(args) {
      return {
        text: `Service ${args.serviceId} data`,
      };
    },
    mimeType: "text/plain",
    name: "Service Resource",
    uriTemplate: "service://{serviceId}",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
    {
      eventSourceInit: {
        fetch: async (url, init) => {
          return fetch(url, {
            ...init,
            headers: {
              ...init?.headers,
              "x-api-key": "123",
            },
          });
        },
      },
    },
  );

  await client.connect(transport);

  const completionResult = await client.complete({
    argument: {
      name: "serviceId",
      value: "api",
    },
    ref: {
      type: "ref/resource",
      uri: "service://{serviceId}",
    },
  });

  expect(resourceCompleter).toHaveBeenCalledTimes(1);
  expect(resourceCompleter).toHaveBeenCalledWith("api", {
    region: "us-west",
    teamId: "alpha",
  });

  expect(completionResult).toEqual({
    completion: {
      values: ["api_us-west", "api_team_alpha"],
    },
  });
});

test("supports streaming output from tools", async () => {
  let streamResult: { content: Array<{ text: string; type: string }> };

  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.callTool({
        arguments: {},
        name: "streaming-void-tool",
      });

      expect(result).toEqual({
        content: [],
      });

      streamResult = (await client.callTool({
        arguments: {},
        name: "streaming-with-result",
      })) as { content: Array<{ text: string; type: string }> };

      expect(streamResult).toEqual({
        content: [{ text: "Final result after streaming", type: "text" }],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        annotations: {
          streamingHint: true,
        },
        description: "A streaming tool that returns void",
        execute: async (_args, context) => {
          await context.streamContent({
            text: "Streaming content 1",
            type: "text",
          });

          await context.streamContent({
            text: "Streaming content 2",
            type: "text",
          });

          // Return void
          return;
        },
        name: "streaming-void-tool",
        parameters: z.object({}),
      });

      server.addTool({
        annotations: {
          streamingHint: true,
        },
        description: "A streaming tool that returns a result.",
        execute: async (_args, context) => {
          await context.streamContent({
            text: "Streaming content 1",
            type: "text",
          });

          await context.streamContent({
            text: "Streaming content 2",
            type: "text",
          });

          return "Final result after streaming";
        },
        name: "streaming-with-result",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("streamed content is observable by a client that registers a handler", async () => {
  // Mirrors the client-side snippet documented in README "Consuming streamed
  // content". `notifications/tool/streamContent` is a FastMCP extension, so a
  // client only sees it by registering a handler for the method.
  const StreamContentNotificationSchema = z.object({
    method: z.literal("notifications/tool/streamContent"),
    params: z.object({
      content: z.array(z.any()),
      toolName: z.string(),
    }),
  });

  await runWithTestServer({
    run: async ({ client }) => {
      const chunks: Array<{ text: string; toolName: string }> = [];

      client.setNotificationHandler(
        StreamContentNotificationSchema,
        (notification) => {
          chunks.push({
            text: notification.params.content[0].text,
            toolName: notification.params.toolName,
          });
        },
      );

      const result = (await client.callTool({
        arguments: {},
        name: "streaming-tool",
      })) as ContentResult;

      expect(chunks).toEqual([
        { text: "chunk 1", toolName: "streaming-tool" },
        { text: "chunk 2", toolName: "streaming-tool" },
      ]);

      // The final result stays authoritative and self-contained.
      expect(result).toEqual({
        content: [{ text: "chunk 1chunk 2", type: "text" }],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        annotations: { streamingHint: true },
        description: "Streams content and returns the complete result",
        execute: async (_args, { streamContent }) => {
          await streamContent({ text: "chunk 1", type: "text" });
          await streamContent({ text: "chunk 2", type: "text" });

          return "chunk 1chunk 2";
        },
        name: "streaming-tool",
        parameters: z.object({}),
      });

      return server;
    },
  });
});

test("blocks unauthorized requests", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ id: number }>({
    authenticate: async () => {
      throw new Response(null, {
        status: 401,
        statusText: "Unauthorized",
      });
    },
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  const client = new Client(
    {
      name: "example-client",
      version: "1.0.0",
    },
    {
      capabilities: {},
    },
  );

  const transport = new SSEClientTransport(
    new URL(`http://localhost:${port}/sse`),
  );

  expect(async () => {
    await client.connect(transport);
  }).rejects.toThrow("SSE error: Non-200 status code (401)");
});

test("filters tools based on canAccess property", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ role: string }>({
    authenticate: async (request) => {
      const role = request.headers["x-role"] as string;
      return { role: role || "user" };
    },
    name: "Test",
    version: "1.0.0",
  });

  server.addTool({
    canAccess: (auth) => auth?.role === "admin",
    description: "Admin only",
    execute: async () => "admin",
    name: "admin-tool",
  });

  server.addTool({
    description: "Available to all",
    execute: async () => "public",
    name: "public-tool",
  });

  await server.start({ httpStream: { port }, transportType: "httpStream" });

  try {
    // Admin gets both tools
    const adminClient = new Client(
      { name: "admin", version: "1.0.0" },
      { capabilities: {} },
    );
    // requestInit headers go on the GET and on every POST, and each of those
    // requests is authenticated on its own.
    const adminTransport = new SSEClientTransport(
      new URL(`http://localhost:${port}/sse`),
      { requestInit: { headers: { "x-role": "admin" } } },
    );
    await adminClient.connect(adminTransport);

    const adminTools = await adminClient.listTools();
    expect(adminTools.tools.map((t) => t.name).sort()).toEqual([
      "admin-tool",
      "public-tool",
    ]);

    // User gets only public tool
    const userClient = new Client(
      { name: "user", version: "1.0.0" },
      { capabilities: {} },
    );
    const userTransport = new SSEClientTransport(
      new URL(`http://localhost:${port}/sse`),
      { requestInit: { headers: { "x-role": "user" } } },
    );
    await userClient.connect(userTransport);

    const userTools = await userClient.listTools();
    expect(userTools.tools.map((t) => t.name)).toEqual(["public-tool"]);

    await adminClient.close();
    await userClient.close();
  } finally {
    await server.stop();
  }
});

test("tools without canAccess are accessible to all", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const tools = await client.listTools();
      expect(tools.tools).toHaveLength(1);
      expect(tools.tools[0].name).toBe("test-tool");

      const result = await client.callTool({
        arguments: {},
        name: "test-tool",
      });
      expect(
        (result.content as Array<{ text: string; type: string }>)[0],
      ).toEqual({ text: "success", type: "text" });
    },
    server: async () => {
      const server = new FastMCP({ name: "Test", version: "1.0.0" });
      server.addTool({
        description: "Test tool",
        execute: async () => "success",
        name: "test-tool",
      });
      return server;
    },
  });
});

test("canAccess works without authentication", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ role: string }>({
    name: "Test",
    version: "1.0.0",
  });

  server.addTool({
    canAccess: (auth) => auth?.role === "admin",
    execute: async () => "admin",
    name: "admin-tool",
  });

  server.addTool({
    execute: async () => "public",
    name: "public-tool",
  });

  await server.start({ httpStream: { port }, transportType: "httpStream" });

  try {
    const client = new Client(
      { name: "test-client", version: "1.0.0" },
      { capabilities: {} },
    );
    const transport = new SSEClientTransport(
      new URL(`http://localhost:${port}/sse`),
    );
    await client.connect(transport);

    const tools = await client.listTools();
    expect(tools.tools.map((t) => t.name).sort()).toEqual([
      "admin-tool",
      "public-tool",
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

// We now use a direct approach for testing HTTP Stream functionality
// rather than a helper function

// Set longer timeout for HTTP Stream tests
test("HTTP Stream: calls a tool", { timeout: 20000 }, async () => {
  console.log("Starting HTTP Stream test...");

  const port = await getTestPort();

  // Create server directly (don't use helper function)
  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  server.addTool({
    description: "Add two numbers",
    execute: async (args) => {
      return String(args.a + args.b);
    },
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      port,
    },
    transportType: "httpStream",
  });

  try {
    // Create client
    const client = new Client(
      {
        name: "example-client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    // IMPORTANT: Don't provide sessionId manually with HTTP streaming
    // The server will generate a session ID automatically
    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    // Connect client to server and wait for session to be ready
    const sessionPromise = new Promise<FastMCPSession>((resolve) => {
      server.on("connect", async (event) => {
        await event.session.waitForReady();
        resolve(event.session);
      });
    });

    await client.connect(transport);
    await sessionPromise;

    // Call tool
    const result = await client.callTool({
      arguments: {
        a: 1,
        b: 2,
      },
      name: "add",
    });

    // Check result
    expect(result).toEqual({
      content: [{ text: "3", type: "text" }],
    });

    // Clean up connection
    await transport.terminateSession();

    await client.close();
  } finally {
    await server.stop();
  }
});

test("uses `formatInvalidParamsErrorMessage` callback to build the input validation error message", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.callTool({
        arguments: {
          a: 1,
          b: "invalid",
        },
        name: "add",
      });

      expect(result).toEqual({
        content: [
          {
            text: "Tool 'add' parameter validation failed: My custom error message: Field b failed with error 'Invalid input: expected number, received string'. Please check the parameter types and values according to the tool's schema.",
            type: "text",
          },
        ],
        isError: true,
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        utils: {
          formatInvalidParamsErrorMessage: (issues) => {
            const message = issues
              .map((issue) => {
                const path = issue.path?.join(".") || "root";
                return `Field ${path} failed with error '${issue.message}'`;
              })
              .join(", ");
            return `My custom error message: ${message}`;
          },
        },
        version: "1.0.0",
      });

      server.addTool({
        description: "Add two numbers",
        execute: async (args) => {
          return String(args.a + args.b);
        },
        name: "add",
        parameters: z.object({
          a: z.number(),
          b: z.number(),
        }),
      });

      return server;
    },
  });
});

test.each([
  {
    cli: "true",
    env: undefined,
    expected: false,
    override: false,
    scenario: "an explicit false override takes precedence over CLI true",
  },
  {
    cli: undefined,
    env: "true",
    expected: false,
    override: false,
    scenario: "an explicit false override takes precedence over env true",
  },
  {
    cli: "true",
    env: "true",
    expected: false,
    override: false,
    scenario:
      "an explicit false override takes precedence over CLI and env true",
  },
  {
    cli: "false",
    env: "false",
    expected: true,
    override: true,
    scenario:
      "an explicit true override takes precedence over CLI and env false",
  },
  {
    cli: "false",
    env: "true",
    expected: false,
    override: undefined,
    scenario: "CLI false takes precedence over env true",
  },
  {
    cli: "true",
    env: "false",
    expected: true,
    override: undefined,
    scenario: "CLI true takes precedence over env false",
  },
  {
    cli: undefined,
    env: "true",
    expected: true,
    override: undefined,
    scenario: "env true is used when neither override nor CLI is set",
  },
  {
    cli: undefined,
    env: "false",
    expected: false,
    override: undefined,
    scenario: "env false is used when neither override nor CLI is set",
  },
  {
    cli: undefined,
    env: undefined,
    expected: false,
    override: undefined,
    scenario: "stateful mode is the default when no stateless value is set",
  },
])(
  "stateless config precedence: $scenario",
  async ({ cli, env, expected, override }) => {
    const originalArgv = process.argv;
    const port = await getTestPort();
    const server = new FastMCP({
      name: "Test server",
      version: "1.0.0",
    });

    process.argv = [
      ...originalArgv.slice(0, 2),
      ...(cli === undefined ? [] : ["--stateless", cli]),
    ];
    vi.stubEnv("FASTMCP_STATELESS", env);

    try {
      await server.start({
        httpStream: { host: "127.0.0.1", port, stateless: override },
        transportType: "httpStream",
      });

      const response = await fetch(`http://127.0.0.1:${port}/ready`);
      expect(response.status).toBe(expected ? 200 : 503);
      expect(await response.json()).toEqual(
        expected
          ? { mode: "stateless", ready: 1, status: "ready", total: 1 }
          : { ready: 0, status: "no_sessions", total: 0 },
      );
    } finally {
      process.argv = originalArgv;
      vi.unstubAllEnvs();
      await server.stop();
    }
  },
);

test.each([
  {
    args: ["--transport=http-stream", "--stateless=true"],
    env: {},
    scenario: "--name=value arguments",
    stateless: true,
  },
  {
    args: ["--transport", "http-stream", "--stateless", "--endpoint", "/mcp"],
    env: {},
    scenario: "a bare --stateless followed by another flag",
    stateless: true,
  },
  {
    args: ["--transport", "httpStream", "--stateless"],
    env: {},
    scenario: "a bare --stateless at the end",
    stateless: true,
  },
  {
    args: [],
    env: { FASTMCP_TRANSPORT: "http-stream" },
    scenario: "FASTMCP_TRANSPORT=http-stream",
    stateless: false,
  },
  {
    args: [],
    env: { FASTMCP_STATELESS: "TRUE", FASTMCP_TRANSPORT: "HTTPSTREAM" },
    scenario: "environment values in any case",
    stateless: true,
  },
])(
  "start() reads its config from $scenario",
  async ({ args, env, stateless }) => {
    const originalArgv = process.argv;
    const port = await getTestPort();
    const server = new FastMCP({
      name: "Test server",
      version: "1.0.0",
    });

    process.argv = [
      ...originalArgv.slice(0, 2),
      `--port=${port}`,
      "--host",
      "127.0.0.1",
      ...args,
    ];
    vi.stubEnv("FASTMCP_STATELESS", undefined);
    vi.stubEnv("FASTMCP_TRANSPORT", undefined);

    for (const [name, value] of Object.entries(env)) {
      vi.stubEnv(name, value);
    }

    try {
      await server.start();

      const response = await fetch(`http://127.0.0.1:${port}/ready`);
      expect(await response.json()).toEqual(
        stateless
          ? { mode: "stateless", ready: 1, status: "ready", total: 1 }
          : { ready: 0, status: "no_sessions", total: 0 },
      );
    } finally {
      process.argv = originalArgv;
      vi.unstubAllEnvs();
      await server.stop();
    }
  },
);

test.each([
  {
    args: ["--transport", "sse"],
    env: {},
    error: `--transport must be "stdio", "httpStream" or "http-stream", got "sse"`,
  },
  {
    args: [],
    env: { FASTMCP_TRANSPORT: "http" },
    error: `FASTMCP_TRANSPORT must be "stdio", "httpStream" or "http-stream", got "http"`,
  },
  {
    args: ["--transport", "http-stream", "--stateless", "yes"],
    env: {},
    error: `--stateless must be "true" or "false", got "yes"`,
  },
  {
    args: ["--transport", "http-stream"],
    env: { FASTMCP_STATELESS: "1" },
    error: `FASTMCP_STATELESS must be "true" or "false", got "1"`,
  },
  {
    args: ["--transport", "http-stream", "--port", "8080abc"],
    env: {},
    error: `--port must be a whole number from 0 to 65535, got "8080abc"`,
  },
  {
    args: ["--transport", "http-stream", "--port=300O"],
    env: {},
    error: `--port must be a whole number from 0 to 65535, got "300O"`,
  },
  {
    args: ["--transport", "http-stream"],
    env: { FASTMCP_PORT: "3000.5" },
    error: `FASTMCP_PORT must be a whole number from 0 to 65535, got "3000.5"`,
  },
  {
    args: ["--transport", "http-stream"],
    env: { FASTMCP_PORT: "70000" },
    error: `FASTMCP_PORT must be a whole number from 0 to 65535, got "70000"`,
  },
])(
  "start() rejects a config it cannot read: $error",
  async ({ args, env, error }) => {
    const originalArgv = process.argv;
    const server = new FastMCP({
      name: "Test server",
      version: "1.0.0",
    });

    process.argv = [...originalArgv.slice(0, 2), ...args];

    for (const [name, value] of Object.entries(env)) {
      vi.stubEnv(name, value);
    }

    try {
      await expect(server.start()).rejects.toThrow(error);
    } finally {
      process.argv = originalArgv;
      vi.unstubAllEnvs();
      await server.stop();
    }
  },
);

test("start() overrides skip the CLI and environment config", async () => {
  const originalArgv = process.argv;
  const port = await getTestPort();
  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  process.argv = [...originalArgv.slice(0, 2), "--transport", "sse"];
  vi.stubEnv("FASTMCP_STATELESS", "yes");

  try {
    await server.start({
      httpStream: { host: "127.0.0.1", port, stateless: false },
      transportType: "httpStream",
    });

    const response = await fetch(`http://127.0.0.1:${port}/ready`);
    expect(await response.json()).toEqual({
      ready: 0,
      status: "no_sessions",
      total: 0,
    });
  } finally {
    process.argv = originalArgv;
    vi.unstubAllEnvs();
    await server.stop();
  }
});

test("stateless mode works correctly", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Add two numbers",
    execute: async (args) => {
      return String(args.a + args.b);
    },
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    // Tool call should work in stateless mode
    const result = await client.callTool({
      arguments: { a: 5, b: 7 },
      name: "add",
    });

    expect(result.content).toEqual([
      {
        text: "12",
        type: "text",
      },
    ]);

    // Multiple calls should work independently in stateless mode
    const result2 = await client.callTool({
      arguments: { a: 10, b: 20 },
      name: "add",
    });

    expect(result2.content).toEqual([
      {
        text: "30",
        type: "text",
      },
    ]);

    // Server should not track sessions in stateless mode
    expect(server.sessions.length).toBe(0);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("reports progress notifications in stateless HTTP mode", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool for progress in stateless mode",
    execute: async (args, { reportProgress }) => {
      await reportProgress({ progress: 0, total: 100 });
      await reportProgress({ progress: 50, total: 100 });
      await reportProgress({ progress: 100, total: 100 });

      return String(args.a + args.b);
    },
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    const progressCalls: Array<{ progress: number; total: number }> = [];

    const onProgress = vi.fn((data) => {
      progressCalls.push(data);
    });

    // Progress notifications have no relatedRequestId to attach to unless they're
    // sent through the request-scoped notifier, and there's no standalone SSE
    // stream to fall back to in stateless mode, so this used to be silently dropped.
    const result = await client.callTool(
      {
        arguments: { a: 5, b: 7 },
        name: "add",
      },
      undefined,
      {
        onprogress: onProgress,
      },
    );

    expect(result.content).toEqual([
      {
        text: "12",
        type: "text",
      },
    ]);

    expect(onProgress).toHaveBeenCalledTimes(3);
    expect(progressCalls).toEqual([
      { progress: 0, total: 100 },
      { progress: 50, total: 100 },
      { progress: 100, total: 100 },
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("sends tool, prompt and resource logs in stateless HTTP mode", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Logs once",
    execute: async (_args, { log }) => {
      log.info("from tool");

      return "done";
    },
    name: "log-tool",
  });

  server.addPrompt({
    load: async (_args, _auth, context) => {
      context?.log.info("from prompt");

      return "prompt text";
    },
    name: "log-prompt",
  });

  server.addResource({
    load: async (_auth, context) => {
      context?.log.info("from resource");

      return { text: "resource text" };
    },
    name: "log-resource",
    uri: "file:///log-resource.txt",
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const messages: unknown[] = [];

    client.setNotificationHandler(
      LoggingMessageNotificationSchema,
      (notification) => {
        messages.push(notification.params.data);
      },
    );

    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
      ),
    );

    // There is no standalone SSE stream in stateless mode, so a log message
    // reaches the client only on the stream of the request it belongs to.
    await client.callTool({ arguments: {}, name: "log-tool" });
    await client.getPrompt({ name: "log-prompt" });
    await client.readResource({ uri: "file:///log-resource.txt" });

    expect(messages).toEqual([
      { message: "from tool" },
      { message: "from prompt" },
      { message: "from resource" },
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("sends a log made after its tool returned on a stateful HTTP session", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  let lateLog: { info: (message: string) => void } | undefined;

  server.addTool({
    description: "Keeps its logger",
    execute: async (_args, { log }) => {
      lateLog = log;

      return "done";
    },
    name: "log-later",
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
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const messages: unknown[] = [];

    client.setNotificationHandler(
      LoggingMessageNotificationSchema,
      (notification) => {
        messages.push(notification.params.data);
      },
    );

    // The server registers the standalone stream before it answers the GET.
    let onStandaloneStream!: () => void;
    const standaloneStream = new Promise<void>((resolve) => {
      onStandaloneStream = resolve;
    });

    await client.connect(
      new StreamableHTTPClientTransport(
        new URL(`http://localhost:${port}/mcp`),
        {
          fetch: async (input, init) => {
            const response = await fetch(input, init);

            if ((init?.method ?? "GET") === "GET") {
              onStandaloneStream();
            }

            return response;
          },
        },
      ),
    );

    await client.callTool({ arguments: {}, name: "log-later" });
    await standaloneStream;

    // The call's own stream closed with its result.
    lateLog?.info("after return");

    await vi.waitFor(() => {
      expect(messages).toEqual([{ message: "after return" }]);
    });

    await client.close();
  } finally {
    await server.stop();
  }
});

test("streams content in stateless HTTP mode", async () => {
  const StreamContentNotificationSchema = z.object({
    method: z.literal("notifications/tool/streamContent"),
    params: z.object({
      content: z.array(z.any()),
      toolName: z.string(),
    }),
  });

  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    annotations: { streamingHint: true },
    description: "Streams content in stateless mode",
    execute: async (_args, { streamContent }) => {
      await streamContent({ text: "chunk 1", type: "text" });
      await streamContent({ text: "chunk 2", type: "text" });

      return "chunk 1chunk 2";
    },
    name: "streaming-tool",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    const chunks: string[] = [];

    client.setNotificationHandler(
      StreamContentNotificationSchema,
      (notification) => {
        chunks.push(notification.params.content[0].text);
      },
    );

    // Same failure mode as progress: without a relatedRequestId this looks for
    // a standalone SSE stream that stateless mode never opens, so the chunks
    // used to vanish while the final result still arrived.
    const result = await client.callTool({
      arguments: {},
      name: "streaming-tool",
    });

    expect(chunks).toEqual(["chunk 1", "chunk 2"]);
    expect(result.content).toEqual([
      {
        text: "chunk 1chunk 2",
        type: "text",
      },
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("stateless mode does not warn when client capabilities are unavailable", async () => {
  const port = await getTestPort();
  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };

  const server = new FastMCP({
    logger,
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Add two numbers",
    execute: async (args) => {
      return String(args.a + args.b);
    },
    name: "add",
    parameters: z.object({
      a: z.number(),
      b: z.number(),
    }),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);
    await client.callTool({
      arguments: { a: 5, b: 7 },
      name: "add",
    });

    // The capability poll runs in the background and only warns once it has
    // exhausted 10 attempts at 100ms apart, so the assertion has to outlast
    // it. Asserting straight after the call passes whether or not the poll
    // was skipped.
    await delay(1500);

    expect(logger.warn).not.toHaveBeenCalledWith(
      expect.stringContaining("could not infer client capabilities"),
    );

    await client.close();
  } finally {
    await server.stop();
  }
});

test("a session closed before the client initializes does not warn about its capabilities", async () => {
  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };
  const session = new FastMCPSession({
    logger,
    name: "Test",
    prompts: [],
    resources: [],
    resourcesTemplates: [],
    tools: [],
    version: "1.0.0",
  });
  const [, serverTransport] = InMemoryTransport.createLinkedPair();

  // No client ever sends initialize, so the poll would run out its 10
  // attempts (~1s) and warn.
  const connecting = session.connect(serverTransport);

  await session.close();
  await connecting;

  expect(logger.warn).not.toHaveBeenCalledWith(
    expect.stringContaining("could not infer client capabilities"),
  );
});

/**
 * Connects a pinging session to a client that advertises roots but never
 * answers `roots/list`, and resolves once the session is waiting on that
 * answer.
 */
const connectWithUnansweredRoots = async () => {
  const logger = {
    debug: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    log: vi.fn(),
    warn: vi.fn(),
  };
  const session = new FastMCPSession({
    logger,
    name: "Test",
    ping: { enabled: true, intervalMs: 10 },
    prompts: [],
    resources: [],
    resourcesTemplates: [],
    tools: [],
    version: "1.0.0",
  });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client(
    { name: "Test client", version: "1.0.0" },
    { capabilities: { roots: { listChanged: true } } },
  );
  let rootsRequested!: () => void;
  const rootsAsked = new Promise<void>((resolve) => {
    rootsRequested = resolve;
  });

  client.setRequestHandler(ListRootsRequestSchema, () => {
    rootsRequested();

    return new Promise(() => {});
  });

  const connecting = session.connect(serverTransport);

  await client.connect(clientTransport);
  await rootsAsked;

  return { client, connecting, logger, session };
};

test("a session closed while it asks for roots neither becomes ready nor pings", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });

  try {
    const { connecting, session } = await connectWithUnansweredRoots();

    await session.close();
    await connecting;

    expect(session.isReady).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

test("a session whose client hangs up while asked for roots neither becomes ready nor pings", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });

  try {
    const { client, connecting, logger, session } =
      await connectWithUnansweredRoots();

    await client.close();
    await connecting;

    expect(session.isReady).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    expect(logger.error).not.toHaveBeenCalled();
  } finally {
    vi.useRealTimers();
  }
});

test("a session stops pinging once its client hangs up", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });

  try {
    const session = new FastMCPSession({
      logger: {
        debug: vi.fn(),
        error: vi.fn(),
        info: vi.fn(),
        log: vi.fn(),
        warn: vi.fn(),
      },
      name: "Test",
      ping: { enabled: true, intervalMs: 10 },
      prompts: [],
      resources: [],
      resourcesTemplates: [],
      tools: [],
      version: "1.0.0",
    });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "Test client", version: "1.0.0" });

    await Promise.all([
      session.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    expect(session.isReady).toBe(true);
    expect(vi.getTimerCount()).toBe(1);

    // close() never runs on the session, as when a stdio client exits.
    await client.close();

    expect(session.isReady).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

test("stateless mode health check includes mode indicator", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/ready`);
    expect(response.status).toBe(200);

    const json = await response.json();
    expect(json).toEqual({
      mode: "stateless",
      ready: 1,
      status: "ready",
      total: 1,
    });
  } finally {
    await server.stop();
  }
});

test("stateless mode with valid authentication allows access", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ userId: string }>({
    authenticate: async () => {
      // Always authenticate successfully for this test
      return { userId: "123" };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    const result = await client.callTool({
      arguments: {},
      name: "ping",
    });

    expect(result.content).toEqual([
      {
        text: "pong",
        type: "text",
      },
    ]);

    // Server should not track sessions in stateless mode
    expect(server.sessions.length).toBe(0);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("stateless mode rejects missing Authorization header", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ userId: string }>({
    authenticate: async (req) => {
      const authHeader = req.headers.authorization;

      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        throw new Response(null, {
          status: 401,
          statusText: "Unauthorized",
        });
      }

      return { userId: "123" };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    // Send a raw HTTP request without Authorization header
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "tools/call",
        params: {
          arguments: {},
          name: "ping",
        },
      }),
      headers: {
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);
  } finally {
    await server.stop();
  }
});

test("stateless mode rejects invalid authentication token", async () => {
  const port = await getTestPort();
  const VALID_TOKEN = "valid_jwt_token";
  const INVALID_TOKEN = "invalid_jwt_token";

  const server = new FastMCP<{ userId: string }>({
    authenticate: async (req) => {
      const authHeader = req.headers.authorization;

      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        throw new Response(null, {
          status: 401,
          statusText: "Unauthorized",
        });
      }

      const token = authHeader.split(" ")[1];

      if (token === VALID_TOKEN) {
        return { userId: "123" };
      }

      throw new Response(null, {
        status: 401,
        statusText: "Unauthorized",
      });
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    // Send a raw HTTP request with invalid token
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "tools/call",
        params: {
          arguments: {},
          name: "ping",
        },
      }),
      headers: {
        Authorization: `Bearer ${INVALID_TOKEN}`,
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);
  } finally {
    await server.stop();
  }
});

test("stateless OAuth accepts the Bearer scheme case-insensitively", async () => {
  const port = await getTestPort();
  const baseUrl = `http://localhost:${port}`;
  const auth = new OAuthProvider({
    authorizationEndpoint: `${baseUrl}/authorize`,
    baseUrl,
    clientId: "client",
    clientSecret: "secret",
    tokenEndpoint: `${baseUrl}/token`,
  });
  const proxy = auth.getProxy();
  const upstreamTokens = {
    accessToken: "upstream",
    expiresIn: 3600,
    issuedAt: new Date(),
    scope: [],
    tokenType: "Bearer",
  };
  vi.spyOn(proxy, "loadUpstreamTokens").mockImplementation(async (token) =>
    token === "AbC9" ? upstreamTokens : null,
  );
  const server = new FastMCP({ auth, name: "Test", version: "1.0.0" });

  try {
    await server.start({
      httpStream: { port, stateless: true },
      transportType: "httpStream",
    });

    for (const [authorization, status] of [
      ["bearer AbC9", 200],
      ["BEARER AbC9", 200],
      ["Bearer", 401],
    ] as const) {
      const response = await fetch(`${baseUrl}/mcp`, {
        body: JSON.stringify({ id: 1, jsonrpc: "2.0", method: "ping" }),
        headers: {
          accept: "application/json, text/event-stream",
          authorization,
          "content-type": "application/json",
        },
        method: "POST",
      });
      await response.text();
      expect.soft(response.status, authorization).toBe(status);
    }
  } finally {
    await server.stop();
    proxy.destroy();
  }
});

test("stateless mode handles authentication function throwing errors", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ userId: string }>({
    authenticate: async () => {
      // Simulate an internal error during token validation
      throw new Error("JWT validation service is down");
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    // Send a raw HTTP request
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "tools/call",
        params: {
          arguments: {},
          name: "ping",
        },
      }),
      headers: {
        Authorization: "Bearer any_token",
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);

    const body = (await response.json()) as { error?: { message?: string } };
    // The actual error message should be passed through
    expect(body.error?.message).toContain("JWT validation service is down");
  } finally {
    await server.stop();
  }
});

test("stateless mode handles concurrent requests with authentication", async () => {
  const port = await getTestPort();
  let requestCount = 0;

  const server = new FastMCP<{ requestId: number }>({
    authenticate: async () => {
      // Track each authentication request
      requestCount++;
      return { requestId: requestCount };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Echo request ID",
    execute: async (_args, context) => {
      return `Request ${context.session?.requestId}`;
    },
    name: "whoami",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    // Create two clients to test concurrent stateless requests
    const client1 = new Client(
      {
        name: "Client 1",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const client2 = new Client(
      {
        name: "Client 2",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport1 = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    const transport2 = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client1.connect(transport1);
    await client2.connect(transport2);

    // Both clients should work independently
    const result1 = await client1.callTool({
      arguments: {},
      name: "whoami",
    });

    const result2 = await client2.callTool({
      arguments: {},
      name: "whoami",
    });

    // Each request should have been authenticated
    expect((result1.content as unknown[])[0]).toHaveProperty("text");
    expect((result2.content as unknown[])[0]).toHaveProperty("text");

    // Server should not track sessions in stateless mode
    expect(server.sessions.length).toBe(0);

    await client1.close();
    await client2.close();
  } finally {
    await server.stop();
  }
});

// Tests for GitHub Issue: FastMCP authentication fix
// Testing the fix for session creation despite authentication failure

test("authentication failure handling: should throw error when auth.authenticated is false", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ authenticated: boolean; error?: string }>({
    authenticate: async () => {
      // Simulate authentication failure with { authenticated: false }
      return { authenticated: false, error: "Invalid JWT token" };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    // Send a raw HTTP request that should be rejected
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test", version: "1.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        Authorization: "Bearer invalid.jwt.token",
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    // Should return 401 Unauthorized (handled by mcp-proxy)
    expect(response.status).toBe(401);

    const body = (await response.json()) as {
      error?: { code?: number; message?: string };
    };
    expect(body.error?.message).toContain("Invalid JWT token");
    expect(response.headers.get("WWW-Authenticate")).toContain("Bearer");
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: should create session when auth.authenticated is true", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{
    authenticated: boolean;
    session?: { userId: string };
  }>({
    authenticate: async () => {
      // Simulate successful authentication
      return { authenticated: true, session: { userId: "123" } };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async (_args, context) => {
      return `User: ${context.session?.session?.userId}`;
    },
    name: "whoami",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    const result = await client.callTool({
      arguments: {},
      name: "whoami",
    });

    expect(result.content).toEqual([
      {
        text: "User: 123",
        type: "text",
      },
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: should create session when auth is null/undefined (anonymous)", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    // No authenticate function - anonymous access
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async (_args, context) => {
      return `Anonymous: ${context.session === undefined}`;
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    const result = await client.callTool({
      arguments: {},
      name: "ping",
    });

    expect(result.content).toEqual([
      {
        text: "Anonymous: true",
        type: "text",
      },
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: should use default error message when auth.error is not provided", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ authenticated: boolean }>({
    authenticate: async () => {
      // Return authenticated: false without custom error message
      return { authenticated: false };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test", version: "1.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);

    const body = (await response.json()) as {
      error?: { message?: string };
    };
    expect(body.error?.message).toContain("Authentication failed");
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: should preserve existing behavior for truthy auth results", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{ role: string; userId: string }>({
    authenticate: async () => {
      // Return a truthy object without 'authenticated' field (legacy pattern)
      return { role: "admin", userId: "456" };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async (_args, context) => {
      return `User: ${context.session?.userId}, Role: ${context.session?.role}`;
    },
    name: "whoami",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const client = new Client(
      {
        name: "Test client",
        version: "1.0.0",
      },
      {
        capabilities: {},
      },
    );

    const transport = new StreamableHTTPClientTransport(
      new URL(`http://localhost:${port}/mcp`),
    );

    await client.connect(transport);

    const result = await client.callTool({
      arguments: {},
      name: "whoami",
    });

    expect(result.content).toEqual([
      {
        text: "User: 456, Role: admin",
        type: "text",
      },
    ]);

    await client.close();
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: should handle authentication with custom error messages", async () => {
  const port = await getTestPort();
  const CUSTOM_ERROR_MSG = "Token expired at 2025-10-07T12:00:00Z";

  const server = new FastMCP<{ authenticated: boolean; error?: string }>({
    authenticate: async () => {
      return { authenticated: false, error: CUSTOM_ERROR_MSG };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test", version: "1.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);

    const body = (await response.json()) as {
      error?: { message?: string };
    };
    expect(body.error?.message).toBe(CUSTOM_ERROR_MSG);
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: should not create session for authenticated=false even with session data", async () => {
  const port = await getTestPort();

  const server = new FastMCP<{
    authenticated: boolean;
    error?: string;
    session?: { userId: string };
  }>({
    authenticate: async () => {
      // Even if session data is present, authenticated: false should reject
      return {
        authenticated: false,
        error: "Insufficient permissions",
        session: { userId: "hacker" },
      };
    },
    name: "Test server",
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "pong";
    },
    name: "ping",
    parameters: z.object({}),
  });

  await server.start({
    httpStream: {
      port,
      stateless: true,
    },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test", version: "1.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);

    const body = (await response.json()) as {
      error?: { message?: string };
    };
    expect(body.error?.message).toContain("Insufficient permissions");

    // Verify session was never created
    expect(server.sessions.length).toBe(0);
  } finally {
    await server.stop();
  }
});

test("authentication failure handling: connect() rejects with a 401 whose WWW-Authenticate stays valid for non-ASCII, control or backslash characters", async () => {
  const server = new FastMCP<{ authenticated: boolean; error?: string }>({
    name: "Test server",
    version: "1.0.0",
  });

  const [, serverTransport] = InMemoryTransport.createLinkedPair();

  const rejection = await server
    .connect(serverTransport, {
      authenticated: false,
      error:
        'Token d\u00e9j\u00e0 expir\u00e9 \u{1F512}\r\nX-Injected: 1 "quoted" path\\',
    })
    .then(
      () => undefined,
      (error: unknown) => error,
    );

  expect(rejection).toBeInstanceOf(Response);

  const response = rejection as Response;

  expect(response.status).toBe(401);
  expect(response.headers.get("WWW-Authenticate")).toBe(
    'Bearer error="invalid_token", error_description="Token dj expir X-Injected: 1 \\"quoted\\" path\\\\"',
  );
  expect(response.headers.has("X-Injected")).toBe(false);
});

// See https://github.com/punkpeye/fastmcp/issues/180
test("authentication failure handling: returns 401 with WWW-Authenticate even when the error message has no auth-related keywords", async () => {
  const port = await getTestPort();

  // Regression test: an `authenticate()` that reports failure as
  // `{ authenticated: false, error }` must yield a 401 (never a generic 500)
  // whose message is surfaced verbatim, even when it contains none of the
  // keywords (e.g. "Authentication", "Token", "Unauthorized") that
  // transport-layer heuristics look for. mcp-proxy's per-request gate rejects
  // the failure before the session is built, and with a protected-resource
  // configured it emits the RFC 9728 `WWW-Authenticate: Bearer` challenge.
  const server = new FastMCP<{ authenticated: boolean; error?: string }>({
    authenticate: async () => {
      return { authenticated: false, error: "Access denied" };
    },
    name: "Test server",
    oauth: {
      enabled: true,
      protectedResource: {
        authorizationServers: ["https://auth.example.com"],
        resource: "mcp://test-server",
      },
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
    const response = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test", version: "1.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toContain("Bearer");

    const body = (await response.json()) as {
      error?: { code?: number; message?: string };
    };
    expect(body.error?.message).toBe("Access denied");
  } finally {
    await server.stop();
  }
});

test("host configuration works with 0.0.0.0", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test server",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      host: "0.0.0.0",
      port,
    },
    transportType: "httpStream",
  });

  try {
    const healthResponse = await fetch(`http://0.0.0.0:${port}/health`);
    expect(healthResponse.status).toBe(200);
    expect(await healthResponse.text()).toBe("✓ Ok");
  } finally {
    await server.stop();
  }
});

test("tools can access client info", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = (await client.callTool({
        name: "get-client-info",
      })) as ContentResult;

      expect(result.content).toHaveLength(1);
      expect(result.content[0]).toHaveProperty("type", "text");

      const text = (result.content[0] as TextContent).text;
      expect(text).toContain("Client name:");
      expect(text).toContain("Client version:");
      // The client info should contain some actual client information
      expect(text).toMatch(/Client name:\s+\w+/);
      expect(text).toMatch(/Client version:\s+[\d.]+/);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get client information",
        execute: async (_args, context) => {
          const clientInfo = context.client.version;
          return `Client name: ${clientInfo?.name || "unknown"}\nClient version: ${clientInfo?.version || "unknown"}`;
        },
        name: "get-client-info",
      });

      return server;
    },
  });
});

test("resources can access client info via load context", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.readResource({
        uri: "file:///logs/app.log",
      });

      expect(result.contents).toHaveLength(1);
      const text = (result.contents[0] as { text: string } | undefined)
        ?.text as string;
      expect(text).toContain("Client name:");
      expect(text).toContain("Client version:");
      expect(text).toMatch(/Client name:\s+\w+/);
      expect(text).toMatch(/Client version:\s+[\d.]+/);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        async load(_auth, context) {
          expect(context).toBeDefined();
          expect(context?.log.debug).toBeInstanceOf(Function);
          expect(context?.log.info).toBeInstanceOf(Function);
          expect(context?.log.warn).toBeInstanceOf(Function);
          expect(context?.log.error).toBeInstanceOf(Function);
          expect(context).not.toHaveProperty("reportProgress");
          expect(context).not.toHaveProperty("streamContent");

          const clientInfo = context?.client.version;
          return {
            text: `Client name: ${clientInfo?.name || "unknown"}\nClient version: ${clientInfo?.version || "unknown"}`,
          };
        },
        mimeType: "text/plain",
        name: "Application Logs",
        uri: "file:///logs/app.log",
      });

      return server;
    },
  });
});

test("resource templates can access client info via load context", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.readResource({
        uri: "user://profile/123",
      });

      expect(result.contents).toHaveLength(1);
      const text = (result.contents[0] as { text: string } | undefined)
        ?.text as string;
      expect(text).toContain("Client name:");
      expect(text).toContain("Client version:");
      expect(text).toMatch(/Client name:\s+\w+/);
      expect(text).toMatch(/Client version:\s+[\d.]+/);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResourceTemplate({
        arguments: [
          {
            name: "userId",
            required: true,
          },
        ],
        async load(_args, _auth, context) {
          expect(context).toBeDefined();
          expect(context?.log.info).toBeInstanceOf(Function);
          expect(context).not.toHaveProperty("reportProgress");
          expect(context).not.toHaveProperty("streamContent");

          const clientInfo = context?.client.version;
          return {
            text: `Client name: ${clientInfo?.name || "unknown"}\nClient version: ${clientInfo?.version || "unknown"}`,
          };
        },
        mimeType: "text/plain",
        name: "User Profile",
        uriTemplate: "user://profile/{userId}",
      });

      return server;
    },
  });
});

test("prompts can access client info via load context", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const result = await client.getPrompt({
        arguments: {
          changes: "foo",
        },
        name: "git-commit",
      });

      const message = result.messages[0]?.content;
      expect(message).toHaveProperty("type", "text");
      const text = (message as { text: string }).text;
      expect(text).toContain("Client name:");
      expect(text).toContain("Client version:");
      expect(text).toMatch(/Client name:\s+\w+/);
      expect(text).toMatch(/Client version:\s+[\d.]+/);
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addPrompt({
        arguments: [
          {
            description: "Git diff or description of changes",
            name: "changes",
            required: true,
          },
        ],
        description: "Generate a Git commit message",
        async load(_args, _auth, context) {
          expect(context).toBeDefined();
          expect(context?.log.info).toBeInstanceOf(Function);
          expect(context).not.toHaveProperty("reportProgress");
          expect(context).not.toHaveProperty("streamContent");

          const clientInfo = context?.client.version;
          return `Client name: ${clientInfo?.name || "unknown"}\nClient version: ${clientInfo?.version || "unknown"}`;
        },
        name: "git-commit",
      });

      return server;
    },
  });
});

test("OAuth config is passed to mcp-proxy and returns RFC 9728 compliant WWW-Authenticate header", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    authenticate: async (request) => {
      // Simulate authentication failure for testing
      const authHeader = request.headers.authorization;
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return undefined;
      }
      return { userId: "test-user" };
    },
    name: "Test Server",
    oauth: {
      authorizationServer: {
        authorizationEndpoint: "https://auth.example.com/oauth/authorize",
        issuer: "https://auth.example.com",
        responseTypesSupported: ["code"],
        tokenEndpoint: "https://auth.example.com/oauth/token",
      },
      enabled: true,
      protectedResource: {
        authorizationServers: ["https://auth.example.com"],
        resource: "mcp://test-server",
      },
    },
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "test result";
    },
    name: "test_tool",
  });

  await server.start({
    httpStream: { port, stateless: true },
    transportType: "httpStream",
  });

  try {
    // Make a request without authentication to trigger 401
    const initResponse = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test-client", version: "1.0.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    // Should return 401 Unauthorized
    expect(initResponse.status).toBe(401);

    // Check for WWW-Authenticate header with Bearer scheme and resource_metadata
    // Per RFC 9728 Section 5.1
    const wwwAuthHeader = initResponse.headers.get("WWW-Authenticate");
    expect(wwwAuthHeader).toBeTruthy();
    expect(wwwAuthHeader).toContain("Bearer");
    expect(wwwAuthHeader).toContain(
      'resource_metadata="mcp://test-server/.well-known/oauth-protected-resource"',
    );

    // Check response body
    const errorBody = (await initResponse.json()) as {
      error: { code: number; message: string };
      jsonrpc: string;
    };
    expect(errorBody.error).toBeDefined();
    expect(errorBody.error.code).toBe(-32000);
    expect(errorBody.jsonrpc).toBe("2.0");
  } finally {
    await server.stop();
  }
});

test("OAuth config with only protectedResource returns Bearer WWW-Authenticate", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    authenticate: async () => {
      // Always fail authentication for this test
      return undefined;
    },
    name: "Test Server",
    oauth: {
      enabled: true,
      protectedResource: {
        authorizationServers: ["https://auth.example.com"],
        resource: "mcp://test-server",
      },
    },
    version: "1.0.0",
  });

  server.addTool({
    description: "Test tool",
    execute: async () => {
      return "test result";
    },
    name: "test_tool",
  });

  await server.start({
    httpStream: { port, stateless: true },
    transportType: "httpStream",
  });

  try {
    const initResponse = await fetch(`http://localhost:${port}/mcp`, {
      body: JSON.stringify({
        id: 1,
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          capabilities: {},
          clientInfo: { name: "test-client", version: "1.0.0" },
          protocolVersion: "2024-11-05",
        },
      }),
      headers: {
        "Content-Type": "application/json",
      },
      method: "POST",
    });

    expect(initResponse.status).toBe(401);

    // Check for WWW-Authenticate header with Bearer scheme
    const wwwAuthHeader = initResponse.headers.get("WWW-Authenticate");
    expect(wwwAuthHeader).toBeTruthy();
    expect(wwwAuthHeader).toContain("Bearer");
    expect(wwwAuthHeader).toContain(
      'resource_metadata="mcp://test-server/.well-known/oauth-protected-resource"',
    );
  } finally {
    await server.stop();
  }
});

test("adds tools with outputSchema", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(1);
      expect(tools[0].name).toBe("get-weather");
      expect(tools[0].inputSchema).toEqual({
        $schema: "http://json-schema.org/draft-07/schema#",
        additionalProperties: false,
        properties: {
          city: { type: "string" },
        },
        required: ["city"],
        type: "object",
      });
      // outputSchema should be present in the raw response
      expect((tools[0] as Record<string, unknown>).outputSchema).toEqual({
        $schema: "http://json-schema.org/draft-07/schema#",
        additionalProperties: false,
        properties: {
          humidity: { type: "number" },
          temperature: { type: "number" },
        },
        required: ["humidity", "temperature"],
        type: "object",
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get weather for a city",
        execute: async () => {
          return JSON.stringify({ humidity: 65, temperature: 72 });
        },
        name: "get-weather",
        outputSchema: z.object({
          humidity: z.number(),
          temperature: z.number(),
        }),
        parameters: z.object({
          city: z.string(),
        }),
      });

      return server;
    },
  });
});

test("returns structuredContent for tool output that matches outputSchema", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            city: "San Francisco",
          },
          name: "get-weather",
        }),
      ).toEqual({
        content: [
          {
            text: JSON.stringify({ humidity: 65, temperature: 72 }),
            type: "text",
          },
        ],
        structuredContent: {
          humidity: 65,
          temperature: 72,
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get weather for a city",
        execute: async () => {
          return { humidity: 65, temperature: 72 };
        },
        name: "get-weather",
        outputSchema: z.object({
          humidity: z.number(),
          temperature: z.number(),
        }),
        parameters: z.object({
          city: z.string(),
        }),
      });

      return server;
    },
  });
});

test("validates explicit structuredContent against outputSchema", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            city: "San Francisco",
          },
          name: "get-weather",
        }),
      ).toEqual({
        content: [{ text: "Weather: 72F", type: "text" }],
        structuredContent: {
          humidity: 65,
          temperature: 72,
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get weather for a city",
        execute: async () => {
          return {
            content: [{ text: "Weather: 72F", type: "text" }],
            structuredContent: { humidity: 65, temperature: 72 },
          };
        },
        name: "get-weather",
        outputSchema: z.object({
          humidity: z.number(),
          temperature: z.number(),
        }),
        parameters: z.object({
          city: z.string(),
        }),
      });

      return server;
    },
  });
});

test("returns structuredContent when the outputSchema result has a top-level `type` key", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            city: "San Francisco",
          },
          name: "get-forecast",
        }),
      ).toEqual({
        content: [
          {
            text: JSON.stringify({ temperature: 72, type: "sunny" }),
            type: "text",
          },
        ],
        structuredContent: {
          temperature: 72,
          type: "sunny",
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get a weather forecast for a city",
        execute: async () => {
          return { temperature: 72, type: "sunny" };
        },
        name: "get-forecast",
        outputSchema: z.object({
          temperature: z.number(),
          type: z.string(),
        }),
        parameters: z.object({
          city: z.string(),
        }),
      });

      return server;
    },
  });
});

test("returns structuredContent when the outputSchema result has a top-level `content` key", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            city: "San Francisco",
          },
          name: "get-forecast",
        }),
      ).toEqual({
        content: [
          {
            text: JSON.stringify({ content: "clear skies", version: 3 }),
            type: "text",
          },
        ],
        structuredContent: {
          content: "clear skies",
          version: 3,
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get a weather forecast for a city",
        execute: async () => {
          return { content: "clear skies", version: 3 };
        },
        name: "get-forecast",
        outputSchema: z.object({
          content: z.string(),
          version: z.number(),
        }),
        parameters: z.object({
          city: z.string(),
        }),
      });

      return server;
    },
  });
});

test("returns structuredContent when the outputSchema result has an array-valued `content` key", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            id: "doc-1",
          },
          name: "get-document",
        }),
      ).toEqual({
        content: [
          {
            text: JSON.stringify({
              content: ["para one", "para two"],
              title: "Doc",
            }),
            type: "text",
          },
        ],
        structuredContent: {
          content: ["para one", "para two"],
          title: "Doc",
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get a document by id",
        execute: async () => {
          return { content: ["para one", "para two"], title: "Doc" };
        },
        name: "get-document",
        outputSchema: z.object({
          content: z.array(z.string()),
          title: z.string(),
        }),
        parameters: z.object({
          id: z.string(),
        }),
      });

      return server;
    },
  });
});

test("returns structuredContent when the outputSchema result `type` collides with a content block kind", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            id: "block-1",
          },
          name: "get-block",
        }),
      ).toEqual({
        content: [
          {
            text: JSON.stringify({ size: 3, type: "text" }),
            type: "text",
          },
        ],
        structuredContent: {
          size: 3,
          type: "text",
        },
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get a layout block by id",
        execute: async () => {
          return { size: 3, type: "text" as const };
        },
        name: "get-block",
        outputSchema: z.object({
          size: z.number(),
          // The payload's own `type` is one of the MCP content block kinds, so
          // the outputSchema has to win over the `type` shorthand.
          type: z.enum(["text", "image"]),
        }),
        parameters: z.object({
          id: z.string(),
        }),
      });

      return server;
    },
  });
});

test("passes through result _meta from tool execute", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          name: "get-weather",
        }),
      ).toEqual({
        _meta: {
          requestId: "req_123",
          retryable: true,
        },
        content: [{ text: "Weather: 72F", type: "text" }],
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get weather for a city",
        execute: async () => {
          return {
            _meta: {
              requestId: "req_123",
              retryable: true,
            },
            content: [{ text: "Weather: 72F", type: "text" }],
          };
        },
        name: "get-weather",
      });

      return server;
    },
  });
});

test("returns an error when structuredContent fails outputSchema validation", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      expect(
        await client.callTool({
          arguments: {
            city: "San Francisco",
          },
          name: "get-weather",
        }),
      ).toEqual({
        content: [
          {
            text: expect.stringContaining(
              "structured output validation failed",
            ),
            type: "text",
          },
        ],
        isError: true,
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "Get weather for a city",
        execute: async () => {
          return { humidity: "65", temperature: 72 };
        },
        name: "get-weather",
        outputSchema: z.object({
          humidity: z.number(),
          temperature: z.number(),
        }),
        parameters: z.object({
          city: z.string(),
        }),
      });

      return server;
    },
  });
});

test("tools without outputSchema omit it from listing", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(1);
      expect(
        (tools[0] as Record<string, unknown>).outputSchema,
      ).toBeUndefined();
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addTool({
        description: "A simple tool",
        execute: async () => {
          return "hello";
        },
        name: "greet",
        parameters: z.object({
          name: z.string(),
        }),
      });

      return server;
    },
  });
});

test("httpStream forwards custom cors allowedHeaders to mcp-proxy", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      cors: {
        allowedHeaders: [
          "Content-Type",
          "Authorization",
          "Accept",
          "Mcp-Session-Id",
          "Mcp-Protocol-Version",
          "Last-Event-Id",
          "X-Custom-Header",
        ],
      },
      port,
    },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/mcp`, {
      headers: {
        "Access-Control-Request-Headers": "X-Custom-Header, Content-Type",
        "Access-Control-Request-Method": "POST",
        Origin: "http://example.com",
      },
      method: "OPTIONS",
    });

    const allowHeaders = response.headers.get("access-control-allow-headers");

    expect(allowHeaders).toContain("X-Custom-Header");
  } finally {
    await server.stop();
  }
});

test("httpStream respects cors: false by not setting CORS headers", async () => {
  const port = await getTestPort();

  const server = new FastMCP({
    name: "Test",
    version: "1.0.0",
  });

  await server.start({
    httpStream: {
      cors: false,
      port,
    },
    transportType: "httpStream",
  });

  try {
    const response = await fetch(`http://localhost:${port}/mcp`, {
      headers: {
        "Access-Control-Request-Method": "POST",
        Origin: "http://example.com",
      },
      method: "OPTIONS",
    });

    expect(response.headers.get("access-control-allow-origin")).toBeNull();
  } finally {
    await server.stop();
  }
});

test("exports SessionError and FastMCPError from the package root", () => {
  // Both classes must be importable so consumers can narrow error types.
  expect(typeof SessionError).toBe("function");
  expect(typeof FastMCPError).toBe("function");

  const err = new SessionError("test");

  expect(err).toBeInstanceOf(SessionError);
  expect(err).toBeInstanceOf(FastMCPError);
  expect(err).toBeInstanceOf(Error);
  expect(err.message).toBe("test");
  expect(err.name).toBe("SessionError");

  // UserError and UnexpectedStateError also extend FastMCPError,
  // so the base class can serve as a catch-all for all fastmcp errors.
  expect(new UserError("u")).toBeInstanceOf(FastMCPError);
});

test("offers all enum values when the completion value is empty", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      const response = await client.complete({
        argument: {
          name: "name",
          value: "",
        },
        ref: {
          name: "countryPoem",
          type: "ref/prompt",
        },
      });

      expect(response.completion.values).toEqual([
        "Germany",
        "France",
        "Italy",
      ]);
    },
    server: async () => {
      const server = new FastMCP({ name: "Test", version: "1.0.0" });
      server.addPrompt({
        arguments: [
          {
            description: "Name of the country",
            enum: ["Germany", "France", "Italy"],
            name: "name",
            required: true,
          },
        ],
        description: "Writes a poem about a country",
        load: async ({ name }) => `Hello, ${name}!`,
        name: "countryPoem",
      });
      return server;
    },
  });
});

test("reading an unknown resource answers -32602 with the requested uri in data (SEP-2164)", async () => {
  await runWithTestServer({
    run: async ({ client }) => {
      await expect(
        client.readResource({ uri: "file:///does-not-exist.txt" }),
      ).rejects.toMatchObject({
        code: ErrorCode.InvalidParams,
        data: { uri: "file:///does-not-exist.txt" },
        message: expect.stringContaining(
          "Resource not found: 'file:///does-not-exist.txt'",
        ),
      });
    },
    server: async () => {
      const server = new FastMCP({
        name: "Test",
        version: "1.0.0",
      });

      server.addResource({
        load: async () => ({ text: "known" }),
        mimeType: "text/plain",
        name: "Known",
        uri: "file:///known.txt",
      });

      return server;
    },
  });
});
