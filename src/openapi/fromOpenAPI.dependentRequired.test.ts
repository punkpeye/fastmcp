import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it, vi } from "vitest";

import type { FastMCP } from "../FastMCP.js";

import { fromOpenAPI } from "./fromOpenAPI.js";
import {
  buildFlatSchema,
  buildOutputSchema,
  buildSharedDefs,
} from "./schemas.js";

async function connect(server: FastMCP): Promise<Client> {
  const client = new Client({ name: "test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return client;
}

describe("readOnly and writeOnly in dependent and conditional required lists", () => {
  it("excludes readOnly on input and writeOnly on output across dependentRequired, dependencies, dependentSchemas, and if/then/else", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      Response.json({
        id: "acc-1",
        method: "password",
        required: "yes",
        token: "tok-1",
        user: "alice",
      }),
    );
    const accountSchema = {
      allOf: [{ $ref: "#/components/schemas/AuditFields" }],
      dependencies: {
        onlyRead: ["id"],
        token: ["id", "password"],
      },
      dependentRequired: {
        method: ["id", "password"],
        required: ["id", "user"],
      },
      dependentSchemas: {
        user: { required: ["createdAt", "password", "user"] },
      },
      else: { required: ["createdAt"] },
      if: {
        properties: { method: { const: "password" } },
        required: ["method"],
      },
      properties: {
        id: { readOnly: true, type: "string" },
        method: { type: "string" },
        onlyRead: { type: "string" },
        password: { type: "string", writeOnly: true },
        required: { type: "string" },
        token: { type: "string" },
        user: { type: "string" },
      },
      then: { required: ["id", "password"] },
      type: "object",
    };

    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        components: {
          schemas: {
            AuditFields: {
              properties: {
                createdAt: { readOnly: true, type: "string" },
              },
              type: "object",
            },
          },
        },
        info: { title: "Accounts", version: "1.0.0" },
        openapi: "3.1.0",
        paths: {
          "/accounts": {
            post: {
              operationId: "createAccount",
              requestBody: {
                content: { "application/json": { schema: accountSchema } },
                required: true,
              },
              responses: {
                200: {
                  content: { "application/json": { schema: accountSchema } },
                  description: "OK",
                },
              },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      const { tools } = await client.listTools();
      const tool = tools[0];
      const bodySchema = tool?.inputSchema.properties?.body as Record<
        string,
        unknown
      >;

      expect(bodySchema?.dependentRequired).toEqual({
        method: ["password"],
        required: ["user"],
      });
      expect(bodySchema?.dependencies).toEqual({
        token: ["password"],
      });
      expect(bodySchema?.dependentSchemas).toEqual({
        user: { required: ["password", "user"] },
      });
      expect(bodySchema?.then).toEqual({ required: ["password"] });
      expect(bodySchema?.else).toEqual({});

      expect(tool?.outputSchema?.dependentRequired).toEqual({
        method: ["id"],
        required: ["id", "user"],
      });
      expect(tool?.outputSchema?.dependencies).toEqual({
        onlyRead: ["id"],
        token: ["id"],
      });
      expect(tool?.outputSchema?.dependentSchemas).toEqual({
        user: { required: ["createdAt", "user"] },
      });
      expect(tool?.outputSchema?.then).toEqual({ required: ["id"] });
      expect(tool?.outputSchema?.else).toEqual({ required: ["createdAt"] });

      const missingPassword = await client.callTool({
        arguments: {
          body: { method: "password", user: "alice" },
        },
        name: "createAccount",
      });
      expect(missingPassword.isError).toBe(true);
      expect(fetchImpl).not.toHaveBeenCalled();

      fetchImpl.mockResolvedValueOnce(
        Response.json({
          createdAt: "2027-01-01T00:00:00Z",
          id: "acc-1",
          method: "password",
          required: "yes",
          token: "tok-1",
          user: "alice",
        }),
      );
      const created = await client.callTool({
        arguments: {
          body: {
            method: "password",
            password: "secret",
            required: "yes",
            token: "tok-1",
            user: "alice",
          },
        },
        name: "createAccount",
      });
      expect(created.isError, JSON.stringify(created.content)).toBeFalsy();
      expect(created.structuredContent).toEqual({
        createdAt: "2027-01-01T00:00:00Z",
        id: "acc-1",
        method: "password",
        required: "yes",
        token: "tok-1",
        user: "alice",
      });

      fetchImpl.mockResolvedValueOnce(
        Response.json({
          createdAt: "2027-01-01T00:00:00Z",
          method: "password",
          user: "alice",
        }),
      );
      const missingReadOnlyInResponse = await client.callTool({
        arguments: {
          body: {
            method: "password",
            password: "secret",
            user: "alice",
          },
        },
        name: "createAccount",
      });
      expect(missingReadOnlyInResponse.isError).toBe(true);
      expect(missingReadOnlyInResponse.structuredContent).toBeUndefined();
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("drops dependentRequired and dependencies keywords when every entry reduces to empty, and isolates child/negated scopes", () => {
    const sharedDefs = buildSharedDefs({
      components: {
        schemas: {
          Contact: {
            anyOf: [
              { required: ["email", "id"] },
              { required: ["phone", "secret"] },
            ],
            dependencies: {
              billing: { required: ["id", "secret", "zip"] },
              email: ["id"],
            },
            dependentRequired: {
              phone: ["id"],
            },
            not: { required: ["id", "secret"] },
            properties: {
              billing: { type: "string" },
              child: {
                properties: {
                  id: { type: "string" },
                  secret: { type: "string" },
                },
                required: ["id", "secret"],
                type: "object",
              },
              email: { type: "string" },
              id: { readOnly: true, type: "string" },
              phone: { type: "string" },
              secret: { type: "string", writeOnly: true },
              zip: { type: "string" },
            },
            type: "object",
          },
        },
      },
      openapi: "3.1.0",
    });

    const route = {
      deprecated: false,
      method: "post" as const,
      operationId: "saveContact",
      parameters: [],
      path: "/contacts",
      requestBody: {
        content: {
          "application/json": {
            schema: { $ref: "#/components/schemas/Contact" },
          },
        },
        required: true,
      },
      responses: {
        200: {
          content: {
            "application/json": {
              schema: {
                dependentRequired: { secretTrigger: ["secret"] },
                properties: {
                  secret: { type: "string", writeOnly: true },
                  secretTrigger: { type: "string" },
                },
                type: "object",
              },
            },
          },
          description: "OK",
        },
      },
      tags: [],
    };

    const { flatSchema } = buildFlatSchema(route, sharedDefs, "3.1.0");
    const inputContact = (flatSchema.$defs as Record<string, unknown>)
      ?.Contact as Record<string, unknown>;

    expect(inputContact.dependentRequired).toBeUndefined();
    expect(inputContact.dependencies).toEqual({
      billing: { required: ["secret", "zip"] },
    });
    expect(inputContact.anyOf).toEqual([
      { required: ["email"] },
      { required: ["phone", "secret"] },
    ]);
    expect(inputContact.not).toEqual({ required: ["id", "secret"] });
    expect(
      (inputContact.properties as Record<string, Record<string, unknown>>).child
        .required,
    ).toEqual(["id", "secret"]);

    const outputSchema = buildOutputSchema(route, sharedDefs);
    expect(outputSchema?.dependentRequired).toBeUndefined();
  });

  it("keeps the required lists of oneOf branches, which tell the branches apart", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async () =>
      Response.json({ token: "tok-1" }),
    );
    const server = await fromOpenAPI({
      fetch: fetchImpl,
      spec: {
        info: { title: "Users", version: "1.0.0" },
        openapi: "3.1.0",
        paths: {
          "/users": {
            post: {
              operationId: "createUser",
              requestBody: {
                content: {
                  "application/json": {
                    schema: {
                      oneOf: [{ required: ["id"] }, { required: ["email"] }],
                      properties: {
                        email: { type: "string" },
                        id: { readOnly: true, type: "string" },
                      },
                      type: "object",
                    },
                  },
                },
                required: true,
              },
              responses: {
                200: {
                  content: {
                    "application/json": {
                      schema: {
                        oneOf: [
                          { required: ["password"] },
                          { required: ["token"] },
                        ],
                        properties: {
                          password: { type: "string", writeOnly: true },
                          token: { type: "string" },
                        },
                        type: "object",
                      },
                    },
                  },
                  description: "OK",
                },
              },
            },
          },
        },
        servers: [{ url: "https://api.example.com" }],
      },
    });
    const client = await connect(server);

    try {
      // A branch without its required list would match any body and any
      // response, so these would match both branches.
      const created = await client.callTool({
        arguments: { body: { email: "alice@example.com" } },
        name: "createUser",
      });
      expect(created.isError, JSON.stringify(created.content)).toBeFalsy();
      expect(created.structuredContent).toEqual({ token: "tok-1" });
    } finally {
      await client.close();
      await server.stop();
    }
  });
});
