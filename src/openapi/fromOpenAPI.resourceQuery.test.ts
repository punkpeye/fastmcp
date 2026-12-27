import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { expect, test, vi } from "vitest";

import { fromOpenAPI } from "./fromOpenAPI.js";

test("resource templates with a path query string match and read &query parameters", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
  const server = await fromOpenAPI({
    fetch: fetchImpl,
    resources: true,
    spec: {
      info: { title: "Query Path API", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/?Action=DescribeUsers": {
          get: {
            operationId: "describeUsers",
            parameters: [
              { in: "query", name: "limit", schema: { type: "integer" } },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
        "/items/{id}?type=book": {
          get: {
            operationId: "getBook",
            parameters: [
              {
                in: "path",
                name: "id",
                required: true,
                schema: { type: "string" },
              },
              { in: "query", name: "fields", schema: { type: "string" } },
            ],
            responses: { 200: { description: "OK" } },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });

  const client = new Client({ name: "test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  try {
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    const { resourceTemplates } = await client.listResourceTemplates();
    expect(
      resourceTemplates.map((template) => template.uriTemplate).toSorted(),
    ).toEqual([
      "openapi://describeUsers/?Action=DescribeUsers{&limit}",
      "openapi://getBook/items/{id}?type=book{&fields}",
    ]);

    const users = await client.readResource({
      uri: "openapi://describeUsers/?Action=DescribeUsers&limit=10",
    });
    expect(users.contents).toEqual([expect.objectContaining({ text: "ok" })]);
    expect(
      new URL(String(fetchImpl.mock.calls[0]?.[0])).searchParams.get("limit"),
    ).toBe("10");

    const usersDefault = await client.readResource({
      uri: "openapi://describeUsers/?Action=DescribeUsers",
    });
    expect(usersDefault.contents).toEqual([
      expect.objectContaining({ text: "ok" }),
    ]);

    const book = await client.readResource({
      uri: "openapi://getBook/items/42?type=book&fields=title",
    });
    expect(book.contents).toEqual([expect.objectContaining({ text: "ok" })]);
    const bookUrl = new URL(String(fetchImpl.mock.calls[2]?.[0]));
    expect(bookUrl.pathname).toBe("/items/42");
    expect(bookUrl.searchParams.get("fields")).toBe("title");
  } finally {
    await Promise.all(server.sessions.map((session) => session.close()));
    await client.close();
    await server.stop();
  }
});
