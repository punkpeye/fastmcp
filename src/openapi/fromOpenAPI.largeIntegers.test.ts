import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { expect, test } from "vitest";

import { fromOpenAPI } from "./fromOpenAPI.js";
import { losesIntegerDigits } from "./requestBuilder.js";

// Larger than 2^53, so JSON.parse rounds it to 1234567890123456800.
const LARGE_ID_BODY = '{"id":1234567890123456789,"name":"Rex"}';

async function connect(
  body: string,
  { resources, schema }: { resources?: boolean; schema?: object } = {},
) {
  const server = await fromOpenAPI({
    fetch: async () =>
      new Response(body, { headers: { "content-type": "application/json" } }),
    resources,
    spec: {
      info: { title: "Pets", version: "1.0.0" },
      openapi: "3.0.3",
      paths: {
        "/pet": {
          get: {
            operationId: "getPet",
            responses: {
              200: {
                description: "OK",
                ...(schema
                  ? { content: { "application/json": { schema } } }
                  : {}),
              },
            },
          },
        },
      },
      servers: [{ url: "https://api.example.com" }],
    },
  });
  const client = new Client({ name: "test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();

  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return client;
}

const petSchema = {
  properties: {
    id: { format: "int64", type: "integer" },
    name: { type: "string" },
  },
  type: "object",
};

test("a tool result keeps every digit of a 64-bit integer", async () => {
  const client = await connect(LARGE_ID_BODY);

  expect(await client.callTool({ name: "getPet" })).toEqual({
    content: [{ text: LARGE_ID_BODY, type: "text" }],
  });

  await client.close();
});

test("a tool with an outputSchema keeps every digit in its text", async () => {
  const client = await connect(LARGE_ID_BODY, { schema: petSchema });
  await client.listTools();

  expect(await client.callTool({ name: "getPet" })).toEqual({
    content: [{ text: LARGE_ID_BODY, type: "text" }],
    // Parsed JSON, so the ID here is the nearest JavaScript number.
    structuredContent: JSON.parse(LARGE_ID_BODY),
  });

  await client.close();
});

test.each([
  {
    body: '{"content":[],"isError":true,"_meta":{"id":1234567890123456789}}',
    expected: { content: [], isError: true },
  },
  {
    body: '{"content":[{"type":"text","text":"hi"}],"structuredContent":{"id":1234567890123456789}}',
    expected: {
      content: [{ text: "hi", type: "text" }],
      structuredContent: { id: Number("1234567890123456789") },
    },
  },
])("a response that is an MCP result stays one: $body", async (example) => {
  const client = await connect(example.body, { schema: { type: "object" } });
  await client.listTools();

  const { _meta, ...result } = await client.callTool({ name: "getPet" });

  expect(result).toEqual(example.expected);
  expect(_meta).toEqual(JSON.parse(example.body)._meta);

  await client.close();
});

test.each([
  '{"content":[{"id":1234567890123456789}],"totalPages":1}',
  '{"content":[{"id":1234567890123456789}]}',
  '{"content":[{"type":"text","text":"hi","_meta":{"id":1234567890123456789}}]}',
])("keeps every digit in a payload's content list: %s", async (body) => {
  const client = await connect(body, { schema: { type: "object" } });
  await client.listTools();

  expect(await client.callTool({ name: "getPet" })).toEqual({
    content: [{ text: body, type: "text" }],
    structuredContent: JSON.parse(body),
  });

  await client.close();
});

test("a resource read keeps every digit of a 64-bit integer", async () => {
  const client = await connect(LARGE_ID_BODY, { resources: true });

  expect(
    await client.readResource({ uri: "openapi://getPet/pet" }),
  ).toMatchObject({
    contents: [{ mimeType: "application/json", text: LARGE_ID_BODY }],
  });

  await client.close();
});

test("a response without such an integer is formatted as before", async () => {
  const pet = { id: 42, name: "Rex" };
  const plain = await connect(JSON.stringify(pet));
  const structured = await connect(JSON.stringify(pet), { schema: petSchema });

  expect(await plain.callTool({ name: "getPet" })).toEqual({
    content: [{ text: JSON.stringify(pet, null, 2), type: "text" }],
  });
  expect(await structured.callTool({ name: "getPet" })).toEqual({
    content: [{ text: JSON.stringify(pet), type: "text" }],
    structuredContent: pet,
  });

  await plain.close();
  await structured.close();
});

test.each([
  ["[9007199254740993]", true],
  ['{"id":-1234567890123456789}', true],
  ['{"note":"say \\"hi\\" \\\\","id":1234567890123456789}', true],
  ["[9007199254740991]", false],
  ["[1234567890123456]", false],
  ["[1.2345678901234567, 0.10000000000000000, 12345678901234567e2]", false],
  ['{"1234567890123456789":"1234567890123456789"}', false],
  ['{"note":"\\"1234567890123456789"}', false],
])("losesIntegerDigits(%s) is %s", (json, expected) => {
  expect(losesIntegerDigits(json)).toBe(expected);
});
