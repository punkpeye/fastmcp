import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it, vi } from "vitest";

import { FastMCP } from "./FastMCP.js";

async function connect(server: FastMCP) {
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "c", version: "0.0.0" });
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return client;
}

// RFC 6570 simple expansion ({name}) percent-encodes "/", "?" and "#", so no
// value of a simple variable can expand to a URI with an extra path segment,
// a query or a fragment.
describe("resource template matching", () => {
  it("does not let a {name} expression match across path segments", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ name }: { name: string }) => ({
      text: `log ${name}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "name", required: true }],
      load,
      mimeType: "text/plain",
      name: "Logs",
      uriTemplate: "file:///logs/{name}.log",
    });
    const client = await connect(server);
    try {
      await expect(
        client.readResource({ uri: "file:///logs/../../etc/passwd.log" }),
      ).rejects.toEqual(
        expect.objectContaining({ code: ErrorCode.InvalidParams }),
      );
      expect(load).not.toHaveBeenCalled();

      const result = await client.readResource({
        uri: "file:///logs/app.log",
      });
      expect(result.contents[0]).toMatchObject({ text: "log app" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("does not let a {name} expression take a query or a fragment", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ id }: { id: string }) => ({
      text: `doc ${id}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }],
      load,
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}",
    });
    const client = await connect(server);
    try {
      for (const uri of ["docs://x?inject=1", "docs://x#frag"]) {
        await expect(client.readResource({ uri })).rejects.toEqual(
          expect.objectContaining({ code: ErrorCode.InvalidParams }),
        );
      }
      expect(load).not.toHaveBeenCalled();

      const encoded = await client.readResource({
        uri: "docs://x%3Finject%3D1",
      });
      expect(encoded.contents[0]).toMatchObject({ text: "doc x?inject=1" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("answers -32602, not -32603, for a URI with a malformed percent-escape", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ id }: { id: string }) => ({
      text: `doc ${id}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }],
      load,
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}",
    });
    const client = await connect(server);
    try {
      await expect(client.readResource({ uri: "docs://%ZZ" })).rejects.toEqual(
        expect.objectContaining({ code: ErrorCode.InvalidParams }),
      );
      expect(load).not.toHaveBeenCalled();
      await expect(server.embedded("docs://%ZZ")).rejects.toThrow(
        "Resource not found",
      );
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("does not let a template missing a required argument hide a later match", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const filtered = vi.fn(async ({ status }: { status: string }) => ({
      text: `pets ${status}`,
    }));
    const all = vi.fn(async () => ({ text: "all pets" }));
    server.addResourceTemplate({
      arguments: [{ name: "status", required: true }],
      load: filtered,
      mimeType: "text/plain",
      name: "PetsByStatus",
      uriTemplate: "openapi://findPets/pets{?status}",
    });
    server.addResourceTemplate({
      arguments: [],
      load: all,
      mimeType: "text/plain",
      name: "AllPets",
      uriTemplate: "openapi://findPets/pets",
    });
    const client = await connect(server);
    try {
      const result = await client.readResource({
        uri: "openapi://findPets/pets",
      });
      expect(result.contents[0]).toMatchObject({ text: "all pets" });
      expect(filtered).not.toHaveBeenCalled();
      expect(all).toHaveBeenCalledOnce();

      await expect(server.embedded("openapi://findPets/pets")).resolves.toEqual(
        {
          mimeType: "text/plain",
          text: "all pets",
          uri: "openapi://findPets/pets",
        },
      );

      const withStatus = await client.readResource({
        uri: "openapi://findPets/pets?status=available",
      });
      expect(withStatus.contents[0]).toMatchObject({ text: "pets available" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("does not load a template when a required argument is absent", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ status }: { status: string }) => ({
      text: `pets ${status}`,
    }));
    server.addResourceTemplate({
      arguments: [
        { description: "Pet status", name: "status", required: true },
        { name: "limit", required: false },
      ],
      load,
      mimeType: "text/plain",
      name: "Pets",
      uriTemplate: "openapi://findPets/pets{?status,limit}",
    });
    const client = await connect(server);
    try {
      await expect(
        client.readResource({ uri: "openapi://findPets/pets" }),
      ).rejects.toEqual(
        expect.objectContaining({ code: ErrorCode.InvalidParams }),
      );
      await expect(
        client.readResource({ uri: "openapi://findPets/pets?limit=10" }),
      ).rejects.toThrow(/requires argument 'status'/);
      await expect(server.embedded("openapi://findPets/pets")).rejects.toThrow(
        /requires argument 'status'/,
      );
      expect(load).not.toHaveBeenCalled();

      const result = await client.readResource({
        uri: "openapi://findPets/pets?status=available",
      });
      expect(result.contents[0]).toMatchObject({ text: "pets available" });
      await expect(
        server.embedded("openapi://findPets/pets?status=sold"),
      ).resolves.toMatchObject({ text: "pets sold" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("reads a fragment expression when the optional query is omitted", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(
      async ({ f, id, q }: { f?: string; id: string; q?: string }) => ({
        text: `${id}|${q ?? ""}|${f ?? ""}`,
      }),
    );
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }, { name: "q" }, { name: "f" }],
      load,
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}{?q}{#f}",
    });
    const client = await connect(server);
    try {
      const omitted = await client.readResource({ uri: "docs://x#frag" });
      expect(omitted.contents[0]).toMatchObject({ text: "x||frag" });
      expect(load).toHaveBeenLastCalledWith(
        { f: "frag", id: "x" },
        undefined,
        expect.anything(),
      );

      await expect(server.embedded("docs://x#frag")).resolves.toMatchObject({
        text: "x||frag",
      });

      const withQuery = await client.readResource({
        uri: "docs://x?q=1#frag",
      });
      expect(withQuery.contents[0]).toMatchObject({ text: "x|1|frag" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("reads a fragment expression that gets fewer values than it has variables", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }, { name: "a" }, { name: "b" }],
      load: async ({ a, b, id }: { a?: string; b?: string; id: string }) => ({
        text: `${id}|${a ?? ""}|${b ?? ""}`,
      }),
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}{#a,b}",
    });
    const client = await connect(server);
    try {
      const result = await client.readResource({ uri: "docs://x#frag" });
      expect(result.contents[0]).toMatchObject({ text: "x|frag|" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("still matches a query expression given parameters it doesn't declare", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ id }: { id: string }) => ({
      text: `doc ${id}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }],
      load,
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}{?q}",
    });
    const client = await connect(server);
    try {
      const result = await client.readResource({ uri: "docs://x?z=2" });
      expect(result.contents[0]).toMatchObject({ text: "doc x" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("reads a declared query argument without swallowing neighbouring parameters", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ id, q }: { id: string; q?: string }) => ({
      text: `${id}|${q ?? ""}`,
    }));
    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "q", required: true },
      ],
      load,
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}{?q}",
    });
    const client = await connect(server);
    try {
      const extraAfter = await client.readResource({
        uri: "docs://x?q=hello&lang=en",
      });
      expect(extraAfter.contents[0]).toMatchObject({ text: "x|hello" });
      expect(load).toHaveBeenLastCalledWith(
        expect.objectContaining({ id: "x", q: "hello" }),
        undefined,
        expect.anything(),
      );

      const extraBefore = await client.readResource({
        uri: "docs://x?lang=en&q=hello",
      });
      expect(extraBefore.contents[0]).toMatchObject({ text: "x|hello" });
      expect(load).toHaveBeenLastCalledWith(
        expect.objectContaining({ id: "x", q: "hello" }),
        undefined,
        expect.anything(),
      );

      const encoded = await client.readResource({
        uri: "docs://x?q=hello%26lang%3Den",
      });
      expect(encoded.contents[0]).toMatchObject({ text: "x|hello&lang=en" });

      await expect(
        server.embedded("docs://x?q=hello&lang=en"),
      ).resolves.toMatchObject({ text: "x|hello" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("preserves percent-encoded ? and # in path arguments when the template has a query expression", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const received: Record<string, unknown>[] = [];
    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "q", required: true },
      ],
      load: async (args) => {
        received.push(args);
        return { text: `${args.id}|${args.q}` };
      },
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id}{?q}",
    });

    await expect(server.embedded("docs://a%3Fb?q=1")).resolves.toMatchObject({
      text: "a?b|1",
    });
    await expect(server.embedded("docs://a%23b?q=1")).resolves.toMatchObject({
      text: "a#b|1",
    });
    await expect(
      server.embedded("docs://a%3Fb?lang=en&q=1"),
    ).resolves.toMatchObject({ text: "a?b|1" });

    // __proto__ query params must never mutate the prototype of match or nested
    // exploded query objects, regardless of parameter order or variable count.
    for (const uri of [
      "docs://x?q=1&__proto__=a,b",
      "docs://x?__proto__=a,b&q=1",
      "docs://x?__proto__=a&q=1",
    ]) {
      await expect(server.embedded(uri)).resolves.toMatchObject({
        text: "x|1",
      });
      expect(Object.getPrototypeOf(received.at(-1))).toBe(Object.prototype);
    }

    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "q" },
        { name: "lang" },
      ],
      load: async (args) => {
        received.push(args);
        return { text: `${args.id}|${args.q ?? ""}|${args.lang ?? ""}` };
      },
      mimeType: "text/plain",
      name: "DocsMultiQuery",
      uriTemplate: "multi://{id}{?q,lang}",
    });
    await expect(
      server.embedded("multi://x?q=1&__proto__=a,b"),
    ).resolves.toMatchObject({ text: "x|1|" });
    expect(Object.getPrototypeOf(received.at(-1))).toBe(Object.prototype);

    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "keys", required: true },
      ],
      load: async (args) => {
        received.push(args);
        return { text: `${args.id}|${JSON.stringify(args.keys)}` };
      },
      mimeType: "text/plain",
      name: "ExplodedProto",
      uriTemplate: "explodedproto://{id}{?keys*}",
    });
    await expect(
      server.embedded("explodedproto://x?__proto__=a&b=2"),
    ).resolves.toMatchObject({ text: 'x|{"__proto__":"a","b":"2"}' });
    expect(Object.getPrototypeOf(received.at(-1))).toBe(Object.prototype);
    expect(Object.getPrototypeOf(received.at(-1)?.keys)).toBe(Object.prototype);

    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }, { name: "q" }, { name: "f" }],
      load: async ({ f, id, q }) => ({ text: `${id}|${q ?? ""}|${f ?? ""}` }),
      mimeType: "text/plain",
      name: "DocsWithFragment",
      uriTemplate: "frag://{id}{?q}{#f}",
    });
    await expect(
      server.embedded("frag://a%3Fb?lang=en&q=1#sec"),
    ).resolves.toMatchObject({ text: "a?b|1|sec" });

    // Unexpected #fragment must still be rejected on {+path}{?q}, and literal
    // #sec must not let `#foo` leak across the query into path captures.
    server.addResourceTemplate({
      arguments: [{ name: "path", required: true }, { name: "q" }],
      load: async ({ path, q }) => ({ text: `${path}|${q ?? ""}` }),
      mimeType: "text/plain",
      name: "ReservedQuery",
      uriTemplate: "resq://{+path}{?q}",
    });
    await expect(server.embedded("resq://a/b?q=1#frag")).rejects.toThrow(
      "Resource not found",
    );
    await expect(server.embedded("resq://a/b?q=1#")).rejects.toThrow(
      "Resource not found",
    );

    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }, { name: "q" }],
      load: async ({ id, q }) => ({ text: `${id}|${q ?? ""}` }),
      mimeType: "text/plain",
      name: "LiteralFrag",
      uriTemplate: "litfrag://{id}{?q}#sec",
    });
    await expect(
      server.embedded("litfrag://a%3Fb?q=1#sec"),
    ).resolves.toMatchObject({ text: "a?b|1" });
    await expect(server.embedded("litfrag://a?q=1#foo#sec")).rejects.toThrow(
      "Resource not found",
    );

    // Literal query variable (?v={ver}{&q}{#f}) must not absorb #sec when {&q}
    // is omitted, while preserving percent-encoded %3F inside ver.
    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "ver", required: true },
        { name: "q" },
        { name: "f" },
      ],
      load: async ({ f, id, q, ver }) => ({
        text: `${id}|${ver}|${q ?? ""}|${f ?? ""}`,
      }),
      mimeType: "text/plain",
      name: "LiteralQueryVar",
      uriTemplate: "litq://{id}?v={ver}{&q}{#f}",
    });
    await expect(server.embedded("litq://x?v=1#sec")).resolves.toMatchObject({
      text: "x|1||sec",
    });
    await expect(
      server.embedded("litq://x?v=1%3F2#sec"),
    ).resolves.toMatchObject({ text: "x|1?2||sec" });
  });

  it("still reads an exploded query variable and a {&q} without a '?'", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "keys", required: true },
      ],
      load: async ({ id, keys }) => ({
        text: `${id}|${JSON.stringify(keys)}`,
      }),
      mimeType: "text/plain",
      name: "Exploded",
      uriTemplate: "exploded://{id}{?keys*}",
    });
    server.addResourceTemplate({
      arguments: [
        { name: "id", required: true },
        { name: "q", required: true },
      ],
      load: async ({ id, q }) => ({ text: `${id}|${q}` }),
      mimeType: "text/plain",
      name: "Continued",
      uriTemplate: "continued://{id}{&q}",
    });

    await expect(
      server.embedded("exploded://x?a=1&b=2"),
    ).resolves.toMatchObject({ text: 'x|{"a":"1","b":"2"}' });
    await expect(server.embedded("continued://x&q=1")).resolves.toMatchObject({
      text: "x|1",
    });
  });

  it("does not let a broader template shadow a more specific one", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }],
      load: async ({ id }) => ({ text: `doc ${id}` }),
      name: "Doc",
      uriTemplate: "docs://{id}",
    });
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }],
      load: async ({ id }) => ({ text: `history of ${id}` }),
      name: "History",
      uriTemplate: "docs://{id}/history",
    });
    const client = await connect(server);
    try {
      const history = await client.readResource({ uri: "docs://x/history" });
      expect(history.contents[0]).toMatchObject({
        text: "history of x",
        uri: "docs://x/history",
      });

      const doc = await client.readResource({ uri: "docs://x" });
      expect(doc.contents[0]).toMatchObject({ text: "doc x" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("still lets a reserved expansion ({+path}) span path segments", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    server.addResourceTemplate({
      arguments: [{ name: "path", required: true }],
      load: async ({ path }) => ({ text: `file ${path}` }),
      name: "Files",
      uriTemplate: "file:///{+path}",
    });
    const client = await connect(server);
    try {
      const result = await client.readResource({ uri: "file:///a/b/c.txt" });
      expect(result.contents[0]).toMatchObject({ text: "file a/b/c.txt" });
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("reads a reserved expansion that is followed by a literal and a variable", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(
      async ({ name, path }: { name: string; path: string }) => ({
        text: `${path} | ${name}`,
      }),
    );
    server.addResourceTemplate({
      arguments: [
        { name: "path", required: true },
        { name: "name", required: true },
      ],
      load,
      name: "Notes",
      uriTemplate: "file:///{+path}/{name}.md",
    });
    const client = await connect(server);
    try {
      const result = await client.readResource({
        uri: "file:///a/b/c.md",
      });
      expect(result.contents[0]).toMatchObject({ text: "a/b | c" });

      // "%2F" is a "/" inside one {name} value, so this still names a file
      // called "c/d" under "a".
      const encoded = await client.readResource({
        uri: "file:///a/c%2Fd.md",
      });
      expect(encoded.contents[0]).toMatchObject({ text: "a | c/d" });

      // A {+path} value is passed on as written, at any depth.
      const reserved = await client.readResource({
        uri: "file:///a%20b/c%2Fd/e.md",
      });
      expect(reserved.contents[0]).toMatchObject({ text: "a%20b/c%2Fd | e" });

      await expect(
        client.readResource({ uri: "file:///a/b/c.txt" }),
      ).rejects.toEqual(
        expect.objectContaining({ code: ErrorCode.InvalidParams }),
      );
      expect(load).toHaveBeenCalledTimes(3);
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("bounds the split match by expression count and URI length", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async (args: Record<string, string>) => ({
      text: `${args.p}|${args.n}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "p" }, { name: "n" }],
      load,
      name: "Two",
      uriTemplate: "two://{+p}/{n}.md",
    });
    server.addResourceTemplate({
      arguments: [{ name: "p" }, { name: "n" }, { name: "k" }],
      load,
      name: "Three",
      uriTemplate: "three://{+p}/{n}-{k}.md",
    });
    const client = await connect(server);
    const refused = expect.objectContaining({ code: ErrorCode.InvalidParams });
    try {
      // Within both limits the split is found.
      const long = `two://${"a/".repeat(900)}b/c.md`;
      const found = await client.readResource({ uri: long });
      expect(found.contents[0]).toMatchObject({
        text: `${"a/".repeat(900)}b|c`,
      });

      // A third expression is left to the first answer, which refuses it.
      await expect(
        client.readResource({ uri: "three://a/b/c-d.md" }),
      ).rejects.toEqual(refused);

      // So is a URI longer than 2048 characters, and quickly.
      const started = performance.now();
      await expect(
        client.readResource({ uri: `two://${"a/".repeat(1100)}b/c.md` }),
      ).rejects.toEqual(refused);
      expect(performance.now() - started).toBeLessThan(500);
      expect(load).toHaveBeenCalledTimes(1);
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it.each([
    {
      expected: { path: "a,b/c" },
      uri: "file:///docs/a,b/c",
      uriTemplate: "file:///docs/{+path}",
    },
    {
      expected: { path: "a,b" },
      uri: "file:///logs/a%2Cb.log",
      uriTemplate: "file:///logs/{path}.log",
    },
    {
      expected: { path: "a,b" },
      uri: "file:///logs/a,b.log",
      uriTemplate: "file:///logs/{path}.log",
    },
    {
      expected: { path: ",a%2Cb,,c%252C/," },
      uri: "file:///docs/,a%2Cb,,c%252C/,",
      uriTemplate: "file:///docs/{+path}",
    },
    {
      expected: { fields: ["name", "email"], format: "json", path: "a,b/c" },
      uri: "file:///docs/a,b/c?fields=name,email&format=json",
      uriTemplate: "file:///docs/{+path}{?fields,format}",
    },
    {
      expected: { fields: ["name", "email"], format: "json", path: "a,b/c" },
      uri: "file:///docs/a,b/c?fixed=1&fields=name,email&format=json",
      uriTemplate: "file:///docs/{+path}?fixed=1{&fields,format}",
    },
    {
      expected: { path: ["a", "b"] },
      uri: "file:///docs/a,b",
      uriTemplate: "file:///docs/{path*}",
    },
    {
      expected: { path: ["a", "b"] },
      uri: "file:///docs/a/b",
      uriTemplate: "file:///docs{/path*}",
    },
  ])(
    "preserves scalar and list captures and the URI for $uri",
    async ({ expected, uri, uriTemplate }) => {
      const received: unknown[] = [];
      const server = new FastMCP({ name: "T", version: "1.0.0" });
      server.addResourceTemplate({
        arguments: [{ name: "path", required: true }],
        load: async (args) => {
          received.push(args);
          return { text: "ok" };
        },
        name: "Documents",
        uriTemplate,
      });
      const [clientTransport, serverTransport] =
        InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "c", version: "0.0.0" });
      const [session] = await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport),
      ]);
      try {
        const { contents } = await client.readResource({ uri });
        const embedded = await server.embedded(uri);
        expect(received).toEqual([expected, expected]);
        expect([contents[0].uri, embedded.uri]).toEqual([uri, uri]);
      } finally {
        await client.close();
        await session.close();
      }
    },
  );

  it("applies the same matching in embedded()", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ name }: { name: string }) => ({
      text: `log ${name}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "name", required: true }],
      load,
      mimeType: "text/plain",
      name: "Logs",
      uriTemplate: "file:///logs/{name}.log",
    });

    await expect(server.embedded("file:///logs/x/y.log")).rejects.toThrow();
    expect(load).not.toHaveBeenCalled();

    await expect(server.embedded("file:///logs/x.log")).resolves.toMatchObject({
      text: "log x",
    });
  });

  it("does not match a URI longer than a prefix modifier allows", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    const load = vi.fn(async ({ id }: { id: string }) => ({
      text: `doc ${id}`,
    }));
    server.addResourceTemplate({
      arguments: [{ name: "id", required: true }],
      load,
      mimeType: "text/plain",
      name: "Docs",
      uriTemplate: "docs://{id:3}",
    });
    const client = await connect(server);
    try {
      // RFC 6570 truncates the value to three characters before expansion, so
      // no `id` expands to `docs://abcdef`.
      await expect(
        client.readResource({ uri: "docs://abcdef" }),
      ).rejects.toEqual(
        expect.objectContaining({ code: ErrorCode.InvalidParams }),
      );
      expect(load).not.toHaveBeenCalled();

      const exact = await client.readResource({ uri: "docs://abc" });
      expect(exact.contents[0]).toMatchObject({ text: "doc abc" });

      const shorter = await client.readResource({ uri: "docs://ab" });
      expect(shorter.contents[0]).toMatchObject({ text: "doc ab" });
      expect(load).toHaveBeenCalledTimes(2);
    } finally {
      await client.close();
      await server.stop();
    }
  });

  it("still matches a prefixed variable that also appears whole or in a reserved expansion", async () => {
    const server = new FastMCP({ name: "T", version: "1.0.0" });
    server.addResourceTemplate({
      arguments: [{ name: "term", required: true }],
      load: async ({ term }) => ({ text: `term ${term}` }),
      mimeType: "text/plain",
      name: "Sharded",
      uriTemplate: "dict://{term:1}/{term}",
    });
    server.addResourceTemplate({
      arguments: [{ name: "path", required: true }],
      load: async ({ path }) => ({ text: `path ${path}` }),
      mimeType: "text/plain",
      name: "Reserved",
      uriTemplate: "files://{+path:5}",
    });

    // RFC 6570's own example: `{term:1}/{term}` expands `dog` to `d/dog`.
    await expect(server.embedded("dict://d/dog")).resolves.toMatchObject({
      text: "term dog",
    });
    // Reserved expansion writes the five-character `a bcd` as `a%20bcd`.
    await expect(server.embedded("files://a%20bcd")).resolves.toMatchObject({
      text: "path a%20bcd",
    });
  });
});
