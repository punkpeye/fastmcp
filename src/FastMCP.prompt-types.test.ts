import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import { expect, expectTypeOf, test } from "vitest";

import { FastMCP, type InputPrompt, type Prompt } from "./FastMCP.js";

type Auth = { userId: string };

test("infers required and optional arguments for a single prompt", async () => {
  const server = new FastMCP<Auth>({ name: "Prompt types", version: "1.0.0" });
  server.addPrompt({
    arguments: [{ name: "user", required: true }, { name: "nickname" }],
    load: async (args, auth, context) => {
      expectTypeOf(args.user).toEqualTypeOf<string>();
      expectTypeOf(args.nickname).toEqualTypeOf<string | undefined>();
      expectTypeOf(auth).toEqualTypeOf<Auth | undefined>();
      expectTypeOf(context?.session).toEqualTypeOf<Auth | undefined>();
      // @ts-expect-error -- only declared argument names are available
      void args.usre;
      return `${args.user.toUpperCase()}:${args.nickname ?? "none"}:${auth?.userId}`;
    },
    name: "greet",
  });

  const client = new Client({ name: "prompt-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const [session] = await Promise.all([
    server.connect(serverTransport, { userId: "owner" }),
    client.connect(clientTransport),
  ]);
  try {
    expect(
      await client.getPrompt({ arguments: { user: "alice" }, name: "greet" }),
    ).toMatchObject({ messages: [{ content: { text: "ALICE:none:owner" } }] });
    expect(
      await client.getPrompt({
        arguments: { nickname: "ali", user: "alice" },
        name: "greet",
      }),
    ).toMatchObject({ messages: [{ content: { text: "ALICE:ali:owner" } }] });
    await expect(client.getPrompt({ name: "greet" })).rejects.toMatchObject({
      code: ErrorCode.InvalidParams,
    });
  } finally {
    await client.close();
    await session.close();
    await server.stop();
  }
});

test("infers each prompt's arguments in a heterogeneous batch", async () => {
  const server = new FastMCP({ name: "Batch prompt types", version: "1.0.0" });
  server.addPrompts([
    {
      arguments: [{ name: "user", required: true }],
      load: async (args) => {
        expectTypeOf(args.user).toEqualTypeOf<string>();
        // @ts-expect-error -- city belongs to the other prompt
        void args.city;
        return args.user.toUpperCase();
      },
      name: "greet",
    },
    {
      arguments: [
        { name: "city", required: true },
        { name: "language", required: false },
      ],
      load: async (args) => {
        expectTypeOf(args.city).toEqualTypeOf<string>();
        expectTypeOf(args.language).toEqualTypeOf<string | undefined>();
        // @ts-expect-error -- user belongs to the other prompt
        void args.user;
        return `${args.city.toUpperCase()}:${args.language ?? "none"}`;
      },
      name: "location",
    },
    { load: async () => "no arguments", name: "empty" },
  ]);
  const client = new Client({ name: "batch-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const [session] = await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  try {
    expect(
      await client.getPrompt({ arguments: { user: "alice" }, name: "greet" }),
    ).toMatchObject({ messages: [{ content: { text: "ALICE" } }] });
    expect(
      await client.getPrompt({
        arguments: { city: "paris" },
        name: "location",
      }),
    ).toMatchObject({ messages: [{ content: { text: "PARIS:none" } }] });
    expect(await client.getPrompt({ name: "empty" })).toMatchObject({
      messages: [{ content: { text: "no arguments" } }],
    });
  } finally {
    await client.close();
    await session.close();
    await server.stop();
  }
});

test("keeps explicit argument types and predeclared batches compatible", () => {
  const server = new FastMCP({
    name: "Explicit prompt types",
    version: "1.0.0",
  });
  server.addPrompt<[{ name: "user"; required: true }]>({
    arguments: [{ name: "user", required: true }],
    load: async (args) => args.user.toUpperCase(),
    name: "single",
  });
  server.addPrompts<[{ name: "user"; required: true }]>([
    {
      arguments: [{ name: "user", required: true }],
      load: async (args) => args.user.toUpperCase(),
      name: "batch",
    },
  ]);
  const prompts = [
    {
      arguments: [{ name: "value", required: true }],
      load: async (args: Record<string, string | undefined>) =>
        args.value ?? "",
      name: "predeclared",
    },
  ];
  server.addPrompts(prompts);
});

test("preserves the declared argument lists in exported prompt types", () => {
  type Arguments = [{ name: "user"; required: true }];
  expectTypeOf<InputPrompt<Auth, Arguments>["arguments"]>().toEqualTypeOf<
    Arguments | undefined
  >();
  expectTypeOf<Prompt<Auth, Arguments>["arguments"]>().toEqualTypeOf<
    Arguments | undefined
  >();
});
