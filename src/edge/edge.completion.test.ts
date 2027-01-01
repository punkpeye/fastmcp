import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { describe, expect, expectTypeOf, it, vi } from "vitest";

import { EdgeFastMCP, type EdgePrompt } from "./index.js";

interface Env {
  OFFICES: Record<string, string[]>;
}

const ENV: Env = {
  OFFICES: { Germany: ["Berlin", "Bremen", "Munich"], India: ["Ahmedabad"] },
};

const CITY = { ref: { name: "onboarding", type: "ref/prompt" } } as const;
const PAGE = {
  ref: { type: "ref/resource", uri: "docs://{section}/{page}" },
} as const;

type Complete = NonNullable<
  NonNullable<EdgePrompt<Env>["arguments"]>[number]["complete"]
>;

const createServer = (complete?: Complete) => {
  const server = new EdgeFastMCP<Env, { role: string }>({
    authenticate: async () => ({ role: "admin" }),
    name: "HR",
    version: "1.0.0",
  });

  server.addPrompt({
    arguments: [
      { name: "country", required: true },
      {
        complete:
          complete ??
          (async (value, { arguments: { country }, env, session }) => {
            expectTypeOf(session).toEqualTypeOf<{ role: string } | undefined>();

            return {
              values: (env.OFFICES[country] ?? []).filter((city) =>
                city.startsWith(value),
              ),
            };
          }),
        name: "city",
      },
    ],
    load: async ({ city }) => `Plan the first week in ${city}`,
    name: "onboarding",
  });

  server.addResourceTemplate({
    arguments: [
      {
        complete: async (value, { session }) => ({
          total: 7,
          values: [`${value}ave for ${session?.role}`],
        }),
        name: "page",
      },
    ],
    load: async ({ page }) => page,
    name: "Docs",
    uriTemplate: "docs://{section}/{page}",
  });

  return server;
};

const connect = async (server: EdgeFastMCP<Env, { role: string }>) => {
  const client = new Client({ name: "test", version: "1.0.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL("http://localhost/mcp"), {
      fetch: async (url, init) => server.fetch(new Request(url, init), ENV),
    }),
  );

  return client;
};

describe("EdgeFastMCP argument completion", () => {
  it("completes a prompt argument with the other arguments and the context", async () => {
    const client = await connect(createServer());

    expect(client.getServerCapabilities()?.completions).toEqual({});
    expect(
      await client.complete({
        ...CITY,
        argument: { name: "city", value: "B" },
        context: { arguments: { country: "Germany" } },
      }),
    ).toEqual({ completion: { values: ["Berlin", "Bremen"] } });
    expect(
      await client.complete({
        ...CITY,
        argument: { name: "city", value: "" },
      }),
    ).toEqual({ completion: { values: [] } });
  });

  it("completes a resource template argument", async () => {
    const client = await connect(createServer());

    expect(
      await client.complete({
        ...PAGE,
        argument: { name: "page", value: "le" },
      }),
    ).toEqual({ completion: { total: 7, values: ["leave for admin"] } });
  });

  it("suggests nothing for an argument without complete", async () => {
    const client = await connect(createServer());

    expect(
      await client.complete({
        ...CITY,
        argument: { name: "country", value: "G" },
      }),
    ).toEqual({ completion: { values: [] } });
    expect((await client.listPrompts()).prompts[0].arguments).toEqual([
      { name: "country", required: true },
      { name: "city" },
    ]);
  });

  it("sends at most 100 values", async () => {
    const values = Array.from({ length: 101 }, (_, index) => `${index}`);
    const client = await connect(createServer(async () => ({ values })));

    expect(
      await client.complete({ ...CITY, argument: { name: "city", value: "" } }),
    ).toEqual({ completion: { hasMore: true, values: values.slice(0, 100) } });
  });

  it("does not advertise completions without a complete function", async () => {
    const server = new EdgeFastMCP<Env, { role: string }>({
      name: "HR",
      version: "1.0.0",
    });
    server.addPrompt({
      arguments: [{ name: "city" }],
      load: async () => "Hi",
      name: "onboarding",
    });
    const client = await connect(server);

    expect(client.getServerCapabilities()).toEqual({ prompts: {} });
  });

  it.each([
    [
      { ref: { name: "nope", type: "ref/prompt" } },
      "Prompt not found: nope",
      -32602,
    ],
    [
      { ref: { type: "ref/resource", uri: "docs://leave/page" } },
      "Resource template not found: docs://leave/page",
      -32602,
    ],
    [
      { ...CITY, argument: { name: "city" } },
      "Completion requires a ref and an argument with a name and a string value",
      -32602,
    ],
    [CITY, "Completion failed: No offices", -32603],
  ])("answers %j with an error", async (params, message, code) => {
    const complete = vi
      .fn<Complete>()
      .mockRejectedValue(new Error("No offices"));
    const response = await createServer(complete).fetch(
      new Request("http://localhost/mcp", {
        body: JSON.stringify({
          id: 1,
          jsonrpc: "2.0",
          method: "completion/complete",
          params: { argument: { name: "city", value: "B" }, ...params },
        }),
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        method: "POST",
      }),
      ENV,
    );

    expect(await response.json()).toEqual({
      error: { code, message },
      id: 1,
      jsonrpc: "2.0",
    });
  });
});
