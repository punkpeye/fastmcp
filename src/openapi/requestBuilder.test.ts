import { expect, test, vi } from "vitest";

import type { ParameterMapping } from "./schemas.js";
import type { HttpRoute, OpenApiServer } from "./types.js";

import { executeRequest, resolveBaseUrl } from "./requestBuilder.js";

test("a relative servers[0].url is resolved against the spec's own origin", () => {
  // The Petstore's own servers entry is
  // "/api/v3", which is only usable once resolved against where the spec
  // itself was loaded from.
  const url = resolveBaseUrl(
    [{ url: "/api/v3" }],
    "https://petstore3.swagger.io/api/v3/openapi.json",
    undefined,
  );
  expect(url).toBe("https://petstore3.swagger.io/api/v3");
});

test.each([
  { label: "omitted", servers: undefined },
  { label: "empty", servers: [] },
])("a remote spec with $label servers uses the site root", ({ servers }) => {
  const url = resolveBaseUrl(
    servers,
    "https://api.example.com/spec/openapi.json",
    undefined,
  );
  expect(url).toBe("https://api.example.com");
});

test("an absolute servers[0].url is left untouched", () => {
  const url = resolveBaseUrl(
    [{ url: "https://api.example.com/v1" }],
    undefined,
    undefined,
  );
  expect(url).toBe("https://api.example.com/v1");
});

test("baseUrl option always wins", () => {
  const url = resolveBaseUrl(
    [{ url: "/api/v3" }],
    "https://petstore3.swagger.io/api/v3/openapi.json",
    "https://staging.example.com",
  );
  expect(url).toBe("https://staging.example.com");
});

test("baseUrl overrides the default server of a remote spec", () => {
  const url = resolveBaseUrl(
    undefined,
    "https://api.example.com/spec/openapi.json",
    "https://staging.example.com/v1/",
  );
  expect(url).toBe("https://staging.example.com/v1");
});

test("server variables are substituted before resolution", () => {
  const url = resolveBaseUrl(
    [
      {
        url: "https://{host}/v1",
        variables: { host: { default: "api.example.com" } },
      },
    ],
    undefined,
    undefined,
  );
  expect(url).toBe("https://api.example.com/v1");
});

test.each(["$&", "$$", "$`", "$'", "v1"])(
  "server variable default %s is substituted literally at every occurrence",
  (value) => {
    const url = resolveBaseUrl(
      [
        {
          url: "/{version}/mirror/{version}",
          variables: { version: { default: value } },
        },
      ],
      "https://api.example.com/openapi.json",
      undefined,
    );
    expect(url).toBe(
      new URL(
        `/${value}/mirror/${value}`,
        "https://api.example.com",
      ).toString(),
    );
  },
);

test.each([
  {
    order: "path first",
    variables: Object.fromEntries([
      ["path", { default: "files/{id}" }],
      ["id", { default: "0" }],
    ]),
  },
  {
    order: "id first",
    variables: Object.fromEntries([
      ["id", { default: "0" }],
      ["path", { default: "files/{id}" }],
    ]),
  },
])(
  "a server variable default is not scanned for other placeholders ($order)",
  ({ variables }) => {
    const url = resolveBaseUrl(
      [
        {
          url: "https://example.com/{path}/items/{id}",
          variables,
        },
      ],
      undefined,
      undefined,
    );
    expect(url).toBe("https://example.com/files/%7Bid%7D/items/0");
  },
);

test("a relative servers[0].url with no origin and no baseUrl override throws instead of silently building a broken request", () => {
  expect(() =>
    resolveBaseUrl([{ url: "/api/v3" }], undefined, undefined),
  ).toThrow(/relative/);
});

test("no servers entry, origin, or baseUrl throws", () => {
  expect(() => resolveBaseUrl(undefined, undefined, undefined)).toThrow(
    /has no `servers` entry/,
  );
});

const serverUrlCases: {
  args: Record<string, unknown>;
  baseUrlOverride?: string;
  expected: string;
  label: string;
  parameterMap: Record<string, ParameterMapping>;
  path: string;
  servers: OpenApiServer[];
}[] = [
  {
    args: { name: "prod", top: 5 },
    expected:
      "https://management.azure.com/subscriptions/abc/resourceGroups/prod?api-version=2021-04-01&top=5",
    label: "a server query",
    parameterMap: {
      name: { in: "path", name: "name" },
      top: { in: "query", name: "top" },
    },
    path: "/resourceGroups/{name}",
    servers: [
      {
        url: "https://management.azure.com/subscriptions/abc?api-version=2021-04-01",
      },
    ],
  },
  {
    args: {},
    expected: "https://api.example.com/v1/pets?x=1",
    label: "a server query and no operation query",
    parameterMap: {},
    path: "/pets",
    servers: [{ url: "https://api.example.com/v1?x=1" }],
  },
  {
    args: { q: "1" },
    expected: "https://api.example.com/v1/pets?q=1",
    label: "a fragment",
    parameterMap: { q: { in: "query", name: "q" } },
    path: "/pets",
    servers: [{ url: "https://api.example.com/v1#frag" }],
  },
  {
    args: {},
    baseUrlOverride: "https://staging.example.com/v2?api-version=1",
    expected: "https://staging.example.com/v2/pets?api-version=1",
    label: "a baseUrl query",
    parameterMap: {},
    path: "/pets",
    servers: [{ url: "https://api.example.com" }],
  },
  {
    args: { id: "{id}" },
    expected: "https://example.com/v1/files/%7Bid%7D?x=1",
    label: "an encoded path parameter",
    parameterMap: { id: { in: "path", name: "id" } },
    path: "/files/{id}",
    servers: [{ url: "https://example.com/v1?x=1" }],
  },
  {
    args: {},
    expected: "https://user:p%40ss@example.com/v1/pets?x=1",
    label: "userinfo",
    parameterMap: {},
    path: "/pets",
    servers: [{ url: "https://user:p%40ss@example.com/v1?x=1" }],
  },
  {
    args: {},
    expected: "https://example.com/v1/pets?api-version=1",
    label: "a server variable that supplies the query",
    parameterMap: {},
    path: "/pets",
    servers: [
      {
        url: "https://example.com/{root}",
        variables: { root: { default: "v1?api-version=1" } },
      },
    ],
  },
  {
    args: {},
    expected: "https://example.com/v1/pets?q=foo/",
    label: "a query value that ends in a slash",
    parameterMap: {},
    path: "/pets",
    servers: [{ url: "https://example.com/v1?q=foo/" }],
  },
  {
    args: { limit: "2" },
    expected: "https://example.com/api/pets?prefix=teams/&limit=2",
    label: "a trailing path slash and a query value that ends in a slash",
    parameterMap: { limit: { in: "query", name: "limit" } },
    path: "/pets",
    servers: [{ url: "https://example.com/api/?prefix=teams/" }],
  },
  {
    args: {},
    baseUrlOverride: "https://staging.example.com/search?q=foo/",
    expected: "https://staging.example.com/search/pets?q=foo/",
    label: "a baseUrl query value that ends in a slash",
    parameterMap: {},
    path: "/pets",
    servers: [{ url: "https://api.example.com" }],
  },
];

test.each(serverUrlCases)(
  "appends the operation path when the server URL has $label",
  async ({ args, baseUrlOverride, expected, parameterMap, path, servers }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));

    await executeRequest({
      args,
      baseUrlOverride,
      fetchImpl,
      parameterMap,
      route: route({ path }),
      servers,
    });

    expect(fetchImpl.mock.calls[0][0]).toBe(expected);
  },
);

test.each([
  {
    expected: "https://api.box.com/2.0/files/12?fields=shared_link",
    server: "https://api.box.com/2.0",
  },
  {
    expected: "https://api.box.com/2.0/files/12?x=1&fields=shared_link",
    server: "https://api.box.com/2.0?x=1",
  },
])(
  "keeps the operation path when it carries a fragment, on $server",
  async ({ expected, server }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));

    await executeRequest({
      args: { fields: "shared_link", file_id: "12" },
      fetchImpl,
      parameterMap: {
        fields: { in: "query", name: "fields" },
        file_id: { in: "path", name: "file_id" },
      },
      route: route({ path: "/files/{file_id}#get_shared_link" }),
      servers: [{ url: server }],
    });

    expect(fetchImpl.mock.calls[0][0]).toBe(expected);
  },
);

test.each([
  {
    expected: "https://api.example.com/v1/?Action=DescribeUsers",
    label: "alone",
    path: "/?Action=DescribeUsers",
    server: "https://api.example.com/v1",
  },
  {
    args: { limit: 5 },
    expected: "https://api.example.com/v1/?Action=DescribeUsers&limit=5",
    label: "before a query parameter",
    path: "/?Action=DescribeUsers",
    server: "https://api.example.com/v1",
  },
  {
    args: { limit: 5 },
    expected: "https://api.example.com/v1/?key=1&Action=DescribeUsers&limit=5",
    label: "after a server query",
    path: "/?Action=DescribeUsers",
    server: "https://api.example.com/v1?key=1",
  },
  {
    args: { kind: "a&b" },
    expected: "https://api.example.com/v1/pets?kind=a%26b",
    label: "with a path parameter in it",
    path: "/pets?kind={kind}#list",
    server: "https://api.example.com/v1",
  },
])(
  "keeps a query in the operation path, $label",
  async ({ args = {}, expected, path, server }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));

    await executeRequest({
      args,
      fetchImpl,
      parameterMap: {
        kind: { in: "path", name: "kind" },
        limit: { in: "query", name: "limit" },
      },
      route: route({ path }),
      servers: [{ url: server }],
    });

    expect(fetchImpl.mock.calls[0][0]).toBe(expected);
  },
);

function route(overrides: Partial<HttpRoute>): HttpRoute {
  return {
    deprecated: false,
    method: "get",
    parameters: [],
    path: "/pets/{id}",
    tags: [],
    ...overrides,
  };
}

test.each([
  { expected: "G,200,R,100", value: { G: 200, R: 100 } },
  {
    expected: "G,200,R,100",
    explode: false,
    style: "simple",
    value: { G: 200, R: 100 },
  },
  { expected: "G=200,R=100", explode: true, value: { G: 200, R: 100 } },
  {
    expected: "G=200,R=100",
    explode: true,
    style: "simple",
    value: { G: 200, R: 100 },
  },
  { expected: "x,y,a/b=c", value: { "x,y": "a/b=c" } },
  { expected: "x,y=a/b=c", explode: true, value: { "x,y": "a/b=c" } },
  { expected: "label,café !'()*%", value: { label: "café !'()*%" } },
  {
    expected: "active,false,count,0,empty,",
    value: { active: false, count: 0, empty: "" },
  },
  { expected: "", value: {} },
  { expected: "", explode: true, value: {} },
  { expected: "[object Object]", value: { nested: { value: "x" } } },
  { expected: "[object Object]", value: { nested: [1, 2] } },
  { expected: "[object Object]", style: "form", value: { R: 100 } },
  { expected: "a,b", value: ["a", "b"] },
  { expected: "a,b", explode: true, value: ["a", "b"] },
  { expected: "a,b", value: "a,b" },
  { expected: "false", value: false },
  { expected: "0", value: 0 },
] as const)(
  "serializes a header without changing other shapes: %j",
  async ({ expected, value, ...serialization }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("ok"));
    await executeRequest({
      args: { filter: value },
      fetchImpl,
      headers: { "x-filter": "default", "x-other": "retained" },
      parameterMap: {
        filter: { ...serialization, in: "header", name: "X-Filter" },
      },
      route: route({ path: "/items" }),
      servers: [{ url: "https://api.example.com" }],
    });
    const headers = new Headers(fetchImpl.mock.calls[0][1]?.headers);
    expect(headers.get("x-filter")).toBe(expected);
    expect(headers.get("x-other")).toBe("retained");
  },
);

test.each([{}, { limit: 10 }])(
  "sends an empty required flattened JSON body with arguments %j",
  async (args) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args,
      bodyEncoding: "json",
      fetchImpl,
      parameterMap: {
        label: { in: "body", name: "label" },
        limit: { in: "query", name: "limit" },
      },
      route: route({
        method: "post",
        path: "/jobs",
        requestBody: {
          content: {
            "application/json": {
              schema: {
                properties: { label: { type: "string" } },
                type: "object",
              },
            },
          },
          required: true,
        },
      }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [url, init] = fetchImpl.mock.calls[0];
    expect(new URL(url).searchParams.get("limit")).toBe(
      "limit" in args ? "10" : null,
    );
    expect(init?.body).toBe("{}");
    expect(new Headers(init?.headers).get("content-type")).toBe(
      "application/json",
    );
  },
);

test("executeRequest builds the URL, path substitution, query, headers, and JSON body, then unflattens the response", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json" },
        status: 200,
      }),
  );

  const result = await executeRequest({
    args: { id: "42", limit: 10, tag: ["a", "b"] },
    fetchImpl: fetchImpl as unknown as typeof fetch,
    headers: { "x-api-key": "secret" },
    parameterMap: {
      id: { in: "path", name: "id" },
      limit: { in: "query", name: "limit" },
      tag: { in: "query", name: "tag" },
    },
    route: route({ method: "get" }),
    servers: [{ url: "https://api.example.com" }],
  });

  expect(result.text).toContain('"ok": true');
  expect(result.json).toEqual({ ok: true });

  const [calledUrl, calledInit] = fetchImpl.mock.calls[0];
  const parsed = new URL(calledUrl);
  expect(parsed.origin + parsed.pathname).toBe(
    "https://api.example.com/pets/42",
  );
  expect(parsed.searchParams.getAll("tag")).toEqual(["a", "b"]);
  expect(parsed.searchParams.get("limit")).toBe("10");
  expect((calledInit!.headers as Headers).get("x-api-key")).toBe("secret");
});

test.each([
  "application/json",
  "Application/JSON",
  "APPLICATION/JSON; charset=utf-8",
  "application/problem+JSON",
])(
  "recognizes JSON response media types case-insensitively: %s",
  async (contentType) => {
    const payload = { ok: true };
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(JSON.stringify(payload), {
          headers: { "content-type": contentType },
        }),
    );

    const result = await executeRequest({
      args: {},
      fetchImpl,
      parameterMap: {},
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(result.json).toEqual(payload);
    expect(result.text).toBe(JSON.stringify(payload, null, 2));
  },
);

test.each([
  'text/plain; profile="application/json"',
  'text/plain; profile="APPLICATION/JSON"',
])(
  "JSON text in a media-type parameter does not select JSON parsing: %s",
  async (contentType) => {
    const text = '{"ok":true}';
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(text, { headers: { "content-type": contentType } }),
    );

    const result = await executeRequest({
      args: {},
      fetchImpl,
      parameterMap: {},
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(result).toEqual({ text });
  },
);

test.each(["application/json", "Application/JSON"])(
  "an invalid JSON response still falls back to text: %s",
  async (contentType) => {
    const text = "not valid JSON";
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(text, { headers: { "content-type": contentType } }),
    );
    const result = await executeRequest({
      args: {},
      fetchImpl,
      parameterMap: {},
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(result).toEqual({ text });
  },
);

test("executeRequest replaces every occurrence of a repeated path parameter", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { id: "team/42" },
    fetchImpl,
    parameterMap: { id: { in: "path", name: "id" } },
    route: route({ path: "/accounts/{id}/mirrors/{id}" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect(new URL(calledUrl).pathname).toBe(
    "/accounts/team%2F42/mirrors/team%2F42",
  );
});

test.each([
  { expected: "blue,black,brown", value: ["blue", "black", "brown"] },
  { expected: "blue%2Cgreen,red%2Fwhite", value: ["blue,green", "red/white"] },
  { expected: "0,false,null", value: [0, false, null] },
  { expected: ",blue,", value: ["", "blue", ""] },
  { expected: "", value: [] },
  { expected: "%21%27%28%29%2A%3F%23%25%20%E6%96%87", value: ["!'()*?#% 文"] },
])(
  "simple path arrays encode items separately: $value",
  async ({ expected, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: value },
      fetchImpl,
      parameterMap: { color: { in: "path", name: "color" } },
      route: route({ path: "/colors/{color}/mirrors/{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(fetchImpl.mock.calls[0]![0]).toBe(
      `https://api.example.com/colors/${expected}/mirrors/${expected}`,
    );
  },
);

test.each([false, true])(
  "simple path objects encode each key/value before adding separators (explode: %s)",
  async (explode) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: {
        color: {
          active: false,
          count: 0,
          empty: "",
          "key,=/": "x,y=z/?#% 文!'()*",
          nil: null,
        },
      },
      fetchImpl,
      parameterMap: {
        color: { explode, in: "path", name: "color", style: "simple" },
      },
      route: route({ path: "/colors/{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    const url = new URL(calledUrl);
    expect(url.origin).toBe("https://api.example.com");
    expect(url.pathname).toBe(
      explode
        ? "/colors/active=false,count=0,empty=,key%2C%3D%2F=x%2Cy%3Dz%2F%3F%23%25%20%E6%96%87%21%27%28%29%2A,nil=null"
        : "/colors/active,false,count,0,empty,,key%2C%3D%2F,x%2Cy%3Dz%2F%3F%23%25%20%E6%96%87%21%27%28%29%2A,nil,null",
    );
    expect(url.search).toBe("");
    expect(url.hash).toBe("");
  },
);

test("simple path objects replace repeated placeholders using the path defaults", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { color: { G: 200, R: 100 } },
    fetchImpl,
    parameterMap: { color: { in: "path", name: "color" } },
    route: route({ path: "/colors/{color}/mirrors/{color}" }),
    servers: [{ url: "https://api.example.com" }],
  });

  expect(fetchImpl.mock.calls[0]![0]).toBe(
    "https://api.example.com/colors/G,200,R,100/mirrors/G,200,R,100",
  );
});

test.each([false, true])(
  "empty simple path objects expand to an empty value (explode: %s)",
  async (explode) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: {} },
      fetchImpl,
      parameterMap: { color: { explode, in: "path", name: "color" } },
      route: route({ path: "/colors/{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(fetchImpl.mock.calls[0]![0]).toBe("https://api.example.com/colors/");
  },
);

test.each([
  { expected: "0", value: 0 },
  { expected: "false", value: false },
  { expected: "null", value: null },
  { expected: "!'()*", value: "!'()*" },
])(
  "scalar path values keep their existing encoding: $value",
  async ({ expected, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: value },
      fetchImpl,
      parameterMap: {
        color: { explode: true, in: "path", name: "color", style: "simple" },
      },
      route: route({ path: "/colors/{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(fetchImpl.mock.calls[0]![0]).toBe(
      `https://api.example.com/colors/${expected}`,
    );
  },
);

// The rows of the OpenAPI "Style Examples" table for `color`, plus RFC 6570
// percent-encoding of the reserved characters inside each item.
test.each([
  { expected: ".blue", explode: false, style: "label", value: "blue" },
  { expected: ".", explode: false, style: "label", value: "" },
  {
    expected: ".blue,black,brown",
    explode: false,
    style: "label",
    value: ["blue", "black", "brown"],
  },
  {
    expected: ".blue.black.brown",
    explode: true,
    style: "label",
    value: ["blue", "black", "brown"],
  },
  {
    expected: ".G,200,R,100",
    explode: false,
    style: "label",
    value: { G: 200, R: 100 },
  },
  {
    expected: ".G=200.R=100",
    explode: true,
    style: "label",
    value: { G: 200, R: 100 },
  },
  {
    expected: ".a%2Cb,c%2Fd",
    explode: false,
    style: "label",
    value: ["a,b", "c/d"],
  },
  { expected: "", explode: false, style: "label", value: [] },
  { expected: ";color=blue", explode: false, style: "matrix", value: "blue" },
  { expected: ";color", explode: false, style: "matrix", value: "" },
  {
    expected: ";color=blue,black,brown",
    explode: false,
    style: "matrix",
    value: ["blue", "black", "brown"],
  },
  {
    expected: ";color=blue;color=black;color=brown",
    explode: true,
    style: "matrix",
    value: ["blue", "black", "brown"],
  },
  {
    expected: ";color=G,200,R,100",
    explode: false,
    style: "matrix",
    value: { G: 200, R: 100 },
  },
  {
    expected: ";G=200;R=100",
    explode: true,
    style: "matrix",
    value: { G: 200, R: 100 },
  },
  {
    expected: ";color=a%3Bb%3Dc",
    explode: false,
    style: "matrix",
    value: "a;b=c",
  },
  { expected: "", explode: true, style: "matrix", value: {} },
])(
  "$style path values follow the OpenAPI style examples: $value (explode: $explode)",
  async ({ expected, explode, style, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: value },
      fetchImpl,
      parameterMap: { color: { explode, in: "path", name: "color", style } },
      route: route({ path: "/colors/x{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(fetchImpl.mock.calls[0]![0]).toBe(
      `https://api.example.com/colors/x${expected}`,
    );
  },
);

test.each([
  { style: "label", value: { nested: { R: 100 } } },
  { style: "matrix", value: { nested: { R: 100 } } },
  { style: "simple", value: { nested: { R: 100 } } },
  { style: "simple", value: { nested: [100, 200] } },
])(
  "unsupported path object shapes/styles retain their existing serialization: $style $value",
  async ({ style, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: value },
      fetchImpl,
      parameterMap: { color: { in: "path", name: "color", style } },
      route: route({ path: "/colors/{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(fetchImpl.mock.calls[0]![0]).toBe(
      "https://api.example.com/colors/%5Bobject%20Object%5D",
    );
  },
);

test("an empty simple path object cannot turn a neighboring literal into a dot segment", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await expect(
    executeRequest({
      args: { color: {} },
      fetchImpl,
      parameterMap: { color: { in: "path", name: "color" } },
      route: route({ path: "/colors/{color}." }),
      servers: [{ url: "https://api.example.com" }],
    }),
  ).rejects.toThrow(/path segment/);
  expect(fetchImpl).not.toHaveBeenCalled();
});

test.each([
  { args: { id: [".."] }, path: "/v1/users/{id}/profile" },
  { args: { id: ["."] }, path: "/v1/users/{id}/profile" },
  { args: { id: [] }, path: "/v1/users/{id}./profile" },
  { args: { id: ".." }, path: "/v1/users/{id}/profile" },
  { args: { id: "." }, path: "/v1/users/{id}/profile" },
  { args: { id: ".." }, path: "/v1/users/{id}" },
  // Segments that only become a dot segment once substituted next to
  // literal text.
  { args: { ext: "", name: "" }, path: "/files/{name}.{ext}" },
  { args: { ext: "", name: "." }, path: "/files/{name}.{ext}" },
  { args: { ext: ".", name: "" }, path: "/files/{name}.{ext}" },
  { args: { a: ".", b: "." }, path: "/files/{a}{b}" },
  // A label value starts with ".", so "" or "." filling a whole segment
  // becomes "." or "..".
  { args: { id: "" }, path: "/v1/users/{id}/profile", style: "label" },
  { args: { id: "." }, path: "/v1/users/{id}/profile", style: "label" },
  // A path template may carry a fixed query or fragment (e.g. Box's
  // `/files/{file_id}#get_shared_link`): new URL() still strips the suffix
  // and collapses a trailing dot segment before it.
  { args: { file_id: ".." }, path: "/files/{file_id}#get_shared_link" },
  { args: { file_id: "." }, path: "/files/{file_id}#get_shared_link" },
  { args: { id: ".." }, path: "/items/{id}?Action=Describe" },
  { args: { id: "." }, path: "/items/{id}?Action=Describe" },
  { args: { id: ".." }, path: "/items/{id}?v=1#section" },
  // A literal dot segment elsewhere in the template only allows that position,
  // not a dot segment substituted into another parameter's segment.
  { args: { id: "." }, path: "/v1/./pets/{id}" },
  { args: { id: ".." }, path: "/v1/../pets/{id}" },
])(
  "executeRequest rejects path parameters that resolve to a dot segment: $path $args",
  async ({ args, path, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () => new Response("{}", { status: 200 }),
    );

    await expect(
      executeRequest({
        args,
        fetchImpl,
        parameterMap: Object.fromEntries(
          Object.keys(args).map((name) => [name, { in: "path", name, style }]),
        ),
        route: route({ path }),
        servers: [{ url: "https://api.example.com" }],
      }),
    ).rejects.toThrow(/path segment/);
    expect(fetchImpl).not.toHaveBeenCalled();
  },
);

test.each([
  { expected: "/v1/users/42/profile", value: "42" },
  { expected: "/v1/users/a%20b/profile", value: "a b" },
  { expected: "/v1/users/a%2Fb/profile", value: "a/b" },
  // Not dot segments, and still stay inside the segment once encoded.
  { expected: "/v1/users/..%2Fadmin/profile", value: "../admin" },
  { expected: "/v1/users/%252e%252e/profile", value: "%2e%2e" },
  { expected: "/v1/users/%252E%252E/profile", value: "%2E%2E" },
  { expected: "/v1/users/.../profile", value: "..." },
  { expected: "/v1/users/.hidden/profile", value: ".hidden" },
  { expected: "/v1/users/%20../profile", value: " .." },
])(
  "executeRequest keeps path parameter $value inside its own segment",
  async ({ expected, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () => new Response("{}", { status: 200 }),
    );

    await executeRequest({
      args: { id: value },
      fetchImpl,
      parameterMap: { id: { in: "path", name: "id" } },
      route: route({ path: "/v1/users/{id}/profile" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    const url = new URL(calledUrl);
    expect(url.origin).toBe("https://api.example.com");
    expect(url.pathname).toBe(expected);
  },
);

test("a dot segment written in the route template itself is left alone", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { id: "42" },
    fetchImpl,
    parameterMap: { id: { in: "path", name: "id" } },
    route: route({ path: "/v1/./pets/{id}" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect(new URL(calledUrl).pathname).toBe("/v1/pets/42");
});

test("a literal trailing dot segment before a query or fragment in the route template is left alone", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { id: "42" },
    fetchImpl,
    parameterMap: { id: { in: "path", name: "id" } },
    route: route({ path: "/v1/{id}/.#view" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect(new URL(calledUrl).pathname).toBe("/v1/42/");
});

test("a cookie parameter value is percent-encoded, so it cannot add cookies of its own", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { session: "abc; admin=true" },
    fetchImpl,
    headers: { cookie: "theme=dark" },
    parameterMap: { session: { in: "cookie", name: "session" } },
    route: route({ path: "/pets" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  expect(new Headers(calledInit?.headers).get("cookie")).toBe(
    "theme=dark; session=abc%3B%20admin%3Dtrue",
  );
});

test("a style: cookie value is sent as given and one holding a separator is refused", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );
  const call = (session: string) =>
    executeRequest({
      args: { session },
      fetchImpl,
      parameterMap: {
        session: { in: "cookie", name: "session", style: "cookie" },
      },
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });

  await call("abc%3D");
  const [, calledInit] = fetchImpl.mock.calls[0]!;
  expect(new Headers(calledInit?.headers).get("cookie")).toBe("session=abc%3D");

  await expect(call("abc; admin=true")).rejects.toThrow(/style "cookie"/);
  expect(fetchImpl).toHaveBeenCalledTimes(1);
});

test("cookie values match the OAS 3.2 examples, and array items keep their comma separator", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );
  const cookieFor = async (value: unknown, style?: string) => {
    fetchImpl.mockClear();
    await executeRequest({
      args: { greeting: value },
      fetchImpl,
      parameterMap: { greeting: { in: "cookie", name: "greeting", style } },
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });
    const [, calledInit] = fetchImpl.mock.calls[0]!;
    return new Headers(calledInit?.headers).get("cookie");
  };

  expect(await cookieFor("Hello, world!")).toBe("greeting=Hello%2C%20world%21");
  // Form style defaults explode to true, so the array is repeated cookies.
  // The comma inside an item stays encoded, distinct from a separator.
  expect(await cookieFor(["x,y", "z"])).toBe("greeting=x%2Cy; greeting=z");
  expect(await cookieFor("Hello%2C world!", "cookie")).toBe(
    "greeting=Hello%2C world!",
  );
  // `style: cookie` explodes by default too, without percent-encoding.
  expect(await cookieFor(["blue", "black"], "cookie")).toBe(
    "greeting=blue; greeting=black",
  );
  expect(
    await cookieFor({ code: 42, greeting: "Hello%2C world!" }, "cookie"),
  ).toBe("code=42; greeting=Hello%2C world!");
  await expect(cookieFor(["a;b"], "cookie")).rejects.toThrow(/style "cookie"/);
  await expect(cookieFor({ "a;b": "c" }, "cookie")).rejects.toThrow(
    /style "cookie"/,
  );
});

test("cookies follow OpenAPI explode, and an object is not [object Object]", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );
  const cookieFor = async (
    value: unknown,
    explode?: boolean,
    style?: string,
  ): Promise<null | string> => {
    fetchImpl.mockClear();
    await executeRequest({
      args: { color: value },
      fetchImpl,
      parameterMap: {
        color: { explode, in: "cookie", name: "color", style },
      },
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });
    const [, calledInit] = fetchImpl.mock.calls[0]!;
    return new Headers(calledInit?.headers).get("cookie");
  };

  expect(await cookieFor(["blue", "black"])).toBe("color=blue; color=black");
  expect(await cookieFor({ B: 150, G: 200, R: 100 })).toBe(
    "B=150; G=200; R=100",
  );
  expect(await cookieFor(["blue", "black"], false)).toBe("color=blue,black");
  expect(await cookieFor({ B: 150, G: 200, R: 100 }, false)).toBe(
    "color=B,150,G,200,R,100",
  );
  expect(await cookieFor({ G: null, R: 100 })).toBe("R=100");
  expect(await cookieFor({ active: false, count: 0 })).toBe(
    "active=false; count=0",
  );
  expect(await cookieFor([])).toBeNull();
  expect(await cookieFor({})).toBeNull();
  expect(await cookieFor(["blue", "black"], false, "cookie")).toBe(
    "color=blue,black",
  );
  expect(await cookieFor({ G: 200, R: 100 }, false, "cookie")).toBe(
    "color=G,200,R,100",
  );
});

test("a caller-supplied header overrides the generated content-type, case-insensitively", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { name: "Rex" },
    fetchImpl,
    headers: { "Content-Type": "application/vnd.api+json" },
    parameterMap: { name: { in: "body", name: "name" } },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  const headers = calledInit!.headers as Headers;
  // Exactly the caller's value — not combined into
  // "application/vnd.api+json, application/json".
  expect(headers.get("content-type")).toBe("application/vnd.api+json");
});

test("a form-encoded body (bodyEncoding: 'form') is serialized with URLSearchParams and gets the right content-type", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { amount: 500, description: "a widget & gear" },
    bodyEncoding: "form",
    fetchImpl,
    parameterMap: {
      amount: { in: "body", name: "amount" },
      description: { in: "body", name: "description" },
    },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  const headers = calledInit!.headers as Headers;
  expect(headers.get("content-type")).toBe("application/x-www-form-urlencoded");

  const body = new URLSearchParams(calledInit!.body as string);
  expect(body.get("amount")).toBe("500");
  expect(body.get("description")).toBe("a widget & gear");
});

test("a caller-supplied content-type header overrides the generated form-urlencoded one", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { name: "Rex" },
    bodyEncoding: "form",
    fetchImpl,
    headers: { "Content-Type": "application/vnd.api+json" },
    parameterMap: { name: { in: "body", name: "name" } },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  expect((calledInit!.headers as Headers).get("content-type")).toBe(
    "application/vnd.api+json",
  );
});

test("an array-valued form body property is sent as repeated keys", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { tag: ["a", "b"] },
    bodyEncoding: "form",
    fetchImpl,
    parameterMap: { tag: { in: "body", name: "tag" } },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  const body = new URLSearchParams(calledInit!.body as string);
  expect(body.getAll("tag")).toEqual(["a", "b"]);
});

test("a null form body field or member is left out like an undefined one", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: {
      description: null,
      metadata: { order: "7", ref: null },
      name: "Rex",
      tag: ["a", null, "b"],
    },
    bodyEncoding: "form",
    fetchImpl,
    parameterMap: {
      description: { in: "body", name: "description" },
      metadata: { in: "body", name: "metadata" },
      name: { in: "body", name: "name" },
      tag: { in: "body", name: "tag" },
    },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  expect(calledInit!.body).toBe("metadata%5Border%5D=7&name=Rex&tag=a&tag=b");
});

test.each([
  { expected: "x/y", value: "x/y" },
  { expected: ":/?@!$%27()*,;~", value: ":/?@!$'()*,;~" },
  { expected: "%5B%5D%23%26%3D%2B%7C", value: "[]#&=+|" },
  { expected: "%2F%2b%26%23%25%252F", value: "%2F%2b%26%23%25%252F" },
  { expected: "100%25%20%25zz%20%252%20%25", value: "100% %zz %2 %" },
  { expected: "%E4%B8%AD%E6%96%87%20%F0%9F%98%80/a", value: "中文 😀/a" },
  { expected: "", value: "" },
])(
  "allowReserved preserves safe query characters: $value",
  async ({ expected, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    await executeRequest({
      args: { formula: value, ordinary: "x/y + %2F", trailing: "ok" },
      fetchImpl,
      parameterMap: {
        formula: { allowReserved: true, in: "query", name: "formula/&" },
        ordinary: { in: "query", name: "ordinary" },
        trailing: { in: "query", name: "trailing" },
      },
      route: route({ path: "/formulas" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    const url = new URL(calledUrl);
    expect(url.search).toBe(
      `?formula%2F%26=${expected}&ordinary=x%2Fy+%2B+%252F&trailing=ok`,
    );
    expect(url.hash).toBe("");
    expect([...url.searchParams.keys()]).toEqual([
      "formula/&",
      "ordinary",
      "trailing",
    ]);
    expect(url.searchParams.get("ordinary")).toBe("x/y + %2F");
    expect(url.searchParams.get("trailing")).toBe("ok");
  },
);

test.each([false, undefined])(
  "allowReserved=%s keeps the existing query encoding",
  async (allowReserved) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    await executeRequest({
      args: { formula: ":/?@!$'()*,;~ []#&=+|%2F 中文" },
      fetchImpl,
      parameterMap: {
        formula: { allowReserved, in: "query", name: "formula" },
      },
      route: route({ path: "/formulas" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).search).toBe(
      "?formula=%3A%2F%3F%40%21%24%27%28%29*%2C%3B%7E+%5B%5D%23%26%3D%2B%7C%252F+%E4%B8%AD%E6%96%87",
    );
  },
);

test.each([
  { expected: "?formula=x/y&formula=z%2Bw", explode: true, style: "form" },
  { expected: "?formula=x/y,z%2Bw", explode: false, style: "form" },
  { expected: "?formula=x/y%20z%2Bw", explode: false, style: "spaceDelimited" },
  { expected: "?formula=x/y%7Cz%2Bw", explode: false, style: "pipeDelimited" },
])(
  "allowReserved respects style=$style, explode=$explode",
  async ({ expected, explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    await executeRequest({
      args: { formula: ["x/y", "z+w"] },
      fetchImpl,
      parameterMap: {
        formula: {
          allowReserved: true,
          explode,
          in: "query",
          name: "formula",
          style,
        },
      },
      route: route({ path: "/formulas" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).search).toBe(expected);
  },
);

test("allowReserved applies to deepObject values while keeping property names encoded", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  await executeRequest({
    args: { formula: { "a&b": "x+y", "x/y": "a/b" } },
    fetchImpl,
    parameterMap: {
      formula: {
        allowReserved: true,
        in: "query",
        name: "formula",
        style: "deepObject",
      },
    },
    route: route({ path: "/formulas" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  const url = new URL(calledUrl);
  expect(url.search).toBe("?formula%5Ba%26b%5D=x%2By&formula%5Bx%2Fy%5D=a/b");
  expect(url.searchParams.get("formula[x/y]")).toBe("a/b");
  expect(url.searchParams.get("formula[a&b]")).toBe("x+y");
});

test("a deepObject query parameter serializes as bracket-notation pairs", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { created: { gte: 100, lte: 200 } },
    fetchImpl,
    parameterMap: {
      created: { in: "query", name: "created", style: "deepObject" },
    },
    route: route({ method: "get" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  const query = new URL(calledUrl).searchParams;
  expect(query.get("created[gte]")).toBe("100");
  expect(query.get("created[lte]")).toBe("200");
});

test("a deepObject query parameter falls back to a plain key=value when the caller passes a scalar", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { created: "not-an-object" },
    fetchImpl,
    parameterMap: {
      created: { in: "query", name: "created", style: "deepObject" },
    },
    route: route({ method: "get" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect(new URL(calledUrl).searchParams.get("created")).toBe("not-an-object");
});

test("a deepObject query array sends each item under key[]", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { expand: ["customer", null, "invoice"], items: [{ id: 1 }] },
    fetchImpl,
    parameterMap: {
      expand: { in: "query", name: "expand", style: "deepObject" },
      items: { in: "query", name: "items", style: "deepObject" },
    },
    route: route({ method: "get" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect([...new URL(calledUrl).searchParams]).toEqual([
    ["expand[]", "customer"],
    ["expand[]", "invoice"],
    ["items[][id]", "1"],
  ]);
});

test("a deepObject form field sends each array item under key[]", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { expand: ["customer", "invoice"], tags: ["a", "b"] },
    bodyEncoding: "form",
    fetchImpl,
    formFields: { expand: { style: "deepObject" } },
    parameterMap: {
      expand: { in: "body", name: "expand" },
      tags: { in: "body", name: "tags" },
    },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  expect([...new URLSearchParams(calledInit!.body as string)]).toEqual([
    ["expand[]", "customer"],
    ["expand[]", "invoice"],
    ["tags", "a"],
    ["tags", "b"],
  ]);
});

test("spaceDelimited query arrays and objects use %20 between items", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { color: { G: 0, R: 100 }, q: "a b", tags: ["C++", "x/y", "a&b"] },
    fetchImpl,
    parameterMap: {
      color: {
        allowReserved: false,
        in: "query",
        name: "color",
        style: "spaceDelimited",
      },
      q: { in: "query", name: "q" },
      tags: { in: "query", name: "tags", style: "spaceDelimited" },
    },
    route: route({ method: "get" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  // searchParams decodes both "+" and "%20" as a space.
  expect(new URL(calledUrl).search).toBe(
    "?color=G%200%20R%20100&q=a+b&tags=C%2B%2B%20x%2Fy%20a%26b",
  );
});

test.each(["spaceDelimited", "pipeDelimited"] as const)(
  "a %s query parameter joins array values into a single value",
  async (style) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () => new Response("{}", { status: 200 }),
    );

    await executeRequest({
      args: { ids: ["1", "2", "3"] },
      fetchImpl,
      parameterMap: { ids: { in: "query", name: "ids", style } },
      route: route({ method: "get" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    const separator = style === "spaceDelimited" ? " " : "|";
    expect(new URL(calledUrl).searchParams.get("ids")).toBe(
      ["1", "2", "3"].join(separator),
    );
  },
);

test.each([
  { expected: "B 150 G 200 R 100", style: "spaceDelimited" },
  { expected: "B|150|G|200|R|100", style: "pipeDelimited" },
])(
  "a $style query object joins its keys and values into one value",
  async ({ expected, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: { B: 150, G: 200, R: 100 } },
      fetchImpl,
      parameterMap: { color: { in: "query", name: "color", style } },
      route: route({ method: "get" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).searchParams.getAll("color")).toEqual([expected]);
  },
);

test.each([
  { expected: ["0,7"], label: "numbers", style: "form", value: [0, 7] },
  {
    expected: ["true,false"],
    label: "booleans",
    style: "form",
    value: [true, false],
  },
  { expected: ["id"], label: "one item", style: "form", value: ["id"] },
  { expected: [], label: "an empty array", style: "form", value: [] },
  { expected: ["id"], label: "a scalar", style: "form", value: "id" },
  { expected: [], label: "an omitted value", style: "form", value: undefined },
  {
    expected: ["a&b,c=d,x+y,文 字"],
    label: "reserved and non-ASCII characters",
    style: "form",
    value: ["a&b", "c=d", "x+y", "文 字"],
  },
  {
    expected: ["a b"],
    label: "spaceDelimited values",
    style: "spaceDelimited",
    value: ["a", "b"],
  },
  {
    expected: ["a|b"],
    label: "pipeDelimited values",
    style: "pipeDelimited",
    value: ["a", "b"],
  },
])("explode: false preserves $label", async ({ expected, style, value }) => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { fields: value },
    fetchImpl,
    parameterMap: {
      fields: { explode: false, in: "query", name: "fields", style },
    },
    route: route({ path: "/files" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  const query = new URL(calledUrl).searchParams;
  expect(query.getAll("fields")).toEqual(expected);
  expect([...query.keys()]).toEqual(expected.map(() => "fields"));
});

test("a form query array with explode: false keeps a comma inside an item", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { fields: ["x,y", "z"] },
    fetchImpl,
    parameterMap: {
      fields: { explode: false, in: "query", name: "fields", style: "form" },
    },
    route: route({ path: "/files" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  const url = new URL(calledUrl);
  // The comma inside "x,y" is encoded. The separator between items is not,
  // so a receiver can split the raw value and then decode each item.
  expect(url.search).toBe("?fields=x%2Cy,z");
  expect(url.searchParams.getAll("fields")).toEqual(["x,y,z"]);
});

test("explode: false encodes commas in object keys and values before joining", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const searchFor = async (value: unknown) => {
    fetchImpl.mockClear();
    await executeRequest({
      args: { color: value },
      fetchImpl,
      parameterMap: {
        color: { explode: false, in: "query", name: "color", style: "form" },
      },
      route: route({ path: "/files" }),
      servers: [{ url: "https://api.example.com" }],
    });
    const [calledUrl] = fetchImpl.mock.calls[0]!;
    return new URL(calledUrl).search;
  };

  expect(await searchFor({ "a,b": "c" })).toBe("?color=a%2Cb,c");
  expect(await searchFor({ a: "b,c" })).toBe("?color=a,b%2Cc");
});

test("a spaceDelimited query parameter tolerates a caller passing a scalar instead of an array", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { ids: "1" },
    fetchImpl,
    parameterMap: {
      ids: { in: "query", name: "ids", style: "spaceDelimited" },
    },
    route: route({ method: "get" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect(new URL(calledUrl).searchParams.get("ids")).toBe("1");
});

test.each(["spaceDelimited", "pipeDelimited"] as const)(
  "an empty %s query array or object is left out, like the form style",
  async (style) => {
    for (const value of [[], {}]) {
      const fetchImpl = vi.fn<typeof fetch>(
        async () => new Response("{}", { status: 200 }),
      );

      await executeRequest({
        args: { ids: value },
        fetchImpl,
        parameterMap: { ids: { in: "query", name: "ids", style } },
        route: route({ method: "get" }),
        servers: [{ url: "https://api.example.com" }],
      });

      const [calledUrl] = fetchImpl.mock.calls[0]!;
      expect(new URL(calledUrl).search).toBe("");
    }
  },
);

test("a nested object form-body property (e.g. Stripe's metadata) bracket-expands instead of JSON-stringifying", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { metadata: { orderId: "o_123", userId: "u_456" } },
    bodyEncoding: "form",
    fetchImpl,
    parameterMap: { metadata: { in: "body", name: "metadata" } },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  const body = new URLSearchParams(calledInit!.body as string);
  expect(body.get("metadata[orderId]")).toBe("o_123");
  expect(body.get("metadata[userId]")).toBe("u_456");
});

test("an array-of-objects form-body property bracket-expands each item under key[]", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () => new Response("{}", { status: 200 }),
  );

  await executeRequest({
    args: { items: [{ id: "1" }, { id: "2" }] },
    bodyEncoding: "form",
    fetchImpl,
    parameterMap: { items: { in: "body", name: "items" } },
    route: route({ method: "post" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [, calledInit] = fetchImpl.mock.calls[0]!;
  const body = new URLSearchParams(calledInit!.body as string);
  expect(body.getAll("items[][id]")).toEqual(["1", "2"]);
});

test("a non-ok response throws with the status and body surfaced", async () => {
  const fetchImpl = vi.fn(
    async () => new Response("not found", { status: 404 }),
  );

  await expect(
    executeRequest({
      args: {},
      fetchImpl: fetchImpl as unknown as typeof fetch,
      parameterMap: {},
      route: route({}),
      servers: [{ url: "https://api.example.com" }],
    }),
  ).rejects.toThrow(/404/);
});

test("a null query, header or cookie value is left out like an undefined one", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { limit: 10, session: null, status: null, trace: null },
    fetchImpl,
    parameterMap: {
      limit: { in: "query", name: "limit" },
      session: { in: "cookie", name: "session" },
      status: { in: "query", name: "status" },
      trace: { in: "header", name: "x-trace" },
    },
    route: route({ path: "/pets" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl, calledInit] = fetchImpl.mock.calls[0]!;
  expect(calledUrl).toBe("https://api.example.com/pets?limit=10");
  const headers = new Headers(calledInit?.headers);
  expect(headers.has("x-trace")).toBe(false);
  expect(headers.has("cookie")).toBe(false);
});

test.each([
  {
    expected: "?ids=a&ids=b",
    label: "form array",
    mapping: {},
    value: ["a", null, "b"],
  },
  {
    expected: "?ids=a,b",
    label: "form array with explode: false",
    mapping: { explode: false },
    value: ["a", null, "b"],
  },
  {
    expected: "?a=1",
    label: "form object",
    mapping: {},
    value: { a: 1, b: null },
  },
  {
    expected: "?ids=a,1",
    label: "form object with explode: false",
    mapping: { explode: false },
    value: { a: 1, b: null },
  },
  {
    expected: "?ids=a%7Cb",
    label: "pipeDelimited array",
    mapping: { style: "pipeDelimited" },
    value: ["a", null, "b"],
  },
  {
    expected: "?ids%5Bgte%5D=1&ids%5Bin%5D=x",
    label: "deepObject object",
    mapping: { style: "deepObject" },
    value: { gte: 1, in: ["x", null], lte: null },
  },
])(
  "a null member of a $label query value is left out",
  async ({ expected, mapping, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { ids: value },
      fetchImpl,
      parameterMap: { ids: { in: "query", name: "ids", ...mapping } },
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).search).toBe(expected);
  },
);

test.each([
  {
    expected: "a,b",
    label: "array",
    mapping: {},
    value: ["a", null, "b"],
  },
  {
    expected: "a,1",
    label: "object",
    mapping: {},
    value: { a: 1, b: null },
  },
  {
    expected: "a=1",
    label: "object with explode: true",
    mapping: { explode: true },
    value: { a: 1, b: null },
  },
  {
    expected: '{"G":200},b',
    label: "array of objects",
    mapping: {},
    value: [{ G: 200, R: null }, null, "b"],
  },
])(
  "a null member of a $label header value is left out",
  async ({ expected, mapping, value }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { filter: value },
      fetchImpl,
      parameterMap: {
        filter: { in: "header", name: "X-Filter", ...mapping },
      },
      route: route({ path: "/pets" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const headers = new Headers(fetchImpl.mock.calls[0]![1]?.headers);
    expect(headers.get("x-filter")).toBe(expected);
  },
);

test("a JSON content query parameter is one JSON value, ignoring style and allowReserved", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const filter = { color: "brown", type: "dog" };

  await executeRequest({
    args: { filter },
    fetchImpl,
    parameterMap: {
      filter: {
        allowReserved: true,
        encoding: "json",
        explode: true,
        in: "query",
        name: "filter",
        style: "form",
      },
    },
    route: route({ method: "get", path: "/pets" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  const query = new URL(calledUrl).searchParams;
  expect(query.get("filter")).toBe(JSON.stringify(filter));
  expect(query.get("type")).toBeNull();
  expect(query.get("color")).toBeNull();
});

test("a JSON content query parameter sends null as JSON null", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

  await executeRequest({
    args: { filter: null },
    fetchImpl,
    parameterMap: {
      filter: { encoding: "json", in: "query", name: "filter" },
    },
    route: route({ method: "get", path: "/pets" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const [calledUrl] = fetchImpl.mock.calls[0]!;
  expect(new URL(calledUrl).searchParams.get("filter")).toBe("null");
});

test("a JSON content header and cookie are JSON text", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const filter = { type: "dog" };
  const json = JSON.stringify(filter);

  await executeRequest({
    args: { cookieFilter: filter, headerFilter: filter },
    fetchImpl,
    parameterMap: {
      cookieFilter: { encoding: "json", in: "cookie", name: "filter" },
      headerFilter: { encoding: "json", in: "header", name: "X-Filter" },
    },
    route: route({ path: "/pets" }),
    servers: [{ url: "https://api.example.com" }],
  });

  const headers = new Headers(fetchImpl.mock.calls[0]![1]?.headers);
  expect(headers.get("x-filter")).toBe(json);
  expect(headers.get("cookie")).toBe(`filter=${encodeURIComponent(json)}`);
});

test.each(["json", "array"] as const)(
  "a header with %s encoding round-trips Unicode through Fetch",
  async (kind) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
    const filter = { city: "東京", label: "café 📈" };

    await executeRequest({
      args: { filter: kind === "json" ? filter : [filter] },
      fetchImpl,
      parameterMap: {
        filter: {
          encoding: kind === "json" ? "json" : undefined,
          in: "header",
          name: "X-Filter",
        },
      },
      route: route({ path: "/items" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const headers = new Headers(fetchImpl.mock.calls[0]![1]?.headers);
    const value = headers.get("x-filter")!;
    expect(value).toMatch(/^[\x20-\x7e]+$/);
    expect(JSON.parse(value)).toEqual(filter);
  },
);

test("a JSON content path parameter is one encoded segment", async () => {
  const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));
  const filter = { path: "a/b" };

  await executeRequest({
    args: { filter },
    fetchImpl,
    parameterMap: {
      filter: { encoding: "json", in: "path", name: "filter" },
    },
    route: route({ path: "/pets/{filter}" }),
    servers: [{ url: "https://api.example.com" }],
  });

  expect(fetchImpl.mock.calls[0]![0]).toBe(
    `https://api.example.com/pets/${encodeURIComponent(JSON.stringify(filter))}`,
  );
});

// "café" in ISO-8859-1. `Response.text()` decodes every body as UTF-8.
const latin1Cafe = new Uint8Array([0x63, 0x61, 0x66, 0xe9]);

test.each([
  "text/plain; charset=iso-8859-1",
  "text/csv; charset=windows-1252",
  'text/plain; charset="ISO-8859-1"',
])(
  "decodes a text response with its declared charset: %s",
  async (contentType) => {
    const fetchImpl = vi.fn<typeof fetch>(
      async () =>
        new Response(latin1Cafe, { headers: { "content-type": contentType } }),
    );

    const result = await executeRequest({
      args: {},
      fetchImpl,
      parameterMap: {},
      route: route({ path: "/menu" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(result).toEqual({ text: "café" });
  },
);

test("decodes an error response with its declared charset", async () => {
  const fetchImpl = vi.fn<typeof fetch>(
    async () =>
      new Response(latin1Cafe, {
        headers: { "content-type": "text/plain; charset=iso-8859-1" },
        status: 500,
      }),
  );

  await expect(
    executeRequest({
      args: {},
      fetchImpl,
      parameterMap: {},
      route: route({ path: "/menu" }),
      servers: [{ url: "https://api.example.com" }],
    }),
  ).rejects.toThrow("GET /menu failed with 500: café");
});

const objectArray = [
  { G: 200, R: 100 },
  { G: 50, R: 150 },
];
// '{"G":200,"R":100}' and '{"G":50,"R":150}', percent-encoded.
const encodedObjects = [
  "%7B%22G%22%3A200%2C%22R%22%3A100%7D",
  "%7B%22G%22%3A50%2C%22R%22%3A150%7D",
];

test.each([true, false])(
  "a form query array of objects sends each object as JSON (explode: %s)",
  async (explode) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: objectArray },
      fetchImpl,
      parameterMap: { color: { explode, in: "query", name: "color" } },
      route: route({ path: "/colors" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const [calledUrl] = fetchImpl.mock.calls[0]!;
    expect(new URL(calledUrl).search).toBe(
      explode
        ? `?color=${encodedObjects[0]}&color=${encodedObjects[1]}`
        : `?color=${encodedObjects.join(",")}`,
    );
  },
);

test.each([
  { expected: `/colors/${encodedObjects.join(",")}`, style: undefined },
  { expected: `/colors/${encodedObjects.join(",")}`, style: "simple" },
  {
    expected: `/colors/.${encodedObjects.join(",")}`,
    explode: false,
    style: "label",
  },
  {
    expected: `/colors/.${encodedObjects.join(".")}`,
    explode: true,
    style: "label",
  },
  {
    expected: `/colors/;color=${encodedObjects.join(",")}`,
    explode: false,
    style: "matrix",
  },
  {
    expected: `/colors/;color=${encodedObjects.join(";color=")}`,
    explode: true,
    style: "matrix",
  },
] as const)(
  "a path array of objects sends each object as JSON: $style, explode $explode",
  async ({ expected, explode, style }) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { color: objectArray },
      fetchImpl,
      parameterMap: {
        color: { explode, in: "path", name: "color", style },
      },
      route: route({ path: "/colors/{color}" }),
      servers: [{ url: "https://api.example.com" }],
    });

    expect(fetchImpl.mock.calls[0]![0]).toBe(
      `https://api.example.com${expected}`,
    );
  },
);

test.each([true, false])(
  "a header array of objects sends each object as JSON (explode: %s)",
  async (explode) => {
    const fetchImpl = vi.fn<typeof fetch>(async () => new Response("{}"));

    await executeRequest({
      args: { filter: objectArray },
      fetchImpl,
      parameterMap: {
        filter: { explode, in: "header", name: "X-Filter" },
      },
      route: route({ path: "/items" }),
      servers: [{ url: "https://api.example.com" }],
    });

    const headers = new Headers(fetchImpl.mock.calls[0]![1]?.headers);
    expect(headers.get("x-filter")).toBe('{"G":200,"R":100},{"G":50,"R":150}');
  },
);
