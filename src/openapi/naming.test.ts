import { expect, test } from "vitest";

import type { HttpRoute } from "./types.js";

import { generateNames, uniqueName } from "./naming.js";

function route(overrides: Partial<HttpRoute>): HttpRoute {
  return {
    deprecated: false,
    method: "get",
    parameters: [],
    path: "/x",
    tags: [],
    ...overrides,
  };
}

test("uses operationId, slugified", () => {
  const names = generateNames(
    [route({ operationId: "list Pets!" })],
    undefined,
  );
  expect([...names.values()]).toEqual(["list_Pets"]);
});

test("mcpNames overrides operationId", () => {
  const names = generateNames([route({ operationId: "listPets" })], {
    listPets: "getAllPets",
  });
  expect([...names.values()]).toEqual(["getAllPets"]);
});

test("strips FastAPI-style __ suffixes from operationId", () => {
  const names = generateNames(
    [route({ operationId: "get_user__users__get" })],
    undefined,
  );
  expect([...names.values()]).toEqual(["get_user"]);
});

test("falls back to method_path when there is no operationId or summary", () => {
  const names = generateNames(
    [route({ method: "get", path: "/pets/{id}" })],
    undefined,
  );
  expect([...names.values()]).toEqual(["get_pets_id"]);
});

test("a summary with no usable characters falls back to method_path", () => {
  const names = generateNames(
    [
      route({ method: "get", path: "/users", summary: "获取用户列表" }),
      route({ method: "post", path: "/users", summary: "创建用户" }),
      route({ method: "get", path: "/orders", summary: "Список заказов" }),
    ],
    undefined,
  );
  expect([...names.values()]).toEqual([
    "get_users",
    "post_users",
    "get_orders",
  ]);
});

test("an operationId with no usable characters falls back to the summary, then to method_path", () => {
  const names = generateNames(
    [
      route({ operationId: "用户列表", path: "/users", summary: "List users" }),
      route({ operationId: "创建用户", path: "/orders", summary: "创建" }),
    ],
    undefined,
  );
  expect([...names.values()]).toEqual(["List_users", "get_orders"]);
});

test("mcpNames still overrides an operationId with no usable characters", () => {
  const names = generateNames([route({ operationId: "用户列表" })], {
    用户列表: "listUsers",
  });
  expect([...names.values()]).toEqual(["listUsers"]);
});

test("collisions get a numeric suffix", () => {
  const routes = [
    route({ operationId: "listPets", path: "/v1/pets" }),
    route({ operationId: "listPets", path: "/v2/pets" }),
    route({ operationId: "listPets", path: "/v3/pets" }),
  ];
  const names = generateNames(routes, undefined);
  expect([...names.values()]).toEqual(["listPets", "listPets_2", "listPets_3"]);
});

test("a collision is checked against the final name, not just the base — a spec whose own operationId already looks auto-suffixed never produces a duplicate", () => {
  const routes = [
    route({ operationId: "foo", path: "/1" }),
    route({ operationId: "foo_2", path: "/2" }),
    route({ operationId: "foo", path: "/3" }),
  ];
  const names = [...generateNames(routes, undefined).values()];
  expect(names).toEqual(["foo", "foo_2", "foo_3"]);
  expect(new Set(names).size).toBe(3);
});

test("a collision suffix never pushes the name past 56 characters", () => {
  const longId = "a".repeat(80);
  const routes = [
    route({ operationId: longId, path: "/1" }),
    route({ operationId: longId, path: "/2" }),
    route({ operationId: longId, path: "/3" }),
  ];
  const names = [...generateNames(routes, undefined).values()];
  expect(new Set(names).size).toBe(3);

  for (const name of names) {
    expect(name.length).toBeLessThanOrEqual(56);
  }
});

test.each<Record<string, string>>([{}, { listPets: "getAllPets" }])(
  "ignores Object.prototype properties in mcpNames %j",
  (mcpNames) => {
    const routes = ["toString", "constructor", "valueOf", "listPets"].map(
      (operationId) => route({ operationId }),
    );
    expect([...generateNames(routes, mcpNames).values()]).toEqual([
      "toString",
      "constructor",
      "valueOf",
      mcpNames.listPets ?? "listPets",
    ]);
  },
);

test("ignores inherited string overrides and keeps suffix stripping and collisions", () => {
  const mcpNames = Object.create({ listPets__get: "inheritedName" }) as Record<
    string,
    string
  >;
  const routes = [
    route({ operationId: "listPets__get" }),
    route({ operationId: "listPets" }),
  ];
  expect([...generateNames(routes, mcpNames).values()]).toEqual([
    "listPets",
    "listPets_2",
  ]);
});

test("honors own overrides for Object.prototype property names", () => {
  const routes = ["toString", "constructor", "valueOf"].map((operationId) =>
    route({ operationId }),
  );
  const mcpNames = {
    constructor: "create Widget!",
    toString: "describe Widget!",
    valueOf: "get Value!",
  };
  expect([...generateNames(routes, mcpNames).values()]).toEqual([
    "describe_Widget",
    "create_Widget",
    "get_Value",
  ]);
});

test("uniqueName returns the base unchanged when it is free", () => {
  expect(uniqueName("ping", () => false)).toBe("ping");
});

test("uniqueName walks _2, _3, ... past taken names", () => {
  const taken = new Set(["ping", "ping_2"]);
  expect(uniqueName("ping", (candidate) => taken.has(candidate))).toBe(
    "ping_3",
  );
});

test("uniqueName suffixes the whole name, keeping a trailing number", () => {
  const taken = new Set(["foo_2"]);
  expect(uniqueName("foo_2", (candidate) => taken.has(candidate))).toBe(
    "foo_2_2",
  );
});

test("a duplicate name ending in a number does not rename a later one", () => {
  const routes = [
    route({ operationId: "Step 2", path: "/a" }),
    route({ operationId: "Step 2", path: "/b" }),
    route({ operationId: "Step 3", path: "/c" }),
  ];
  expect([...generateNames(routes, undefined).values()]).toEqual([
    "Step_2",
    "Step_2_2",
    "Step_3",
  ]);
});

test("a name truncated at the cap does not end with an underscore", () => {
  const routes = [
    route({ operationId: `${"a".repeat(50)} b`, path: "/1" }),
    route({ operationId: `${"a".repeat(50)} b`, path: "/2" }),
  ];
  const names = [...generateNames(routes, undefined).values()];
  expect(names).toEqual(["a".repeat(50), `${"a".repeat(50)}_2`]);
});

test("uniqueName never pushes a capped name past 56 characters", () => {
  const longName = `${"a".repeat(51)}_1234`;
  expect(longName.length).toBe(56);
  const taken = new Set([longName]);
  const name = uniqueName(longName, (candidate) => taken.has(candidate));
  expect(name).toBe(`${"a".repeat(51)}_2`);
  expect(name.length).toBeLessThanOrEqual(56);
});
