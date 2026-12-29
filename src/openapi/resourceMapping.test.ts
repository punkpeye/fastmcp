import { expect, test } from "vitest";

import type { HttpRoute, OpenApiSchema } from "./types.js";

import {
  buildResourceMapping,
  isEligibleForResource,
} from "./resourceMapping.js";

function route(overrides: Partial<HttpRoute>): HttpRoute {
  return {
    deprecated: false,
    method: "get",
    parameters: [],
    path: "/pets/{petId}",
    tags: [],
    ...overrides,
  };
}

test("a route with only path/query parameters is eligible", () => {
  expect(
    isEligibleForResource(
      route({
        parameters: [
          {
            in: "path",
            name: "petId",
            required: true,
            schema: { type: "integer" },
          },
          { in: "query", name: "verbose", schema: { type: "boolean" } },
        ],
      }),
    ),
  ).toBe(true);
});

test("a header parameter makes a route ineligible", () => {
  expect(
    isEligibleForResource(
      route({
        parameters: [
          { in: "header", name: "x-api-key", schema: { type: "string" } },
        ],
      }),
    ),
  ).toBe(false);
});

test("a cookie parameter makes a route ineligible", () => {
  expect(
    isEligibleForResource(
      route({
        parameters: [
          { in: "cookie", name: "session", schema: { type: "string" } },
        ],
      }),
    ),
  ).toBe(false);
});

test.each(["path", "query"] as const)(
  "array and nullable array %s parameters make a route ineligible",
  (location) => {
    for (const type of ["array", ["array", "null"]]) {
      expect(
        isEligibleForResource(
          route({
            parameters: [
              {
                in: location,
                name: "tags",
                schema: { items: { type: "string" }, type },
              },
            ],
          }),
        ),
      ).toBe(false);
    }
  },
);

test.each(["path", "query"] as const)(
  "an untyped array or object %s parameter makes a route ineligible",
  (location) => {
    for (const schema of [
      { items: { type: "string" } },
      { prefixItems: [{ type: "string" }] },
      { properties: { status: { type: "string" } } },
      { patternProperties: { "^x-": { type: "string" } } },
      { additionalProperties: { type: "string" } },
    ]) {
      expect(
        isEligibleForResource(
          route({
            parameters: [{ in: location, name: "filter", schema }],
          }),
        ),
      ).toBe(false);
    }
  },
);

test.each(["path", "query"] as const)(
  "a referenced array %s parameter makes a route ineligible",
  (location) => {
    expect(
      isEligibleForResource(
        route({
          parameters: [
            {
              in: location,
              name: "tags",
              schema: { $ref: "#/components/schemas/Tags" },
            },
          ],
        }),
        { Tags: { items: { type: "string" }, type: "array" } },
      ),
    ).toBe(false);
  },
);

test.each(["path", "query"] as const)(
  "object and nullable object %s parameters make a route ineligible",
  (location) => {
    for (const schema of [
      { type: "object" },
      { nullable: true, type: "object" },
      { type: ["object", "null"] },
    ]) {
      expect(
        isEligibleForResource(
          route({
            parameters: [{ in: location, name: "filter", schema }],
          }),
        ),
      ).toBe(false);
    }
  },
);

test.each(["path", "query"] as const)(
  "referenced object %s parameters make a route ineligible",
  (location) => {
    for (const name of ["Filter", "FilterAlias", "NullableFilter"]) {
      expect(
        isEligibleForResource(
          route({
            parameters: [
              {
                in: location,
                name: "filter",
                schema: { $ref: `#/components/schemas/${name}` },
              },
            ],
          }),
          {
            Filter: { type: "object" },
            FilterAlias: { $ref: "#/components/schemas/Filter" },
            NullableFilter: { type: ["object", "null"] },
          },
        ),
      ).toBe(false);
    }
  },
);

test.each(["allOf", "anyOf", "oneOf"] as const)(
  "%s array/object parameters make a route ineligible",
  (composition) => {
    for (const location of ["path", "query"] as const) {
      for (const type of ["array", "object"]) {
        for (const schema of [
          { [composition]: [{ type }] },
          { [composition]: [{ $ref: "#/components/schemas/Value" }] },
        ]) {
          expect(
            isEligibleForResource(
              route({ parameters: [{ in: location, name: "value", schema }] }),
              { Value: { type } },
            ),
          ).toBe(false);
        }
      }
    }
  },
);

test.each(["allOf", "anyOf", "oneOf"] as const)(
  "%s scalar parameters remain eligible",
  (composition) => {
    expect(
      isEligibleForResource(
        route({
          parameters: [
            {
              in: "query",
              name: "value",
              schema: { [composition]: [{ $ref: "#/components/schemas/Id" }] },
            },
          ],
        }),
        { Id: { type: "string" } },
      ),
    ).toBe(true);
  },
);

test.each([undefined, "object", "array"])(
  "nested compositions terminate on cycles and still detect %s branches",
  (type) => {
    const choices: OpenApiSchema[] = [{ $ref: "#/$defs/Value" }];
    if (type) choices.push({ type });
    expect(
      isEligibleForResource(
        route({
          parameters: [
            {
              in: "query",
              name: "value",
              schema: { $ref: "#/components/schemas/Value" },
            },
          ],
        }),
        { Value: { allOf: [{ anyOf: [{ oneOf: choices }] }] } },
      ),
    ).toBe(type === undefined);
  },
);

test("an empty parameterMap produces a static resource", () => {
  const mapping = buildResourceMapping(
    route({ path: "/pets" }),
    "listPets",
    {},
    undefined,
  );
  expect(mapping).toEqual({ kind: "resource", uri: "openapi://listPets/pets" });
});

test("path-only parameters produce a resource template reusing the OpenAPI path verbatim", () => {
  const mapping = buildResourceMapping(
    route({ path: "/pets/{petId}" }),
    "getPetById",
    { petId: { in: "path", name: "petId" } },
    ["petId"],
  );
  expect(mapping).toEqual({
    args: [{ name: "petId", required: true }],
    kind: "template",
    uriTemplate: "openapi://getPetById/pets/{petId}",
  });
});

test("query-only parameters append an RFC 6570 query-expansion segment", () => {
  const mapping = buildResourceMapping(
    route({ path: "/pets" }),
    "findPets",
    { status: { in: "query", name: "status" } },
    undefined,
  );
  expect(mapping).toEqual({
    args: [{ name: "status", required: false }],
    kind: "template",
    uriTemplate: "openapi://findPets/pets{?status}",
  });
});

test("path and query parameters combine, path substitution first", () => {
  const mapping = buildResourceMapping(
    route({ path: "/pets/{petId}/photos" }),
    "getPetPhotos",
    {
      petId: { in: "path", name: "petId" },
      size: { in: "query", name: "size" },
    },
    ["petId"],
  );
  expect(mapping).toEqual({
    args: [
      { name: "petId", required: true },
      { name: "size", required: false },
    ],
    kind: "template",
    uriTemplate: "openapi://getPetPhotos/pets/{petId}/photos{?size}",
  });
});

test("a collision-suffixed flat key rewrites the specific path variable it replaced", () => {
  // e.g. a path param "id" colliding with a query param also named "id" —
  // buildFlatSchema would have suffixed the path one to "id__path".
  const mapping = buildResourceMapping(
    route({ path: "/items/{id}" }),
    "getItem",
    {
      id__path: { in: "path", name: "id" },
      id__query: { in: "query", name: "id" },
    },
    ["id__path"],
  );
  expect(mapping.kind).toBe("template");
  expect((mapping as { uriTemplate: string }).uriTemplate).toBe(
    "openapi://getItem/items/{id__path}{?id__query}",
  );
});

test("a collision-suffixed flat key rewrites every occurrence of a repeated path variable", () => {
  // e.g. /accounts/{id}/mirrors/{id} where "id" also collides with a query
  // param named "id" — buildFlatSchema would have suffixed the path one to
  // "id__path". Both occurrences of {id} must be rewritten, not just the
  // first.
  const mapping = buildResourceMapping(
    route({ path: "/accounts/{id}/mirrors/{id}" }),
    "getMirror",
    {
      id__path: { in: "path", name: "id" },
      id__query: { in: "query", name: "id" },
    },
    ["id__path"],
  );
  expect(mapping.kind).toBe("template");
  expect((mapping as { uriTemplate: string }).uriTemplate).toBe(
    "openapi://getMirror/accounts/{id__path}/mirrors/{id__path}{?id__query}",
  );
});

test.each(["object", "string"] as const)(
  "a parameter declared with application/json content (%s) is not a resource",
  (type) => {
    expect(
      isEligibleForResource(
        route({
          parameters: [
            {
              content: {
                "application/json": {
                  schema:
                    type === "object"
                      ? {
                          properties: { type: { type: "string" } },
                          type: "object",
                        }
                      : { type: "string" },
                },
              },
              in: "query",
              name: "filter",
            },
          ],
        }),
      ),
    ).toBe(false);
  },
);

test("a generated alias is not rewritten as a later literal path parameter", () => {
  // With both names in path and query, buildFlatSchema gives `a` the alias
  // `a__path` and the literal `a__path` the alias `a__path__path`. Rewriting
  // one parameter at a time would then turn both occurrences into
  // `{a__path__path}`, leaving the `a__path` argument without a placeholder.
  const mapping = buildResourceMapping(
    route({ path: "/x/{a}/{a__path}" }),
    "getX",
    {
      a__path: { in: "path", name: "a" },
      a__path__path: { in: "path", name: "a__path" },
      a__path__query: { in: "query", name: "a__path" },
      a__query: { in: "query", name: "a" },
    },
    ["a__path", "a__path__path"],
  );
  expect(mapping.kind).toBe("template");
  expect((mapping as { uriTemplate: string }).uriTemplate).toBe(
    "openapi://getX/x/{a__path}/{a__path__path}{?a__path__query,a__query}",
  );
});

test("query parameters use {&...} continuation when the path already has a query string", () => {
  const queryOnly = buildResourceMapping(
    route({ path: "/?Action=DescribeUsers" }),
    "describeUsers",
    {
      limit: { in: "query", name: "limit" },
      offset: { in: "query", name: "offset" },
    },
    undefined,
  );
  expect(queryOnly).toEqual({
    args: [
      { name: "limit", required: false },
      { name: "offset", required: false },
    ],
    kind: "template",
    uriTemplate: "openapi://describeUsers/?Action=DescribeUsers{&limit,offset}",
  });

  const pathAndQuery = buildResourceMapping(
    route({ path: "/items/{id}?type=book" }),
    "getBook",
    {
      fields: { in: "query", name: "fields" },
      id: { in: "path", name: "id" },
    },
    ["id"],
  );
  expect(pathAndQuery).toEqual({
    args: [
      { name: "fields", required: false },
      { name: "id", required: true },
    ],
    kind: "template",
    uriTemplate: "openapi://getBook/items/{id}?type=book{&fields}",
  });
});
