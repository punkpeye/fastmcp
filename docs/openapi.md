# OpenAPI to MCP

`fromOpenAPI()` (`fastmcp/openapi`) converts an OpenAPI 3.x document into a FastMCP server, turning each operation into a tool.

## Table of Contents

- [Basic Usage](#basic-usage)
- [Choosing which operations become tools](#choosing-which-operations-become-tools)
- [GET → resources](#get--resources)
- [Structured output](#structured-output)
- [Query and form-body serialization](#query-and-form-body-serialization)
- [Path parameter serialization](#path-parameter-serialization)
- [Header parameter serialization](#header-parameter-serialization)
- [Options](#options)
- [Authentication](#authentication)
- [Adding to an existing server](#adding-to-an-existing-server)
- [Known limitations](#known-limitations)

## Basic Usage

```typescript
import { fromOpenAPI } from "fastmcp/openapi";

const server = await fromOpenAPI({
  spec: "https://petstore3.swagger.io/api/v3/openapi.json",
  include: (operation) => operation.tags.includes("pet"),
});

await server.start({ transportType: "stdio" });
```

`spec` accepts a URL, a local file path, or an already-parsed OpenAPI document (JSON or YAML). Passing a URL or file path — rather than an object you fetched and parsed yourself — is what lets external `$ref`s (multi-file specs) and a relative `servers[0].url` resolve correctly, since both are resolved relative to that value.

Path Item `$ref`s are supported too: when multiple paths share a definition, each remains a separate tool or resource at its own path.

Generated tools forward the call's cancellation signal to `fetch`, so cancelling a tool call or closing its session aborts the HTTP request and response-body reading. A custom `fetch` implementation must honor `RequestInit.signal` for this to work. Aborting a request does not undo work the API has already performed; resource reads do not receive a cancellation signal.

Each operation uses the first server in its nearest non-empty `servers` array: operation, then path, then document. Server variables use their defaults as literal text: a default that itself contains `{name}` is not substituted again. Relative URLs resolve against the spec URL. When none of them lists a server, the OpenAPI default `/` applies, which resolves to the root of the spec URL's host; pass `baseUrl` when the spec is hosted somewhere other than the API it describes. An explicit `baseUrl` overrides this selection for every generated tool or resource. A query string on the resolved URL stays on the request and is combined with the operation's own query parameters. A slash at the end of a query value stays part of that value; only a slash at the end of the path is removed so the operation path can be appended. A fragment, on the resolved URL or in an operation path such as Box's `/files/{file_id}#get_shared_link`, is dropped.

Tool inputs combine path, query, header, cookie, and body fields. If a parameter name is shared across locations or with a body property, it becomes `{name}__{location}`; body properties keep their names. If that generated alias is already occupied, `_2`, `_3`, and so on are appended until it is unique. These aliases only affect MCP input names; HTTP requests still use the original parameter and body names. Header parameters named `Accept`, `Content-Type` or `Authorization` are ignored, as the OpenAPI specification requires, so they never become tool inputs; set those headers through the `headers` option.

A top-level parameter or flattened body property named `__proto__` also receives an alias, because the schema validator does not validate that literal property name. For example, a path parameter becomes `__proto____path` and a body property becomes `__proto____body`; occupied aliases receive the same numeric suffixes. The HTTP field name remains `__proto__`. This does not rename properties inside nested or whole-body schemas.

A parameter declared with JSON `content` instead of `schema` takes that media type's schema as its input and is sent as one JSON value: percent-encoded in a path, query or cookie, and as-is in a header. JSON here is `application/json` or a `+json` suffix such as `application/vnd.api+json`; an exact `application/json` entry wins when both are present. `style`, `explode` and `allowReserved` don't apply to it, and a `null` is sent as JSON `null`. A parameter declared with any other media type, such as `application/xml` or `text/plain`, stays a plain string input, sent as given.

HEAD operations become tools too. Like GET, they ignore any declared request body because `fetch` cannot send one. HEAD responses remain empty text results without an `outputSchema`, even when the spec declares a JSON response schema.

## Choosing which operations become tools

Turning every operation in a large spec into a tool produces a tool list most MCP clients can't work with well. There is no way to make this fully automatic, so `fromOpenAPI` asks you to choose:

```typescript
const server = await fromOpenAPI({
  spec: "https://api.example.com/openapi.json",
  include: (operation) => operation.tags.includes("orders"),
  exclude: (operation) => operation.operationId === "deleteAllOrders",
});
```

`include`/`exclude` receive an `OperationSummary` (`{ deprecated, method, operationId, path, tags }`). Deprecated operations are excluded by default.

If neither `include`/`exclude` nor `maxTools` is given and the spec still produces more than 40 operations, `fromOpenAPI` throws instead of silently generating a wall of tools. Pass `maxTools` to raise that limit explicitly once you've decided that's really what you want.

## GET → resources

Pass `resources: true` to map an eligible `GET` operation to an MCP resource (no parameters) or resource template (path and/or query parameters) instead of a tool:

```typescript
const server = await fromOpenAPI({
  spec: "https://petstore3.swagger.io/api/v3/openapi.json",
  include: (operation) => operation.tags.includes("pet"),
  resources: true,
});
```

`getPetById` (`GET /pet/{petId}`) becomes a resource template at `openapi://getPetById/pet/{petId}`, readable via `client.readResource({ uri: "openapi://getPetById/pet/10" })`. A `GET` with no parameters at all becomes a static resource.

A `GET` stays a tool instead — even with `resources: true` — when:

- it has any `header` or `cookie` parameter (these can't be expressed in a resource URI, and resource reads have no per-call side channel for them), or
- a path or query parameter's MCP input name (after any collision suffix) contains URI template syntax: whitespace, `{`, `}`, `,`, `*`, `:`, `=`, `&` or `#`, or a leading `+`, `.`, `/`, `;`, `?`, `!`, `@` or `|` (for example `sort,order` or `item:id`; names such as `api-version` or `page[size]` stay in the template), or
- any of its path/query parameters is array-typed, including component schema references and nullable arrays (OpenAPI's array query serialization and RFC 6570's don't match), or
- any of its path/query parameters is object-typed, including component schema references and nullable objects (the URI template parser does not preserve the object shape needed for OpenAPI serialization), or
- any of its path/query parameters is declared with `content` instead of `schema` (the URI template parser cannot rebuild the JSON value such a parameter is sent as).

Array/object types inside `allOf`, `anyOf`, and `oneOf` branches, including nested compositions and component references, also keep the operation as a tool. Scalar-only compositions remain eligible for resources.

This means a "get by ID" style endpoint typically becomes a resource template, while a "search/filter" endpoint with array- or object-valued query parameters typically stays a tool — which tends to match how each is actually used.

There's no per-operation override for this — an eligible `GET` always maps to a resource when `resources: true`; use `exclude` if you want a specific one to stay a tool instead of being generated at all.

Eligibility checks the request shape, not the response's content type. Resource reads use the HTTP response's `Content-Type`: binary responses (for example, images, PDFs and `application/octet-stream`) return a base64-encoded `blob` with that media type, preserving the original bytes. Static resources, resource templates and `embedded()` all support these results.

`text/*`, JSON, XML, YAML (including `+json`, `+xml` and `+yaml` media types), JavaScript, ECMAScript and form-urlencoded responses retain their existing text handling. JSON detection continues to accept any media type containing `json`, including `application/x-json` and `application/x-ndjson`; common `x-` XML/YAML/JavaScript/ECMAScript aliases also stay textual. Responses without a `Content-Type` keep the existing text/JSON detection; binary endpoints must send a suitable `Content-Type`. Tool responses retain their existing text/structured-output handling.

Cancelling a resource read or closing its MCP connection aborts the upstream HTTP request. When a tool passes its context to `embedded()`, the HTTP request follows that tool's cancellation signal.

## Structured output

When every declared `2xx` response has a usable JSON object schema (`application/json`, or a media type with a `+json` suffix such as `application/vnd.api+json`), its tool is given an `outputSchema`, and a successful call returns `structuredContent` (the parsed response object) instead of just a text blob — so an agent can consume typed fields directly rather than parsing JSON out of a string. `allOf` and `anyOf` count when every branch is an object, including a branch reached through a component `$ref`. A branch that is not an object, a schema that only lists `properties` without `type: object`, and `oneOf` keep the tool on plain text: a response that matches more than one `oneOf` branch, as overlapping discriminated branches often do, fails validation.

When an operation declares several success statuses or several JSON media types for one status, their object schemas are combined with `anyOf`. For example, a `200` response can return either `application/geo+json` or `application/ld+json`. If a success response has no JSON representation or any declared JSON media type lacks a usable object schema, the tool keeps plain-text output. This includes operations that explicitly declare `204` or `205`: these responses cannot carry a body even when the spec lists a JSON schema for them.

The response is checked against the advertised schema _before_ being returned as structured content. When a tool has an `outputSchema` but the response doesn't match, isn't a JSON object, is served as `text/plain`, or has an empty body, the call returns a tool error (`isError: true`) containing the response text. This keeps the response visible to clients that validate calls against the advertised schema. Tools without an `outputSchema` keep returning plain-text successes; for example, an array-typed response schema is never wired to `outputSchema` in the first place.

A JavaScript number holds integers exactly only up to 2^53. When a JSON response has an integer that would be rounded, such as a 64-bit ID, the text of a tool result or resource is the response body as the API sent it rather than a reformatted copy, so read such values from the text: `structuredContent` holds the rounded number.

Properties marked `writeOnly: true` are not required in responses, including nested objects, component schemas, and an `allOf` branch that carries the annotation. Their request-side requirements remain unchanged; `readOnly` properties remain required in responses when the schema declares them so. A `required` name is dropped the same way when the property itself lives in an `allOf` branch or a `$ref`, not beside that list. A `oneOf` or `anyOf` branch does not mark the whole property, unless the only other branch is `null`.

In OpenAPI 3.0, `nullable: true` on a property, array item or component schema next to `$ref`, `allOf`, `anyOf` or `oneOf` also accepts `null`, in requests and responses. Some generators write a nullable reference this way.

An operation whose response schema is unusually large (more than 50 transitively-referenced component schemas — real for some "core" resource objects in large APIs) doesn't get `outputSchema` wired at all, both to keep `tools/list` fast and because a schema that large has limited practical value as structured output anyway.

## Query and form-body serialization

Query parameters are serialized according to their declared `style`:

- `deepObject` (e.g. Stripe's `created[gte]=...`, `expand[]=...` filters) expands as bracket-notation pairs.
- `spaceDelimited` / `pipeDelimited` array values join into a single space- or pipe-separated value, and object values join their keys and values in turn, such as `R|100|G|200` (decoded value).
- `form` (the default when no style is declared) uses repeated keys for arrays — `tag=a&tag=b` — and property pairs for objects — `R=100&G=200`. With `explode: false`, arrays use a single comma-separated value, such as `fields=id,name`, and objects use alternating keys and values, such as `color=R,100,G,200`. Each item, key, and value is URL-encoded before the comma is added; empty form-style arrays and objects are omitted.

Query parameters with `allowReserved: true` preserve query-safe reserved characters such as `/`, `:`, `?`, and `,`, plus existing percent-encoded triples (`%2F` stays `%2F`). Raw `[]#&=+` remain encoded to preserve the query structure and values; HTTP(S) URL serialization also encodes apostrophes. Other unsafe characters and Unicode are percent-encoded. Parameter names and query parameters with `allowReserved: false` or no flag keep their existing encoding.

For form-style query arrays and objects, `explode` defaults to `true`. Form-body encoding is unchanged by this flag.

With `explode: false`, a comma inside an item is percent-encoded and the separator stays a comma. `["x,y", "z"]` is sent as `fields=x%2Cy,z`, and `{ "a,b": "c" }` as `color=a%2Cb,c`. Split on commas that are not percent-encoded, then decode each piece. `spaceDelimited` and `pipeDelimited` separators are encoded exactly like a space or pipe inside a value, so those styles cannot tell a delimiter in the data from a separator.

Nested values inside an exploded `form` query object are expanded under their own property name, matching exploded form bodies: `range: { gte: 2 }` becomes `range[gte]=2`, `tags: ["a", "b"]` becomes `tags=a&tags=b`, and an empty nested array is omitted. With `explode: false`, `spaceDelimited`, or `pipeDelimited`, nested object or array property values are sent as JSON. Use `deepObject` when the top-level parameter name itself must wrap every key (`filter[range][gte]=2`).

OpenAPI defines no style serialization for an array of objects, so each object item is sent as JSON, as Swagger UI does. `[{ "R": 100 }, { "R": 150 }]` becomes `color={"R":100}&color={"R":150}` in a form query (decoded value), and `{"R":100},{"R":150}` in a simple-style path (percent-encoded) or header. `deepObject` keeps its bracket notation.

Cookie arrays and objects follow `explode`, which defaults to `true`: an array is repeated cookies (`color=blue; color=black`) and an object is one cookie per property (`R=100; G=200`). With `explode: false` either is one comma-separated cookie (`color=blue,black`, `color=R,100,G,200`). An empty array or object is omitted, and a null member is left out. Form-style values (the default) are percent-encoded, leaving only letters, digits and `-._~` as they are, so a value such as `a; b=c` is sent as `a%3B%20b%3Dc` and cannot add a cookie of its own, and a comma inside an item is not another separator. With OpenAPI 3.2 `style: cookie` each value is sent as given, already escaped by the caller, and a value or key holding `;` or `,` is refused.

Request bodies get the same bracket-notation treatment for nested objects/arrays (e.g. Stripe's `metadata[key]=value`) when form-urlencoded, unless that field's `encoding` object says otherwise. With `style: form`, `explode` defaults to `true`, so an object such as `filter: { active: false, name: "A&B" }` becomes `active=false&name=A%26B`. Setting only `explode: true` has the same effect. A nested object or array inside it is expanded under its own name, as a field of its own would be, so `range: { gte: 2 }` becomes `range[gte]=2`. `explode: false` sends one comma-separated value (`id=a%2Cb,c`, so a comma inside an item stays distinct from the separator). `style: pipeDelimited`, `spaceDelimited`, or `deepObject` uses that style for the field. With a JSON `contentType` and no `style`, `explode` or `allowReserved`, an object is sent as JSON text: `address: { city: "Oslo" }` becomes `address={"city":"Oslo"}` (decoded value). An array sends one value per item, and a string is sent as given. A media type with parameters, such as `application/x-www-form-urlencoded; charset=utf-8`, is recognized. Fields without an `encoding` entry keep the bracket expansion. A null field, array item or object member of a form-urlencoded body is left out, as it is in a query, rather than sent as the string `"null"`.

Required flattened JSON request bodies are sent as `{}` when no body properties are supplied. A required `application/json` body without a schema also sends `{}`. Required form-urlencoded bodies with no submitted fields are sent as an empty form with `Content-Type: application/x-www-form-urlencoded`. Omitted optional bodies remain absent.

JSON request bodies with top-level `$ref`, `allOf`, `anyOf`, or `oneOf` are exposed as a single `body` argument, even when they also declare their own `properties`. Call these tools with `{ body: { ... } }`: this preserves the referenced or composed fields and validation rules along with any sibling constraints. Ordinary flat JSON objects keep their existing mapping.

Nullable JSON objects (`type: object` with `nullable: true` in OpenAPI 3.0 or `type: ["object", "null"]` in 3.1) also use a single `body` argument. Pass `{ body: null }` to send JSON `null` or `{ body: { name: "lamp" } }` to send an object. Omitting `body` sends no request body and is allowed only when the request body is optional.

In OpenAPI 3.1, a form-urlencoded object with `properties` or `required` alongside a `$ref` also uses a single `body` argument. For example, if the referenced schema declares `id` and the sibling adds `label`, pass `{ body: { id: "W1", label: "lamp" } }`. The HTTP request still sends `id=W1&label=lamp`. `body` has to be an object, even when the schema leaves out `type` or allows `null`. Bare references and OpenAPI 3.0 forms keep their flat arguments.

JSON bodies with nonempty `patternProperties`, `propertyNames` set to `false` or a nonempty schema, nonempty `dependencies`, `dependentRequired`, or `dependentSchemas`, an `if` condition, a `not` schema, `minProperties`, `maxProperties`, `additionalProperties: true`, an `additionalProperties` schema, or `unevaluatedProperties` set to `true` or a schema also use `{ body: { ... } }`, including bodies with named `properties`. For example, a body with a required `name` and integer values for keys matching `^x-` accepts `{ body: { name: "lamp", "x-stock": 5 } }`. An OpenAPI 3.0 body that requires `cvc` only when `card` is present keeps that rule, so the agent can send `{ body: { name: "lamp", card: "4242", cvc: "123" } }` and a card without `cvc` is rejected before the request. `unevaluatedProperties: false` still flattens, like `additionalProperties: false`. The body schema determines whether keys outside those patterns and named properties are allowed. Non-nullable JSON objects with only named properties and no explicit catchall, condition, property name or count constraint, dependent schema, or `not` use flat arguments.

For optional JSON and form-urlencoded bodies, required body properties are enforced only when at least one body field is supplied. Omitting all body fields leaves the body absent; supplying only some required fields is rejected. Path, query, header, and cookie requirements still apply independently.

## Path parameter serialization

Flat object path parameters support `style: simple`, including the path default when `style` is omitted. With `{ R: 100, G: 200, B: 150 }`, `explode: false` (the default) produces `R,100,G,200,B,150`; `explode: true` produces `R=100,G=200,B=150`.

Each property key and scalar value is percent-encoded separately before adding the comma and equals-sign separators. For example, `{ "x,y": "a/b=c" }` becomes `x%2Cy,a%2Fb%3Dc`, or `x%2Cy=a%2Fb%3Dc` when exploded. Empty objects expand to an empty path value.

Simple-style arrays also encode each item separately, then join them with commas, for either `explode` value. For example, `["blue,green", "red/white"]` becomes `blue%2Cgreen,red%2Fwhite`, preserving the difference between a comma inside an item and a separator. Empty arrays expand to an empty path value. Scalar path parameters keep their existing encoding.

`style: label` and `style: matrix` follow the OpenAPI style examples. For a parameter named `color`, `"blue"` becomes `.blue` or `;color=blue`; `["blue", "black"]` becomes `.blue,black` or `;color=blue,black`, and with `explode: true` `.blue.black` or `;color=blue;color=black`; `{ R: 100, G: 200 }` becomes `.R,100,G,200` or `;color=R,100,G,200`, and with `explode: true` `.R=100.G=200` or `;R=100;G=200`. Items, keys and values are percent-encoded one at a time, as for `simple`. An empty array or object expands to nothing.

Nested object/array properties remain unsupported for every path style: these objects are still sent as the literal string `"[object Object]"`.

## Header parameter serialization

Flat object header parameters support `style: simple`, the default for headers. `{ R: 100, G: 200 }` is sent as `R,100,G,200`, or `R=100,G=200` with `explode: true`.

Keys and values are sent as given, like scalar and array headers: OpenAPI 3.2 rules out percent-encoding a header value. A `,` or `=` inside a key or value is therefore not escaped separately from the separators; `{ "x,y": "a/b=c" }` is sent as `x,y,a/b=c`. Empty objects produce an empty header value.

Scalar and array headers retain their existing string conversion. Nested objects/arrays inside header objects and non-simple styles remain unsupported and retain the `"[object Object]"` fallback. Static or callback-provided `headers` values are unchanged.

## Options

| Option      | Type                                                       | Description                                                                                |
| ----------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `spec`      | `string \| object`                                         | Required. A URL, file path, or parsed OpenAPI document.                                    |
| `name`      | `string`                                                   | Name for a newly-created server. Defaults to the spec's `info.title`, or "OpenAPI Server". |
| `version`   | `` `${number}.${number}.${number}` ``                      | Version for a newly-created server. Defaults to `"1.0.0"`.                                 |
| `server`    | `FastMCP`                                                  | Register the generated tools onto an existing server instead of creating one.              |
| `include`   | `(operation: OperationSummary) => boolean`                 | Only keep matching operations.                                                             |
| `exclude`   | `(operation: OperationSummary) => boolean`                 | Drop matching operations, applied after `include`.                                         |
| `maxTools`  | `number`                                                   | Hard cap; throws if the selected operation count exceeds it.                               |
| `mcpNames`  | `Record<string, string>`                                   | Override the generated tool name for a given `operationId`.                                |
| `resources` | `boolean`                                                  | Map eligible `GET`s to resources/resource templates instead of tools. Default `false`.     |
| `baseUrl`   | `string`                                                   | Overrides the resolved `servers[0].url`.                                                   |
| `headers`   | `Record<string, string> \| (() => Record<string, string>)` | Static or dynamically-resolved headers sent with every generated tool call.                |
| `fetch`     | `typeof fetch`                                             | HTTP client used to execute tool calls. Defaults to the global `fetch`.                    |

## Authentication

Most APIs need an API key or bearer token. Use `headers`:

```typescript
const server = await fromOpenAPI({
  spec: "https://api.example.com/openapi.json",
  headers: { Authorization: `Bearer ${process.env.API_TOKEN}` },
});
```

Pass a function instead of a plain object if the token needs to be refreshed per call. The function receives the context of the MCP call, so a per-user token can come from the session your `authenticate` returned. Pass that server as `server`:

```typescript
const server = new FastMCP({
  name: "My Server",
  version: "1.0.0",
  authenticate: async (request) => ({
    token: request.headers["x-api-token"] as string,
  }),
});

await fromOpenAPI({
  spec: "https://api.example.com/openapi.json",
  server,
  headers: (context): Record<string, string> =>
    context?.session?.token
      ? { Authorization: `Bearer ${context.session.token}` }
      : {},
});
```

When a resource is read through `server.embedded()`, the context is the one passed as its second argument, and `undefined` when none is passed.

## Adding to an existing server

Pass `server` to register the generated tools onto a server you've already created, alongside hand-written tools:

```typescript
const server = new FastMCP({ name: "My Server", version: "1.0.0" });
server.addTool({ name: "customTool", execute: async () => "..." });

await fromOpenAPI({ spec: "https://api.example.com/openapi.json", server });
```

If a generated tool name collides with a tool already on the server, the
generated tool is registered under a suffixed name instead (`ping` becomes
`ping_2`, then `ping_3`, ...), so the existing tool is never replaced, and
`fromOpenAPI` logs a warning naming each renamed tool. The same suffixing
already applies to collisions between two operations in one spec.
The same applies to resources and resource templates created by
`resources: true`: a generated name already taken by one of the same kind gets
a suffix, the resource URI uses the suffixed name, and the warning names each
renamed resource.

## Known limitations

This scope is deliberately kept tight:

- **Tools by default.** Every operation becomes a tool unless you opt into [`resources: true`](#get--resources), and even then only an eligible `GET` is affected.
- **JSON and `application/x-www-form-urlencoded` request bodies.** JSON is `application/json` or any media type with a `+json` suffix (`application/vnd.github+json`, `application/merge-patch+json`, `application/json-patch+json`). The request's `Content-Type` is the type the document declared. A JSON Patch body is one JSON value. A form's schema may leave out `type` next to `properties`, or also allow `null`. Other content types (`multipart/form-data`, `application/octet-stream`, `application/x-ndjson`, ...) are skipped, not silently turned into a tool with no way to carry its payload — `fromOpenAPI` logs one `console.warn` listing every operation it skipped this way.
- **An array-of-objects form-body property bracket-expands under `key[]`** (not indexed `key[0][...]`) — see [Query and form-body serialization](#query-and-form-body-serialization).
- **OpenAPI 3.x only.** Swagger 2.0 documents are rejected with a clear error.
- **A `pattern`, or a `patternProperties` key, that is not a JavaScript regular expression is not checked.** Unneeded escapes, such as `\:`, are removed because JSON Schema validators reject them. A pattern that is still invalid, such as one that starts with `(?i)`, is left out of the tool's schema (as a key, it is replaced by `.*` with an empty schema), and the API decides whether the value is valid.
- **A very large response schema doesn't get `outputSchema` wired** — see [Structured output](#structured-output).
- **No CLI.** `fromOpenAPI` is a programmatic API; there is no `fastmcp openapi <spec>` command yet.
