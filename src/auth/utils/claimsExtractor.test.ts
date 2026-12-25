import { describe, expect, it } from "vitest";

import { ClaimsExtractor } from "./claimsExtractor.js";

/** Build a JWT-format token whose payload carries the given claims. */
function jwtWith(claims: Record<string, unknown>): string {
  const header = Buffer.from(
    JSON.stringify({ alg: "none", typ: "JWT" }),
  ).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${header}.${payload}.sig`;
}

describe("ClaimsExtractor custom-claims passthrough", () => {
  it("passes an ordinary custom claim through", async () => {
    const extractor = new ClaimsExtractor(true);
    const claims = await extractor.extract(
      jwtWith({ department: "eng" }),
      "access",
    );
    expect(claims).toEqual({ department: "eng" });
  });

  it("never copies the proxy-issued `scope` claim from upstream", async () => {
    // `scope` is a first-class claim the proxy issues itself as an
    // authorization decision (see JWTClaims). Letting an upstream token
    // overwrite it would silently replace the scope embedded in the signed
    // FastMCP JWT, diverging from the mapping and the token response.
    const extractor = new ClaimsExtractor(true);
    const claims = await extractor.extract(
      jwtWith({ department: "eng", scope: "admin superuser" }),
      "access",
    );
    expect(claims).not.toHaveProperty("scope");
    expect(claims).toEqual({ department: "eng" });
  });

  it("drops prototype-polluting claim keys even with allowComplexClaims", async () => {
    const extractor = new ClaimsExtractor({ allowComplexClaims: true });
    const raw =
      '{"__proto__":{"polluted":true},"constructor":{"polluted":true},"prototype":{"polluted":true},"role":"admin"}';
    const header = Buffer.from(
      JSON.stringify({ alg: "none", typ: "JWT" }),
    ).toString("base64url");
    const token = `${header}.${Buffer.from(raw).toString("base64url")}.sig`;

    expect(await extractor.extract(token, "access")).toEqual({ role: "admin" });
    expect(extractor.extractProxyClaims(JSON.parse(raw))).toEqual({
      role: "admin",
    });
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("returns null for a JWT-shaped token whose payload is not a JSON object", async () => {
    // Three dot-separated parts make a token look like a JWT, but nothing
    // guarantees that its payload decodes to a claims object. An array or a
    // string was read as one claim per index ("0", "1", ...).
    const extractor = new ClaimsExtractor(true);
    const header = Buffer.from(
      JSON.stringify({ alg: "none", typ: "JWT" }),
    ).toString("base64url");

    for (const payload of ["null", '["a","b"]', '"text"', "42", "true"]) {
      const token = `${header}.${Buffer.from(payload).toString("base64url")}.sig`;
      await expect(extractor.extract(token, "access")).resolves.toBeNull();
    }
  });

  it("drops prefixed claims that collide with protected claim names", async () => {
    const extractor = new ClaimsExtractor({ claimPrefix: "client_" });
    const claims = await extractor.extract(
      jwtWith({ id: "victim-client", tenant: "acme" }),
      "access",
    );

    expect(claims).not.toHaveProperty("client_id");
    expect(claims).toEqual({ client_tenant: "acme" });
  });
});
