import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

type ConditionalExport = {
  import: { default: string; types: string };
  require: { default: string; types: string };
};

const packageJson = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
) as { exports: Record<string, ConditionalExport> };

// The package is "type": "module", so TypeScript reads a .d.ts as ESM. The
// require condition needs the .d.cts that tsdown emits next to each .cjs file,
// or CommonJS consumers get types that describe an ES module.
it.each(Object.entries(packageJson.exports))(
  "%s points each condition at its own declaration file",
  (_subpath, conditions) => {
    expect(conditions).toEqual({
      import: { default: expect.any(String), types: expect.any(String) },
      require: { default: expect.any(String), types: expect.any(String) },
    });
    expect(conditions.import.types).toBe(
      conditions.import.default.replace(/\.js$/, ".d.ts"),
    );
    expect(conditions.require.types).toBe(
      conditions.require.default.replace(/\.cjs$/, ".d.cts"),
    );
  },
);
