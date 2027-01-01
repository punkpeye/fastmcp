import { execa } from "execa";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";

describe("fastmcp inspect", () => {
  // The fake npx below is a script with a shebang, which Windows cannot spawn.
  it.skipIf(process.platform === "win32")(
    "keeps the server on stdio, with the rest of the caller's environment",
    async () => {
      const dir = await mkdtemp(join(tmpdir(), "fastmcp-inspect-"));
      const output = join(dir, "call.json");

      try {
        // Stands in for the Inspector, which starts the server with the
        // environment that it has itself.
        await writeFile(
          join(dir, "npx"),
          `#!/usr/bin/env node
require("node:fs").writeFileSync(
  ${JSON.stringify(output)},
  JSON.stringify({ args: process.argv.slice(2), env: process.env }),
);
`,
          { mode: 0o755 },
        );
        await execa(
          process.execPath,
          [
            "--import",
            "tsx",
            join(import.meta.dirname, "fastmcp.ts"),
            "inspect",
            "server.ts",
          ],
          {
            env: {
              FASTMCP_TRANSPORT: "httpStream",
              PATH: `${dir}${delimiter}${process.env.PATH}`,
              USER_ID: "admin001",
            },
            timeout: 15_000,
          },
        );

        const { args, env } = JSON.parse(await readFile(output, "utf8"));

        expect(args).toEqual([
          "@modelcontextprotocol/inspector",
          "npx",
          "tsx",
          "server.ts",
        ]);
        expect(env.USER_ID).toBe("admin001");
        expect(env.FASTMCP_TRANSPORT).toBe("stdio");
      } finally {
        await rm(dir, { force: true, recursive: true });
      }
    },
    20_000,
  );
});
