import { execa } from "execa";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

import {
  buildDevCommand,
  buildDevConfig,
  DEV_SERVER_NAME,
} from "./devCommand.js";

describe("fastmcp dev", () => {
  it.each([
    { args: ["--tool"] },
    { args: ["--tool", ""] },
    { args: ["-t", "  "] },
    { args: ["--tool", "add", "-t", "subtract"] },
  ])("rejects $args before starting mcp-cli", async ({ args }) => {
    const result = await execa(
      process.execPath,
      [
        "--import",
        "tsx",
        join(import.meta.dirname, "fastmcp.ts"),
        "dev",
        "server.ts",
        "--verbose",
        ...args,
      ],
      {
        // Keep npx out of reach even if the CLI regresses.
        env: { PATH: "" },
        reject: false,
      },
    );

    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain("--tool requires a single non-empty name");
    expect(result.stdout).not.toContain("Starting server");
  });

  // The fake npx below is a script with a shebang, which Windows cannot spawn.
  it.skipIf(process.platform === "win32")(
    "gives the server the caller's environment, but keeps it on stdio",
    async () => {
      const dir = await mkdtemp(join(tmpdir(), "fastmcp-dev-"));
      const output = join(dir, "env.json");
      const mcpCli = createRequire(import.meta.url).resolve(
        "@wong2/mcp-cli/src/cli.js",
      );

      try {
        // Runs the installed mcp-cli, and records the environment of the
        // server that mcp-cli starts through npx in turn.
        await writeFile(
          join(dir, "npx"),
          `#!/usr/bin/env node
if (process.argv[2] === "@wong2/mcp-cli") {
  process.argv.splice(1, 2, ${JSON.stringify(mcpCli)});
  import(${JSON.stringify(pathToFileURL(mcpCli).href)});
} else {
  require("node:fs").writeFileSync(${JSON.stringify(output)}, JSON.stringify(process.env));
}
`,
          { mode: 0o755 },
        );
        await execa(
          process.execPath,
          [
            "--import",
            "tsx",
            join(import.meta.dirname, "fastmcp.ts"),
            "dev",
            "server.ts",
          ],
          {
            env: {
              FASTMCP_TRANSPORT: "httpStream",
              PATH: `${dir}${delimiter}${process.env.PATH}`,
              USER_ID: "admin001",
              XDG_CONFIG_HOME: dir,
            },
            reject: false,
            timeout: 15_000,
          },
        );

        const env = JSON.parse(await readFile(output, "utf8"));

        expect(env.USER_ID).toBe("admin001");
        expect(env.FASTMCP_TRANSPORT).not.toBe("httpStream");
      } finally {
        await rm(dir, { force: true, recursive: true });
      }
    },
    20_000,
  );
});

describe("buildDevCommand", () => {
  it("launches the interactive inspector when no tool is given", () => {
    expect(buildDevCommand({ file: "server.ts" })).toEqual([
      "npx",
      "@wong2/mcp-cli",
      "--pass-env",
      "--",
      "npx",
      "tsx",
      "server.ts",
    ]);
  });

  it("adds --watch to the interactive command", () => {
    expect(buildDevCommand({ file: "server.ts", watch: true })).toEqual([
      "npx",
      "@wong2/mcp-cli",
      "--pass-env",
      "--",
      "npx",
      "tsx",
      "--watch",
      "server.ts",
    ]);
  });

  it("builds a non-interactive call-tool command", () => {
    expect(
      buildDevCommand({
        configPath: "/tmp/cfg.json",
        file: "server.ts",
        tool: "add",
      }),
    ).toEqual([
      "npx",
      "@wong2/mcp-cli",
      "-c",
      "/tmp/cfg.json",
      "call-tool",
      `${DEV_SERVER_NAME}:add`,
    ]);
  });

  it("forwards tool args via --args", () => {
    expect(
      buildDevCommand({
        configPath: "/tmp/cfg.json",
        file: "server.ts",
        tool: "add",
        toolArgs: '{"a":1,"b":2}',
      }),
    ).toEqual([
      "npx",
      "@wong2/mcp-cli",
      "-c",
      "/tmp/cfg.json",
      "call-tool",
      `${DEV_SERVER_NAME}:add`,
      "--args",
      '{"a":1,"b":2}',
    ]);
  });

  it("passes tool args through verbatim, without shell quoting", () => {
    const command = buildDevCommand({
      configPath: "/tmp/cfg.json",
      file: "server.ts",
      tool: "echo",
      toolArgs: `{"text":"it's"}`,
    });

    expect(command.at(-1)).toBe(`{"text":"it's"}`);
  });

  it.each([{ text: "R&D <a> | b^2 > c" }, { text: 'say "hi" & C:\\R&D' }])(
    "keeps the value of $text without characters special to cmd.exe",
    (args) => {
      const command = buildDevCommand({
        configPath: "/tmp/cfg.json",
        file: "server.ts",
        tool: "echo",
        toolArgs: JSON.stringify(args, null, 2),
      });
      const toolArgs = command.at(-1)!;

      expect(toolArgs).not.toMatch(/[&<>^|\r\n]/);
      expect(JSON.parse(toolArgs)).toEqual(args);
    },
  );

  it("leaves invalid tool args for mcp-cli to report", () => {
    const command = buildDevCommand({
      configPath: "/tmp/cfg.json",
      file: "server.ts",
      tool: "echo",
      toolArgs: "{a&b}",
    });

    expect(command.at(-1)).toBe("{a&b}");
  });

  // Goes through the real npx.cmd, which cmd.exe has to parse.
  it.runIf(process.platform === "win32")(
    "gets tool args through npx on Windows",
    async () => {
      const dir = await mkdtemp(join(tmpdir(), "fastmcp-dev-"));
      const recorder = join(dir, "record.mjs");
      const args = { text: 'R&D | "a > b" ^ %PATH%' };

      try {
        await writeFile(
          recorder,
          "console.log(JSON.stringify(process.argv.slice(2)));",
        );
        const toolArgs = buildDevCommand({
          configPath: "cfg.json",
          file: "server.ts",
          tool: "echo",
          toolArgs: JSON.stringify(args, null, 2),
        }).at(-1)!;
        const { stdout } = await execa("npx", ["tsx", recorder, toolArgs]);

        expect(JSON.parse(JSON.parse(stdout)[0])).toEqual(args);
      } finally {
        await rm(dir, { force: true, recursive: true });
      }
    },
    20_000,
  );

  it("keeps paths containing spaces intact", () => {
    const command = buildDevCommand({
      configPath: "/tmp/my configs/cfg.json",
      file: "server.ts",
      tool: "add",
    });

    expect(command).toContain("/tmp/my configs/cfg.json");
  });

  it("requires a config path in non-interactive mode", () => {
    expect(() => buildDevCommand({ file: "server.ts", tool: "add" })).toThrow(
      /configPath is required/,
    );
  });

  it("forwards watch and the filename through mcp-cli's argument parser", async () => {
    const dir = await mkdtemp(join(tmpdir(), "fastmcp-dev-"));
    const output = join(dir, "argv.json");
    const recorder = join(dir, "record.cjs");

    try {
      await writeFile(
        recorder,
        `require("node:fs").writeFileSync(${JSON.stringify(output)}, JSON.stringify(process.argv.slice(2)));`,
      );
      const args = buildDevCommand({
        file: "server with spaces.ts",
        watch: true,
      }).slice(2);
      // Run the installed parser, replacing npx/tsx with an argv recorder.
      args.splice(args.indexOf("npx"), 2, process.execPath, recorder);
      await execa(
        process.execPath,
        [
          createRequire(import.meta.url).resolve("@wong2/mcp-cli/src/cli.js"),
          ...args,
        ],
        {
          env: { APPDATA: dir, XDG_CONFIG_HOME: dir },
          reject: false,
          timeout: 10_000,
        },
      );

      expect(JSON.parse(await readFile(output, "utf8"))).toEqual([
        "--watch",
        "server with spaces.ts",
      ]);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });
});

describe("buildDevConfig", () => {
  it("registers the dev server with an inline tsx command", () => {
    const config = JSON.parse(buildDevConfig("server.ts"));

    expect(config.mcpServers[DEV_SERVER_NAME]).toEqual({
      args: ["tsx", "server.ts"],
      command: "npx",
    });
  });

  it("never watches, because a non-interactive call runs the server once", () => {
    const config = JSON.parse(buildDevConfig("server.ts"));

    expect(config.mcpServers[DEV_SERVER_NAME].args).not.toContain("--watch");
  });
});
