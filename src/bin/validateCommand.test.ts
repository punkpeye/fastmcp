import { execa, execaNode } from "execa";
import {
  mkdir,
  mkdtemp,
  readdir,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";

import {
  buildStructureCheckCommand,
  buildTypeCheckCommand,
  buildTypeCheckProject,
  DEFAULT_TYPE_CHECK_OPTIONS,
  findTsconfig,
  formatCommandFailure,
  resolveTsxLoader,
  STRUCTURE_CHECK_SCRIPT,
  withTypeCheckProject,
} from "./validateCommand.js";

const created: string[] = [];

afterAll(async () => {
  await Promise.all(
    created.map((dir) => rm(dir, { force: true, recursive: true })),
  );
});

const makeTemporaryDirectory = async (): Promise<string> => {
  const dir = await mkdtemp(join(tmpdir(), "fastmcp-validate-"));
  created.push(dir);
  return dir;
};

describe("buildTypeCheckCommand", () => {
  it("passes the file as an argument rather than through a shell", () => {
    expect(buildTypeCheckCommand("server.ts")).toEqual([
      "npx",
      "tsc",
      "--noEmit",
      ...DEFAULT_TYPE_CHECK_OPTIONS,
      "server.ts",
    ]);
  });

  it("places --strict before the file", () => {
    expect(buildTypeCheckCommand("server.ts", { strict: true })).toEqual([
      "npx",
      "tsc",
      "--noEmit",
      "--strict",
      ...DEFAULT_TYPE_CHECK_OPTIONS,
      "server.ts",
    ]);
  });

  it("checks through a project, if given one, instead of passing the file", () => {
    expect(
      buildTypeCheckCommand("server.ts", {
        project: "tsconfig.check.json",
        strict: true,
      }),
    ).toEqual([
      "npx",
      "tsc",
      "--noEmit",
      "--strict",
      "--project",
      "tsconfig.check.json",
    ]);
  });

  it("keeps a path containing spaces as a single argument", () => {
    const file = "C:\\my servers\\server.ts";

    expect(buildTypeCheckCommand(file).at(-1)).toBe(file);
  });
});

describe("buildTypeCheckProject", () => {
  it("extends the project's config, checks only the file, and writes no build info", () => {
    expect(
      JSON.parse(
        buildTypeCheckProject("/app/tsconfig.json", "/app/src/server.ts"),
      ),
    ).toEqual({
      compilerOptions: {
        composite: false,
        declarationDir: null,
        declarationMap: false,
        emitDeclarationOnly: false,
        incremental: false,
      },
      extends: "./tsconfig.json",
      files: ["/app/src/server.ts"],
      include: [],
    });
  });

  it("lets a JavaScript file be, and import from, outside the project's rootDir", () => {
    // Not `null`: TypeScript 6 then takes the folder of the config as rootDir.
    const file = "/app/dist/server.js";

    expect(
      JSON.parse(buildTypeCheckProject("/app/tsconfig.json", file)),
    ).toMatchObject({
      compilerOptions: { allowJs: true, rootDir: parse(file).root },
    });
  });

  it.each([
    ["declarationMap", true],
    ["emitDeclarationOnly", true],
    ["declarationDir", "types"],
  ])(
    "type-checks a composite project with implicit declarations and %s",
    { timeout: 60_000 },
    async (option, value) => {
      const dir = await makeTemporaryDirectory();
      const file = join(dir, "server.ts");
      const tsconfig = join(dir, "tsconfig.json");
      await writeFile(file, "export const port = 8080;\n", "utf8");
      await writeFile(
        tsconfig,
        JSON.stringify({
          compilerOptions: { composite: true, [option]: value },
          files: [file],
        }),
        "utf8",
      );

      const diagnostics = (config: unknown) => {
        const parsed = ts.parseJsonConfigFileContent(config, ts.sys, dir);
        const program = ts.createProgram(parsed.fileNames, {
          ...parsed.options,
          noEmit: true,
          skipLibCheck: true,
          types: [],
        });
        return [...parsed.errors, ...ts.getPreEmitDiagnostics(program)].map(
          (diagnostic) =>
            ts.flattenDiagnosticMessageText(diagnostic.messageText, " "),
        );
      };

      expect(
        diagnostics(ts.readConfigFile(tsconfig, ts.sys.readFile).config),
      ).toEqual([]);
      await withTypeCheckProject(file, async (project) => {
        const config = ts.readConfigFile(project!, ts.sys.readFile).config;
        expect(diagnostics(config)).toEqual([]);
        expect(config.compilerOptions.composite).toBe(false);
        expect(config.compilerOptions.incremental).toBe(false);
        await writeFile(file, 'export const port: number = "8080";\n', "utf8");
        expect(diagnostics(config)).toContain(
          "Type 'string' is not assignable to type 'number'.",
        );
      });
      expect((await readdir(dir)).sort()).toEqual([
        "server.ts",
        "tsconfig.json",
      ]);
    },
  );
});

describe("findTsconfig", () => {
  it("finds the nearest tsconfig.json in a directory or its parents", async () => {
    const root = await makeTemporaryDirectory();
    const api = join(root, "packages", "api");
    await mkdir(join(api, "src"), { recursive: true });
    await writeFile(join(root, "tsconfig.json"), "{}", "utf8");
    await writeFile(join(api, "tsconfig.json"), "{}", "utf8");

    expect(findTsconfig(join(api, "src"))).toBe(join(api, "tsconfig.json"));
    expect(findTsconfig(join(root, "packages"))).toBe(
      join(root, "tsconfig.json"),
    );
  });

  it("stops at the filesystem root", () => {
    expect(findTsconfig(parse(process.cwd()).root)).toBeUndefined();
  });
});

describe("withTypeCheckProject", () => {
  /**
   * Valid TypeScript that tsc's own default target (ES5) rejects: private
   * class fields need ES2015 or later. It only type-checks if the options of
   * the project's tsconfig.json, or the defaults used without one, apply.
   */
  const MODERN_SOURCE = `class Counter {
  #count = 0;

  next() {
    return ++this.#count;
  }
}

export const counter = new Counter();
`;

  const typeCheck = (file: string) =>
    withTypeCheckProject(file, (project) => {
      const [command, ...args] = buildTypeCheckCommand(file, { project });

      return execa(command, args);
    });

  /**
   * A project whose tsconfig.json targets a modern runtime and is
   * `incremental`, so a check that went through tsc's defaults, or wrote a
   * `.tsbuildinfo` next to the project's config, would show.
   */
  const makeTypeScriptProject = async (source: string) => {
    const project = await makeTemporaryDirectory();
    await mkdir(join(project, "src"));
    await writeFile(
      join(project, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: { incremental: true, target: "es2022" },
      }),
      "utf8",
    );
    const file = join(project, "src", "server.ts");
    await writeFile(file, source, "utf8");

    return { file, project };
  };

  it(
    "type-checks the file with the options of its project's tsconfig.json and leaves the project as it was",
    { timeout: 60_000 },
    async () => {
      const { file, project } = await makeTypeScriptProject(MODERN_SOURCE);

      await expect(typeCheck(file)).resolves.toMatchObject({ exitCode: 0 });
      expect((await readdir(project)).sort()).toEqual(["src", "tsconfig.json"]);
    },
  );

  it(
    "reports a type error in the file, and still removes its tsconfig",
    { timeout: 60_000 },
    async () => {
      const { file, project } = await makeTypeScriptProject(
        'export const port: number = "8080";\n',
      );

      const error = await typeCheck(file).then(
        () => undefined,
        (reason: unknown) => reason,
      );

      expect(formatCommandFailure(error)).toContain("error TS2322");
      expect((await readdir(project)).sort()).toEqual(["src", "tsconfig.json"]);
    },
  );

  it(
    "knows the globals that the project declares, without checking its other files",
    { timeout: 60_000 },
    async () => {
      const { file, project } = await makeTypeScriptProject(
        "export const region: string = SERVER_REGION;\n",
      );
      await writeFile(
        join(project, "src", "globals.d.ts"),
        "declare const SERVER_REGION: string;\n",
        "utf8",
      );
      await writeFile(
        join(project, "src", "other.ts"),
        'export const port: number = "8080";\n',
        "utf8",
      );

      await expect(typeCheck(file)).resolves.toMatchObject({ exitCode: 0 });
    },
  );

  it(
    "uses modern defaults for a file with no tsconfig.json above it",
    { timeout: 60_000 },
    async () => {
      const dir = await makeTemporaryDirectory();
      const file = join(dir, "server.ts");
      await writeFile(file, MODERN_SOURCE, "utf8");

      expect(findTsconfig(dir)).toBeUndefined();
      await expect(typeCheck(file)).resolves.toMatchObject({ exitCode: 0 });
    },
  );
});

describe("buildStructureCheckCommand", () => {
  it("keeps the target out of the script source", () => {
    const args = buildStructureCheckCommand("C:\\Users\\dev\\server.ts");

    expect(args[2]).toBe(STRUCTURE_CHECK_SCRIPT);

    // A Windows path spliced into this source lands inside a JavaScript string
    // literal, so the child's parser eats the backslashes and the import fails
    // with ERR_INVALID_URL. Keeping the script free of the target is the fix.
    expect(STRUCTURE_CHECK_SCRIPT).not.toContain("file://");
    expect(STRUCTURE_CHECK_SCRIPT).not.toContain("server.ts");
  });

  it("passes the target as a file: URL", () => {
    const file = "/tmp/my servers/server.ts";
    const url = buildStructureCheckCommand(file).at(-1);

    expect(url).toBe(pathToFileURL(file).href);
    expect(url).toMatch(/^file:\/\//);
    expect(url).toContain("%20");
  });

  it("loads a tsx loader, if given one, before the script", () => {
    const file = "/app/src/server.ts";
    const tsxLoader = "file:///app/node_modules/tsx/dist/loader.mjs";

    expect(
      buildStructureCheckCommand(file, { execPath: "node", tsxLoader }),
    ).toEqual([
      "node",
      "--import",
      tsxLoader,
      "-e",
      STRUCTURE_CHECK_SCRIPT,
      pathToFileURL(file).href,
    ]);
  });
});

describe("resolveTsxLoader", () => {
  it("finds the tsx installed in the file's project, as a file: URL", async () => {
    const project = await makeTemporaryDirectory();
    const tsx = join(project, "node_modules", "tsx");
    await mkdir(tsx, { recursive: true });
    await mkdir(join(project, "src"));
    await writeFile(
      join(tsx, "package.json"),
      JSON.stringify({ exports: "./loader.mjs", name: "tsx" }),
      "utf8",
    );
    await writeFile(join(tsx, "loader.mjs"), "", "utf8");

    expect(resolveTsxLoader(join(project, "src", "server.ts"))).toBe(
      pathToFileURL(
        join(await realpath(project), "node_modules", "tsx", "loader.mjs"),
      ).href,
    );
  });
});

describe("the structure check script", () => {
  /**
   * A throwaway project directory holding just enough of a `fastmcp` package for
   * the script's own `import("fastmcp")` to resolve.
   *
   * The script is run with this directory as its working directory, because a
   * bare specifier in a `node -e` script resolves from there. Standing in a
   * minimal package matters: this repo's `Test` job runs before its `Build` step,
   * so the real entry point (`dist/FastMCP.js`) does not exist yet, and resolving
   * the real package would make these tests depend on the build order.
   */
  const makeProject = async (): Promise<string> => {
    const dir = await makeTemporaryDirectory();
    const pkg = join(dir, "node_modules", "fastmcp");
    await mkdir(pkg, { recursive: true });
    await writeFile(
      join(pkg, "package.json"),
      JSON.stringify({
        exports: "./index.js",
        name: "fastmcp",
        type: "module",
        version: "0.0.0",
      }),
      "utf8",
    );
    await writeFile(
      join(pkg, "index.js"),
      "export const FastMCP = class {};\n",
      "utf8",
    );
    return dir;
  };

  it("imports a server file whose path needs escaping", async () => {
    const project = await makeProject();
    const dir = join(project, "with spaces");
    await mkdir(dir);
    const file = join(dir, "server.mjs");
    await writeFile(file, "export default {};\n", "utf8");

    const [command, ...args] = buildStructureCheckCommand(file);
    const result = await execa(command, args, { cwd: project, reject: false });

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain("Server structure validation passed");
  });

  it(
    "finishes once a server file that keeps running has been imported",
    {
      timeout: 30_000,
    },
    async () => {
      const project = await makeProject();
      const file = join(project, "server.mjs");
      // What a started server leaves behind: a stdio transport reading stdin,
      // and a timer or listener that keeps the event loop busy.
      await writeFile(
        file,
        "process.stdin.resume();\nsetInterval(() => {}, 60_000);\n",
        "utf8",
      );

      const [command, ...args] = buildStructureCheckCommand(file);
      const result = await execa(command, args, {
        cwd: project,
        reject: false,
        timeout: 15_000,
      });

      expect(result.timedOut).toBe(false);
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain("Server structure validation passed");
    },
  );

  it(
    "loads a server file through the project's tsx, as `fastmcp dev` runs it",
    { timeout: 30_000 },
    async () => {
      const project = await makeProject();
      await writeFile(
        join(project, "package.json"),
        JSON.stringify({ type: "module" }),
        "utf8",
      );
      await symlink(
        dirname(createRequire(import.meta.url).resolve("tsx/package.json")),
        join(project, "node_modules", "tsx"),
        "junction",
      );

      // What Node alone cannot load: the `.js` import of a `.ts` file that
      // TypeScript asks for, and syntax that has to be transformed.
      await writeFile(
        join(project, "tools.ts"),
        "export const add = (a: number, b: number): number => a + b;\n",
        "utf8",
      );
      const file = join(project, "server.ts");
      await writeFile(
        file,
        'import { add } from "./tools.js";\n\nenum Operation {\n  Add,\n}\n\nexport default { [Operation.Add]: add };\n',
        "utf8",
      );

      const tsxLoader = resolveTsxLoader(file);
      expect(tsxLoader).toBeDefined();

      const [command, ...args] = buildStructureCheckCommand(file, {
        tsxLoader,
      });
      const result = await execa(command, args, {
        cwd: project,
        reject: false,
      });

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain("Server structure validation passed");
    },
  );

  it("reports the reason on stderr when the server file cannot be imported", async () => {
    const project = await makeProject();
    const file = join(project, "broken.mjs");
    await writeFile(file, "throw new Error('boom');\n", "utf8");

    const [command, ...args] = buildStructureCheckCommand(file);
    const result = await execa(command, args, { cwd: project, reject: false });

    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain("boom");
  });
});

describe("fastmcp validate", () => {
  it.each([
    ["with no tsconfig.json", undefined],
    ["under a tsconfig.json without allowJs", {}],
    [
      "built from a project with rootDir and isolatedDeclarations",
      { declaration: true, isolatedDeclarations: true, rootDir: "src" },
    ],
  ])(
    "validates a JavaScript server %s",
    { timeout: 60_000 },
    async (_, compilerOptions) => {
      const project = await makeTemporaryDirectory();
      const validate = (file: string) =>
        execaNode(join(import.meta.dirname, "fastmcp.ts"), ["validate", file], {
          cwd: project,
          env: { npm_config_offline: "true" },
          nodeOptions: ["--import", resolveTsxLoader(import.meta.filename)!],
          reject: false,
          timeout: 45_000,
        });
      // Supplies `npx tsc`.
      await symlink(
        join(import.meta.dirname, "..", "..", "node_modules"),
        join(project, "node_modules"),
        "junction",
      );
      if (compilerOptions) {
        await writeFile(
          join(project, "tsconfig.json"),
          JSON.stringify({ compilerOptions, include: ["src"] }),
        );
      }
      await writeFile(
        join(project, "server.mjs"),
        'export const name = "server";\n',
      );
      await writeFile(join(project, "broken.mjs"), "export const = 1;\n");

      const [valid, broken] = await Promise.all([
        validate("server.mjs"),
        validate("broken.mjs"),
      ]);

      expect(valid.stderr).not.toContain("error TS");
      expect(valid.stdout).toContain("All validations passed");
      expect(broken.exitCode).toBe(1);
      expect(broken.stderr).toContain("broken.mjs(1,14): error TS");
    },
  );

  it(
    "validates a server with FastMCP installed only in the child project",
    { timeout: 60_000 },
    async () => {
      const parent = await makeTemporaryDirectory();
      const file = join("project", "server.mts");
      const project = join(parent, "project");
      const pkg = join(project, "node_modules", "fastmcp");
      const src = dirname(import.meta.dirname);

      // The parent supplies npx tsc and tsx. Only the child can import fastmcp.
      await symlink(
        join(dirname(src), "node_modules"),
        join(parent, "node_modules"),
        "junction",
      );
      await mkdir(pkg, { recursive: true });
      await symlink(src, join(pkg, "src"), "junction");
      await writeFile(
        join(pkg, "package.json"),
        JSON.stringify({
          exports: "./src/FastMCP.ts",
          name: "fastmcp",
          type: "module",
        }),
      );
      await writeFile(
        join(project, "tsconfig.json"),
        JSON.stringify({ extends: "@tsconfig/node24/tsconfig.json" }),
      );
      await writeFile(
        join(parent, file),
        'import { FastMCP } from "fastmcp";\nexport default new FastMCP({ name: "test", version: "1.0.0" });\n',
      );

      const result = await execaNode(
        join(import.meta.dirname, "fastmcp.ts"),
        ["validate", file],
        {
          cwd: parent,
          env: { npm_config_offline: "true" },
          nodeOptions: ["--import", "tsx"],
          timeout: 45_000,
        },
      );
      expect(result.stdout).toContain("All validations passed");
    },
  );
});

describe("formatCommandFailure", () => {
  it("reports diagnostics that tsc wrote to stdout", () => {
    const error = Object.assign(new Error("Command failed"), {
      stderr: "",
      stdout: "server.ts(1,1): error TS2304: Cannot find name 'x'.",
    });

    expect(formatCommandFailure(error)).toContain("error TS2304");
  });

  it("falls back to stderr when the compiler never ran", () => {
    const error = Object.assign(new Error("Command failed"), {
      stderr: "npx: command not found",
      stdout: "",
    });

    expect(formatCommandFailure(error)).toBe("npx: command not found");
  });

  it("reports the message of an error that did not come from a command", () => {
    expect(
      formatCommandFailure(new Error("EACCES: permission denied, open")),
    ).toBe("EACCES: permission denied, open");
  });

  it("reports why a command that printed nothing could not start", async () => {
    const error = await execa("fastmcp-missing-command-for-test").catch(
      (thrown: unknown) => thrown,
    );

    // On Windows, execa runs a command it cannot find through cmd.exe, which
    // prints its own reason ("is not recognized as an internal or external
    // command"), in the language of the system, so only the name is certain.
    expect(formatCommandFailure(error)).toEqual(
      process.platform === "win32"
        ? expect.stringContaining("fastmcp-missing-command-for-test")
        : "spawn fastmcp-missing-command-for-test ENOENT",
    );
  });

  it("reports the signal that killed a command that printed nothing", () => {
    const error = Object.assign(new Error("Command was killed"), {
      signal: "SIGKILL",
      stderr: "",
      stdout: "",
    });

    expect(formatCommandFailure(error)).toBe("Command was killed with SIGKILL");
  });

  it("returns an empty string when a command exits with no output", () => {
    const error = Object.assign(new Error("Command failed with exit code 1"), {
      stderr: "",
      stdout: "",
    });

    expect(formatCommandFailure(error)).toBe("");
  });

  it("returns an empty string when there is no compiler output", () => {
    expect(formatCommandFailure("boom")).toBe("");
  });
});
