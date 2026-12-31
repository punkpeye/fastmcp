import { execa } from "execa";
import { existsSync } from "node:fs";
import { rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, dirname, join, parse } from "node:path";
import { pathToFileURL } from "node:url";

/**
 * Compiler options for type-checking a server file with no `tsconfig.json`
 * above it. tsc's own defaults (ES5, CommonJS-era module resolution) cannot
 * even read FastMCP's declarations, which use private class fields and a
 * default import of `http`, so no real server file could pass under them.
 * These describe how a server actually runs instead: as an ES module on a
 * current Node, which can import `.ts` files directly.
 */
export const DEFAULT_TYPE_CHECK_OPTIONS = [
  "--allowImportingTsExtensions",
  "--module",
  "esnext",
  "--moduleResolution",
  "bundler",
  "--skipLibCheck",
  "--target",
  "es2022",
];

/**
 * Whether tsc needs `allowJs` to read `file`. Set for these files only: under
 * a TypeScript server, `allowJs` would also change how the JavaScript files it
 * imports are typed.
 */
const isJavaScriptFile = (file: string): boolean =>
  /\.(?:[cm]?js|jsx)$/i.test(file);

/**
 * The script that `fastmcp validate` runs to check a server file can be
 * imported.
 *
 * The target file is read from `process.argv[1]` instead of being spliced into
 * this source. Splicing is not equivalent: the path would land inside a
 * JavaScript string literal, so the child's own parser would consume the
 * backslashes of a Windows path as string escapes. `C:\Users\dev\server.ts`
 * reaches the import as `C:Usersdevserver.ts`, which throws `ERR_INVALID_URL`
 * and is reported to the user as "does not import FastMCP" even though the file
 * is fine.
 *
 * The script exits explicitly once the import settles. Importing a server file
 * normally starts the server, and a running server — a stdio transport waiting
 * on stdin, an HTTP listener — keeps the process alive indefinitely, so
 * validating a server that calls `start()` would otherwise never finish.
 */
export const STRUCTURE_CHECK_SCRIPT = `
(async () => {
  try {
    await import(process.argv[1]);
    console.log("[FastMCP] ✓ Server structure validation passed");
  } catch (error) {
    console.error("[FastMCP] ✗ Server structure validation failed:", error.message);
    process.exitCode = 1;
  }

  process.exit();
})();
`;

/**
 * Build the argv for the type-check step.
 *
 * This is an argv array rather than a shell string so that nothing has to be
 * quoted: the file path is passed to tsc verbatim, so a path containing spaces
 * stays one argument. Quoting through a shell would be wrong on Windows, where
 * cmd.exe re-parses the command line and splits such a path into several root
 * files.
 *
 * Given a `project` (see `withTypeCheckProject`), tsc checks the file through
 * it; without one, the file is passed directly with
 * `DEFAULT_TYPE_CHECK_OPTIONS`.
 */
export const buildTypeCheckCommand = (
  file: string,
  { project, strict = false }: { project?: string; strict?: boolean } = {},
): [string, ...string[]] => [
  "npx",
  "tsc",
  "--noEmit",
  ...(strict ? ["--strict"] : []),
  ...(project
    ? ["--project", project]
    : [
        ...DEFAULT_TYPE_CHECK_OPTIONS,
        ...(isJavaScriptFile(file) ? ["--allowJs"] : []),
        file,
      ]),
];

/**
 * Build a tsconfig that checks only `file`, with the compiler options of the
 * project's own `tsconfig`.
 *
 * `tsc <file>` ignores tsconfig.json altogether and falls back to tsc's
 * defaults, while `tsc --project tsconfig.json` checks every file in the
 * project rather than the one being validated. Extending the project's config
 * and listing just `file` gets both right. The `declarations` of the project
 * (see `findDeclarationFiles`) are listed as well, since `file` can use what
 * they declare without importing them. A project that is `incremental` or
 * `composite` still writes a `.tsbuildinfo` under `--noEmit`, so both are
 * switched off: validating a file should leave the project untouched. Disable
 * declaration output options too, since they may rely on composite's implicit
 * `declaration: true`; `declarationDir` takes a path, so `null` unsets it.
 *
 * A JavaScript file needs `allowJs`, which tsc refuses together with
 * `isolatedDeclarations`. It may also be the build output of the project,
 * outside its `rootDir`, so that becomes the root of the filesystem: with
 * `null`, TypeScript 6 and later would take the folder of the config instead.
 */
export const buildTypeCheckProject = (
  tsconfig: string,
  file: string,
  declarations: string[] = [],
): string =>
  JSON.stringify({
    compilerOptions: {
      ...(isJavaScriptFile(file)
        ? {
            allowJs: true,
            isolatedDeclarations: false,
            rootDir: parse(file).root,
          }
        : {}),
      composite: false,
      declarationDir: null,
      declarationMap: false,
      emitDeclarationOnly: false,
      incremental: false,
    },
    extends: `./${basename(tsconfig)}`,
    files: [file, ...declarations],
    include: [],
  });

/**
 * Find the `tsconfig.json` that applies to files in `dir`: the nearest one in
 * it or any of its parents, which is where tsc and editors look too.
 */
export const findTsconfig = (dir: string): string | undefined => {
  const candidate = join(dir, "tsconfig.json");

  if (existsSync(candidate)) {
    return candidate;
  }

  const parent = dirname(dir);

  return parent === dir ? undefined : findTsconfig(parent);
};

/**
 * Find the declaration files that `tsconfig` includes, relative to it.
 *
 * They can declare globals, such as the variables that a server reads from
 * `process.env`, or the `Env` of a Worker. No import leads tsc to them, so a
 * check of the server file alone would report these globals as errors.
 *
 * tsc is asked for the list, rather than reading `include` here, because it
 * also depends on `files`, `exclude`, `outDir` and the configs that `tsconfig`
 * extends. It fails for a project with no TypeScript file at all, which has no
 * declarations either.
 */
export const findDeclarationFiles = async (
  tsconfig: string,
): Promise<string[]> => {
  const { exitCode, stdout } = await execa(
    "npx",
    ["tsc", "--showConfig", "--project", tsconfig],
    { reject: false },
  );

  if (exitCode !== 0) {
    return [];
  }

  const { files = [] } = JSON.parse(stdout) as { files?: string[] };

  return files.filter((path) => /\.d\.[cm]?ts$/i.test(path));
};

/**
 * Run `check` with a throwaway tsconfig for `file` (see
 * `buildTypeCheckProject`), or with no project when the file has no
 * `tsconfig.json` above it.
 *
 * The throwaway config is written next to the one it extends and removed once
 * `check` settles. It cannot live in a temporary directory: tsc looks for the
 * `@types` packages it includes by default relative to the config file, so
 * from anywhere else a server using, say, `process.env` would stop compiling.
 */
export const withTypeCheckProject = async <T>(
  file: string,
  check: (project?: string) => Promise<T>,
): Promise<T> => {
  const tsconfig = findTsconfig(dirname(file));

  if (!tsconfig) {
    return check();
  }

  const project = join(
    dirname(tsconfig),
    `tsconfig.fastmcp-validate-${process.pid}.json`,
  );

  await writeFile(
    project,
    buildTypeCheckProject(tsconfig, file, await findDeclarationFiles(tsconfig)),
    "utf8",
  );

  try {
    return await check(project);
  } finally {
    await rm(project, { force: true });
  }
};

/**
 * Find tsx in the project `file` belongs to, as the file: URL of its loader.
 *
 * `fastmcp dev` runs a server with tsx. Node alone only strips types: it
 * cannot follow the `.js` import of a `.ts` file that TypeScript itself asks
 * for, nor run syntax that has to be transformed, like `enum` — and since Node
 * 26 no flag makes it. So the structure check loads the file through the
 * project's tsx when there is one, the way `dev` runs it.
 *
 * Resolved here rather than by the child: `--import tsx` would resolve from
 * the child's working directory, and fail the whole check wherever tsx is not
 * installed. A URL, because `--import` reads a Windows path as a URL scheme.
 */
export const resolveTsxLoader = (file: string): string | undefined => {
  try {
    return pathToFileURL(createRequire(file).resolve("tsx")).href;
  } catch {
    return undefined;
  }
};

/**
 * Printed when the structure check fails and the project has no tsx, so the
 * file was loaded by Node alone (see `resolveTsxLoader`).
 */
export const TSX_HINT =
  "[FastMCP] Hint: if the file imports .ts files with .js extensions, or uses TypeScript syntax Node cannot strip (such as enum), add tsx to your project's devDependencies. validate then loads the file through tsx, as `fastmcp dev` does.";

/**
 * Build the argv for the structure-check step.
 *
 * As above, the file is passed as an argument rather than quoted into a shell
 * command. It is converted to a file URL by the parent process, so the child
 * receives the URL as-is and never has to reconstruct it. The child is the same
 * Node binary running the CLI, so no PATH lookup is involved.
 *
 * Given a `tsxLoader` (see `resolveTsxLoader`), the child loads it first.
 */
export const buildStructureCheckCommand = (
  file: string,
  {
    execPath = process.execPath,
    tsxLoader,
  }: { execPath?: string; tsxLoader?: string } = {},
): [string, ...string[]] => [
  execPath,
  ...(tsxLoader ? ["--import", tsxLoader] : []),
  "-e",
  STRUCTURE_CHECK_SCRIPT,
  pathToFileURL(file).href,
];

/**
 * The output streams a failed command carries. execa sets both on the error it
 * throws, but they are optional here so the extraction stays honest about not
 * every `Error` having them.
 */
type CommandOutputStreams = {
  originalMessage?: unknown;
  signal?: unknown;
  stderr?: unknown;
  stdout?: unknown;
};

const hasOutputStreams = (
  error: Error,
): error is CommandOutputStreams & Error =>
  "stdout" in error || "stderr" in error;

/**
 * Extract the output of a failed command.
 *
 * tsc writes its diagnostics to stdout, while a failure to launch the compiler
 * at all (a missing `npx`, for instance) reports on stderr — reading only
 * stderr left the message empty for every real type error. The structure check
 * reports the reason on stderr, which execa captures, so it has to be replayed
 * here as well or the caller can only print a generic hint.
 *
 * An error that did not come from a command at all — the throwaway tsconfig
 * could not be written, say — is reported by its message.
 *
 * A command that printed nothing either never started (`npx` itself is not on
 * PATH, so spawning it fails with ENOENT and both streams are empty) or was
 * killed by a signal. Both are reported by their cause, so the caller does not
 * print a bare "failed" line with no reason.
 */
export const formatCommandFailure = (error: unknown): string => {
  if (!(error instanceof Error)) {
    return "";
  }

  if (!hasOutputStreams(error)) {
    return error.message;
  }

  const collect = (value: unknown): string =>
    typeof value === "string" ? value.trim() : "";

  const output = [collect(error.stderr), collect(error.stdout)]
    .filter(Boolean)
    .join("\n");

  if (output) {
    return output;
  }

  if (typeof error.originalMessage === "string" && error.originalMessage) {
    return error.originalMessage;
  }

  if (typeof error.signal === "string") {
    return `Command was killed with ${error.signal}`;
  }

  return "";
};
