import { mkdtemp, readdir, readFile, rm, writeFile } from "fs/promises";
import { tmpdir } from "os";
import { join } from "path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DiskStore } from "./diskStore.js";

vi.mock("fs/promises", async (importOriginal) => {
  const fs = await importOriginal<typeof import("fs/promises")>();
  return { ...fs, readFile: vi.fn(fs.readFile) };
});

const readError = (code: string) =>
  Object.assign(new Error(`Synthetic read failure: ${code}`), { code });

describe("DiskStore cleanup of entries it cannot use", () => {
  let directory: string;
  let store: DiskStore;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "fastmcp-diskstore-cleanup-"));
    store = new DiskStore({ directory });
    vi.spyOn(console, "warn").mockImplementation(() => {});
  });

  afterEach(async () => {
    store.destroy();
    vi.restoreAllMocks();
    await rm(directory, { force: true, recursive: true });
  });

  it.each(["EMFILE", "EBUSY", "EACCES", "EIO"])(
    "keeps an entry whose file fails to read with %s",
    async (code) => {
      await store.save("key", "value", 3600);
      vi.mocked(readFile).mockRejectedValueOnce(readError(code));

      await store.cleanup();

      expect(console.warn).toHaveBeenCalledTimes(1);
      expect(await store.get("key")).toBe("value");
    },
  );

  it("says nothing about an entry that is gone before it is read", async () => {
    await store.save("key", "value", 3600);
    vi.mocked(readFile).mockRejectedValueOnce(readError("ENOENT"));

    await store.cleanup();

    expect(console.warn).not.toHaveBeenCalled();
  });

  it.each(["{", "", "null"])(
    "deletes a corrupted file containing %j",
    async (content) => {
      await store.save("key", "value", 3600);
      await writeFile(join(directory, "broken.json"), content);

      await store.cleanup();

      expect(await readdir(directory)).toEqual(["key.json"]);
    },
  );
});
