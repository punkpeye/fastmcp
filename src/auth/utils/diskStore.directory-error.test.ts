/**
 * A DiskStore whose directory cannot be used must fail the call that needs it,
 * not the process: the constructor's own directory check has no caller to
 * reject to.
 */

import { mkdtemp, rm, writeFile } from "fs/promises";
import { tmpdir } from "os";
import { join } from "path";
import { setTimeout as delay } from "timers/promises";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DiskStore } from "./diskStore.js";

describe("DiskStore with an unusable directory", () => {
  let root: string;
  let store: DiskStore | undefined;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "fastmcp-diskstore-"));
    await writeFile(join(root, "file"), "");
  });

  afterEach(async () => {
    store?.destroy();
    vi.restoreAllMocks();
    await rm(root, { force: true, recursive: true });
  });

  it.each([
    { label: "is a file", message: /not a directory/, path: ["file"] },
    { label: "is below a file", message: /ENOTDIR/, path: ["file", "store"] },
  ])("rejects save() when the path $label", async ({ message, path }) => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const rejections: unknown[] = [];
    const onRejection = (reason: unknown) => rejections.push(reason);
    process.on("unhandledRejection", onRejection);

    try {
      store = new DiskStore({ directory: join(root, ...path) });
      await delay(50);

      await expect(store.save("key", "value")).rejects.toThrow(message);
      expect(rejections).toEqual([]);
      expect(logged).toHaveBeenCalledWith(
        "Failed to prepare storage directory:",
        expect.objectContaining({ message: expect.stringMatching(message) }),
      );
    } finally {
      process.off("unhandledRejection", onRejection);
    }
  });
});
