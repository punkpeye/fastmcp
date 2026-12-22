import { mkdtemp, rm } from "fs/promises";
import { tmpdir } from "os";
import { join } from "path";
import { setTimeout as delay } from "timers/promises";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DiskStore } from "./diskStore.js";
import { MemoryTokenStorage } from "./tokenStore.js";

// Node fires a timer whose delay is below 1 ms or above 2^31 - 1 ms after
// 1 ms, so such a cleanup interval would rescan the store every millisecond.
const UNUSABLE_INTERVALS = [0, -1, Number.NaN, 2 ** 31, Infinity];

describe("token storage cleanup interval", () => {
  let directory: string;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "fastmcp-cleanup-interval-"));
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await rm(directory, { force: true, recursive: true });
  });

  it.each(UNUSABLE_INTERVALS)(
    "MemoryTokenStorage does not clean up every millisecond for %s",
    async (cleanupIntervalMs) => {
      const cleanup = vi
        .spyOn(MemoryTokenStorage.prototype, "cleanup")
        .mockResolvedValue();
      const storage = new MemoryTokenStorage(cleanupIntervalMs);

      try {
        await delay(40);
        expect(cleanup).not.toHaveBeenCalled();
      } finally {
        storage.destroy();
      }
    },
  );

  it.each(UNUSABLE_INTERVALS)(
    "DiskStore does not clean up every millisecond for %s",
    async (cleanupIntervalMs) => {
      const cleanup = vi
        .spyOn(DiskStore.prototype, "cleanup")
        .mockResolvedValue();
      const store = new DiskStore({ cleanupIntervalMs, directory });

      try {
        await delay(40);
        expect(cleanup).not.toHaveBeenCalled();
      } finally {
        store.destroy();
      }
    },
  );

  it("keeps a usable interval as configured", async () => {
    const memoryCleanup = vi
      .spyOn(MemoryTokenStorage.prototype, "cleanup")
      .mockResolvedValue();
    const diskCleanup = vi
      .spyOn(DiskStore.prototype, "cleanup")
      .mockResolvedValue();
    const storage = new MemoryTokenStorage(5);
    const store = new DiskStore({ cleanupIntervalMs: 5, directory });

    try {
      await delay(100);
      expect(memoryCleanup).toHaveBeenCalled();
      expect(diskCleanup).toHaveBeenCalled();
    } finally {
      storage.destroy();
      store.destroy();
    }
  });
});
