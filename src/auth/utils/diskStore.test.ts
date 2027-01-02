import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  rm,
  rmdir,
  stat,
  utimes,
  writeFile,
} from "fs/promises";
import { tmpdir } from "os";
import { join } from "path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { DiskStore } from "./diskStore.js";

const TEST_DIR = join(process.cwd(), ".test-disk-store");

describe("DiskStore", () => {
  beforeAll(async () => {
    // Clean up any leftover test directory
    try {
      await rm(TEST_DIR, { force: true, recursive: true });
    } catch {
      // Ignore errors
    }
  });

  afterEach(async () => {
    // Clean up after each test
    try {
      await rm(TEST_DIR, { force: true, recursive: true });
    } catch {
      // Ignore errors
    }
  });

  afterAll(async () => {
    // Final cleanup
    try {
      await rm(TEST_DIR, { force: true, recursive: true });
    } catch {
      // Ignore errors
    }
  });

  it("should create directory if it doesn't exist", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    // Save a value to trigger directory creation
    await store.save("test", "value");

    const files = await readdir(TEST_DIR);
    expect(files.length).toBe(1);

    store.destroy();
  });

  it("should save and retrieve values", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    await store.save("key1", { data: "value1" });
    await store.save("key2", "value2");

    const value1 = await store.get("key1");
    const value2 = await store.get("key2");

    expect(value1).toEqual({ data: "value1" });
    expect(value2).toBe("value2");

    store.destroy();
  });

  it("should return null for non-existent keys", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    const value = await store.get("nonexistent");

    expect(value).toBeNull();

    store.destroy();
  });

  it("should delete values", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    await store.save("key", "value");
    let value = await store.get("key");
    expect(value).toBe("value");

    await store.delete("key");
    value = await store.get("key");
    expect(value).toBeNull();

    store.destroy();
  });

  it("should handle TTL expiration", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    // Save with 1 second TTL
    await store.save("key", "value", 1);

    // Should exist immediately
    let value = await store.get("key");
    expect(value).toBe("value");

    // Wait for expiration
    await new Promise((resolve) => setTimeout(resolve, 1100));

    // Should be null after expiration
    value = await store.get("key");
    expect(value).toBeNull();

    store.destroy();
  });

  it("should expire values saved with a TTL of 0 at once", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    await store.save("key", "value", 0);
    expect(await store.get("key")).toBeNull();
    expect(await store.take("key")).toBeNull();

    store.destroy();
  });

  it("should clean up expired entries", async () => {
    const store = new DiskStore({ directory: TEST_DIR });
    expect.soft(store["cleanupInterval"]?.hasRef()).toBe(false);

    // Save items with short TTL
    await store.save("key1", "value1", 1);
    await store.save("key2", "value2", 1);
    await store.save("key3", "value3", 3600); // 1 hour

    // Wait for expiration
    await new Promise((resolve) => setTimeout(resolve, 1100));

    // Run cleanup
    await store.cleanup();

    // Only key3 should remain
    const size = await store.size();
    expect(size).toBe(1);

    const value3 = await store.get("key3");
    expect(value3).toBe("value3");

    store.destroy();
  });

  it("should sanitize keys to prevent directory traversal", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    await store.save("../../../malicious", "value");
    const value = await store.get("../../../malicious");

    expect(value).toBe("value");

    // Verify file was created in the correct directory
    const files = await readdir(TEST_DIR);
    expect(files.length).toBe(1);
    expect(files[0]).toBe("_2e_2e_2f_2e_2e_2f_2e_2e_2fmalicious.json");

    store.destroy();
  });

  it("should keep keys that differ only in escaped characters apart", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    await store.save("client:a.b", "dot");
    await store.save("client:a_b", "underscore");
    await store.save("client/a/b", "slash");

    expect(await store.get("client:a.b")).toBe("dot");
    expect(await store.get("client:a_b")).toBe("underscore");
    expect(await store.get("client/a/b")).toBe("slash");
    expect(await store.size()).toBe(3);

    await store.delete("client:a.b");

    expect(await store.get("client:a.b")).toBeNull();
    expect(await store.get("client:a_b")).toBe("underscore");

    store.destroy();
  });

  it("should keep keys that differ only in letter case apart", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    await store.save("code:Ab", "upper");
    await store.save("code:ab", "lower");

    expect(await store.get("code:Ab")).toBe("upper");
    expect(await store.get("code:ab")).toBe("lower");
    // Distinct even where the filesystem folds case (macOS, Windows).
    const files = await readdir(TEST_DIR);
    expect(new Set(files.map((file) => file.toLowerCase())).size).toBe(2);

    store.destroy();
  });

  it("should store a long key under a bounded file name", async () => {
    const store = new DiskStore({ directory: TEST_DIR });
    const key = `client:https://example.com/${"a/".repeat(200)}`;

    await store.save(key, "value");

    expect(await store.get(key)).toBe("value");
    const files = await readdir(TEST_DIR);
    expect(files).toHaveLength(1);
    expect(files[0]).toMatch(/^_sha256_[0-9a-f]{64}\.json$/);
    expect(await store.take(key)).toBe("value");
    expect(await readdir(TEST_DIR)).toHaveLength(0);

    store.destroy();
  });

  describe("entries written under the legacy file name", () => {
    const legacyEntry = (value: unknown) =>
      JSON.stringify({ expiresAt: Number.MAX_SAFE_INTEGER, value });

    it("should still be read, taken and deleted", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.size(); // creates the directory
      await writeFile(join(TEST_DIR, "code_abc.json"), legacyEntry("old"));

      expect(await store.get("code:abc")).toBe("old");
      expect(await store.take("code:abc")).toBe("old");
      expect(await store.get("code:abc")).toBeNull();

      await writeFile(join(TEST_DIR, "code_abc.json"), legacyEntry("old"));
      await store.delete("code:abc");
      expect(await readdir(TEST_DIR)).toHaveLength(0);

      store.destroy();
    });

    it("should be replaced, not shadowed, by a new save", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.size(); // creates the directory
      await writeFile(join(TEST_DIR, "code_abc.json"), legacyEntry("old"));

      await store.save("code:abc", "new");

      expect(await store.take("code:abc")).toBe("new");
      expect(await store.get("code:abc")).toBeNull();
      expect(await readdir(TEST_DIR)).toHaveLength(0);

      store.destroy();
    });

    it("should not collide with current hex-escaped, case-folded, or sha256 keys", async () => {
      const store = new DiskStore({ directory: TEST_DIR });

      // Hex-escaped key `client:deadbeef` -> `client_3adeadbeef.json`, which is
      // also the legacy filename for `client:3adeadbeef` and `client_3adeadbeef`.
      await store.save("client:deadbeef", { secret: "victim" });
      expect(await store.get("client:3adeadbeef")).toBeNull();
      expect(await store.get("client_3adeadbeef")).toBeNull();
      expect(await store.take("client:3adeadbeef")).toBeNull();
      await store.delete("client:3adeadbeef");
      expect(await store.get("client:deadbeef")).toEqual({ secret: "victim" });

      await store.save("client:3adeadbeef", { secret: "other" });
      expect(await store.get("client:deadbeef")).toEqual({ secret: "victim" });
      expect(await store.get("client:3adeadbeef")).toEqual({ secret: "other" });

      // Case-folded legacy collision on macOS/Windows: `key` -> `key.json`,
      // legacy filename for `KEY` -> `KEY.json`.
      await store.save("key", "lower");
      expect(await store.get("KEY")).toBeNull();
      expect(await store.take("KEY")).toBeNull();
      await store.save("KEY", "upper");
      expect(await store.get("key")).toBe("lower");
      await store.delete("KEY");
      expect(await store.get("key")).toBe("lower");

      // Long key hashed to `_sha256_<digest>.json` collides with legacy name of
      // the literal key `_sha256_<digest>`.
      const longKey = `client:https://example.com/${"a/".repeat(200)}`;
      await store.save(longKey, "hashed");
      const files = await readdir(TEST_DIR);
      const hashedFile = files.find((f) => f.startsWith("_sha256_"));
      expect(hashedFile).toBeDefined();
      const literalHashKey = hashedFile!.slice(0, -".json".length);

      expect(await store.get(literalHashKey)).toBeNull();
      expect(await store.take(literalHashKey)).toBeNull();
      await store.delete(literalHashKey);
      expect(await store.get(longKey)).toBe("hashed");

      await store.save(literalHashKey, "literal");
      expect(await store.get(longKey)).toBe("hashed");
      expect(await store.get(literalHashKey)).toBe("literal");

      // An expired current-format entry on a colliding legacy path must not be
      // deleted by another key's get().
      await store.save("client:expired", "old", 0);
      expect(await store.get("client:3aexpired")).toBeNull();
      expect(await readdir(TEST_DIR)).toContain("client_3aexpired.json");

      store.destroy();
    });

    it("should read, take, replace, and delete long (208-255 byte) legacy files", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.size(); // creates the directory
      // 245-char key -> 250-byte legacy filename (250 + ".claim" = 256 > 255)
      const longLegacyKey = `client:${"a".repeat(238)}`;
      const legacyFile = join(TEST_DIR, `client_${"a".repeat(238)}.json`);

      await writeFile(legacyFile, legacyEntry("legacy-take"));
      expect(await store.take(longLegacyKey)).toBe("legacy-take");
      expect(await readdir(TEST_DIR)).toHaveLength(0);

      await writeFile(legacyFile, legacyEntry("legacy-delete"));
      await store.delete(longLegacyKey);
      expect(await readdir(TEST_DIR)).toHaveLength(0);

      await writeFile(legacyFile, legacyEntry("legacy-replace"));
      await store.save(longLegacyKey, "current");
      expect(await store.take(longLegacyKey)).toBe("current");
      expect(await store.get(longLegacyKey)).toBeNull();
      expect(await readdir(TEST_DIR)).toHaveLength(0);

      store.destroy();
    });
  });

  it("should handle concurrent operations", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    // Run multiple save operations concurrently
    await Promise.all([
      store.save("key1", "value1"),
      store.save("key2", "value2"),
      store.save("key3", "value3"),
      store.save("key4", "value4"),
      store.save("key5", "value5"),
    ]);

    // Verify all values
    const values = await Promise.all([
      store.get("key1"),
      store.get("key2"),
      store.get("key3"),
      store.get("key4"),
      store.get("key5"),
    ]);

    expect(values).toEqual(["value1", "value2", "value3", "value4", "value5"]);

    store.destroy();
  });

  it("should never report a stored key as missing while it is overwritten", async () => {
    const store = new DiskStore({ directory: TEST_DIR });
    const value = { blob: "x".repeat(100_000) };
    await store.save("key", value);

    const misses: number[] = [];

    for (let i = 0; i < 20; i++) {
      const [, got] = await Promise.all([
        store.save("key", value),
        store.get("key"),
      ]);

      if (got === null) {
        misses.push(i);
      }
    }

    expect(misses).toEqual([]);

    store.destroy();
  });

  it("should not clean up an entry while it is overwritten", async () => {
    const store = new DiskStore({ directory: TEST_DIR });
    const value = { blob: "x".repeat(100_000) };
    await store.save("key", value);

    for (let i = 0; i < 20; i++) {
      await Promise.all([store.save("key", value), store.cleanup()]);

      expect(await store.get("key")).toEqual(value);
    }

    store.destroy();
  });

  it("should count stored items", async () => {
    const store = new DiskStore({ directory: TEST_DIR });

    expect(await store.size()).toBe(0);

    await store.save("key1", "value1");
    expect(await store.size()).toBe(1);

    await store.save("key2", "value2");
    expect(await store.size()).toBe(2);

    await store.delete("key1");
    expect(await store.size()).toBe(1);

    store.destroy();
  });

  it("should use custom file extension", async () => {
    const store = new DiskStore({
      directory: TEST_DIR,
      fileExtension: ".dat",
    });

    await store.save("key", "value");

    const files = await readdir(TEST_DIR);
    expect(files[0]).toMatch(/\.dat$/);

    store.destroy();
  });

  describe("take", () => {
    it("should return the value and remove it", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.save("take-key", { token: "secret" });

      expect(await store.take("take-key")).toEqual({ token: "secret" });
      expect(await store.get("take-key")).toBeNull();

      store.destroy();
    });

    it("should return null for a missing key", async () => {
      const store = new DiskStore({ directory: TEST_DIR });

      expect(await store.take("no-such-key")).toBeNull();

      store.destroy();
    });

    it("should hand the value to exactly one of several concurrent callers", async () => {
      // The exclusive claim is what makes single-use safe when several
      // processes share the directory.
      const store = new DiskStore({ directory: TEST_DIR });
      await store.save("contended-key", "value");

      const results = await Promise.all([
        store.take("contended-key"),
        store.take("contended-key"),
        store.take("contended-key"),
      ]);

      expect(results.filter((result) => result !== null)).toEqual(["value"]);

      store.destroy();
    });

    it("should leave an entry to the caller that has claimed it", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.save("claimed-key", "value");
      const claimPath = join(TEST_DIR, "claimed-key.json.claim");
      await mkdir(claimPath);

      expect(await store.take("claimed-key")).toBeNull();

      await rmdir(claimPath);
      expect(await store.take("claimed-key")).toBe("value");

      store.destroy();
    });

    it("should let cleanup remove only claims that were left behind", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.save("abandoned-key", "value");
      const abandoned = join(TEST_DIR, "abandoned-key.json.claim");
      await mkdir(abandoned);
      const twoMinutesAgo = new Date(Date.now() - 120_000);
      await utimes(abandoned, twoMinutesAgo, twoMinutesAgo);
      await mkdir(join(TEST_DIR, "busy-key.json.claim"));

      await store.cleanup();

      const files = await readdir(TEST_DIR);
      expect(files).toContain("busy-key.json.claim");
      expect(await store.take("abandoned-key")).toBe("value");

      store.destroy();
    });

    it("should not leave claim files behind", async () => {
      const store = new DiskStore({ directory: TEST_DIR });
      await store.save("claim-key", "value");
      await store.take("claim-key");

      const files = await readdir(TEST_DIR);
      expect(files.filter((file) => file.includes(".claim"))).toHaveLength(0);

      store.destroy();
    });
  });

  // Node ignores the `mode` option on Windows, so these assertions are
  // POSIX-only.
  describe.skipIf(process.platform === "win32")("file permissions", () => {
    it("should not expose stored credentials to group or other", async () => {
      const directory = join(
        await mkdtemp(join(tmpdir(), "fastmcp-diskstore-perms-")),
        "oauth",
      );
      const store = new DiskStore({ directory });

      try {
        await store.save("token-key", {
          access_token: "at-secret",
          proxyCodeVerifier: "pkce-secret",
          refresh_token: "rt-secret",
        });

        const directoryStats = await stat(directory);
        const fileStats = await stat(join(directory, "token-key.json"));

        expect(directoryStats.mode & 0o077).toBe(0);
        expect(fileStats.mode & 0o077).toBe(0);
      } finally {
        store.destroy();
        await rm(directory, { force: true, recursive: true });
      }
    });

    it("should restrict a file that already existed with a looser mode", async () => {
      const directory = await mkdtemp(
        join(tmpdir(), "fastmcp-diskstore-perms-"),
      );
      const store = new DiskStore({ directory });

      try {
        await store.save("token-key", { access_token: "at-old" });
        await chmod(join(directory, "token-key.json"), 0o644);

        await store.save("token-key", { access_token: "at-new" });

        const fileStats = await stat(join(directory, "token-key.json"));

        expect(fileStats.mode & 0o077).toBe(0);
      } finally {
        store.destroy();
        await rm(directory, { force: true, recursive: true });
      }
    });
  });

  describe("infinite and overflowing TTLs", () => {
    it.each([Infinity, 1e308])(
      "keeps an entry saved with ttl %s readable and not immediately cleaned up",
      async (ttl) => {
        const store = new DiskStore({ directory: TEST_DIR });

        try {
          await store.save("forever-key", "value", ttl);
          await store.cleanup();

          expect(await store.get("forever-key")).toBe("value");
          expect(await store.take("forever-key")).toBe("value");
        } finally {
          store.destroy();
        }
      },
    );
  });
});
