/**
 * Disk-based Token Storage Implementation
 * Provides persistent file-based storage for OAuth tokens and transaction state
 */

import { createHash, randomUUID } from "crypto";
import {
  link,
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  rmdir,
  stat,
  writeFile,
} from "fs/promises";
import { basename, join } from "path";
import { setTimeout as delay } from "timers/promises";

import type { TokenStorage } from "../types.js";

import { usableTimerDelay } from "./timerDelay.js";

export interface DiskStoreOptions {
  /**
   * How often to run cleanup (in milliseconds). A value Node.js timers
   * cannot honour (below 1 or above 2^31 - 1) falls back to the default.
   * @default 60000 (1 minute)
   */
  cleanupIntervalMs?: number;

  /**
   * Directory path for storing data
   */
  directory: string;

  /**
   * File extension for stored files
   * @default ".json"
   */
  fileExtension?: string;
}

/**
 * Longest encoded key used verbatim as a file name. Leaves room within the
 * common 255-byte limit for the extension and the temporary and claim
 * suffixes added to it.
 */
const MAX_ENCODED_KEY_LENGTH = 180;

/** The file name length limit of common filesystems. */
const MAX_FILE_NAME_BYTES = 255;

/**
 * Suffix of the directory with which take() claims an entry. It comes after the
 * extension, so cleanup() and size() do not mistake the claim for an entry.
 */
const CLAIM_SUFFIX = ".claim";

/** A claim this old was left behind by a process that died while it had it. */
const STALE_CLAIM_MS = 60_000;

/**
 * Storage format marker written into entries saved under the current injective
 * filename scheme so legacy-filename fallback never reads, claims, or deletes
 * another key's current-format file.
 */
const CURRENT_ENTRY_VERSION = 2;

interface StorageEntry {
  expiresAt: number;
  value: unknown;
  version?: number;
}

function isCurrentFormatEntry(entry: unknown): boolean {
  return (
    typeof entry === "object" &&
    entry !== null &&
    "version" in entry &&
    (entry as StorageEntry).version !== undefined
  );
}

/**
 * The error for an entry that exists but cannot be accessed right now. Reported
 * as missing, it would tell a client that its token is no longer valid. Clients
 * can see the message, so it names neither the key nor the path.
 */
const unavailable = (cause: unknown) =>
  new Error("Token storage is temporarily unavailable", { cause });

/**
 * Disk-based token storage with TTL support
 * Persists tokens to filesystem for survival across server restarts
 */
export class DiskStore implements TokenStorage {
  private cleanupInterval: NodeJS.Timeout | null = null;
  private directory: string;
  private fileExtension: string;

  constructor(options: DiskStoreOptions) {
    this.directory = options.directory;
    this.fileExtension = options.fileExtension || ".json";

    // Create the directory early. Nothing can await this, so a failure is only
    // logged; save() tries again and rejects with the error.
    this.ensureDirectory().catch((error) => {
      console.error("Failed to prepare storage directory:", error);
    });

    // Start periodic cleanup
    const cleanupIntervalMs = usableTimerDelay(
      options.cleanupIntervalMs,
      60000,
    );
    this.cleanupInterval = setInterval(() => {
      void this.cleanup();
    }, cleanupIntervalMs);
    this.cleanupInterval.unref?.();
  }

  /**
   * Clean up expired entries
   */
  async cleanup(): Promise<void> {
    try {
      await this.ensureDirectory();
      const files = await readdir(this.directory);
      const now = Date.now();

      for (const file of files) {
        const filePath = join(this.directory, file);

        if (file.endsWith(CLAIM_SUFFIX)) {
          await this.removeStaleClaim(filePath);
          continue;
        }

        if (!file.endsWith(this.fileExtension)) {
          continue;
        }

        let content: string;

        try {
          content = await readFile(filePath, "utf-8");
        } catch (error) {
          // A failed read says nothing about the entry: the process may be out
          // of file descriptors, or another program may hold the file. Keep it
          // for the next cleanup. ENOENT means it was taken or deleted since.
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
            console.warn(`Failed to read file ${file}, keeping it:`, error);
          }
          continue;
        }

        let expired: boolean;

        try {
          const entry: StorageEntry = JSON.parse(content);
          expired = entry.expiresAt <= now;
        } catch (error) {
          // If file is corrupted, delete it
          console.warn(`Failed to parse file ${file}, deleting:`, error);
          expired = true;
        }

        if (expired) {
          try {
            await rm(filePath);
          } catch {
            // Ignore deletion errors: the next cleanup tries again
          }
        }
      }
    } catch (error) {
      console.error("Cleanup failed:", error);
    }
  }

  /**
   * Delete a value
   */
  async delete(key: string): Promise<void> {
    const [primaryPath, legacyPath] = this.getFilePaths(key);

    try {
      await rm(primaryPath);
    } catch (error) {
      // File might not exist, which is fine
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        console.error(`Failed to delete key ${key}:`, error);
      }
    }

    if (legacyPath !== undefined) {
      await this.removeLegacyEntry(legacyPath, key);
    }
  }

  /**
   * Destroy the storage and clear cleanup interval
   */
  destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = null;
    }
  }

  /**
   * Retrieve a value. Rejects if the entry exists but cannot be read.
   */
  async get(key: string): Promise<null | unknown> {
    const filePaths = this.getFilePaths(key);
    const legacyPath = filePaths[1];

    for (const filePath of filePaths) {
      const isLegacy = filePath === legacyPath;
      let content: string;

      try {
        content = await this.retryWhileInUse(() => readFile(filePath, "utf-8"));
      } catch (error) {
        // File doesn't exist: try the next candidate path
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        console.error(`Failed to read key ${key}:`, error);
        throw unavailable(error);
      }

      try {
        const entry: StorageEntry = JSON.parse(content);

        if (isLegacy && isCurrentFormatEntry(entry)) {
          continue;
        }

        // Check if expired
        if (entry.expiresAt <= Date.now()) {
          if (isLegacy) {
            await this.removeLegacyEntry(filePath, key);
          } else {
            await rm(filePath, { force: true });
          }
          return null;
        }

        return entry.value;
      } catch (error) {
        // File is corrupted
        console.error(`Failed to read key ${key}:`, error);
        return null;
      }
    }

    return null;
  }

  /**
   * Save a value with optional TTL
   */
  async save(key: string, value: unknown, ttl?: number): Promise<void> {
    await this.ensureDirectory();

    const filePath = this.getFilePath(key);
    // JSON serializes Infinity as null, and `null <= Date.now()` is true, which
    // would expire the entry at once instead of keeping it indefinitely.
    const rawExpiresAt =
      ttl === undefined ? Number.MAX_SAFE_INTEGER : Date.now() + ttl * 1000;
    const expiresAt =
      rawExpiresAt === Infinity ? Number.MAX_SAFE_INTEGER : rawExpiresAt;

    const entry: StorageEntry = {
      expiresAt,
      value,
      version: CURRENT_ENTRY_VERSION,
    };

    // Write to a temporary file and rename it into place. rename() is atomic
    // on POSIX filesystems, so a concurrent get(), take() or cleanup() sees
    // either the old entry or the new one, never a truncated file. The
    // temporary name does not end in the extension, so cleanup() and size()
    // never pick it up.
    const tempPath = `${filePath}.${randomUUID()}.tmp`;

    try {
      // 0o600: these files hold authorization codes, access/refresh tokens
      // and PKCE verifiers, so nothing outside the owning user should read
      // them. Every save creates a new file, so the mode always applies.
      await writeFile(tempPath, JSON.stringify(entry, null, 2), {
        encoding: "utf-8",
        mode: 0o600,
      });
      await this.retryWhileInUse(() => rename(tempPath, filePath));
    } catch (error) {
      await rm(tempPath, { force: true });
      console.error(`Failed to save key ${key}:`, error);
      throw error;
    }

    // An entry written under the legacy file name would otherwise be read
    // again once this one is taken or deleted. Never remove a current-format
    // entry that belongs to a different key whose encoded name collides with
    // this key's legacy filename.
    const legacyPath = this.getLegacyFilePath(key);
    if (legacyPath !== undefined && legacyPath !== filePath) {
      await this.removeLegacyEntry(legacyPath, key);
    }
  }

  /**
   * Get the number of stored items
   */
  async size(): Promise<number> {
    try {
      await this.ensureDirectory();
      const files = await readdir(this.directory);
      return files.filter((f) => f.endsWith(this.fileExtension)).length;
    } catch {
      return 0;
    }
  }

  /**
   * Atomically retrieve a value and delete it.
   *
   * Only the caller that creates the claim directory may move the entry away.
   * mkdir() succeeds for exactly one of the callers that race for it, in this
   * process or another, and the claim is given up only after the entry has
   * been moved. That is what makes single-use authorization codes safe when
   * more than one process shares the directory. Unlike a file, a directory can
   * also be created when the process has no file descriptor left.
   *
   * Renaming the entry would not do as a claim. On Windows, rename() opens the
   * file first and moves it afterwards, so it can succeed for several callers,
   * and one can move the file away after another has read it. Under the claim,
   * only one caller renames it. The entry is read from its new name, so a
   * save() that lands in the meantime stays for the next take() instead of
   * being deleted with this one.
   *
   * Rejects, and keeps the entry, if it exists but cannot be claimed or read.
   */
  async take(key: string): Promise<null | unknown> {
    const filePaths = this.getFilePaths(key);
    const legacyPath = filePaths[1];

    for (const filePath of filePaths) {
      const isLegacy = filePath === legacyPath;

      if (isLegacy) {
        // Check before claiming so a colliding legacy path never disrupts
        // another key's current-format file with a claim directory or rename.
        try {
          const preview = await this.retryWhileInUse(() =>
            readFile(filePath, "utf-8"),
          );

          try {
            if (isCurrentFormatEntry(JSON.parse(preview))) {
              continue;
            }
          } catch {
            // Corrupted legacy file: fall through to existing take() handling
          }
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") {
            continue;
          }
          console.error(`Failed to take key ${key}:`, error);
          throw unavailable(error);
        }
      }

      const claimPath = this.getClaimPath(filePath);

      try {
        // Don't create a claim for a key that has no entry
        await stat(filePath);
        await this.retryWhileInUse(() => mkdir(claimPath, { mode: 0o700 }));
      } catch (error) {
        const { code } = error as NodeJS.ErrnoException;

        if (code === "ENOENT") {
          continue;
        }
        // Another caller is taking the value
        if (code === "EEXIST") {
          return null;
        }
        console.error(`Failed to take key ${key}:`, error);
        throw unavailable(error);
      }

      // Keep the extension, so that cleanup() reaps the entry once it expires
      // if the process dies before deleting it. A fixed-length name avoids
      // ENAMETOOLONG when moving long (up to 255-byte) legacy files.
      const takenPath = join(
        this.directory,
        `.taken.${randomUUID()}${this.fileExtension}`,
      );

      try {
        await this.retryWhileInUse(() => rename(filePath, takenPath));
      } catch (error) {
        // Taken or deleted by another caller before this one claimed it
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        console.error(`Failed to take key ${key}:`, error);
        throw unavailable(error);
      } finally {
        // cleanup() removes a claim that cannot be deleted now
        await rmdir(claimPath).catch(() => {});
      }

      try {
        let content: string;

        try {
          content = await this.retryWhileInUse(() =>
            readFile(takenPath, "utf-8"),
          );
        } catch (error) {
          console.error(`Failed to read key ${key}:`, error);
          await this.putBack(takenPath, filePath);
          throw unavailable(error);
        }

        let entry: StorageEntry;

        try {
          entry = JSON.parse(content);
        } catch (error) {
          // File is corrupted
          console.error(`Failed to read key ${key}:`, error);
          return null;
        }

        // If a colliding key saved a current-format entry at this path between
        // the pre-check and rename, put it back without consuming it.
        if (isLegacy && isCurrentFormatEntry(entry)) {
          await this.putBack(takenPath, filePath);
          return null;
        }

        if (
          typeof entry !== "object" ||
          entry === null ||
          typeof entry.expiresAt !== "number"
        ) {
          console.error(`Failed to read key ${key}: invalid entry format`);
          return null;
        }

        return entry.expiresAt <= Date.now() ? null : entry.value;
      } finally {
        // No other caller looks for the entry under this name, so the value
        // can be returned even if the file cannot be deleted now.
        await rm(takenPath, { force: true }).catch(() => {});
      }
    }

    return null;
  }

  /**
   * Ensure storage directory exists
   */
  private async ensureDirectory(): Promise<void> {
    try {
      const stats = await stat(this.directory);
      if (!stats.isDirectory()) {
        throw new Error(`Path ${this.directory} exists but is not a directory`);
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        // 0o700 so the credential filenames are not even listable by
        // other users on the host.
        await mkdir(this.directory, { mode: 0o700, recursive: true });
      } else {
        throw error;
      }
    }
  }

  /**
   * Claim directory path for an entry. Keeps `<filePath>.claim` when it fits
   * within common 255-byte filename limits, and falls back to a fixed-length
   * hashed claim name for long (208-255 byte) pre-upgrade legacy files.
   */
  private getClaimPath(filePath: string): string {
    const fileName = basename(filePath);
    if (
      Buffer.byteLength(`${fileName}${CLAIM_SUFFIX}`) <= MAX_FILE_NAME_BYTES
    ) {
      return `${filePath}${CLAIM_SUFFIX}`;
    }

    const digest = createHash("sha256")
      .update(fileName.toLowerCase(), "utf8")
      .digest("hex");
    return join(this.directory, `.claim.${digest}${CLAIM_SUFFIX}`);
  }

  /**
   * Get file path for a key.
   *
   * The file name must not let a key escape the directory, and distinct keys
   * must get distinct files, also on case-insensitive filesystems (the macOS
   * and Windows defaults). Lowercase letters, digits and `-` are kept; every
   * other UTF-8 byte, uppercase letters and `_` included, becomes `_` and two
   * lowercase hex digits, so neither `client:a.b` and `client:a_b` nor
   * `code:A` and `code:a` share a file. Names that would get too long for
   * common filesystems are replaced by a SHA-256 digest, under a prefix the
   * escaping above never produces.
   */
  private getFilePath(key: string): string {
    let name = "";
    for (const byte of Buffer.from(key, "utf8")) {
      const char = String.fromCharCode(byte);
      name += /[a-z0-9-]/.test(char)
        ? char
        : `_${byte.toString(16).padStart(2, "0")}`;
    }

    if (name.length > MAX_ENCODED_KEY_LENGTH) {
      name = `_sha256_${createHash("sha256").update(key, "utf8").digest("hex")}`;
    }

    return join(this.directory, `${name}${this.fileExtension}`);
  }

  /**
   * The paths a key's entry may be stored at: its current file, then the
   * file name earlier versions used. The earlier scheme replaced every other
   * character with `_`, so distinct keys could share a file; it is still read
   * so that entries persisted before an upgrade survive it.
   */
  private getFilePaths(key: string): [string, string] | [string] {
    const filePath = this.getFilePath(key);
    const legacyPath = this.getLegacyFilePath(key);
    return legacyPath === undefined || legacyPath === filePath
      ? [filePath]
      : [filePath, legacyPath];
  }

  /**
   * The file name earlier versions stored a key under, or `undefined` when
   * that name is too long to have ever been written.
   */
  private getLegacyFilePath(key: string): string | undefined {
    const name = `${key.replace(/[^a-zA-Z0-9_-]/g, "_")}${this.fileExtension}`;
    return Buffer.byteLength(name) > MAX_FILE_NAME_BYTES
      ? undefined
      : join(this.directory, name);
  }

  /**
   * Put an entry back that take() has moved but cannot read. If a save() has
   * stored a newer entry in the meantime, link() fails and that one stays.
   * rename() would replace it, so it is only used where link() does not work,
   * as on filesystems without hard links.
   */
  private async putBack(takenPath: string, filePath: string): Promise<void> {
    try {
      await link(takenPath, filePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        return;
      }
      await rename(takenPath, filePath).catch((error) => {
        console.error(`Failed to put back file ${filePath}:`, error);
      });
    }
  }

  /**
   * Remove a pre-upgrade legacy file only when it is not a current-format entry
   * belonging to another key. Re-checks under an exclusive claim before
   * deleting so a concurrent save() of a colliding key is put back intact.
   */
  private async removeLegacyEntry(
    legacyPath: string,
    key: string,
  ): Promise<void> {
    let content: string;

    try {
      content = await this.retryWhileInUse(() => readFile(legacyPath, "utf-8"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        console.error(`Failed to delete key ${key}:`, error);
      }
      return;
    }

    try {
      if (isCurrentFormatEntry(JSON.parse(content))) {
        return;
      }
    } catch {
      // Corrupted file at legacyPath: claim and re-check before deleting so a
      // concurrent save() of a colliding key is never removed.
    }

    const claimPath = this.getClaimPath(legacyPath);

    try {
      await this.retryWhileInUse(() => mkdir(claimPath, { mode: 0o700 }));
    } catch (error) {
      const { code } = error as NodeJS.ErrnoException;
      if (code !== "EEXIST" && code !== "ENOENT") {
        console.error(`Failed to delete key ${key}:`, error);
      }
      return;
    }

    const takenPath = join(
      this.directory,
      `.taken.${randomUUID()}${this.fileExtension}`,
    );

    try {
      await this.retryWhileInUse(() => rename(legacyPath, takenPath));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        console.error(`Failed to delete key ${key}:`, error);
      }
      return;
    } finally {
      await rmdir(claimPath).catch(() => {});
    }

    try {
      let takenContent: string;

      try {
        takenContent = await this.retryWhileInUse(() =>
          readFile(takenPath, "utf-8"),
        );
      } catch (error) {
        console.error(`Failed to delete key ${key}:`, error);
        await this.putBack(takenPath, legacyPath);
        return;
      }

      try {
        if (isCurrentFormatEntry(JSON.parse(takenContent))) {
          await this.putBack(takenPath, legacyPath);
        }
      } catch {
        // Corrupted legacy file: allow finally block to remove takenPath
      }
    } finally {
      await rm(takenPath, { force: true }).catch(() => {});
    }
  }

  /**
   * Delete a claim unless a take() may still be using it.
   */
  private async removeStaleClaim(claimPath: string): Promise<void> {
    try {
      const { mtimeMs } = await stat(claimPath);

      if (Date.now() - mtimeMs > STALE_CLAIM_MS) {
        await rmdir(claimPath);
      }
    } catch {
      // Gone already, or in use: the next cleanup tries again
    }
  }

  /**
   * Windows can temporarily refuse to read, move or replace a file that another
   * program has open. Retry the operation, never deleting the previous entry to
   * make room. Five retries wait 310 ms in total; persistent and unrelated
   * errors still fail.
   */
  private async retryWhileInUse<T>(operation: () => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await operation();
      } catch (error) {
        const code = (error as NodeJS.ErrnoException | undefined)?.code;
        if (
          process.platform !== "win32" ||
          attempt >= 5 ||
          !["EACCES", "EBUSY", "EPERM"].includes(code ?? "")
        ) {
          throw error;
        }

        await delay(10 * 2 ** attempt);
      }
    }
  }
}
