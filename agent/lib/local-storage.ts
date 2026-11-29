import { createHash, randomUUID } from "node:crypto";
import {
  link,
  mkdir,
  open,
  readFile,
  rename,
  rm,
  stat,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  type MemoryDocumentBackend,
  MemoryDocumentConflictError,
} from "eve/memory/file";

/**
 * Disk storage in place of Vercel Blob (`FACTORY_STORAGE=local`): the
 * memory slots' documents and the handoff artifacts.
 *
 * @remarks
 * Everything lives under {@link STORAGE_DIR_ENV} (default `.factory-data`,
 * relative to the working directory), in `memory/` and `artifacts/`, with
 * the directory private to the user (0700) and each file 0600. The app
 * runtime reads and writes it; no sandbox mounts it, which keeps a handoff
 * document reachable only through the artifact tools and the brain only
 * through the memory slots, as with the private Blob store.
 *
 * A key becomes a file name through {@link fileName}: a digest of the key
 * followed by a readable, encoded copy, so no key can name a path outside
 * its directory. Writes go to a temporary file and are renamed into place.
 * Memory's compare-and-set is serialized per key within the process, which
 * is enough for one eve server per directory; don't point two servers at
 * the same directory.
 */

/** Set to `local` to store memory and artifacts on disk instead of Vercel Blob. */
export const STORAGE_ENV = "FACTORY_STORAGE";
/** The storage directory. */
export const STORAGE_DIR_ENV = "FACTORY_STORAGE_DIR";

export type StorageMode = "blob" | "local";

export const storageMode = (): StorageMode =>
  process.env[STORAGE_ENV]?.trim().toLowerCase() === "local" ? "local" : "blob";

const root = (): string =>
  resolve(process.env[STORAGE_DIR_ENV]?.trim() || ".factory-data");

const directory = async (area: "artifacts" | "memory"): Promise<string> => {
  const path = join(root(), area);
  await mkdir(path, { mode: 0o700, recursive: true });
  return path;
};

const UNSAFE = /[^A-Za-z0-9._-]/g;

/** A file name for `key` that cannot leave its directory. */
export const fileName = (key: string): string => {
  const digest = createHash("sha256").update(key).digest("hex").slice(0, 24);
  const readable = key.replace(UNSAFE, "_").slice(0, 120);
  return `${digest}-${readable}`;
};

const versionOf = (content: string): string =>
  createHash("sha256").update(content).digest("hex");

const readIfExists = async (path: string): Promise<string | null> => {
  try {
    return await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw error;
  }
};

/**
 * Writes `content` to a temporary file next to `path`, then moves it into
 * place: renamed over `path`, or with `exclusive`, linked to it, which fails
 * with `EEXIST` when `path` exists. Either way a reader sees the old file or
 * the whole new one.
 */
const placeFile = async (
  path: string,
  content: string,
  exclusive: boolean
): Promise<void> => {
  const temporary = `${path}.${randomUUID()}.tmp`;
  try {
    const handle = await open(temporary, "wx", 0o600);
    try {
      await handle.writeFile(content, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await (exclusive ? link(temporary, path) : rename(temporary, path));
  } finally {
    await rm(temporary, { force: true });
  }
};

const locks = new Map<string, Promise<unknown>>();

/** Runs `task` after every earlier task for `key` has settled. */
const serialized = <T>(key: string, task: () => Promise<T>): Promise<T> => {
  const previous = locks.get(key) ?? Promise.resolve();
  const next = previous.then(task, task);
  const settled = next.catch(() => undefined);
  locks.set(key, settled);
  settled.then(() => {
    if (locks.get(key) === settled) {
      locks.delete(key);
    }
  });
  return next;
};

/**
 * A file-memory backend on local disk. The version is the content's
 * digest, so a write whose expected version no longer matches is refused.
 */
export const localMemoryBackend = (): MemoryDocumentBackend => ({
  async read({ key, signal }) {
    signal.throwIfAborted();
    const content = await readIfExists(
      join(await directory("memory"), fileName(key))
    );
    return content === null ? null : { content, version: versionOf(content) };
  },
  write({ key, content, expectedVersion, signal }) {
    signal.throwIfAborted();
    return serialized(key, async () => {
      const path = join(await directory("memory"), fileName(key));
      const current = await readIfExists(path);
      const currentVersion = current === null ? null : versionOf(current);
      if (currentVersion !== expectedVersion) {
        throw new MemoryDocumentConflictError(key);
      }
      await placeFile(path, content, false);
      return { content, version: versionOf(content) };
    });
  },
});

/** Reads an artifact document by its exact key. */
export const readLocalDocument = async (
  key: string
): Promise<
  { found: false } | { content: string; found: true; uploadedAt: string }
> => {
  const path = join(await directory("artifacts"), fileName(key));
  const content = await readIfExists(path);
  if (content === null) {
    return { found: false };
  }
  return {
    content,
    found: true,
    uploadedAt: (await stat(path)).mtime.toISOString(),
  };
};

/**
 * Writes an artifact document. Without `allowOverwrite` the file is created
 * only when none exists, so a second save to the same key fails, as at Blob.
 */
export const writeLocalDocument = async (
  key: string,
  contents: string,
  options: { allowOverwrite: boolean }
): Promise<{ pathname: string }> => {
  const path = join(await directory("artifacts"), fileName(key));
  try {
    await placeFile(path, contents, !options.allowOverwrite);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error(`An artifact already exists at ${key}.`, {
        cause: error,
      });
    }
    throw error;
  }
  return { pathname: key };
};
