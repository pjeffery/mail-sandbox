/**
 * Filesystem blob storage for raw messages and decoded attachments.
 * A blob is simply a file addressed by a generated key. Original attachment filenames
 * never determine paths. Callers must authorize access before invoking these helpers.
 */
import {
  open,
  mkdir,
  unlink,
  readdir,
  stat,
  copyFile,
  chmod,
} from "node:fs/promises";
import {
  createReadStream,
  constants,
  openSync,
} from "node:fs";
import {
  resolve,
  join,
} from "node:path";
import { randomUUID } from "node:crypto";
import { config } from "../../config/src/index.js";
export const blobDir = resolve(config.DATA_DIR, "blobs");
export const newKey = () => randomUUID();
/** Accept only canonical UUID-v4 keys, including keys read back from the database. */
export function blobPath(key: string) {
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
      key,
    )
  )
    throw new Error("Invalid storage key");
  return join(blobDir, key);
}
/** Create a private file exclusively: wx refuses to overwrite an existing path.
 * The caller owns the FileHandle and must close it, including on errors.
 */
export async function openBlob(key: string) {
  await mkdir(blobDir, { recursive: true, mode: 0o700 });
  return open(blobPath(key), "wx", 0o600);
}
/** Sync directory entries as well as file contents before acknowledging a capture. */
export async function syncDirectory() {
  const dir = await open(blobDir, "r");
  try {
    await dir.sync();
  } finally {
    await dir.close();
  }
}
/** Persist an already-decoded attachment buffer and return its generated storage key. */
export async function writeBlob(data: Buffer) {
  const key = newKey(),
    f = await openBlob(key);
  try {
    await f.writeFile(data);
    await f.sync();
  } catch (e) {
    await removeBlob(key);
    throw e;
  } finally {
    await f.close();
  }
  await syncDirectory();
  return key;
}
/**
 * Duplicate a trusted sandbox blob under a new generated key.
 * Independent keys let two mailboxes delete/expire their copies without sharing files.
 */
export async function copyBlob(sourceKey: string) {
  const key = newKey(),
    source = blobPath(sourceKey),
    target = blobPath(key);
  await mkdir(blobDir, { recursive: true, mode: 0o700 });
  try {
    await copyFile(source, target, constants.COPYFILE_EXCL);
    await chmod(target, 0o600);
    const f = await open(target, "r");
    try {
      await f.sync();
    } finally {
      await f.close();
    }
    await syncDirectory();
    return key;
  } catch (e) {
    await removeBlob(key);
    throw e;
  }
}
/** Stream a file without following a final-path symlink; the stream closes its descriptor. */
export function readBlob(key: string) {
  return createReadStream(blobPath(key), {
    fd: openSync(blobPath(key), constants.O_RDONLY | constants.O_NOFOLLOW),
    autoClose: true,
  });
}
/** Idempotent deletion for retryable garbage collection; other filesystem errors propagate. */
export async function removeBlob(key: string) {
  try {
    await unlink(blobPath(key));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
}
/** Find old candidate files, not proven orphans. cleanup() checks SQL references first. */
export async function oldBlobKeys(before: Date) {
  await mkdir(blobDir, { recursive: true, mode: 0o700 });
  const keys: string[] = [];
  for (const key of await readdir(blobDir)) {
    try {
      const info = await stat(blobPath(key));
      if (info.mtime < before) keys.push(key);
    } catch {
      /* Ignore foreign files; never traverse them. */
    }
  }
  return keys;
}