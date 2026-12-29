/**
 * HLP-274 native, exact-original-byte Maildir transport.
 *
 * Called ONLY after the production native writer has committed its PostgreSQL
 * outbox claim and verified exclusive owner authority. Dovecot alone issues
 * UID/UIDVALIDITY; no client-side UIDLIST writes or forged UID are possible.
 * An uncertain install or resynchronisation is an irreversible delivery HOLD
 * for the existing SQL claim, not permission to retry or resurrect an EXPUNGE.
 *
 * This module deliberately does not provide a worker or an automatic cutover.
 */
import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import {
  link,
  lstat,
  open,
  realpath,
  unlink,
} from "node:fs/promises";
import {
  join,
  resolve,
} from "node:path";
import {
  observeDovecotInboxReceipt,
  nativeUidlistPath,
  parseDovecotInboxUidlist,
} from "./native-imap-uid-receipt.js";
import { observeNativeInbox } from "./native-maildir-observation.js";

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha = /^[a-f0-9]{40}$/;
const maxRawBytes = 20 * 1024 * 1024;

export type ExactNativeReceipt = Readonly<{ uid: number; uidValidity: number }>;
export type ExactNativeAppend = (
  mailboxId: string,
  raw: Buffer,
  messageId: string,
) => Promise<ExactNativeReceipt>;
export type ExactNativeTransportOptions = Readonly<{
  maildirRoot: string;
  controlRoot: string;
  /** Must be performed by a separately authorised Dovecot-side component. */
  syncInbox: (mailboxId: string) => Promise<void>;
  /** PostgreSQL advisory ownership must be rechecked immediately before I/O. */
  stillOwns: () => Promise<boolean>;
}>;

async function directory(path: string): Promise<void> {
  const s = await lstat(path);
  if (!s.isDirectory() || s.isSymbolicLink())
    throw Error("HLP274_NATIVE_MAILDIR_UNSAFE_DIRECTORY_HOLD");
}
async function fsyncDir(path: string): Promise<void> {
  const fd = await open(
    path,
    constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
  );
  try {
    await fd.sync();
  } finally {
    await fd.close();
  }
}
async function matchingBytes(path: string, raw: Buffer): Promise<void> {
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await fd.stat();
    if (!stat.isFile() || stat.size !== raw.length || stat.size > maxRawBytes)
      throw Error("HLP274_NATIVE_MAILDIR_ORIGINAL_MIME_DIFFERENT_HOLD");
    const actual = await fd.readFile();
    if (!actual.equals(raw))
      throw Error("HLP274_NATIVE_MAILDIR_ORIGINAL_MIME_DIFFERENT_HOLD");
  } finally {
    await fd.close();
  }
}
async function existingUidMapping(
  root: string,
  controlRoot: string,
  mailboxId: string,
  messageId: string,
): Promise<boolean> {
  const path = nativeUidlistPath(root, mailboxId, controlRoot);
  let content: string;
  try {
    const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const stat = await fd.stat();
      if (!stat.isFile() || stat.size > 8 * 1024 * 1024)
        throw Error("HLP274_NATIVE_MAILDIR_UIDLIST_UNSAFE_HOLD");
      content = await fd.readFile("utf8");
    } finally {
      await fd.close();
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
  return parseDovecotInboxUidlist(content, messageId) !== null;
}
function admitted(root: string, controlRoot: string): void {
  const production =
    process.env.NODE_ENV === "production" &&
    process.env.GITHUB_ACTIONS !== "true" &&
    process.env.HLP274_RELEASE_TICKET === "HLP-274" &&
    process.env.HLP274_NATIVE_EXACT_BYTE_TRANSPORT ===
      "EXPLICIT_FENCED_MAILDIR" &&
    sha.test(process.env.HLP274_BUILT_SOURCE_SHA ?? "") &&
    !process.env.HLP251_NATIVE_SANDBOX_MODE &&
    process.getuid?.() === 1000 &&
    root === "/srv/vmail" &&
    controlRoot === "/srv/imap-state";
  const test =
    process.env.NODE_ENV === "test" &&
    process.env.GITHUB_ACTIONS === "true" &&
    process.env.HLP251_NATIVE_SANDBOX_MODE === "isolated" &&
    process.env.HLP274_NATIVE_EXACT_BYTE_TRANSPORT === "DISPOSABLE_ONLY" &&
    root.startsWith(resolve("/tmp") + "/") &&
    controlRoot.startsWith(root + "/");
  if (!production && !test)
    throw Error("HLP274_NATIVE_EXACT_BYTE_TRANSPORT_DISABLED");
}
/** The caller binds this transport to the already-claimed SQL message UUID.
 * No mailbox password, arbitrary filename, or Dovecot control-file mutation.
 */
export function createFencedExactByteNativeAppend(
  options: ExactNativeTransportOptions,
): ExactNativeAppend {
  const root = resolve(options.maildirRoot);
  const control = resolve(options.controlRoot);
  admitted(root, control);
  if (
    typeof options.syncInbox !== "function" ||
    typeof options.stillOwns !== "function"
  )
    throw Error("HLP274_NATIVE_MAILDIR_OWNER_AND_SYNC_REQUIRED");
  return async (mailboxId, raw, messageId) => {
    if (
      !uuid.test(mailboxId) ||
      !uuid.test(messageId) ||
      !Buffer.isBuffer(raw) ||
      raw.length < 1 ||
      raw.length > maxRawBytes
    )
      throw Error("HLP274_NATIVE_MAILDIR_UNSAFE_CLAIM_HOLD");
    if (!(await options.stillOwns()))
      throw Error("HLP274_NATIVE_MAILDIR_OWNER_LOST_HOLD");
    const account = join(root, mailboxId),
      maildir = join(account, "Maildir");
    const tmp = join(maildir, "tmp"),
      fresh = join(maildir, "new");
    for (const path of [
      root,
      control,
      account,
      maildir,
      tmp,
      fresh,
      join(maildir, "cur"),
      join(control, mailboxId),
      join(control, mailboxId, "control"),
      join(control, mailboxId, "control", ".INBOX"),
    ])
      await directory(path);
    if (
      (await realpath(root)) !== root ||
      (await realpath(control)) !== control
    )
      throw Error("HLP274_NATIVE_MAILDIR_NONCANONICAL_ROOT_HOLD");
    const observed = await observeNativeInbox(root, mailboxId, messageId);
    if (observed.status === "present") {
      await matchingBytes(
        join(maildir, observed.location, observed.filename),
        raw,
      );
      // An existing exact-message file may be from the earlier uncertain
      // attempt; Dovecot must prove its still-present UID before returning.
      await options.syncInbox(mailboxId);
    } else {
      // A now-expunged UUID must never be recreated from stale SQL.
      if (await existingUidMapping(root, control, mailboxId, messageId))
        throw Error("HLP274_NATIVE_MAILDIR_EXPUNGED_UID_HOLD");
      if (!(await options.stillOwns()))
        throw Error("HLP274_NATIVE_MAILDIR_OWNER_LOST_HOLD");
      const temporary = join(
        tmp,
        messageId + "." + randomBytes(12).toString("hex"),
      );
      const target = join(fresh, messageId);
      const fd = await open(
        temporary,
        constants.O_CREAT |
          constants.O_EXCL |
          constants.O_NOFOLLOW |
          constants.O_WRONLY,
        0o600,
      );
      try {
        try {
          await fd.writeFile(raw);
          await fd.sync();
        } finally {
          await fd.close();
        }
        try {
          await link(temporary, target);
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        }
        await matchingBytes(target, raw);
        await fsyncDir(fresh);
      } finally {
        await unlink(temporary).catch((e) => {
          if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
        });
        await fsyncDir(tmp);
      }
      // Do not turn a successful filesystem install into SQL acknowledgement
      // without server-side Dovecot resynchronisation and a verified UID.
      await options.syncInbox(mailboxId);
    }
    if (!(await options.stillOwns()))
      throw Error("HLP274_NATIVE_MAILDIR_OWNER_LOST_AFTER_WRITE_HOLD");
    const receipt = await observeDovecotInboxReceipt(
      root,
      mailboxId,
      messageId,
      control,
    );
    if (receipt.status !== "verified")
      throw Error("HLP274_NATIVE_MAILDIR_UID_UNPROVEN_HOLD");
    const after = await observeNativeInbox(root, mailboxId, messageId);
    if (after.status !== "present")
      throw Error("HLP274_NATIVE_MAILDIR_DISAPPEARED_HOLD");
    await matchingBytes(join(maildir, after.location, after.filename), raw);
    return { uid: receipt.uid, uidValidity: receipt.uidValidity };
  };
}
