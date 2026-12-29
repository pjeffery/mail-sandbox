/** Read-only IMAP projection. PostgreSQL and original raw-message blobs remain authoritative.
 * Only Dovecot's private mirror is changed; no mail is ever sent from this process.
 */
import { createWriteStream } from "node:fs";
import {
  chmod,
  mkdir,
  readdir,
  rename,
  rm,
  lstat,
  utimes,
} from "node:fs/promises";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import type { Readable } from "node:stream";

export interface ImapSourceMessage {
  id: string;
  mailbox_id: string;
  raw_message: string;
  received_at: Date | string;
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const filename = /^([0-9a-f-]{36}):2,$/i;
const safeId = (id: string) => {
  if (!uuid.test(id)) throw new Error("Invalid mailbox or message UUID");
  return id.toLowerCase();
};

/** Fail closed on any observable Dovecot-owned mutations before *any* legacy
 * snapshot writes/prunes. This is defence-in-depth, NOT a live shared writer
 * protocol: the old mirror must still be drained and fenced before cutover.
 * Dovecot may rename a :2, file when flags change or create Maildir++ folders.
 */
async function assertReadOnlyProjectionUnmodified(root: string): Promise<void> {
  const safeEntries = async (dir: string) => {
    try { return await readdir(dir, { withFileTypes: true }); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  };
  for (const mailbox of await safeEntries(root)) {
    if (!uuid.test(mailbox.name)) continue;
    if (!mailbox.isDirectory() || mailbox.isSymbolicLink())
      throw new Error("LEGACY_MIRROR_UNSAFE_MAILBOX_ENTRY_HOLD");
    const maildir = join(root, mailbox.name, "Maildir");
    for (const entry of await safeEntries(maildir)) {
      if (entry.isSymbolicLink() ||
          (entry.isDirectory() && !["cur","new","tmp"].includes(entry.name)))
        throw new Error("LEGACY_MIRROR_NATIVE_FOLDER_STATE_HOLD");
    }
    for (const entry of await safeEntries(join(maildir, "cur"))) {
      if (!entry.isFile() || !filename.test(entry.name))
        throw new Error("LEGACY_MIRROR_DOVECOT_FLAG_OR_APPEND_HOLD");
    }
    // A client APPEND or Dovecot delivery may place mail in 'new' first.
    // A legacy mirror must neither prune nor materialise a competing copy.
    if ((await safeEntries(join(maildir, "new"))).length !== 0)
      throw new Error("LEGACY_MIRROR_NATIVE_NEW_MAIL_HOLD");
  }
}

/** Project already-authorised mailbox copies, never reinterpret header recipients.
 * Upload a complete snapshot or none: callers MUST NOT invoke this after a partial DB query.
 * If any source file is missing, throw without pruning any existing mirror files.
 */
export async function mirrorImapMessages(
  rows: readonly ImapSourceMessage[],
  root: string,
  readSource: (storageKey: string) => Readable,
  activeAccounts: readonly string[] = rows.map(row => row.mailbox_id),
  beforeMutation?: (mailboxId: string) => Promise<void>,
  withMailboxLease?: (mailboxId: string, operation: () => Promise<void>) => Promise<void>,
) {
  const wanted = new Map<string, Map<string, ImapSourceMessage>>();
  for (const account of activeAccounts) wanted.set(safeId(account), new Map());
  for (const row of rows) {
    const mailbox = safeId(row.mailbox_id);
    const message = safeId(row.id);
    if (!wanted.has(mailbox)) throw new Error("Message outside active mailbox snapshot");
    if (wanted.get(mailbox)!.has(message)) throw new Error("Duplicate message UUID");
    wanted.get(mailbox)!.set(message, row);
  }
  await mkdir(root, { recursive: true, mode: 0o700 });
  await chmod(root, 0o700);
  // Run a full preflight before adding even the first mailbox copy. A
  // renamed flag, custom folder or unowned native mail can never be treated
  // as stale files for this SQL snapshot.
  await assertReadOnlyProjectionUnmodified(root);
  let added = 0, removed = 0;
  // First materialise all messages, preserving the original MIME bytes exactly.
  // Only after the entire snapshot succeeded is stale mail pruned.
  for (const [mailbox, messages] of wanted) {
    const materialise = async () => {
    if (beforeMutation) await beforeMutation(mailbox);
    const maildir = join(root, mailbox, "Maildir");
    const cur = join(maildir, "cur");
    const tmp = join(maildir, "tmp");
    for (const folder of [cur, tmp, join(maildir, "new")]) {
      await mkdir(folder, { recursive: true, mode: 0o700 });
    }
    for (const [id, row] of messages) {
      if (beforeMutation) await beforeMutation(mailbox);
      const dst = join(cur, `${id}:2,`);
      try {
        const info = await lstat(dst);
        if (info.isFile()) continue;
        throw new Error("Unsafe IMAP mirror destination");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      const temp = join(tmp, `${id}.${process.pid}.${Date.now()}.tmp`);
      try {
        await pipeline(readSource(row.raw_message), createWriteStream(temp, { flags: "wx", mode: 0o600 }));
        const date = new Date(row.received_at);
        if (!Number.isNaN(date.getTime())) await utimes(temp, date, date);
        await rename(temp, dst);
        added++;
      } catch (error) {
        await rm(temp, { force: true });
        throw error;
      }
    }
    };
    if (withMailboxLease) await withMailboxLease(mailbox, materialise);
    else await materialise();
  }
  // Remove only filenames managed by this projection, never Dovecot's control files.
  for (const [mailbox, messages] of wanted) {
    const prune = async () => {
    const cur = join(root, mailbox, "Maildir", "cur");
    if (beforeMutation) await beforeMutation(mailbox);
    for (const entry of await readdir(cur, { withFileTypes: true })) {
      const match = filename.exec(entry.name);
      if (match && entry.isFile() && !messages.has(match[1].toLowerCase())) {
        if (beforeMutation) await beforeMutation(mailbox);
        await rm(join(cur, entry.name));
        removed++;
      }
    }
    };
    if (withMailboxLease) await withMailboxLease(mailbox, prune);
    else await prune();
  }
  // Disabled/expired/deleted mailboxes are no longer present in the active snapshot.
  for (const entry of await readdir(root, { withFileTypes: true })) {
    if (entry.isDirectory() && uuid.test(entry.name) && !wanted.has(entry.name.toLowerCase())) {
      // Revoked mailboxes cannot obtain a normal delivery lease. A fenced
      // run must HOLD instead of deleting them on an unreviewed authority.
      if (withMailboxLease) throw new Error("FENCED_MIRROR_INACTIVE_MAILBOX_PRUNE_HELD");
      if (beforeMutation) await beforeMutation(entry.name.toLowerCase());
      await rm(join(root, entry.name), { recursive: true, force: true });
      removed++;
    }
  }
  return { accounts: wanted.size, messages: rows.length, added, removed };
}
