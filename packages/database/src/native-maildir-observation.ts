/**
 * Read-only, fail-closed native Maildir correlation prerequisite.
 *
 * This does NOT write to Dovecot, assign UIDs, or allow acknowledgements.
 * Dovecot changes the :2,<flags> suffix when IMAP flags change. Correlate
 * only exact server-owned message UUID stems in the dedicated Inbox Maildir;
 * never rely on RFC Message-ID or expect the old ':2,' filename to persist.
 */
import {
  lstat,
  readdir,
} from "node:fs/promises";
import { join } from "node:path";

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const safeUuid = (value: string) => {
  if (!uuid.test(value)) throw new Error("Invalid server-owned mailbox/message UUID");
  return value.toLowerCase();
};
export type NativeMaildirObservation =
  | { status: "absent" }
  | { status: "present"; location: "cur" | "new"; flags: string; filename: string };

async function safeDirectory(path: string, allowMissing = false): Promise<boolean> {
  try {
    const stat = await lstat(path);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error("Unsafe native Maildir directory");
    return true;
  } catch (error) {
    if (allowMissing && (error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}
/** Inspect only the mailbox's Inbox. Read-only and no recursive traversal. */
export async function observeNativeInbox(
  mirrorRoot: string, mailboxId: string, messageId: string,
): Promise<NativeMaildirObservation> {
  const mailbox = safeUuid(mailboxId);
  const message = safeUuid(messageId);
  if (!await safeDirectory(mirrorRoot)) throw new Error("Missing isolated Maildir root");
  const account = join(mirrorRoot, mailbox);
  if (!await safeDirectory(account, true)) return { status: "absent" };
  const inbox = join(account, "Maildir");
  if (!await safeDirectory(inbox, true)) return { status: "absent" };
  const found: Extract<NativeMaildirObservation, {status:"present"}>[] = [];
  for (const location of ["cur", "new"] as const) {
    const path = join(inbox, location);
    if (!await safeDirectory(path, true)) continue;
    const entries = await readdir(path, { withFileTypes: true });
    for (const entry of entries) {
      // Existing read-only projection uses UUID:2, and Dovecot may rename
      // this to UUID:2,S or UUID:2,FS. Never accept arbitrary suffixes.
      const first = entry.name.split(":")[0].toLowerCase();
      if (first !== message && entry.name.toLowerCase() !== message) continue;
      if (!entry.isFile() || entry.isSymbolicLink()) throw new Error("Unsafe correlated Maildir entry");
      const match = /^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?::2,([A-Za-z]*))?$/i.exec(entry.name);
      if (!match || match[1].toLowerCase() !== message)
        throw new Error("Unsupported or ambiguous Maildir filename for message UUID");
      // Dovecot flags are single-letter markers; no duplicate flag bytes.
      const flags = match[2] || "";
      if (new Set(flags).size !== flags.length)
        throw new Error("Duplicate Maildir flag marker");
      found.push({ status: "present", location, flags, filename: entry.name });
      if (found.length > 1) throw new Error("Duplicate native message UUID found");
    }
  }
  return found[0] || { status: "absent" };
}
