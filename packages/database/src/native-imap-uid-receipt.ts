/**
 * HLP-251: offline, read-only Dovecot INBOX UID receipt and crash reconciliation.
 *
 * Dovecot owns dovecot-uidlist. Its filename may lag behind flag renames,
 * so correlate the immutable server-issued UUID stem with a currently present
 * Maildir file, NOT the full suffix, MIME Message-ID or an invented UID.
 * A missing/unsynchronised UID list is a HOLD, never permission to re-deliver.
 *
 * No native writes, Dovecot mutations, workers or runtime activation here.
 * Only a subsequently validated, exact-lease SQL acknowledgement is allowed.
 */
import { constants } from "node:fs";
import {
  lstat,
  open,
} from "node:fs/promises";
import { join } from "node:path";
import { observeNativeInbox } from "./native-maildir-observation.js";

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const maximumUid = 4294967295;
const maximumUidlistBytes = 8 * 1024 * 1024;

function validUuid(value: string): string {
  if (!uuid.test(value)) throw new Error("Invalid server-owned native UUID");
  return value.toLowerCase();
}

function positiveUid(value: string, label: string): number {
  if (!/^[1-9][0-9]*$/.test(value)) throw new Error("Invalid Dovecot " + label);
  const result = Number(value);
  if (!Number.isSafeInteger(result) || result > maximumUid)
    throw new Error("Invalid Dovecot " + label);
  return result;
}

export type VerifiedNativeInboxReceipt = {
  status: "verified";
  mailboxId: string;
  messageId: string;
  folder: "INBOX";
  uidValidity: number;
  uid: number;
};
export type NativeInboxReceipt =
  | VerifiedNativeInboxReceipt
  | { status: "hold"; reason: "MESSAGE_ABSENT" | "UIDLIST_UNAVAILABLE" | "UID_UNMAPPED" };

type UidlistMapping = { uidValidity: number; uid: number };

/** Parse Dovecot v3 UIDLIST, including optional tokens preceding :filename.
 * Reject ambiguous/duplicate UIDs and UUID stems. A UIDLIST record alone is
 * not delivery evidence: Dovecot may retain records for expunged messages.
 */
export function parseDovecotInboxUidlist(content: string, messageId: string): UidlistMapping | null {
  const target = validUuid(messageId);
  if (Buffer.byteLength(content, "utf8") > maximumUidlistBytes || content.includes("\r") || content.includes("\0"))
    throw new Error("Unsafe Dovecot uidlist contents");
  const lines = content.replace(/\n$/, "").split("\n");
  const header = lines.shift()?.split(/ +/) ?? [];
  if (header[0] !== "3") throw new Error("Unsupported Dovecot uidlist version");
  const validityTokens = header.filter(token => /^V/.test(token));
  const nextTokens = header.filter(token => /^N/.test(token));
  if (validityTokens.length !== 1 || nextTokens.length !== 1)
    throw new Error("Missing or duplicate Dovecot UIDLIST header fields");
  const uidValidity = positiveUid(validityTokens[0].slice(1), "UIDVALIDITY");
  positiveUid(nextTokens[0].slice(1), "next UID");

  const seenUids = new Set<number>();
  let found: UidlistMapping | null = null;
  for (const line of lines) {
    // Records have <uid> [metadata] :<last known filename>. Metadata may
    // include W<size>; the actual filename may have since changed flags.
    const record = /^([1-9][0-9]*) (.*)$/.exec(line);
    if (!record) throw new Error("Malformed Dovecot uidlist record");
    const uid = positiveUid(record[1], "UID");
    if (seenUids.has(uid)) throw new Error("Duplicate Dovecot UID");
    seenUids.add(uid);
    const delimiter = record[2].indexOf(":");
    if (delimiter < 0 || (delimiter !== 0 && record[2][delimiter - 1] !== " "))
      throw new Error("Malformed Dovecot uidlist filename delimiter");
    const filename = record[2].slice(delimiter + 1);
    if (!filename || filename.includes("/") || filename.includes("\\"))
      throw new Error("Unsafe Dovecot uidlist filename");
    const stem = filename.split(":")[0].toLowerCase();
    if (stem !== target) continue;
    if (!new RegExp("^" + target + "(?::2,[A-Za-z]*)?$", "i").test(filename))
      throw new Error("Ambiguous Dovecot uidlist UUID entry");
    if (found) throw new Error("Duplicate Dovecot UUID mapping");
    found = { uidValidity, uid };
  }
  return found;
}

/** Filesystem proof is scoped to the exact mailbox and its INBOX only.
 * Read via O_NOFOLLOW: a symlinked Dovecot control file never becomes a UID.
 * The caller must have caused an authorised Dovecot resynchronisation first;
 * an absent/lazy UIDLIST is unresolved, NOT permission to write another copy.
 */
/** Resolve actual Dovecot control storage (which can be separate from Maildir).
 * controlRoot points to the parent of <UUID>/control/, matching the
 * configured mail_control_path = .../%{user}/control.
 * Dovecot 2.4 uses control/.INBOX/ for the INBOX UID mapping with its
 * current mailbox_directory_name layout. This is NOT the parent control dir.
 */
export function nativeUidlistPath(
  mirrorRoot: string, mailboxId: string, controlRoot?: string,
): string {
  const mailbox = validUuid(mailboxId);
  return controlRoot
    ? join(controlRoot, mailbox, "control", ".INBOX", "dovecot-uidlist")
    : join(mirrorRoot, mailbox, "Maildir", "dovecot-uidlist");
}

export async function observeDovecotInboxReceipt(
  mirrorRoot: string, mailboxId: string, messageId: string,
  controlRoot?: string,
): Promise<NativeInboxReceipt> {
  const mailbox = validUuid(mailboxId);
  const message = validUuid(messageId);
  const observed = await observeNativeInbox(mirrorRoot, mailbox, message);
  if (observed.status !== "present") return { status: "hold", reason: "MESSAGE_ABSENT" };
  if (controlRoot) {
    for (const directory of [controlRoot, join(controlRoot, mailbox), join(controlRoot, mailbox, "control"),
      join(controlRoot, mailbox, "control", ".INBOX")]) {
      try {
        const stat = await lstat(directory);
        if (!stat.isDirectory() || stat.isSymbolicLink())
          throw new Error("Unsafe Dovecot control directory");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT")
          return { status: "hold", reason: "UIDLIST_UNAVAILABLE" };
        throw error;
      }
    }
  }
  const path = nativeUidlistPath(mirrorRoot, mailbox, controlRoot);
  let handle;
  try {
    handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT")
      return { status: "hold", reason: "UIDLIST_UNAVAILABLE" };
    throw error;
  }
  let content: string;
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maximumUidlistBytes)
      throw new Error("Unsafe Dovecot uidlist control file");
    content = await handle.readFile({ encoding: "utf8" });
  } finally {
    await handle.close();
  }
  const mapping = parseDovecotInboxUidlist(content, message);
  if (!mapping) return { status: "hold", reason: "UID_UNMAPPED" };
  return {
    status: "verified", mailboxId: mailbox, messageId: message, folder: "INBOX",
    uidValidity: mapping.uidValidity, uid: mapping.uid,
  };
}

export type NativeRecoveryClaim = { mailbox_id: string; message_id: string; lease_id: string };

/** Reject cross-mailbox, cross-message or unsafe client-crafted evidence before SQL ack. */
export function assertReceiptMatchesClaim(
  claim: NativeRecoveryClaim, receipt: VerifiedNativeInboxReceipt,
): void {
  if (receipt.status !== "verified" || receipt.folder !== "INBOX" ||
      receipt.messageId !== validUuid(claim.message_id) ||
      receipt.mailboxId !== validUuid(claim.mailbox_id) ||
      !Number.isSafeInteger(receipt.uid) || receipt.uid < 1 || receipt.uid > maximumUid ||
      !Number.isSafeInteger(receipt.uidValidity) ||
      receipt.uidValidity < 1 || receipt.uidValidity > maximumUid)
    throw new Error("Native UID receipt does not match the claimed message/mailbox");
}

/** Read-only recovery: a new lease can acknowledge the already-delivered
 * message after an unknown SQL result, but NEVER performs a native write.
 * Lease conflicts and missing UID proof cannot be promoted to success.
 */
export async function reconcileNativeDeliveryAfterCrash(
  mirrorRoot: string, claim: NativeRecoveryClaim,
  acknowledge: (receipt: VerifiedNativeInboxReceipt) => Promise<boolean>,
): Promise<
  | { status: "held"; reason: Extract<NativeInboxReceipt, { status: "hold" }>["reason"] }
  | { status: "acknowledged" | "lease_lost" | "acknowledgement_unknown" }
> {
  validUuid(claim.lease_id);
  const receipt = await observeDovecotInboxReceipt(mirrorRoot, claim.mailbox_id, claim.message_id);
  if (receipt.status === "hold") return { status: "held", reason: receipt.reason };
  assertReceiptMatchesClaim(claim, receipt);
  try {
    return { status: (await acknowledge(receipt)) ? "acknowledged" : "lease_lost" };
  } catch {
    // A timed-out/failed SQL response is NOT evidence that its transaction
    // rolled back. Reclaim and re-observe on the next attempt.
    return { status: "acknowledgement_unknown" };
  }
}
