/**
 * HLP-274 offline, metadata-only reconciliation preflight.
 *
 * SQL message UUIDs and current Dovecot UID receipts are compared without any
 * SQL writes, Maildir mutations or permission to start a native writer.
 * A Sent copy mapped to the Dovecot INBOX is a HOLD, not a delivery job.
 */
import { createHash } from "node:crypto";
import {
  observeDovecotInboxReceipt,
  type NativeInboxReceipt,
} from "./native-imap-uid-receipt.js";

const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export type SourceCopy = Readonly<{
  id: string;
  mailboxId: string;
  folder: "inbox" | "sent";
}>;
export type ObserveInbox = (
  mailboxId: string,
  messageId: string,
) => Promise<NativeInboxReceipt>;

export async function auditExistingNativeUidMappings(
  copies: readonly SourceCopy[],
  observe: ObserveInbox,
) {
  if (copies.length < 1 || copies.length > 10000) {
    throw Error("HLP274_UID_AUDIT_SOURCE_SIZE_HOLD");
  }
  const messageIds = new Set<string>();
  const uidKeys = new Set<string>();
  const verified: string[] = [];
  const result = {
    sourceInbox: 0,
    sourceSent: 0,
    verifiedInbox: 0,
    sentInDovecotInbox: 0,
    unmappedInbox: 0,
    sentNotInDovecotInbox: 0,
    preflightDigest: "",
    existingInboxReady: false,
    writableCutoverHold: true,
  };
  for (const copy of copies) {
    if (
      !UUID.test(copy.id) ||
      !UUID.test(copy.mailboxId) ||
      (copy.folder !== "inbox" && copy.folder !== "sent") ||
      messageIds.has(copy.id)
    ) {
      throw Error("HLP274_UID_AUDIT_UNSAFE_SOURCE_IDENTITY");
    }
    messageIds.add(copy.id);
    if (copy.folder === "inbox") result.sourceInbox++;
    else result.sourceSent++;
    const receipt = await observe(copy.mailboxId, copy.id);
    if (receipt.status !== "verified") {
      if (copy.folder === "inbox") result.unmappedInbox++;
      else result.sentNotInDovecotInbox++;
      continue;
    }
    if (
      receipt.mailboxId !== copy.mailboxId ||
      receipt.messageId !== copy.id ||
      receipt.folder !== "INBOX" ||
      !Number.isSafeInteger(receipt.uid) ||
      !Number.isSafeInteger(receipt.uidValidity) ||
      receipt.uid < 1 ||
      receipt.uid > 4294967295 ||
      receipt.uidValidity < 1 ||
      receipt.uidValidity > 4294967295
    ) {
      throw Error("HLP274_UID_AUDIT_CROSS_MAILBOX_RECEIPT_HOLD");
    }
    const uidKey = [copy.mailboxId, receipt.uidValidity, receipt.uid].join("|");
    if (uidKeys.has(uidKey))
      throw Error("HLP274_UID_AUDIT_DUPLICATE_DOVECOT_UID");
    uidKeys.add(uidKey);
    verified.push(
      [
        copy.id,
        copy.mailboxId,
        copy.folder,
        receipt.uidValidity,
        receipt.uid,
      ].join("|"),
    );
    if (copy.folder === "inbox") result.verifiedInbox++;
    else result.sentInDovecotInbox++;
  }
  result.preflightDigest = createHash("sha256")
    .update(verified.sort().join("\n"), "utf8")
    .digest("hex");
  result.existingInboxReady =
    result.sourceInbox === result.verifiedInbox && result.unmappedInbox === 0;
  // Read-only UID mapping is not a writable handover approval. Even without
  // displaced Sent copies, separate Sent/QRESYNC/epoch/SQL proofs are required.
  return result;
}

export async function auditExistingDovecotInbox(
  copies: readonly SourceCopy[],
  maildirRoot: string,
  controlRoot: string,
) {
  if (!maildirRoot.startsWith("/") || !controlRoot.startsWith("/")) {
    throw Error("HLP274_UID_AUDIT_ABSOLUTE_PATH_REQUIRED");
  }
  return auditExistingNativeUidMappings(copies, (mailboxId, messageId) =>
    observeDovecotInboxReceipt(maildirRoot, mailboxId, messageId, controlRoot),
  );
}
