/**
 * HLP-251: explicitly opted-in, isolated, OFFLINE Maildir delivery experiment.
 *
 * NOT imported by a service or CLI. No production/staging writer, queue
 * dispatcher, automatic retries, SQL connection or Dovecot control-file edits.
 * Maildir-only, INBOX-only, under a private /tmp fixture bearing a test marker.
 *
 * The first attempt may install one immutable message. Every attempt must
 * reconcile before writing. Any subsequent/uncertain attempt is observation
 * only, even if the message is now absent: never blindly redeliver.
 */
import { createHash } from "node:crypto";
import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import {
  link,
  lstat,
  open,
  realpath,
  unlink,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import {
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import { observeNativeInbox } from "./native-maildir-observation.js";
import {
  assertReceiptMatchesClaim,
  nativeUidlistPath,
  observeDovecotInboxReceipt,
  parseDovecotInboxUidlist,
} from "./native-imap-uid-receipt.js";
import type { VerifiedNativeInboxReceipt } from "./native-imap-uid-receipt.js";

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const sha = /^[a-f0-9]{64}$/i;
const maxMimeBytes = 20 * 1024 * 1024;
export const OFFLINE_NATIVE_SANDBOX_MARKER = "HLP251_NATIVE_TEST_SANDBOX_V1\n";

export type OfflineDeliveryClaim = {
  message_id: string;
  mailbox_id: string;
  lease_id: string;
  attempts: number;
};
export type OfflineDeliveryResult =
  | { status: "acknowledged" | "acknowledgement_unknown" | "lease_lost" }
  | {
      status: "held";
      reason:
        | "RETRY_UNCERTAIN_NO_MESSAGE"
        | "STALE_DOVECOT_UID_MAPPING"
        | "AWAITING_DOVECOT_UID"
        | "MESSAGE_DISAPPEARED";
    };
export type OfflineDeliveryOptions = {
  sandboxRoot: string;
  /** Optional split Dovecot control root under sandboxRoot, e.g. state/. */
  controlRoot?: string;
  enabled: true;
  claim: OfflineDeliveryClaim;
  rawMime: Buffer;
  expectedSha256: string;
  /** Actual Dovecot sync belongs to an external isolated test harness. */
  syncInbox: () => Promise<void>;
  /** Must be the existing exact-lease SQL acknowledgement; no Dovecot writes. */
  acknowledge: (receipt: VerifiedNativeInboxReceipt) => Promise<boolean>;
  /** Test fault injection; throws after native install but before SQL acknowledgement. */
  afterNativeInstall?: () => Promise<void>;
};

function validateClaim(claim: OfflineDeliveryClaim): void {
  if (!uuid.test(claim.message_id) || !uuid.test(claim.mailbox_id) ||
      !uuid.test(claim.lease_id) ||
      !Number.isSafeInteger(claim.attempts) || claim.attempts < 1)
    throw new Error("Unsafe offline delivery claim");
}

async function regularFile(path: string): Promise<Buffer> {
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await fd.stat();
    if (!stat.isFile() || stat.size > maxMimeBytes)
      throw new Error("Unsafe native MIME file");
    return await fd.readFile();
  } finally {
    await fd.close();
  }
}

async function safeDirectory(path: string): Promise<void> {
  const stat = await lstat(path);
  if (!stat.isDirectory() || stat.isSymbolicLink())
    throw new Error("Unsafe offline native directory");
}

/** This boundary is deliberately unusable with the deployment's regular
 * mail storage, even if a caller inadvertently supplies a live mailbox path.
 */
async function guardSandbox(rootArgument: string, mailboxId: string): Promise<{
  accountDir: string;
  tmpDir: string;
  newDir: string;
}> {
  if (process.env.HLP251_NATIVE_SANDBOX_MODE !== "isolated")
    throw new Error("Offline native delivery gate is disabled");
  const temp = await realpath(tmpdir());
  const root = resolve(rootArgument);
  const inside = relative(temp, root);
  if (!inside || inside === ".." || inside.startsWith("../") ||
      inside.startsWith("..\\") || isAbsolute(inside))
    throw new Error("Native delivery root is outside the isolated temporary directory");
  await safeDirectory(root);
  if (await realpath(root) !== root)
    throw new Error("Symlinked or non-canonical native sandbox root");
  const rootStat = await lstat(root);
  if ((rootStat.mode & 0o077) !== 0 || (process.getuid && rootStat.uid !== process.getuid()))
    throw new Error("Native sandbox root must be private to this process");
  const marker = await regularFile(join(root, ".hlp251-offline-native-writer"));
  if (marker.toString("utf8") !== OFFLINE_NATIVE_SANDBOX_MARKER)
    throw new Error("Missing native offline test fixture marker");
  const accountDir = join(root, mailboxId.toLowerCase());
  const maildir = join(accountDir, "Maildir");
  const tmpDir = join(maildir, "tmp");
  const newDir = join(maildir, "new");
  for (const dir of [accountDir, maildir, tmpDir, newDir, join(maildir, "cur")])
    await safeDirectory(dir);
  return { accountDir, tmpDir, newDir };
}
async function guardControlRoot(root: string, mailboxId: string, controlRoot?: string): Promise<void> {
  if (!controlRoot) return;
  const inside = relative(root, resolve(controlRoot));
  if (!inside || inside === ".." || inside.startsWith("../") ||
      inside.startsWith("..\\") || isAbsolute(inside))
    throw new Error("Dovecot control path must stay inside isolated sandbox");
  for (const dir of [controlRoot, join(controlRoot, mailboxId.toLowerCase()),
    join(controlRoot, mailboxId.toLowerCase(), "control"),
    join(controlRoot, mailboxId.toLowerCase(), "control", ".INBOX")])
    await safeDirectory(dir);
  if (await realpath(controlRoot) !== resolve(controlRoot))
    throw new Error("Unsafe Dovecot control root");
}

async function fsyncDirectory(path: string): Promise<void> {
  const fd = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { await fd.sync(); }
  finally { await fd.close(); }
}

/** Only creates in tmp/, then hard-links into new/ without replacing anything.
 * No UIDLIST modifications: Dovecot alone assigns UID and UIDVALIDITY.
 */
async function atomicInstall(
  tmpDir: string, newDir: string, messageId: string, rawMime: Buffer,
): Promise<"installed" | "already_exists"> {
  const tmpPath = join(tmpDir, messageId + "." + randomBytes(12).toString("hex"));
  const finalPath = join(newDir, messageId);
  const fd = await open(
    tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600,
  );
  try {
    try {
      await fd.writeFile(rawMime);
      await fd.sync();
    } finally {
      await fd.close();
    }
    // The target must NOT be overwritten. Competing first attempts converge.
    try {
      await link(tmpPath, finalPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      return "already_exists";
    }
    await fsyncDirectory(newDir);
    return "installed";
  } finally {
    // Remove only the tmp file whose O_EXCL creation above succeeded.
    // A crash can leave an orphan tmp entry but never a second new/ delivery.
    try { await unlink(tmpPath); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    await fsyncDirectory(tmpDir);
  }
}

/** Do not recreate a UUID that Dovecot already knows but has expunged.
 * Dovecot warns that restoring such filenames can "unexpunge" old mail.
 */
async function hasStaleUidMapping(
  root: string, claim: OfflineDeliveryClaim, controlRoot?: string,
): Promise<boolean> {
  const controlPath = nativeUidlistPath(root, claim.mailbox_id, controlRoot);
  let content: Buffer;
  try {
    content = await regularFile(controlPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
  return parseDovecotInboxUidlist(content.toString("utf8"), claim.message_id) !== null;
}

function verifyDigest(rawMime: Buffer, expectedSha256: string): void {
  if (!Buffer.isBuffer(rawMime) || rawMime.length === 0 ||
      rawMime.length > maxMimeBytes || !sha.test(expectedSha256))
    throw new Error("Invalid native MIME byte contract");
  const digest = createHash("sha256").update(rawMime).digest("hex");
  if (digest !== expectedSha256.toLowerCase())
    throw new Error("Native raw MIME does not match authoritative source digest");
}

async function verifyNativeBytes(
  root: string, claim: OfflineDeliveryClaim, rawMime: Buffer,
): Promise<boolean> {
  const found = await observeNativeInbox(root, claim.mailbox_id, claim.message_id);
  if (found.status === "absent") return false;
  const file = join(root, claim.mailbox_id.toLowerCase(), "Maildir", found.location, found.filename);
  const current = await regularFile(file);
  if (!current.equals(rawMime))
    throw new Error("Native message UUID already exists with different RFC 5322 bytes");
  return true;
}

/** Not a daemon. Call exactly once per external SQL claim, in an isolated
 * offline acceptance fixture. The harness must guarantee a valid leased
 * ownership/tenant-fenced claim and provide a real Dovecot sync callback.
 */
export async function runOfflineNativeDelivery(
  options: OfflineDeliveryOptions,
): Promise<OfflineDeliveryResult> {
  if (options.enabled !== true) throw new Error("Offline native delivery not opted in");
  validateClaim(options.claim);
  const { claim, rawMime, expectedSha256, sandboxRoot } = options;
  verifyDigest(rawMime, expectedSha256);
  const { tmpDir, newDir } = await guardSandbox(sandboxRoot, claim.mailbox_id);
  await guardControlRoot(sandboxRoot, claim.mailbox_id, options.controlRoot);

  // Reconcile first, before any possibility of a new native write.
  await options.syncInbox();
  let present = await verifyNativeBytes(sandboxRoot, claim, rawMime);
  if (!present) {
    // Even an absent file after a lost acknowledgement or native mutation
    // is ambiguous. Do not resurrect an IMAP-expunged message.
    if (claim.attempts !== 1)
      return { status: "held", reason: "RETRY_UNCERTAIN_NO_MESSAGE" };
    if (await hasStaleUidMapping(sandboxRoot, claim, options.controlRoot))
      return { status: "held", reason: "STALE_DOVECOT_UID_MAPPING" };
    const installed = await atomicInstall(tmpDir, newDir, claim.message_id.toLowerCase(), rawMime);
    present = await verifyNativeBytes(sandboxRoot, claim, rawMime);
    if (!present)
      return { status: "held", reason: "MESSAGE_DISAPPEARED" };
    if (installed === "installed" && options.afterNativeInstall)
      await options.afterNativeInstall();
    // A new native file is not a receipt. Synchronise Dovecot before ack.
    await options.syncInbox();
  }

  // A UIDLIST match alone is insufficient; we rechecked the actual bytes.
  // A real harness must also prevent concurrent MOVE/EXPUNGE until commit.
  const receipt = await observeDovecotInboxReceipt(sandboxRoot, claim.mailbox_id, claim.message_id, options.controlRoot);
  if (receipt.status !== "verified")
    return { status: "held", reason: "AWAITING_DOVECOT_UID" };
  if (!await verifyNativeBytes(sandboxRoot, claim, rawMime))
    return { status: "held", reason: "MESSAGE_DISAPPEARED" };
  assertReceiptMatchesClaim(claim, receipt);
  try {
    return { status: (await options.acknowledge(receipt)) ? "acknowledged" : "lease_lost" };
  } catch {
    // No assumption about whether SQL committed: replay starts with re-observation.
    return { status: "acknowledgement_unknown" };
  }
}
