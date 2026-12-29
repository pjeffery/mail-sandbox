/** Optional private IMAP bridge. No listener or mirror is created unless explicitly started. */
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { runInactiveFencedMirror } from "./inactive-fenced-mirror.js";
import { createImapMirrorScheduler } from "./mirror-scheduler.js";
import { createImapAuthBridge } from "./bridge.js";
import {
  mirrorImapMessages,
  type ImapSourceMessage,
} from "./mirror.js";
import { authenticate } from "../../../packages/database/src/accounts.js";
import {
  assertProductionRuntimeDbPrivileges,
  pool,
} from "../../../packages/database/src/index.js";
import { readBlob } from "../../../packages/mail/src/storage.js";
import { quiesceInactiveDeliveryBatch } from "../../../packages/database/src/native-imap-inactive-shared-lease.js";
import { config } from "../../../packages/config/src/index.js";
import { acquireRuntimeOwnership } from "../../../packages/database/src/native-imap-runtime-exclusion.js";
import { assertLegacySqlProjectionNotSuperseded } from "../../../packages/database/src/native-imap-resurrection-fence.js";

const tokenPath = process.env.IMAP_BRIDGE_TOKEN_FILE;
if (!tokenPath) throw new Error("IMAP_BRIDGE_TOKEN_FILE is required");
const token = (await readFile(tokenPath, "utf8")).trim();
const root = process.env.IMAP_MIRROR_DIR || "/srv/vmail";
const port = Number(process.env.IMAP_BRIDGE_PORT || 9185);
const intervalSeconds = Number(process.env.IMAP_SYNC_SECONDS || 30);
// Never accept arbitrary opt-in values or enable this experimental mode in
// production. Pending schema 067/068 and a private loopback test database
// must be explicitly installed by disposable CI before this can start.
const fenceMode = process.env.HLP251_IMAP_SCHEDULER_MODE;
if (
  fenceMode &&
  (fenceMode !== "isolated" ||
    process.env.GITHUB_ACTIONS !== "true" ||
    process.env.NODE_ENV !== "test" ||
    process.env.HLP251_NATIVE_SANDBOX_MODE !== "isolated" ||
    process.env.HLP251_RUN_MUTATION_SQL !== "1")
)
  throw Error("HLP251_IMAP_SCHEDULER_PRODUCTION_DISABLED");
const fenced = fenceMode === "isolated";
// Fast-track read-only handover: retain the proven SQL->Maildir projection
// independently of authentication. This intentionally DOES NOT enable native
// APPEND/STORE/EXPUNGE or claim writable delivery authority.
const mirrorOnly =
  process.env.HLP274_MIRROR_ONLY_RUNTIME === "EXPLICIT_READONLY_HANDOVER";
if (process.env.HLP274_MIRROR_ONLY_RUNTIME && !mirrorOnly)
  throw Error("HLP274_MIRROR_ONLY_UNKNOWN_MODE");
if (
  mirrorOnly &&
  (process.env.NODE_ENV !== "production" ||
    process.env.GITHUB_ACTIONS === "true" ||
    process.env.HLP251_NATIVE_SANDBOX_MODE ||
    process.env.HLP274_RELEASE_TICKET !== "HLP-274" ||
    process.env.MAIL_SANDBOX_DB_CLIENT !== "mail-sandbox-imap" ||
    process.env.IMAP_MIRROR_DIR !== "/srv/vmail" ||
    !/^[a-f0-9]{40}$/.test(process.env.HLP274_BUILT_SOURCE_SHA ?? "") ||
    fenced ||
    process.env.HLP274_NATIVE_WRITER_RUNTIME)
)
  throw Error("HLP274_MIRROR_ONLY_ADMISSION_HOLD");
const mirrorHolder = randomUUID();
if (
  !Number.isSafeInteger(port) ||
  port < 1 ||
  port > 65535 ||
  !Number.isSafeInteger(intervalSeconds) ||
  intervalSeconds < 10 ||
  intervalSeconds > 300
) {
  throw new Error("Invalid IMAP bridge port or sync interval");
}
async function sync() {
  if (!fenced) await assertLegacySqlProjectionNotSuperseded(pool, mirrorOnly);
  // Reject an unexpectedly large snapshot rather than prune based on a truncated list.
  const { rows } = await pool.query<
    Omit<ImapSourceMessage, "id" | "raw_message" | "received_at"> & {
      id: string | null;
      raw_message: string | null;
      received_at: Date | null;
    }
  >(
    `SELECT m.id::text, a.id::text AS mailbox_id, m.raw_message, m.received_at
       FROM accounts a LEFT JOIN messages m ON m.mailbox_id=a.id
      WHERE a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())
        AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id
          AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
      ORDER BY a.id, m.received_at, m.id LIMIT 10001`,
  );
  if (rows.length > 10000)
    throw new Error("IMAP mirror capacity exceeded; refusing partial snapshot");
  const activeAccounts = [...new Set(rows.map((row) => row.mailbox_id))];
  const messages: ImapSourceMessage[] = rows
    .filter(
      (row) =>
        row.id !== null && row.raw_message !== null && row.received_at !== null,
    )
    .map((row) => ({
      id: row.id!,
      mailbox_id: row.mailbox_id,
      raw_message: row.raw_message!,
      received_at: row.received_at!,
    }));
  if (fenced) {
    return runInactiveFencedMirror({
      pool,
      mailboxHolderId: mirrorHolder,
      root,
      rows: messages,
      activeAccounts,
      readSource: readBlob,
    });
  }
  return mirrorImapMessages(messages, root, readBlob, activeAccounts);
}
// Fail startup before advertising authentication if any guarded initial
// mailbox cannot acquire a delivery lease. In particular an observer-owned
// mailbox must never trigger a legacy mirror recovery on process restart.
await assertProductionRuntimeDbPrivileges();
await pool.query("SELECT 1");
// Hold one shared PG session lock for the entire lifetime of the legacy
// SQL->Maildir scheduler. A native owner must hold the EXCLUSIVE lock. The
// previous deployed image has no such lock, so cutover must separately
// verify that the old image's mirror process has been stopped.
const owned = await acquireRuntimeOwnership(
  pool,
  mirrorOnly ? "readonly-projection" : "legacy-mirror",
);
if (!owned) throw Error("HLP274_LEGACY_MIRROR_NATIVE_OWNER_ALREADY_ACTIVE");
const mirrorOwnership = owned;
let shuttingDown = false;
let listening = false;
// A mirror-only worker must not offer the Dovecot passdb verifier; its
// private health endpoint becomes ready only after the first full sync.
const server = mirrorOnly
  ? createServer((req, res) => {
      if (req.method === "GET" && req.url === "/health")
        res.writeHead(200).end("mirror-ready");
      else res.writeHead(404).end();
    })
  : createImapAuthBridge(token, authenticate);
// Restore the legacy change-only success event for recurring syncs. Initial
// readiness still has its own event; a failed or no-op sync must not log
// imap_mirror_updated. Guarded test-only mode keeps its separate audit trail.
let firstSyncCompleted = false;
async function runScheduledSync() {
  if (mirrorOnly && !(await mirrorOwnership.assertHeld()))
    throw Error("HLP274_MIRROR_ONLY_LOCK_LOST");
  const result = await sync();
  if (firstSyncCompleted && !fenced && (result.added || result.removed))
    console.log(JSON.stringify({ event: "imap_mirror_updated", ...result }));
  return result;
}
const scheduler = createImapMirrorScheduler({
  run: runScheduledSync,
  intervalMs: intervalSeconds * 1000,
  haltOnFailure: fenced || mirrorOnly,
  onFailure: () => {
    console.error(
      JSON.stringify({
        event: fenced
          ? "imap_mirror_fence_held"
          : mirrorOnly
            ? "hlp274_mirror_only_fence_held"
            : "imap_mirror_sync_failed",
      }),
    );
    if (fenced || mirrorOnly) void shutdown(1);
  },
});
async function shutdown(exitCode = 0): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  // Stop scheduling BEFORE closing the auth listener or database.
  // In-flight Maildir writes and their fenced SQL transactions must settle.
  try {
    await scheduler.stop();
    if (fenced && exitCode === 0) {
      // CI-only: the scheduler has stopped and the mirror invokes no
      // native IMAP APPEND/STORE, so native acknowledgements cannot exist.
      // Compare each durable expected epoch; never bulk-transition on holder.
      const held = await pool.query<{
        mailbox_id: string;
        fencing_epoch: string;
      }>(
        "SELECT mailbox_id,fencing_epoch::text FROM native_imap_observer_leases" +
          " WHERE holder_id=$1 AND lease_role='delivery' AND folder_name='INBOX'",
        [mirrorHolder],
      );
      // A later mailbox HOLD must roll back earlier mailbox transitions.
      // Unknown COMMIT status is never retried or treated as a clean drain.
      const proofs = held.rows.map((lease) => ({
        mailboxId: lease.mailbox_id,
        holderId: mirrorHolder,
        epoch: Number(lease.fencing_epoch),
        schedulerDrained: true as const,
        nativeAcknowledgementsNotApplicable: true as const,
      }));
      const outcome = await quiesceInactiveDeliveryBatch(pool, proofs);
      if (outcome !== "quiesced") throw Error("HLP251_COHORT_QUIESCENCE_HELD");
      console.log(
        JSON.stringify({
          event: "imap_mirror_quiesced",
          accounts: proofs.length,
        }),
      );
    }
  } catch {
    // An uncertain operation MUST NOT be recorded as quiesced.
    exitCode = 1;
    console.error(JSON.stringify({ event: "imap_mirror_quiescence_failed" }));
  }
  if (listening) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    listening = false;
  }
  try {
    await mirrorOwnership.release();
  } catch {
    exitCode = 1;
  }
  await pool.end();
  process.exit(exitCode);
}
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => void shutdown(0));
}
try {
  const first = await scheduler.start();
  firstSyncCompleted = true;
  if (!shuttingDown) {
    console.log(JSON.stringify({ event: "imap_mirror_ready", ...first }));
    // Disposable legacy-mode acceptance must never expose its listener.
    const isolatedTest =
      process.env.GITHUB_ACTIONS === "true" &&
      process.env.NODE_ENV === "test" &&
      process.env.HLP251_NATIVE_SANDBOX_MODE === "isolated";
    server.listen(
      mirrorOnly ? 9186 : port,
      mirrorOnly || fenced || isolatedTest ? "127.0.0.1" : "0.0.0.0",
      () => {
        listening = true;
        console.log(
          JSON.stringify({
            event: mirrorOnly
              ? "hlp274_readonly_mirror_ready"
              : "imap_auth_bridge_listening",
            port: mirrorOnly ? 9186 : port,
          }),
        );
      },
    );
  }
} catch (error) {
  console.error(JSON.stringify({ event: "imap_mirror_startup_held" }));
  // Preserve the startup fence failure while still closing the pool;
  // the scheduler correctly reports an unsafe drain after a failed run.
  await scheduler.stop().catch(() => {});
  if (!shuttingDown) {
    // Release the session-scoped runtime lock BEFORE draining the pool.
    // Otherwise pool.end() waits forever for our checked-out PG client,
    // leaving a denied legacy restart alive without a listener or evidence.
    try {
      await mirrorOwnership.release();
    } finally {
      await pool.end();
    }
  }
  throw error;
}
