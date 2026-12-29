/** HLP-274 fenced exact-byte native writer entrypoint — not in live Compose.
 * Requires external signed exact-source writer AND pre-lock mirror-stop
 * witnesses, private secrets, restricted DB role and an exclusive PG lock.
 * Never retries uncertain native delivery. A bounded cohort is opt-in only.
 */
import {
  lstat,
  readFile,
} from "node:fs/promises";
import { spawn } from "node:child_process";
import {
  verifyNativeWriterApproval,
  verifySoleOwnerNativeWriterApproval,
  deliverOneNative,
  requireNativeWriterScope,
} from "../../../packages/database/src/native-imap-delivery-runtime.js";
import {
  verifyMirrorStopWitness,
  verifySoleOwnerMirrorStopWitness,
} from "../../../packages/database/src/native-imap-mirror-stop-proof.js";
import { acquireRuntimeOwnership } from "../../../packages/database/src/native-imap-runtime-exclusion.js";
import { runNativeCohort } from "./native-cohort-scheduler.js";
import { createFencedExactByteNativeAppend } from
  "../../../packages/database/src/native-imap-exact-byte-transport.js";
import type { NativeAppend } from
  "../../../packages/database/src/native-imap-delivery-runtime.js";
import { claimNativeDeliveryAfterMirrorStop } from "../../../packages/database/src/native-imap-inactive-shared-lease.js";
const ownerMode =
  process.env.HLP274_RELEASE_APPROVAL_MODE === "SOLE_OWNER_SYNTHETIC";
if (!ownerMode && process.env.HLP274_RELEASE_APPROVAL_MODE !== "SIGNED_ED25519")
  throw Error("HLP274_NATIVE_WRITER_APPROVAL_MODE_HOLD");
if (
  process.env.HLP274_NATIVE_WRITER_PROFILE !== "EXISTING_STANDALONE_LIVE" ||
  process.env.HLP274_NATIVE_WRITER_RUNTIME !== "EXPLICIT_R2_REVIEW" ||
  process.env.HLP274_RELEASE_TICKET !== "HLP-274" ||
  process.env.NODE_ENV !== "production" ||
  process.env.GITHUB_ACTIONS === "true" ||
  process.env.HLP251_NATIVE_SANDBOX_MODE
)
  throw Error("HLP274_NATIVE_WRITER_RUNTIME_DISABLED");
const fileNames = [
  "HLP274_NATIVE_WRITER_APPROVAL_FILE",
  "HLP274_LEGACY_MIRROR_STOP_PROOF_FILE",
  "HLP274_NATIVE_IMAP_PASSWORD_FILE",
  "HLP274_NATIVE_IMAP_TLS_PIN_FILE",
];
if (!ownerMode)
  fileNames.push(
    "HLP274_RELEASE_TRUST_ROOT_FILE",
    "HLP274_NATIVE_WRITER_SIGNATURE_FILE",
    "HLP274_LEGACY_MIRROR_STOP_SIGNATURE_FILE",
  );
const files = new Map<string, Buffer>();
for (const name of fileNames) {
  const path = process.env[name];
  if (!path?.startsWith("/run/secrets/"))
    throw Error("HLP274_NATIVE_WRITER_REQUIRED_SECRETS_MISSING");
  const info = await lstat(path);
  if (
    !info.isFile() ||
    info.isSymbolicLink() ||
    info.size < 1 ||
    info.size > 8192 ||
    (info.mode & 0o077) !== 0 ||
    (ownerMode &&
      name.endsWith("APPROVAL_FILE") &&
      (info.mode & 0o777) !== 0o600)
  )
    throw Error("HLP274_NATIVE_WRITER_UNSAFE_SECRET_FILE");
  files.set(name, await readFile(path));
}
const requireFile = (name: string): Buffer => {
  const data = files.get(name);
  if (!data) throw Error("HLP274_NATIVE_WRITER_REQUIRED_SECRET_MISSING");
  return data;
};
const approval = requireFile("HLP274_NATIVE_WRITER_APPROVAL_FILE");
const mirror = requireFile("HLP274_LEGACY_MIRROR_STOP_PROOF_FILE");
const grant = ownerMode
  ? verifySoleOwnerNativeWriterApproval(approval, process.env)
  : verifyNativeWriterApproval(
      approval,
      requireFile("HLP274_NATIVE_WRITER_SIGNATURE_FILE"),
      requireFile("HLP274_RELEASE_TRUST_ROOT_FILE").toString("utf8"),
      process.env,
    );
const scope = requireNativeWriterScope(grant);
const stop = ownerMode
  ? verifySoleOwnerMirrorStopWitness(
      mirror,
      process.env.HLP274_BUILT_SOURCE_SHA ?? "",
      process.env,
    )
  : verifyMirrorStopWitness(
      mirror,
      requireFile("HLP274_LEGACY_MIRROR_STOP_SIGNATURE_FILE"),
      requireFile("HLP274_RELEASE_TRUST_ROOT_FILE").toString("utf8"),
      process.env.HLP274_BUILT_SOURCE_SHA ?? "",
    );
const passwordFile = requireFile("HLP274_NATIVE_IMAP_PASSWORD_FILE");
const pinFile = requireFile("HLP274_NATIVE_IMAP_TLS_PIN_FILE");
const pass = passwordFile.toString("utf8").trim();
const pin = pinFile.toString("utf8").trim();
if (
  pass.length < 20 ||
  pass.length > 512 ||
  /\s/.test(pass) ||
  !/^[a-f0-9]{64}$/.test(pin)
)
  throw Error("HLP274_NATIVE_WRITER_INVALID_IMAP_SECRETS");
if (stop.expiresAt <= Date.now())
  throw Error("HLP274_NATIVE_WRITER_MIRROR_WITNESS_EXPIRED");
// No database configuration, client or storage path is imported until
// BOTH signed release records have been verified.
const { openNativeWriterPool } = await import("./native-writer-db.js");
const { readBlob } = await import("../../../packages/mail/src/storage.js");
const readRaw = async (key: string): Promise<Buffer> => {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const data of readBlob(key)) {
    const b = Buffer.isBuffer(data) ? data : Buffer.from(data);
    total += b.length;
    if (total > 20_000_000) throw Error("HLP274_NATIVE_WRITER_BLOB_OVERSIZED");
    chunks.push(b);
  }
  return Buffer.concat(chunks);
};
const exactBytes=process.env.HLP274_NATIVE_EXACT_BYTE_TRANSPORT===
  "EXPLICIT_FENCED_MAILDIR";
if(!exactBytes)
  throw Error("HLP274_NATIVE_EXACT_BYTE_TRANSPORT_REQUIRED_HOLD");
type TransportReceipt={uid?:number;uidValidity:number;synced?:boolean};
const runTransport = async (mailboxId: string, raw?: Buffer) => {
  if (mailboxId !== scope.mailboxId || Date.now() >= stop.expiresAt)
    throw Error("HLP274_NATIVE_WRITER_SCOPE_OR_STOP_EXPIRED");
  return new Promise<TransportReceipt>(
    (resolve, reject) => {
      const child = spawn(
        "/usr/share/dotnet/dotnet",
        ["/opt/native-imap-delivery/NativeDelivery.dll"],
        {
          env: {
            ...process.env,
            HLP274_NATIVE_DELIVERY_COORDINATOR_VERIFIED: "1",
          },
          stdio: ["pipe", "pipe", "ignore"],
        },
      );
      let response = "";
      const timeout = setTimeout(() => child.kill("SIGKILL"), 60_000);
      child.once("error", () =>
        reject(Error("HLP274_NATIVE_TRANSPORT_START_HOLD")),
      );
      child.stdout.on("data", (chunk: Buffer) => {
        response += chunk.toString("utf8");
        if (response.length > 1024) child.kill("SIGKILL");
      });
      child.once("close", (code) => {
        clearTimeout(timeout);
        if (code !== 0)
          return reject(Error("HLP274_NATIVE_TRANSPORT_UNCERTAIN"));
        try {
          const r = JSON.parse(response) as TransportReceipt;
          if(!Number.isSafeInteger(r.uidValidity)||r.uidValidity<1||
             (raw===undefined?r.synced!==true:
               !Number.isSafeInteger(r.uid)||!r.uid||r.uid<1))
            throw Error("HLP274_NATIVE_TRANSPORT_RECEIPT_HOLD");
          resolve(r);
        } catch {
          reject(Error("HLP274_NATIVE_TRANSPORT_RECEIPT_HOLD"));
        }
      });
      child.stdin.on("error", () => {}); // closed stdin becomes uncertain
      child.stdin.end(
        JSON.stringify({
          mailboxId,
          username: mailboxId,
          password: pass,
          tlsCertificateSha256: pin,
          rawMimeBase64: raw?.toString("base64")??"",
          ...(raw===undefined?{operation:"SYNC_INBOX"}:{}),
          host: "imap",
          port: 31993,
        }),
      );
    },
  );
};
const append:NativeAppend=async(mailboxId,raw,messageId,stillOwns)=>{
  if(!stillOwns)throw Error("HLP274_NATIVE_MAILDIR_SQL_OWNER_REQUIRED");
  return createFencedExactByteNativeAppend({
    maildirRoot:"/srv/vmail",controlRoot:"/srv/imap-state",
    stillOwns,
    syncInbox:async(id)=>{
      const receipt=await runTransport(id);
      if(receipt.synced!==true)
        throw Error("HLP274_NATIVE_MAILDIR_SYNC_HOLD");
    },
  })(mailboxId,raw,messageId);
};
let result: "held" | "empty" | "acknowledged" | "uncertain" = "held";
const continuous =
  process.env.HLP274_NATIVE_WRITER_CONTINUOUS === "SIGNED_SHORT_WINDOW";
if (process.env.HLP274_NATIVE_WRITER_CONTINUOUS && !continuous)
  throw Error("HLP274_NATIVE_WRITER_UNRECOGNISED_RUN_MODE");
const pool = await openNativeWriterPool();
let operations = 0;
try {
  if (!continuous) {
    result = await deliverOneNative(pool, grant, readRaw, append, stop);
  } else {
    // A single PG advisory session owns the entire short signed pilot window.
    // This is NOT permanent authority: an expired stop/grant ends in HOLD.
    const ownership = await acquireRuntimeOwnership(pool, "native-writer");
    if (!ownership) throw Error("HLP274_NATIVE_CONTINUOUS_OWNER_BUSY_HOLD");
    try {
      const old = await pool.query<{ active: boolean }>(
        "SELECT EXISTS(SELECT 1 FROM pg_stat_activity" +
          " WHERE datname=current_database()" +
          " AND application_name='mail-sandbox-imap'" +
          " AND pid<>pg_backend_pid()) AS active",
      );
      if (old.rows[0]?.active)
        throw Error("HLP274_NATIVE_CONTINUOUS_LEGACY_ACTIVE_HOLD");
      // Bootstrap ONLY from a separately witnessed stopped and drained mirror.
      // Requires a pre-existing quiesced INBOX epoch and no unsettled jobs.
      const takeover = await claimNativeDeliveryAfterMirrorStop(
        pool,
        scope.mailboxId,
        scope.writerId,
        stop,
        scope.tenantId,
      );
      if (takeover.status !== "committed")
        throw Error("HLP274_NATIVE_CONTINUOUS_TAKEOVER_HOLD");
      const exactEpoch = takeover.lease.epoch;
      let stopping = false;
      process.once("SIGTERM", () => {
        stopping = true;
      });
      process.once("SIGINT", () => {
        stopping = true;
      });
      const until = Math.min(scope.expiresAt, stop.expiresAt) - 60000;
      if (until <= Date.now())
        throw Error("HLP274_NATIVE_CONTINUOUS_WINDOW_TOO_SHORT");
      const cohort = await runNativeCohort({
        list: async () => [scope.mailboxId],
        process: async (mailboxId) => {
          if (mailboxId !== scope.mailboxId)
            throw Error("HLP274_NATIVE_CONTINUOUS_MAILBOX_SCOPE_HOLD");
          const epoch = await pool.query<{ fencing_epoch: string }>(
            "SELECT fencing_epoch::text FROM native_imap_observer_leases" +
              " WHERE mailbox_id=$1 AND folder_name='INBOX'" +
              " AND lease_role='delivery' AND holder_id=$2" +
              " AND expires_at>clock_timestamp()",
            [mailboxId, scope.writerId],
          );
          if (
            epoch.rowCount !== 1 ||
            epoch.rows[0]?.fencing_epoch !== String(exactEpoch)
          )
            throw Error("HLP274_NATIVE_CONTINUOUS_EPOCH_LOST_HOLD");
          result = await deliverOneNative(
            pool,
            grant,
            readRaw,
            append,
            stop,
            ownership,
          );
          return result;
        },
        owned: ownership.assertHeld,
        stopRequested: () => stopping,
        deadlineMs: until,
        intervalMs: 1500,
      });
      operations = cohort.acknowledged;
      if (cohort.reason !== "stopped")
        throw Error("HLP274_NATIVE_CONTINUOUS_AUTHORITY_EXPIRED_HOLD");
    } finally {
      await ownership.release().catch(() => {});
    }
  }
} finally {
  await pool.end();
}
console.log(
  JSON.stringify({
    event: continuous
      ? "hlp274_native_writer_bounded_continuous"
      : "hlp274_native_writer_one_shot",
    status: result,
    operations,
    tenantCount: 1,
  }),
);
if (result !== "acknowledged" && result !== "empty") process.exitCode = 78;
