/**
 * HLP-274 parallel native-auth acceptance on Standalone.
 *
 * No mirror, delivery writer, mailbox mutation, public listener or tenant
 * impersonation. Shares the existing mailbox authentication rules and uses
 * only a private Dovecot network; the legacy IMAP service remains untouched.
 * This is a validation service, NOT writable-native cutover authority.
 */
import {
  lstat,
  readFile,
} from "node:fs/promises";

const sha = /^[a-f0-9]{40}$/;
const env = process.env;
if (
  process.versions.node.split(".")[0] !== "24" ||
  env.NODE_ENV !== "production" ||
  env.GITHUB_ACTIONS === "true" ||
  env.HLP251_NATIVE_SANDBOX_MODE ||
  env.HLP274_RELEASE_TICKET !== "HLP-274" ||
  env.HLP274_NATIVE_SHADOW_RUNTIME !== "EXPLICIT_PARALLEL_READONLY" ||
  !sha.test(env.HLP274_BUILT_SOURCE_SHA ?? "") ||
  env.MAIL_SANDBOX_DB_CLIENT !== "mail-sandbox-imap-auth" ||
  env.IMAP_MIRROR_DIR ||
  env.HLP251_IMAP_SCHEDULER_MODE ||
  env.HLP274_NATIVE_WRITER_RUNTIME
)
  throw Error("HLP274_NATIVE_SHADOW_SCOPE_HOLD");
const tokenPath = env.IMAP_BRIDGE_TOKEN_FILE ?? "";
if (
  tokenPath !== "/run/secrets/imap_bridge_token" ||
  env.IMAP_BRIDGE_PORT !== "9185"
)
  throw Error("HLP274_NATIVE_SHADOW_SECRET_OR_PORT_HOLD");
const info = await lstat(tokenPath);
if (
  !info.isFile() ||
  info.isSymbolicLink() ||
  info.size < 32 ||
  info.size > 512 ||
  (info.mode & 0o077) !== 0
)
  throw Error("HLP274_NATIVE_SHADOW_UNSAFE_SECRET");
const token = (await readFile(tokenPath, "utf8")).trim();
if (token.length < 32 || token.length > 512 || /\s/.test(token))
  throw Error("HLP274_NATIVE_SHADOW_WEAK_TOKEN");
// Do not import database modules until the explicit runtime boundary passes.
const { createImapAuthBridge } = await import("./bridge.js");
const {
  accountsStillAllowed,
  authenticate,
} =
  await import("../../../packages/database/src/accounts.js");
const { assertProductionRuntimeDbPrivileges, pool } =
  await import("../../../packages/database/src/index.js");
await assertProductionRuntimeDbPrivileges();
await pool.query("SELECT 1");
// HLP-383: opt-in. Without a key file, behaviour is unchanged.
let reaper: { healthy(): boolean; stop(): void } | undefined;
const keyPath = env.IMAP_DOVEADM_KEY_FILE;
if (keyPath) {
  const keyInfo = await lstat(keyPath);
  if (!keyInfo.isFile() || keyInfo.size < 32 || keyInfo.size > 512 || (keyInfo.mode & 0o077) !== 0)
    throw Error("HLP383_UNSAFE_DOVEADM_KEY");
  const servername = env.IMAP_DOVEADM_SERVERNAME;
  if (!servername) throw Error("HLP383_SERVERNAME_REQUIRED");
  const {
    doveadmClient,
    startSessionReaper,
  } = await import("./session-reaper.js");
  reaper = startSessionReaper(
    doveadmClient({ host: "imap", port: 8080, servername, key: (await readFile(keyPath, "utf8")).trim() }),
    accountsStillAllowed,
  );
}
const server = createImapAuthBridge(token, authenticate, () => reaper?.healthy() ?? true);
await new Promise<void>((resolve, reject) => {
  server.once("error", reject);
  server.listen(9185, "0.0.0.0", () => {
    server.off("error", reject);
    resolve();
  });
});
console.log(
  JSON.stringify({
    event: "hlp274_native_auth_shadow_ready",
    sourceSha: env.HLP274_BUILT_SOURCE_SHA,
    writeAuthority: false,
    mirrorScheduler: false,
  }),
);
async function close(): Promise<void> {
  reaper?.stop();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  await pool.end();
}
for (const signal of ["SIGTERM", "SIGINT"])
  process.once(signal, () => void close());
