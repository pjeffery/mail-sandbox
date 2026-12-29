import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { createImapAuthBridge } from "../apps/imap/src/bridge.js";
import { mirrorImapMessages } from "../apps/imap/src/mirror.js";

const ACCOUNT_A = "11111111-1111-4111-8111-111111111111";
const ACCOUNT_B = "22222222-2222-4222-8222-222222222222";
const MSG_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const MSG_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

test("IMAP mirror preserves exact MIME bytes, separates accounts and prunes deleted copies", async () => {
  const root = await mkdtemp(join(tmpdir(), "mail-sandbox-imap-"));
  const a = Buffer.from("From: test@example.org\r\nSubject: Café\r\nX-Binary: =FF\r\n\r\nBody\r\n", "utf8");
  const b = Buffer.from([0, 255, 10, 13, 10, 1, 2, 3]);
  const data: Record<string, Buffer> = { blobA: a, blobB: b };
  const source = (key: string) => {
    if (!data[key]) throw new Error("missing original blob");
    return Readable.from([data[key]]);
  };
  try {
    const rows = [
      { id: MSG_A, mailbox_id: ACCOUNT_A, raw_message: "blobA", received_at: new Date("2026-10-17T00:00:00Z") },
      { id: MSG_B, mailbox_id: ACCOUNT_B, raw_message: "blobB", received_at: new Date("2026-10-17T00:05:00Z") },
    ];
    const result = await mirrorImapMessages(rows, root, source, [ACCOUNT_A, ACCOUNT_B]);
    assert.deepEqual(result, { accounts: 2, messages: 2, added: 2, removed: 0 });
    const first = join(root, ACCOUNT_A, "Maildir", "cur", `${MSG_A}:2,`);
    const second = join(root, ACCOUNT_B, "Maildir", "cur", `${MSG_B}:2,`);
    assert.deepEqual(await readFile(first), a);
    assert.deepEqual(await readFile(second), b);
    assert.equal((await readdir(join(root, ACCOUNT_A, "Maildir", "cur"))).length, 1);
    assert.deepEqual(await mirrorImapMessages(rows, root, source, [ACCOUNT_A, ACCOUNT_B]),
      { accounts: 2, messages: 2, added: 0, removed: 0 });
    // A failing read must never cause the previous mailbox snapshot to be pruned.
    await assert.rejects(mirrorImapMessages([
      { ...rows[0], id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", raw_message: "absent" },
    ], root, source, [ACCOUNT_A, ACCOUNT_B]), /missing original blob/);
    assert.deepEqual(await readFile(first), a);
    assert.deepEqual(await readFile(second), b);
    // Mailbox A remains accessible but empty; mailbox B was disabled/deleted.
    await mirrorImapMessages([], root, source, [ACCOUNT_A]);
    assert.deepEqual(await readdir(join(root, ACCOUNT_A, "Maildir", "cur")), []);
    await assert.rejects(readFile(second), /ENOENT/);
    assert.deepEqual((await readdir(join(root, ACCOUNT_A, "Maildir"))).sort(), ["cur", "new", "tmp"]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("IMAP mirror rejects malformed identifiers before writing files", async () => {
  const root = await mkdtemp(join(tmpdir(), "mail-sandbox-imap-invalid-"));
  try {
    await assert.rejects(mirrorImapMessages([
      { id: "../../etc/passwd", mailbox_id: ACCOUNT_A, raw_message: "blob", received_at: new Date() },
    ], root, () => Readable.from([]), [ACCOUNT_A]), /Invalid mailbox or message UUID/);
    await assert.rejects(mirrorImapMessages([], root, () => Readable.from([]),
      ["../../etc/passwd"]), /Invalid mailbox or message UUID/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("legacy projection refuses native flags, folder topology and APPEND without resurrecting mail", async () => {
  const root = await mkdtemp(join(tmpdir(), "mail-sandbox-imap-cutover-"));
  const mime = Buffer.from("Subject: safe\\r\\n\\r\\nSynthetic\\r\\n");
  const source = () => Readable.from([mime]);
  const firstRow = { id: MSG_A, mailbox_id: ACCOUNT_A, raw_message: "old", received_at: new Date() };
  const extraRow = { id: MSG_B, mailbox_id: ACCOUNT_B, raw_message: "new", received_at: new Date() };
  const maildir = join(root, ACCOUNT_A, "Maildir");
  const original = join(maildir, "cur", MSG_A + ":2,");
  const changed = join(maildir, "cur", MSG_A + ":2,S");
  const pendingB = join(root, ACCOUNT_B, "Maildir", "cur", MSG_B + ":2,");
  try {
    await mirrorImapMessages([firstRow], root, source, [ACCOUNT_A]);
    await rename(original, changed);
    await assert.rejects(
      mirrorImapMessages([firstRow, extraRow], root, source, [ACCOUNT_A, ACCOUNT_B]),
      /LEGACY_MIRROR_DOVECOT_FLAG_OR_APPEND_HOLD/);
    assert.deepEqual(await readFile(changed), mime);
    await assert.rejects(readFile(original), /ENOENT/);
    await assert.rejects(readFile(pendingB), /ENOENT/);
    await rename(changed, original);
    await mkdir(join(maildir, ".Drafts", "cur"), { recursive: true });
    await assert.rejects(mirrorImapMessages([], root, source, [ACCOUNT_A]),
      /LEGACY_MIRROR_NATIVE_FOLDER_STATE_HOLD/);
    assert.deepEqual(await readFile(original), mime);
    await rm(join(maildir, ".Drafts"), { recursive: true });
    await writeFile(join(maildir, "new", "native-appended:2,"), mime);
    await assert.rejects(mirrorImapMessages([], root, source, [ACCOUNT_A]),
      /LEGACY_MIRROR_NATIVE_NEW_MAIL_HOLD/);
    assert.deepEqual(await readFile(original), mime);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("private IMAP authentication bridge enforces a shared token and never exposes passwords", async () => {
  const token = "this-is-a-dedicated-secret-with-at-least-32-bytes";
  const seen: string[] = [];
  const server = createImapAuthBridge(token, async (username, password) => {
    seen.push(username);
    return username === "alice@example.org" && password === "good" ? ACCOUNT_A : null;
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const base = `http://127.0.0.1:${addr.port}`;
  async function verify(auth: string | undefined, body: unknown) {
    return fetch(base + "/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(auth ? { Authorization: auth } : {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(3000),
    });
  }
  try {
    const missing = await verify(undefined, { username: "alice@example.org", password: "good" });
    assert.equal(missing.status, 403);
    const wrong = await verify("Bearer wrong", { username: "alice@example.org", password: "good" });
    assert.equal(wrong.status, 403);
    assert.equal(seen.length, 0);
    const unauthorised = await verify(`Bearer ${token}`, { username: "alice@example.org", password: "bad" });
    assert.equal(unauthorised.status, 401);
    const success = await verify(`Bearer ${token}`, { username: "alice@example.org", password: "good" });
    assert.equal(success.status, 200);
    assert.equal(await success.text(), ACCOUNT_A);
    assert.equal(success.headers.get("cache-control"), "no-store");
    const unsupported = await verify(`Bearer ${token}`, { username: {}, password: "good" });
    assert.equal(unsupported.status, 400);
    assert.deepEqual(seen, ["alice@example.org", "alice@example.org"]);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
  }
});

test("IMAP optional overlay has no public default and cannot enable an insecure protocol", async () => {
  const overlay = await readFile("deploy/standalone/compose.imap.yml", "utf8");
  const dovecot = await readFile("deploy/standalone/imap/dovecot.conf", "utf8");
  const lua = await readFile("deploy/standalone/imap/auth.lua", "utf8");
  assert.match(overlay, /profiles: \[imap\]/);
  assert.match(overlay, /IMAP_BIND_ADDRESS:-127\.0\.0\.1/);
  const privateNet = overlay.match(/  imap_private:\n    internal: true/);
  assert.ok(privateNet, "IMAP authentication network must remain Docker-internal");
  assert.match(overlay, /  imap_ingress:\n    driver: bridge/);
  const imapBlock = overlay.split("\n  imap:\n")[1]?.split("\nsecrets:")[0];
  assert.ok(imapBlock, "Dovecot service must be present");
  assert.match(imapBlock, /networks: \[imap_private, imap_ingress\]/);
  assert.match(imapBlock, /IMAP_BIND_ADDRESS:-127\.0\.0\.1/);
  const bridgeBlock = overlay.split("\n  imap-bridge:\n")[1]?.split("\n  imap:\n")[0];
  assert.ok(bridgeBlock, "IMAP authentication bridge must be present");
  assert.match(bridgeBlock, /networks: \[internal, imap_private\]/);
  assert.doesNotMatch(bridgeBlock, /imap_ingress/);
  const dovecotService = overlay.split("\n  imap:\n")[1];
  assert.ok(dovecotService, "missing isolated Dovecot service configuration");
  assert.match(dovecotService, /user: "1000:1000"/);
  // The image runs as UID/GID 1000; an ownerless root tmpfs causes
  // Fatal: open(\/run\/dovecot\/master.pid) failed: Permission denied.
  assert.match(dovecotService, /- \/run\/dovecot:(?=[^\n]*\buid=1000\b)(?=[^\n]*\bgid=1000\b)(?=[^\n]*\bmode=0700\b)[^\n]*/);
  assert.match(overlay, /:ro/);
  assert.match(overlay, /secrets: \[imap_bridge_token\]/);
  assert.match(dovecot, /ssl = required/);
  assert.match(dovecot, /inet_listener imap\s*\{\s*port = 0/);
  assert.match(dovecot, /acl owner\s*\{\s*rights = lr/);
  assert.match(lua, /PASSDB_RESULT_PASSWORD_MISMATCH/);
  assert.doesNotMatch(dovecot, /passdb static/);
});


test("LAN IMAP activation is guarded, reviewed and never exposes a wildcard listener", async () => {
  const activation = await readFile("scripts/ops/activate-imap-lan.sh", "utf8");
  const workflow = await readFile(".github/workflows/activate-imap-lan.yml", "utf8");
  assert.match(activation, /IMAP_APPROVED_BIND/);
  assert.match(activation, /IMAP_BIND_ADDRESS=127\.0\.0\.1/);
  assert.match(activation, /IMAP_BIND_ADDRESS=192\.168\.0\.18/);
  assert.match(activation, /trusted_ca="\$tls_dir\/portfolio-dev-ca\.crt"/);
  assert.match(activation, /--server-name standalone\.portfolio\.lan/);
  assert.match(activation, /--ca-file "\$trusted_ca"/);
  assert.equal((activation.match(/--ca-file "\$trusted_ca"/g) || []).length, 2);
  assert.match(activation, /scripts\/ops\/check-imap-lan\.py/);
  assert.match(activation, /--credentials-file "\$scratch"/);
  assert.doesNotMatch(activation, /openssl s_client/);
  const probe = await readFile("scripts/ops/check-imap-lan.py", "utf8");
  assert.match(probe, /ssl\.create_default_context/);
  assert.match(probe, /context\.check_hostname = True/);
  assert.match(probe, /context\.verify_mode = ssl\.CERT_REQUIRED/);
  assert.match(probe, /server_hostname=self\.expected_server_name/);
  assert.match(activation, /IMAP_STANDALONE_LAN_AUTH_TLS_PASS/);
  assert.doesNotMatch(activation, /IMAP_BIND_ADDRESS=(?:0\.0\.0\.0|::)/);
  assert.match(workflow, /Independent approved review required/);
  assert.match(workflow, /portfolio-release/);
  assert.match(workflow, /STANDALONE_SSH_KNOWN_HOSTS/);
  assert.match(workflow, /github\.event\.comment\.body == '\/activate mail-sandbox imap lan'/);
});
