import "dotenv/config";
import { randomUUID } from "node:crypto";
import {
  test,
  before,
  after,
} from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

if (!process.env.TEST_DATABASE_URL)
  throw new Error(
    "Set TEST_DATABASE_URL to a dedicated database whose name ends in _test. Tests reset its schema.",
  );
if (
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("Refusing to reset a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-admin-"));
const adminLogDir = await mkdtemp(join(tmpdir(), "sandbox-admin-log-"));
process.env.ADMIN_LOG_FILE = join(adminLogDir, "mail-sandbox-api.log");
process.env.SMTP_SECURITY_LOG_FILE = join(adminLogDir, "smtp-security.log");
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal,freemail.example";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { recordSubmissionActivity } =
  await import("../packages/database/src/activity.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let admin: any;
let adminCookie = "";
let adminCsrf = "";
let other: any;
let otherCookie = "";

const adminHeaders = () => ({
  cookie: adminCookie,
  "x-csrf-token": adminCsrf,
});

async function insertCapturedCopy(sessionId: string, receivedAt?: string) {
  const id = randomUUID();
  await pool.query(
    `INSERT INTO messages(
       id,mailbox_id,preview_token,message_id_header,smtp_session_id,
       mail_from,from_header,subject,text_body,html_body,headers,date_header,
       raw_message,received_at,size_bytes
     ) VALUES($1,$2,$3,NULL,$4,$5,$6,$7,$8,$9,'[]'::jsonb,NULL,$10,COALESCE($11::timestamptz,now()),$12)`,
    [
      id,
      admin.id,
      `preview-${id}`,
      sessionId,
      "sender@admin.internal",
      "Sender <sender@admin.internal>",
      "Dashboard delivery fixture",
      "Fixture body",
      "",
      `raw-${id}`,
      receivedAt ?? null,
      128,
    ],
  );
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
  await rm(adminLogDir, { recursive: true, force: true });
});

test("ordinary mailbox account cannot access platform administration", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "admin-test" },
  });
  assert.equal(created.statusCode, 201);
  admin = created.json();
  adminCookie = String(created.headers["set-cookie"]).split(";")[0];
  adminCsrf = admin.csrf;

  const denied = await api.inject({
    url: "/api/v1/admin/overview",
    headers: { cookie: adminCookie },
  });
  assert.equal(denied.statusCode, 403);

  const deniedLogs = await api.inject({
    url: "/api/v1/admin/logs",
    headers: { cookie: adminCookie },
  });
  assert.equal(deniedLogs.statusCode, 403);

  const deniedAdministrationActivity = await api.inject({
    url: "/api/v1/admin/administration-activity",
    headers: { cookie: adminCookie },
  });
  assert.equal(deniedAdministrationActivity.statusCode, 403);

  const deniedReset = await api.inject({
    method: "POST",
    url: `/api/v1/admin/accounts/${admin.id}/reset-password`,
    headers: { cookie: adminCookie, "x-csrf-token": adminCsrf },
  });
  assert.equal(deniedReset.statusCode, 403);
});

test("promoted platform administrator can read dashboard delivery metrics", async () => {
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);

  // Five retained mailbox copies represent four accepted transmissions: one SMTP
  // transmission with an additional local-delivery copy, two API profiles and one
  // browser-compose transmission.
  await insertCapturedCopy("smtp-session-1");
  await insertCapturedCopy("smtp-session-1");
  await insertCapturedCopy("api:mail_sandbox:req-native");
  await insertCapturedCopy("api:smtp2go:req-smtp2go");
  await insertCapturedCopy("web:req-web");

  const overview = await api.inject({
    url: "/api/v1/admin/overview",
    headers: { cookie: adminCookie },
  });
  assert.equal(overview.statusCode, 200);
  const data = overview.json();
  assert.equal(data.viewer.id, admin.id);
  assert.equal(data.viewer.role, "platform_admin");
  assert.equal(data.accounts.platform_admins, 1);
  assert.equal(data.policy.captureOnly, true);
  assert.deepEqual(data.domains, ["admin.internal", "freemail.example"]);
  assert.equal(data.messages.total, 5);
  assert.equal(data.delivery.accepted, 4);
  assert.equal(data.delivery.last_24_hours, 4);
  assert.equal(data.delivery.smtp, 1);
  assert.equal(data.delivery.api, 2);
  assert.equal(data.delivery.api_mail_sandbox, 1);
  assert.equal(data.delivery.api_smtp2go, 1);
  assert.equal(data.delivery.web, 1);
  assert.equal(data.delivery.internal_deliveries, 1);
  assert.equal(data.delivery.capture_only, 3);

  const administrationActivity = await api.inject({
    url: "/api/v1/admin/administration-activity",
    headers: { cookie: adminCookie },
  });
  assert.equal(administrationActivity.statusCode, 200);
  assert.ok(Array.isArray(administrationActivity.json().events));
});

test("Security tab manages known IP ranges and preserves foreign connection history", async () => {
  const { recordSmtpConnection } = await import("../packages/database/src/connection-security.js");
  const headers = adminHeaders();
  const before = await api.inject({url: "/api/v1/admin/security/known-ips", headers});
  assert.equal(before.statusCode, 200);

  const noCsrf = await api.inject({
    method: "POST", url: "/api/v1/admin/security/known-ips",
    headers: { cookie: adminCookie },
    payload: { network: "192.0.2.0/24", label: "Test network" },
  });
  assert.equal(noCsrf.statusCode, 403);

  const invalid = await api.inject({
    method: "POST", url: "/api/v1/admin/security/known-ips", headers,
    payload: { network: "192.0.2.0/45", label: "Invalid" },
  });
  assert.equal(invalid.statusCode, 400);

  await recordSmtpConnection("192.0.2.18", "allowed");
  await recordSmtpConnection("192.0.2.18", "allowed");
  await recordSmtpConnection("198.51.100.9", "rate_limited");

  const add = await api.inject({
    method: "POST", url: "/api/v1/admin/security/known-ips", headers,
    payload: { network: "192.0.2.0/24", label: "Internal relay" },
  });
  assert.equal(add.statusCode, 201, add.body);
  assert.equal(add.json().network, "192.0.2.0/24");

  const duplicate = await api.inject({
    method: "POST", url: "/api/v1/admin/security/known-ips", headers,
    payload: { network: "192.0.2.0/24", label: "Another label" },
  });
  assert.equal(duplicate.statusCode, 409);
  const foreign = await api.inject({
    url: "/api/v1/admin/security/foreign-connections?days=30", headers,
  });
  assert.equal(foreign.statusCode, 200, foreign.body);
  assert.equal(foreign.json().rows.some((row: any) => row.source_ip === "192.0.2.18"), false);
  assert.equal(foreign.json().rows.find((row: any) => row.source_ip === "198.51.100.9").outcome, "rate_limited");
  assert.equal(foreign.json().rows.some((row: any) => row.connections === "1"), true);

  const removed = await api.inject({
    method: "DELETE", url: "/api/v1/admin/security/known-ips", headers,
    payload: { network: "192.0.2.0/24" },
  });
  assert.equal(removed.statusCode, 204);
  const restored = await api.inject({
    url: "/api/v1/admin/security/foreign-connections?days=30", headers,
  });
  assert.equal(restored.statusCode, 200);
  assert.equal(restored.json().rows.find((row: any) => row.source_ip === "192.0.2.18").connections, "2");
});

test("platform administrator can read date-ranged daily submission activity", async () => {
  await pool.query("DELETE FROM submission_daily_stats");

  // Australia/Sydney is UTC+10 on these dates. These fixtures straddle local
  // midnight so durable reporting proves it buckets by local day, not UTC.
  const client = await pool.connect();
  try {
    await recordSubmissionActivity(client, "smtp", 1, "2026-09-28T13:30:00Z");
    await recordSubmissionActivity(
      client,
      "api:mail_sandbox",
      0,
      "2026-09-28T14:30:00Z",
    );
    await recordSubmissionActivity(client, "web", 0, "2026-09-29T14:30:00Z");
  } finally {
    client.release();
  }

  const response = await api.inject({
    url: "/api/v1/admin/activity?start=2026-09-28&end=2026-10-01",
    headers: { cookie: adminCookie },
  });
  assert.equal(response.statusCode, 200);
  const activity = response.json();
  assert.equal(activity.timeZone, "Australia/Sydney");
  assert.equal(activity.start, "2026-09-28");
  assert.equal(activity.end, "2026-10-01");
  assert.deepEqual(activity.days, [
    {
      date: "2026-09-28",
      accepted: 1,
      smtp: 1,
      api: 0,
      web: 0,
      internal_deliveries: 1,
    },
    {
      date: "2026-09-29",
      accepted: 1,
      smtp: 0,
      api: 1,
      web: 0,
      internal_deliveries: 0,
    },
    {
      date: "2026-09-30",
      accepted: 1,
      smtp: 0,
      api: 0,
      web: 1,
      internal_deliveries: 0,
    },
    {
      date: "2026-10-01",
      accepted: 0,
      smtp: 0,
      api: 0,
      web: 0,
      internal_deliveries: 0,
    },
  ]);
  assert.deepEqual(activity.totals, {
    accepted: 3,
    smtp: 1,
    api: 1,
    web: 1,
    internal_deliveries: 1,
  });

  const preset = await api.inject({
    url: "/api/v1/admin/activity?range=7",
    headers: { cookie: adminCookie },
  });
  assert.equal(preset.statusCode, 200);
  assert.equal(preset.json().days.length, 7);

  const missingDate = await api.inject({
    url: "/api/v1/admin/activity?start=2026-09-28",
    headers: { cookie: adminCookie },
  });
  assert.equal(missingDate.statusCode, 400);

  const backwards = await api.inject({
    url: "/api/v1/admin/activity?start=2026-10-02&end=2026-10-01",
    headers: { cookie: adminCookie },
  });
  assert.equal(backwards.statusCode, 400);

  const oversized = await api.inject({
    url: "/api/v1/admin/activity?start=2025-01-01&end=2026-10-01",
    headers: { cookie: adminCookie },
  });
  assert.equal(oversized.statusCode, 400);

  const anonymous = await api.inject({
    url: "/api/v1/admin/activity?range=7",
  });
  assert.equal(anonymous.statusCode, 401);

  const ordinary = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "activity-non-admin" },
  });
  const ordinaryCookie = String(ordinary.headers["set-cookie"]).split(";")[0];
  const forbidden = await api.inject({
    url: "/api/v1/admin/activity?range=7",
    headers: { cookie: ordinaryCookie },
  });
  assert.equal(forbidden.statusCode, 403);
});

test("platform administrator sees a bounded defensively redacted log tail", async () => {
  const rows = Array.from({ length: 620 }, (_, index) =>
    index === 619
      ? `authorization: Bearer bearer-secret password=hunter2 token=token-secret cookie=session-secret final-${index}`
      : `line-${index} ${"x".repeat(520)}`,
  );
  await writeFile(process.env.ADMIN_LOG_FILE!, rows.join("\n"));

  const response = await api.inject({
    url: "/api/v1/admin/logs?lines=999",
    headers: { cookie: adminCookie },
  });
  assert.equal(response.statusCode, 200);
  const log = response.json();
  assert.equal(log.configured, true);
  assert.equal(log.available, true);
  assert.equal(log.fileName, "mail-sandbox-api.log");
  assert.ok(log.lines.length <= 500);
  assert.equal(log.truncated, true);
  const text = log.lines.join("\n");
  assert.match(text, /<redacted>/);
  assert.doesNotMatch(
    text,
    /bearer-secret|hunter2|token-secret|session-secret/,
  );
});

test("platform administrator can rotate, promote and disable another account", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "managed-account" },
  });
  assert.equal(created.statusCode, 201);
  other = created.json();
  otherCookie = String(created.headers["set-cookie"]).split(";")[0];

  const listed = await api.inject({
    url: "/api/v1/admin/accounts?q=managed-account",
    headers: { cookie: adminCookie },
  });
  assert.equal(listed.statusCode, 200);
  assert.equal(listed.json().accounts.length, 1);
  assert.equal(listed.json().accounts[0].id, other.id);

  const missingCsrf = await api.inject({
    method: "POST",
    url: `/api/v1/admin/accounts/${other.id}/reset-password`,
    headers: { cookie: adminCookie },
  });
  assert.equal(missingCsrf.statusCode, 403);

  const reset = await api.inject({
    method: "POST",
    url: `/api/v1/admin/accounts/${other.id}/reset-password`,
    headers: adminHeaders(),
  });
  assert.equal(reset.statusCode, 200);
  const rotated = reset.json();
  assert.equal(rotated.user, other.user);
  assert.notEqual(rotated.pass, other.pass);
  assert.ok(rotated.pass.length >= 40);

  const revokedByReset = await api.inject({
    url: "/api/v1/session",
    headers: { cookie: otherCookie },
  });
  assert.equal(revokedByReset.statusCode, 401);

  const oldPassword = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: other.user, pass: other.pass },
  });
  assert.equal(oldPassword.statusCode, 401);

  const newPassword = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: other.user, pass: rotated.pass },
  });
  assert.equal(newPassword.statusCode, 200);

  const stored = (
    await pool.query("SELECT password_hash FROM accounts WHERE id=$1", [
      other.id,
    ])
  ).rows[0].password_hash as string;
  assert.match(stored, /^scrypt:/);
  assert.ok(!stored.includes(rotated.pass));
  const relisted = await api.inject({
    url: "/api/v1/admin/accounts?q=managed-account",
    headers: { cookie: adminCookie },
  });
  assert.ok(!relisted.body.includes(rotated.pass));

  const promoted = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/accounts/${other.id}`,
    headers: adminHeaders(),
    payload: { role: "platform_admin" },
  });
  assert.equal(promoted.statusCode, 200);
  assert.equal(promoted.json().role, "platform_admin");

  const disabled = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/accounts/${other.id}`,
    headers: adminHeaders(),
    payload: { disabled: true },
  });
  assert.equal(disabled.statusCode, 200);
  assert.ok(disabled.json().disabled_at);

  const revoked = await api.inject({
    url: "/api/v1/session",
    headers: { cookie: otherCookie },
  });
  assert.equal(revoked.statusCode, 401);
});

test("platform administrator cannot disable, demote or reset own account", async () => {
  const disable = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/accounts/${admin.id}`,
    headers: adminHeaders(),
    payload: { disabled: true },
  });
  assert.equal(disable.statusCode, 409);

  const demote = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/accounts/${admin.id}`,
    headers: adminHeaders(),
    payload: { role: "mailbox" },
  });
  assert.equal(demote.statusCode, 409);

  const reset = await api.inject({
    method: "POST",
    url: `/api/v1/admin/accounts/${admin.id}/reset-password`,
    headers: adminHeaders(),
  });
  assert.equal(reset.statusCode, 409);
});

test("platform administrator manages explicit external-style identity and local recipient rule", async () => {
  const external = await api.inject({
    method: "POST",
    url: "/api/v1/admin/external-mailboxes",
    headers: adminHeaders(),
    payload: { email: "developer@example.test" },
  });
  assert.equal(external.statusCode, 201);
  const mailbox = external.json();
  assert.equal(mailbox.user, "developer@example.test");
  assert.equal(mailbox.managedExternalIdentity, true);
  assert.ok(mailbox.pass);

  const normalGmail = await api.inject({
    method: "POST",
    url: "/api/v1/admin/accounts",
    headers: adminHeaders(),
    payload: { domain: "gmail.com" },
  });
  assert.equal(normalGmail.statusCode, 400);

  const createdRule = await api.inject({
    method: "POST",
    url: "/api/v1/admin/recipient-rules",
    headers: adminHeaders(),
    payload: { pattern: "pjeffery+*@gmail.com", targetMailboxId: mailbox.id },
  });
  assert.equal(createdRule.statusCode, 201);
  assert.equal(createdRule.json().target_email, "developer@example.test");

  const broadRule = await api.inject({
    method: "POST",
    url: "/api/v1/admin/recipient-rules",
    headers: adminHeaders(),
    payload: { pattern: "*@gmail.com", targetMailboxId: mailbox.id },
  });
  assert.equal(broadRule.statusCode, 400);

  const listed = await api.inject({
    url: "/api/v1/admin/recipient-rules",
    headers: { cookie: adminCookie },
  });
  assert.equal(listed.statusCode, 200);
  assert.ok(
    listed
      .json()
      .rules.some(
        (rule: { pattern: string }) => rule.pattern === "pjeffery+*@gmail.com",
      ),
  );

  const removed = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/recipient-rules/${createdRule.json().id}`,
    headers: adminHeaders(),
  });
  assert.equal(removed.statusCode, 204);
});

test("platform SMTP security view exposes only bounded allow-listed fields", async () => {
  await writeFile(
    process.env.SMTP_SECURITY_LOG_FILE!,
    [
      JSON.stringify({
        event: "smtp_auth_failure",
        timestamp: "2026-10-01T10:00:00.000Z",
        sourceIp: "203.0.113.7",
        code: 535,
        password: "must-not-leak",
        auth: "PLAIN secret",
      }),
      JSON.stringify({
        event: "smtp_message_accepted",
        timestamp: "2026-10-01T10:01:00.000Z",
        sourceIp: "203.0.113.8",
        captureId: "capture-1",
        internalDeliveries: 1,
      }),
    ].join("\n") + "\n",
  );
  const response = await api.inject({
    url: "/api/v1/admin/smtp-security?lines=20",
    headers: { cookie: adminCookie },
  });
  assert.equal(response.statusCode, 200);
  const data = response.json();
  assert.equal(data.hostBanVisibility, "operator-only");
  assert.equal(data.counters.auth_failure, 1);
  assert.equal(data.counters.accepted, 1);
  assert.equal(data.events[0].sourceIp, "203.0.113.7");
  assert.equal("password" in data.events[0], false);
  assert.equal("auth" in data.events[0], false);
});
