import "dotenv/config";
import {
  test,
  before,
  after,
} from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const database = process.env.TEST_DATABASE_URL;
if (
  !database ||
  !new URL(database).pathname.endsWith("_test") ||
  database === process.env.DATABASE_URL
)
  throw new Error("Dedicated test database required");
process.env.DATABASE_URL = database;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-email-policy-"));
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const { capture } = await import("../packages/mail/src/capture.js");
const { composeApiMessage } =
  await import("../packages/mail/src/api-message.js");
const { saveEmailPolicy } =
  await import("../packages/database/src/email-policies.js");
const app = await createApi();
let admin: any, origin: any, recipient: any, target: any, stranger: any;
async function account() {
  const r = await app.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: {},
  });
  assert.equal(r.statusCode, 201, r.body);
  return { ...r.json(), cookie: String(r.headers["set-cookie"]).split(";")[0] };
}
const headers = (a: any) => ({ cookie: a.cookie, "x-csrf-token": a.csrf });
before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  admin = await account();
  origin = await account();
  recipient = await account();
  target = await account();
  stranger = await account();
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
});
after(async () => {
  await app.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});
function input(address: string, mode = "not_accepted", extra: any = {}) {
  return {
    address,
    submissionMailboxId: origin.id,
    replyMode: mode,
    replyDestination: mode === "not_accepted" ? null : target.user,
    fallback: false,
    owner: "Test operator",
    alternativeContact: "Contact the test operator through the application",
    lifecycle: "active",
    expectedRevision: 0,
    ...extra,
  };
}
async function save(p: any) {
  const r = await app.inject({
    method: "PUT",
    url: "/api/v1/admin/email-policies",
    headers: headers(admin),
    payload: p,
  });
  assert.equal(r.statusCode, 200, r.body);
  return r.json();
}
async function send(
  from: string,
  subject: string,
  replyTo?: string,
  submitter = origin,
  session = "smtp:policy-test",
) {
  const { stream, envelope } = await composeApiMessage({
    sender: from,
    to: [recipient.user],
    cc: [],
    bcc: [],
    subject,
    text_body: "Preserved body",
    attachments: [],
    replyTo,
  });
  await capture(stream, submitter.id, envelope, session);
  return (
    await pool.query(
      "SELECT * FROM messages WHERE mailbox_id=$1 AND subject=$2 AND folder='inbox'",
      [recipient.id, subject],
    )
  ).rows[0];
}
async function replyTo(m: any) {
  return app.inject({
    method: "POST",
    url: `/api/v1/messages/${m.id}/reply`,
    headers: headers(recipient),
    payload: { body: "Reply" },
  });
}

test("policy management enforces administrator authority, CSRF, conflicts and revisions", async () => {
  assert.equal(
    (
      await app.inject({
        url: "/api/v1/admin/email-policies",
        headers: headers(origin),
      })
    ).statusCode,
    403,
  );
  assert.equal(
    (
      await app.inject({
        method: "PUT",
        url: "/api/v1/admin/email-policies",
        headers: { cookie: admin.cookie },
        payload: input("alerts@example.test"),
      })
    ).statusCode,
    403,
  );
  const invalid = await app.inject({
    method: "PUT",
    url: "/api/v1/admin/email-policies",
    headers: headers(admin),
    payload: input("alerts@example.test", "not_accepted", { fallback: true }),
  });
  assert.equal(invalid.statusCode, 400);
  const saved = await save(input("alerts@example.test"));
  assert.equal(saved.revision, 1);
  assert.equal(
    (
      await app.inject({
        method: "PUT",
        url: "/api/v1/admin/email-policies",
        headers: headers(admin),
        payload: input("alerts@example.test"),
      })
    ).statusCode,
    409,
  );
  const audit = await pool.query(
    "SELECT actor_id FROM email_policy_revisions WHERE policy_id=$1",
    [saved.id],
  );
  assert.equal(audit.rows[0].actor_id, admin.id);
});

test("policy deletion is admin-only, revision-safe, audited and preserves captured snapshots", async () => {
  const p = await save(input("delete-policy@example.test", "redirected"));
  const captured = await send("delete-policy@example.test", "Delete policy snapshot");

  const forbidden = await app.inject({
    method: "DELETE",
    url: `/api/v1/admin/email-policies/${p.id}`,
    headers: headers(origin),
    payload: { expectedRevision: p.revision },
  });
  assert.equal(forbidden.statusCode, 403);

  const stale = await app.inject({
    method: "DELETE",
    url: `/api/v1/admin/email-policies/${p.id}`,
    headers: headers(admin),
    payload: { expectedRevision: p.revision + 1 },
  });
  assert.equal(stale.statusCode, 409);

  const removed = await app.inject({
    method: "DELETE",
    url: `/api/v1/admin/email-policies/${p.id}`,
    headers: headers(admin),
    payload: { expectedRevision: p.revision },
  });
  assert.equal(removed.statusCode, 204, removed.body);
  assert.equal(
    (await pool.query("SELECT count(*) FROM email_policies WHERE id=$1", [p.id]))
      .rows[0].count,
    "0",
  );
  assert.equal(
    (
      await pool.query(
        "SELECT count(*) FROM email_policy_revisions WHERE policy_id=$1",
        [p.id],
      )
    ).rows[0].count,
    "0",
  );
  const stored = (
    await pool.query("SELECT email_policy_snapshot FROM messages WHERE id=$1", [
      captured.id,
    ])
  ).rows[0].email_policy_snapshot;
  assert.equal(stored.policyId, p.id);
  assert.equal(stored.revision, p.revision);
  assert.equal((await replyTo(captured)).statusCode, 409);
  assert.equal(
    (
      await pool.query(
        "SELECT count(*) FROM namespace_admin_events WHERE action='email.policy.delete' AND object_ref=$1",
        [p.id],
      )
    ).rows[0].count,
    "1",
  );
});

test("explicit policy blocks an ordinary-looking sender through UI metadata and reply API; raw headers remain intact", async () => {
  await save(input("notifications@example.test"));
  const m = await send(
    "Notifications <notifications@example.test>",
    "Explicit block",
    target.user,
  );
  assert.equal(m.reply_to_header, target.user);
  assert.match(m.from_header, /notifications@example.test/);
  assert.equal(m.email_policy_snapshot.source, "explicit");
  assert.equal(m.email_policy_snapshot.replyMode, "not_accepted");
  assert.equal((await replyTo(m)).statusCode, 409);
  const view = await app.inject({
    url: `/api/v1/messages/${m.id}`,
    headers: headers(recipient),
  });
  assert.equal(view.json().reply_policy.available, false);
  assert.match(view.json().reply_policy.reason, /not accepted/);
  assert.equal(view.json().email_policy_snapshot, undefined);
});

test("explicit monitored Reply-To allows a no-reply From and never substitutes unavailable Reply-To", async () => {
  await save(input("no-reply@permitted.test", "monitored"));
  const m = await send(
    "no-reply@permitted.test",
    "Monitored no-reply",
    target.user,
  );
  const r = await replyTo(m);
  assert.equal(r.statusCode, 201, r.body);
  assert.equal(r.json().recipient.id, target.id);
  const missing = await send(
    "no-reply@permitted.test",
    "Missing Reply-To",
    "missing@permitted.test",
  );
  assert.equal((await replyTo(missing)).statusCode, 409);
});

test("API and SMTP capture have identical policy snapshots; spoofing a header cannot select another submitter policy", async () => {
  await save(input("parity@example.test"));
  const smtp = await send("parity@example.test", "SMTP policy parity");
  const api = await send(
    "parity@example.test",
    "API policy parity",
    undefined,
    origin,
    "api:mail_sandbox:policy-test",
  );
  assert.deepEqual(smtp.email_policy_snapshot, api.email_policy_snapshot);
  const spoof = await send(
    "parity@example.test",
    "Untrusted policy header",
    target.user,
    stranger,
  );
  assert.equal(spoof.email_policy_snapshot.source, "legacy");
  assert.equal(spoof.email_policy_snapshot.policyId, undefined);
});

test("captured policy revisions are immutable; retired policy blocks existing explicit reply authority", async () => {
  const p = await save(input("revision@example.test", "redirected"));
  const old = await send("revision@example.test", "Old revision");
  await save(input(p.address, "not_accepted", { expectedRevision: 1 }));
  assert.equal(old.email_policy_snapshot.replyMode, "redirected");
  assert.equal((await replyTo(old)).statusCode, 201);
  const next = await send("revision@example.test", "New revision");
  assert.equal(next.email_policy_snapshot.revision, 2);
  assert.equal((await replyTo(next)).statusCode, 409);
  await save(
    input(p.address, "not_accepted", {
      expectedRevision: 2,
      lifecycle: "retired",
    }),
  );
  assert.equal((await replyTo(old)).statusCode, 409);
});

test("explicit fallback is opt-in, labelled before sending and prohibited with declared Reply-To", async () => {
  await save(input("fallback@example.test", "monitored", { fallback: true }));
  const m = await send("fallback@example.test", "Opt-in fallback");
  const view = (
    await app.inject({
      url: `/api/v1/messages/${m.id}`,
      headers: headers(recipient),
    })
  ).json();
  assert.equal(view.reply_policy.resolution, "submission-origin");
  assert.equal(view.reply_policy.actualDestination, origin.user);
  assert.equal((await replyTo(m)).json().recipient.id, origin.id);
  const unavailable = await send(
    "fallback@example.test",
    "Declared missing target",
    "missing@example.test",
  );
  assert.equal((await replyTo(unavailable)).statusCode, 409);
});

test("admin rejection simulation is audited and cannot send/capture or bypass policy", async () => {
  const p = await save(input("test-policy@example.test"));
  const before = (await pool.query("SELECT count(*) FROM messages")).rows[0]
    .count;
  assert.equal(
    (
      await app.inject({
        method: "POST",
        url: `/api/v1/admin/email-policies/${p.id}/test`,
        headers: headers(origin),
        payload: { operation: "reply" },
      })
    ).statusCode,
    403,
  );
  const r = await app.inject({
    method: "POST",
    url: `/api/v1/admin/email-policies/${p.id}/test`,
    headers: headers(admin),
    payload: { operation: "smtp_recipient" },
  });
  assert.equal(r.statusCode, 200, r.body);
  assert.equal(r.json().smtpResponseCode, 550);
  assert.equal(r.json().normalInboundAction, "capture");
  assert.equal(r.json().captured, false);
  assert.equal(r.json().delivered, false);
  assert.equal(
    (await pool.query("SELECT count(*) FROM messages")).rows[0].count,
    before,
  );
  assert.equal(
    (
      await pool.query(
        "SELECT count(*) FROM namespace_admin_events WHERE action='email.policy.test' AND object_ref=$1",
        [p.id],
      )
    ).rows[0].count,
    "1",
  );
});

test("tenant ownership rejects cross-tenant submitter/destination and disabled targets fail closed", async () => {
  const { createNamespace, createRestrictedDomain } =
    await import("../packages/database/src/namespaces.js");
  const tenant = await createNamespace(admin.id, "Policy tenant");
  await createRestrictedDomain(admin.id, tenant.id, "policy-tenant.test");
  await assert.rejects(
    () =>
      saveEmailPolicy(
        input("notify@policy-tenant.test", "monitored"),
        admin.id,
      ),
    /same Tenant/,
  );
  await save(input("disabled-target@example.test", "redirected"));
  const m = await send(
    "disabled-target@example.test",
    "Disabled reply destination",
  );
  await pool.query("UPDATE accounts SET disabled_at=now() WHERE id=$1", [
    target.id,
  ]);
  assert.equal((await replyTo(m)).statusCode, 409);
  await pool.query("UPDATE accounts SET disabled_at=NULL WHERE id=$1", [
    target.id,
  ]);
});
