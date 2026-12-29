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
import { Readable } from "node:stream";

if (!process.env.TEST_DATABASE_URL)
  throw new Error("TEST_DATABASE_URL is required");
if (!new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test"))
  throw new Error("Refusing to use a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-sender-authority-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { createApiKey } = await import("../packages/database/src/api-keys.js");
const { capture } = await import("../packages/mail/src/capture.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let admin: Awaited<ReturnType<typeof createAccount>>;
let cookie = "";
let csrf = "";
let alphaId = "";
let betaId = "";
let senderId = "";
let peerId = "";
let betaMailboxId = "";
let senderApiKey = "";
let aliasId = "";

const headers = () => ({ cookie, "x-csrf-token": csrf });

async function provisionTenant(name: string, domain: string) {
  const tenant = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: headers(),
    payload: { name },
  });
  assert.equal(tenant.statusCode, 201, tenant.body);
  const namespaceId = tenant.json().id as string;

  const restricted = await api.inject({
    method: "POST",
    url: "/api/v1/admin/restricted-domains",
    headers: headers(),
    payload: { namespaceId, domain, riskAcknowledged: true },
  });
  assert.equal(restricted.statusCode, 201, restricted.body);
  return namespaceId;
}

async function provisionMailbox(namespaceId: string, email: string) {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-mailboxes",
    headers: headers(),
    payload: { namespaceId, email },
  });
  assert.equal(response.statusCode, 201, response.body);
  return response.json();
}

async function directCapture(mailboxId: string, from: string) {
  return capture(
    Readable.from([
      Buffer.from(
        `From: ${from}\r\nTo: recipient@example.invalid\r\nSubject: Sender authority\r\n\r\nContained.`,
      ),
    ]),
    mailboxId,
    { from, to: ["recipient@example.invalid"] },
    "smtp:sender-authority-test",
  );
}

async function nativeSend(from: string) {
  return api.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${senderApiKey}` },
    payload: {
      from,
      to: ["recipient@example.invalid"],
      subject: "Sender authority API",
      text: "Contained.",
    },
  });
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  admin = await createAccount("sender-admin", undefined, "admin.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: admin.user, pass: admin.pass },
  });
  assert.equal(login.statusCode, 200, login.body);
  cookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;

  alphaId = await provisionTenant("Alpha School", "alpha.school");
  betaId = await provisionTenant("Beta School", "beta.school");

  const sender = await provisionMailbox(alphaId, "sender@alpha.school");
  senderId = sender.id;
  peerId = (await provisionMailbox(alphaId, "peer@alpha.school")).id;
  betaMailboxId = (await provisionMailbox(betaId, "other@beta.school")).id;
  senderApiKey = (await createApiKey(senderId, "sender-authority-test")).api_key;
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("Tenant mailbox credentials may send as their own identity but not another same-domain mailbox", async () => {
  await assert.doesNotReject(() => directCapture(senderId, "sender@alpha.school"));
  await assert.rejects(
    () => directCapture(senderId, "peer@alpha.school"),
    /Sender identity is not authorised/,
  );

  assert.equal((await nativeSend("sender@alpha.school")).statusCode, 200);
  assert.equal((await nativeSend("peer@alpha.school")).statusCode, 403);
});

test("Platform Admin can create a separate sender alias and explicitly grant it to one mailbox", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-sender-identities",
    headers: headers(),
    payload: {
      namespaceId: alphaId,
      address: "notifications@alpha.school",
      submissionMailboxId: senderId,
      label: "Notifications",
    },
  });
  assert.equal(created.statusCode, 201, created.body);
  aliasId = created.json().id;

  await assert.rejects(
    () => directCapture(senderId, "notifications@alpha.school"),
    /Sender identity is not authorised/,
  );
  assert.equal((await nativeSend("notifications@alpha.school")).statusCode, 403);

  const grant = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-mailboxes/${senderId}/sender-authorizations`,
    headers: headers(),
    payload: { namespaceId: alphaId, senderIdentityId: aliasId },
  });
  assert.equal(grant.statusCode, 201, grant.body);

  await assert.doesNotReject(() =>
    directCapture(senderId, "notifications@alpha.school"),
  );
  assert.equal((await nativeSend("notifications@alpha.school")).statusCode, 200);

  await assert.rejects(
    () => directCapture(peerId, "notifications@alpha.school"),
    /Sender identity is not authorised/,
  );
});

test("sender aliases and grants cannot cross Tenant boundaries", async () => {
  const crossDomainAlias = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-sender-identities",
    headers: headers(),
    payload: {
      namespaceId: alphaId,
      address: "spoof@beta.school",
      submissionMailboxId: senderId,
      label: "Cross tenant",
    },
  });
  assert.equal(crossDomainAlias.statusCode, 409);

  const crossCaptureMailbox = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-sender-identities",
    headers: headers(),
    payload: {
      namespaceId: alphaId,
      address: "cross@alpha.school",
      submissionMailboxId: betaMailboxId,
      label: "Cross tenant capture",
    },
  });
  assert.equal(crossCaptureMailbox.statusCode, 409);

  const crossGrant = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-mailboxes/${betaMailboxId}/sender-authorizations`,
    headers: headers(),
    payload: { namespaceId: betaId, senderIdentityId: aliasId },
  });
  assert.equal(crossGrant.statusCode, 409);

  await assert.rejects(
    () => directCapture(senderId, "other@beta.school"),
    /Sender identity is not authorised/,
  );
  assert.equal((await nativeSend("other@beta.school")).statusCode, 403);
});

test("revoking a sender alias grant blocks the next SMTP/API capture without deleting the identity", async () => {
  const revoke = await api.inject({
    method: "DELETE",
    url:
      `/api/v1/admin/tenant-mailboxes/${senderId}/sender-authorizations/${aliasId}` +
      `?namespaceId=${encodeURIComponent(alphaId)}`,
    headers: headers(),
  });
  assert.equal(revoke.statusCode, 204, revoke.body);

  await assert.rejects(
    () => directCapture(senderId, "notifications@alpha.school"),
    /Sender identity is not authorised/,
  );
  assert.equal((await nativeSend("notifications@alpha.school")).statusCode, 403);

  const identities = await api.inject({
    url:
      "/api/v1/admin/tenant-sender-identities?" +
      new URLSearchParams({ namespaceId: alphaId }),
    headers: { cookie },
  });
  assert.equal(identities.statusCode, 200);
  assert.equal(
    identities.json().identities.some((identity: any) => identity.id === aliasId),
    true,
  );
});
