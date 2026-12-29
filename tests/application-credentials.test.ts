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

if (!process.env.TEST_DATABASE_URL)
  throw new Error("TEST_DATABASE_URL is required");
if (!new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test"))
  throw new Error("Refusing to use a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-application-credential-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const {
  authenticateApplicationCredential,
} = await import("../packages/database/src/application-credentials.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let cookie = "";
let csrf = "";
let applicationId = "";
let credentialId = "";
let secret = "";
let namespaceId = "";

const headers = () => ({ cookie, "x-csrf-token": csrf });

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  const admin = await createAccount(
    "application-credential-admin",
    undefined,
    "admin.internal",
  );
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: admin.user, pass: admin.pass },
  });
  cookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;

  const application = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: headers(),
    payload: { name: "Sample-School", slug: "sample-school" },
  });
  assert.equal(application.statusCode, 201, application.body);
  applicationId = application.json().id;

  const capabilities = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${applicationId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["api_submission", "tenant_status_read"] },
  });
  assert.equal(capabilities.statusCode, 200, capabilities.body);

  const namespace = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: headers(),
    payload: { name: "Hogwarts" },
  });
  assert.equal(namespace.statusCode, 201, namespace.body);
  namespaceId = namespace.json().id;

  const binding = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespace-bindings",
    headers: headers(),
    payload: {
      consumerId: applicationId,
      namespaceId,
      externalRef: "hogwarts",
    },
  });
  assert.equal(binding.statusCode, 201, binding.body);

  const permissions = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${applicationId}/${namespaceId}/permissions`,
    headers: headers(),
    payload: { permissions: ["api_submission", "tenant_status_read"] },
  });
  assert.equal(permissions.statusCode, 200, permissions.body);

  const domain = await api.inject({
    method: "POST",
    url: "/api/v1/admin/restricted-domains",
    headers: headers(),
    payload: { namespaceId, domain: "hogwarts.magic", riskAcknowledged: true },
  });
  assert.equal(domain.statusCode, 201, domain.body);

  for (const email of ["no-reply@hogwarts.magic", "dumbledore@hogwarts.magic"]) {
    const mailbox = await api.inject({
      method: "POST",
      url: "/api/v1/admin/tenant-mailboxes",
      headers: headers(),
      payload: { namespaceId, email },
    });
    assert.equal(mailbox.statusCode, 201, mailbox.body);
  }

  const created = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${applicationId}/credentials`,
    headers: headers(),
    payload: { name: "Sample-School staging" },
  });
  assert.equal(created.statusCode, 201, created.body);
  credentialId = created.json().id;
  secret = created.json().application_key;
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("default Application credential follows current Application capabilities without reissue", async () => {
  assert.match(secret, /^sandbox_application_[A-Za-z0-9_-]{43}$/);
  assert.ok(await authenticateApplicationCredential(secret, "api_submission"));
  assert.ok(await authenticateApplicationCredential(secret, "tenant_status_read"));
  assert.equal(
    await authenticateApplicationCredential(secret, "tenant_reconcile"),
    null,
  );

  const added = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${applicationId}/capabilities`,
    headers: headers(),
    payload: {
      capabilities: ["api_submission", "tenant_status_read", "tenant_reconcile"],
    },
  });
  assert.equal(added.statusCode, 200, added.body);
  assert.ok(await authenticateApplicationCredential(secret, "tenant_reconcile"));

  const removed = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${applicationId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["api_submission", "tenant_status_read"] },
  });
  assert.equal(removed.statusCode, 200, removed.body);
  assert.equal(
    await authenticateApplicationCredential(secret, "tenant_reconcile"),
    null,
  );
  assert.ok(await authenticateApplicationCredential(secret, "api_submission"));
  assert.ok(await authenticateApplicationCredential(secret, "tenant_status_read"));
});

test("restricted credential capabilities can change without changing the secret", async () => {
  const restore = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${applicationId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["api_submission", "tenant_status_read"] },
  });
  assert.equal(restore.statusCode, 200, restore.body);

  const restricted = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${applicationId}/credentials`,
    headers: headers(),
    payload: { name: "Restricted worker", capabilities: ["api_submission"] },
  });
  assert.equal(restricted.statusCode, 201, restricted.body);
  const restrictedId = restricted.json().id as string;
  const restrictedSecret = restricted.json().application_key as string;

  assert.ok(
    await authenticateApplicationCredential(restrictedSecret, "api_submission"),
  );
  assert.equal(
    await authenticateApplicationCredential(restrictedSecret, "tenant_status_read"),
    null,
  );

  const changed = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${applicationId}/credentials/${restrictedId}/capabilities`,
    headers: headers(),
    payload: {
      scopeMode: "restricted",
      capabilities: ["api_submission", "tenant_status_read"],
    },
  });
  assert.equal(changed.statusCode, 200, changed.body);

  assert.ok(
    await authenticateApplicationCredential(restrictedSecret, "tenant_status_read"),
  );
});

test("one Application credential serves read, reconciliation and submission endpoints", async () => {
  const restore = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${applicationId}/capabilities`,
    headers: headers(),
    payload: {
      capabilities: ["api_submission", "tenant_status_read", "tenant_reconcile"],
    },
  });
  assert.equal(restore.statusCode, 200, restore.body);

  const status = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/hogwarts",
    headers: { authorization: `Bearer ${secret}` },
  });
  assert.equal(status.statusCode, 200, status.body);
  assert.equal(status.json().consumer.slug, "sample-school");

  const reconciliation = await api.inject({
    method: "PUT",
    url: "/api/v1/application-tenants/self-signup-186",
    headers: { authorization: `Bearer ${secret}` },
    payload: { name: "Self Signup 186", enabled: true },
  });
  assert.equal(reconciliation.statusCode, 200, reconciliation.body);

  const sent = await api.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${secret}` },
    payload: {
      tenant_ref: "hogwarts",
      from: "Sample-School <no-reply@hogwarts.magic>",
      to: ["dumbledore@hogwarts.magic"],
      subject: "Single Application credential",
      text: "HLP-186",
    },
  });
  assert.equal(sent.statusCode, 200, sent.body);
  const origin = (
    await pool.query(
      `SELECT credential_id,application_credential_id,permission
       FROM message_application_submission_origins
       WHERE message_id=$1`,
      [sent.json().data.message_id],
    )
  ).rows[0];
  assert.equal(origin.credential_id, null);
  assert.equal(origin.application_credential_id, credentialId);
  assert.equal(origin.permission, "api_submission");
});

test("credential scope cannot expand Application authority and revocation is immediate", async () => {
  const denied = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${applicationId}/credentials`,
    headers: headers(),
    payload: { name: "Invalid scope", capabilities: ["smtp_submission"] },
  });
  assert.equal(denied.statusCode, 409);

  const revoked = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/applications/${applicationId}/credentials/${credentialId}`,
    headers: headers(),
  });
  assert.equal(revoked.statusCode, 204, revoked.body);
  assert.equal(
    await authenticateApplicationCredential(secret, "tenant_status_read"),
    null,
  );
});
