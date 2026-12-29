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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-app-authority-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
process.env.SMTP_REQUIRE_TLS = "false";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let admin: Awaited<ReturnType<typeof createAccount>>;
let cookie = "";
let csrf = "";
let sampleSchoolId = "";
let hogwartsId = "";
let submissionKeyId = "";
let submissionKey = "";
let reconciliationKeyId = "";
let reconciliationKey = "";

const headers = () => ({ cookie, "x-csrf-token": csrf });

async function nativeSend(
  key: string,
  payload: Record<string, unknown>,
) {
  return api.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${key}` },
    payload,
  });
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  admin = await createAccount("authority-test-admin", undefined, "admin.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: admin.user, pass: admin.pass },
  });
  assert.equal(login.statusCode, 200);
  cookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("Platform Admin creates Application submission authority for one Tenant", async () => {
  const app = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: headers(),
    payload: { name: "Sample-School", slug: "sample-school" },
  });
  assert.equal(app.statusCode, 201, app.body);
  sampleSchoolId = app.json().id;

  const capabilities = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleSchoolId}/capabilities`,
    headers: headers(),
    payload: {
      capabilities: [
        "api_submission",
        "smtp_submission",
        "tenant_status_read",
        "tenant_reconcile",
      ],
    },
  });
  assert.equal(capabilities.statusCode, 200, capabilities.body);

  const tenant = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: headers(),
    payload: { name: "Hogwarts" },
  });
  assert.equal(tenant.statusCode, 201, tenant.body);
  hogwartsId = tenant.json().id;

  const binding = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespace-bindings",
    headers: headers(),
    payload: {
      consumerId: sampleSchoolId,
      namespaceId: hogwartsId,
      externalRef: "hogwarts",
    },
  });
  assert.equal(binding.statusCode, 201, binding.body);

  const permissions = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleSchoolId}/${hogwartsId}/permissions`,
    headers: headers(),
    payload: {
      permissions: ["api_submission", "smtp_submission", "tenant_status_read"],
    },
  });
  assert.equal(permissions.statusCode, 200, permissions.body);

  const domain = await api.inject({
    method: "POST",
    url: "/api/v1/admin/restricted-domains",
    headers: headers(),
    payload: { namespaceId: hogwartsId, domain: "hogwarts.magic", riskAcknowledged: true },
  });
  assert.equal(domain.statusCode, 201, domain.body);

  for (const email of [
    "no-reply@hogwarts.magic",
    "dumbledore@hogwarts.magic",
  ]) {
    const mailbox = await api.inject({
      method: "POST",
      url: "/api/v1/admin/tenant-mailboxes",
      headers: headers(),
      payload: { namespaceId: hogwartsId, email },
    });
    assert.equal(mailbox.statusCode, 201, mailbox.body);
  }

  const key = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${sampleSchoolId}/submission-keys`,
    headers: headers(),
    payload: { name: "sample-school/staging" },
  });
  assert.equal(key.statusCode, 201, key.body);
  submissionKeyId = key.json().id;
  submissionKey = key.json().submission_key;
  assert.match(submissionKey, /^sandbox_app_[\w-]{43}$/);
  assert.equal(key.body.includes(submissionKey), true);

  const list = await api.inject({
    url: `/api/v1/admin/applications/${sampleSchoolId}/submission-keys`,
    headers: { cookie },
  });
  assert.equal(list.statusCode, 200);
  assert.equal(list.body.includes(submissionKey), false);
});

test("Application native API submission requires explicit authorised Tenant context and sender", async () => {
  const base = {
    from: "Sample-School <no-reply@hogwarts.magic>",
    to: ["dumbledore@hogwarts.magic"],
    subject: "Tenant authority",
    text: "Contained",
  };

  assert.equal((await nativeSend(submissionKey, base)).statusCode, 400);
  assert.equal(
    (
      await nativeSend(submissionKey, {
        ...base,
        tenant_ref: "unknown",
      })
    ).statusCode,
    403,
  );
  assert.equal(
    (
      await nativeSend(submissionKey, {
        ...base,
        tenant_ref: "hogwarts",
        from: "no-reply@school.example",
      })
    ).statusCode,
    403,
  );

  const sent = await nativeSend(submissionKey, {
    ...base,
    tenant_ref: "hogwarts",
  });
  assert.equal(sent.statusCode, 200, sent.body);
  const messageId = sent.json().data.message_id;
  const origin = (
    await pool.query(
      `SELECT o.consumer_id,o.namespace_id,o.permission
       FROM message_application_submission_origins o
       WHERE o.message_id=$1`,
      [messageId],
    )
  ).rows[0];
  assert.equal(origin.consumer_id, sampleSchoolId);
  assert.equal(origin.namespace_id, hogwartsId);
  assert.equal(origin.permission, "api_submission");
  assert.equal(sent.json().data.internal_deliveries, 1);
});

test("Tenant permission and credential revocation fail closed without affecting the Tenant mailbox", async () => {
  const revokePermission = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleSchoolId}/${hogwartsId}/permissions`,
    headers: headers(),
    payload: { permissions: ["smtp_submission", "tenant_status_read"] },
  });
  assert.equal(revokePermission.statusCode, 200);

  const denied = await nativeSend(submissionKey, {
    tenant_ref: "hogwarts",
    from: "no-reply@hogwarts.magic",
    to: ["dumbledore@hogwarts.magic"],
    subject: "Denied",
    text: "No",
  });
  assert.equal(denied.statusCode, 403);

  const restore = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleSchoolId}/${hogwartsId}/permissions`,
    headers: headers(),
    payload: {
      permissions: ["api_submission", "smtp_submission", "tenant_status_read"],
    },
  });
  assert.equal(restore.statusCode, 200);

  const revoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/applications/${sampleSchoolId}/submission-keys/${submissionKeyId}`,
    headers: headers(),
  });
  assert.equal(revoke.statusCode, 204);
  assert.equal(
    (
      await nativeSend(submissionKey, {
        tenant_ref: "hogwarts",
        from: "no-reply@hogwarts.magic",
        to: ["dumbledore@hogwarts.magic"],
        subject: "Revoked",
        text: "No",
      })
    ).statusCode,
    401,
  );

  const mailbox = await pool.query(
    "SELECT id FROM accounts WHERE lower(email_address)='dumbledore@hogwarts.magic' AND disabled_at IS NULL",
  );
  assert.equal(mailbox.rowCount, 1);
});

test("Application submission fails closed when Application, Tenant Access, Tenant or domain state is disabled", async () => {
  const key = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${sampleSchoolId}/submission-keys`,
    headers: headers(),
    payload: { name: "sample-school/fail-closed" },
  });
  assert.equal(key.statusCode, 201, key.body);
  const secret = key.json().submission_key as string;

  const payload = {
    tenant_ref: "hogwarts",
    from: "no-reply@hogwarts.magic",
    to: ["dumbledore@hogwarts.magic"],
    subject: "Fail closed",
    text: "Contained",
  };
  assert.equal((await nativeSend(secret, payload)).statusCode, 200);

  const bindingOff = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespace-bindings/${sampleSchoolId}/${hogwartsId}`,
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(bindingOff.statusCode, 200);
  assert.equal((await nativeSend(secret, payload)).statusCode, 403);
  assert.equal(
    (
      await api.inject({
        method: "PATCH",
        url: `/api/v1/admin/namespace-bindings/${sampleSchoolId}/${hogwartsId}`,
        headers: headers(),
        payload: { disabled: false },
      })
    ).statusCode,
    200,
  );

  const appOff = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/consumers/${sampleSchoolId}`,
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(appOff.statusCode, 200);
  assert.equal((await nativeSend(secret, payload)).statusCode, 401);
  assert.equal(
    (
      await api.inject({
        method: "PATCH",
        url: `/api/v1/admin/consumers/${sampleSchoolId}`,
        headers: headers(),
        payload: { disabled: false },
      })
    ).statusCode,
    200,
  );

  const tenantOff = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespaces/${hogwartsId}`,
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(tenantOff.statusCode, 200);
  assert.equal((await nativeSend(secret, payload)).statusCode, 403);
  const first = await createAccount("application-reenable-admin", undefined, "admin.internal");
  const assignment = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-admins/${first.id}/assignments`,
    headers: headers(),
    payload: { namespaceId: hogwartsId },
  });
  assert.equal(assignment.statusCode, 201, assignment.body);
  assert.equal(
    (
      await api.inject({
        method: "PATCH",
        url: `/api/v1/admin/namespaces/${hogwartsId}`,
        headers: headers(),
        payload: { disabled: false },
      })
    ).statusCode,
    200,
  );

  const domainOff = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/restricted-domains/hogwarts.magic",
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(domainOff.statusCode, 200);
  assert.equal((await nativeSend(secret, payload)).statusCode, 403);
  assert.equal(
    (
      await api.inject({
        method: "PATCH",
        url: "/api/v1/admin/restricted-domains/hogwarts.magic",
        headers: headers(),
        payload: { disabled: false },
      })
    ).statusCode,
    200,
  );
});

test("Application Tenant reconciliation creates a bounded self-signup sandbox and default API authority", async () => {
  const key = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${sampleSchoolId}/reconciliation-keys`,
    headers: headers(),
    payload: { name: "sample-school/onboarding" },
  });
  assert.equal(key.statusCode, 201, key.body);
  reconciliationKeyId = key.json().id;
  reconciliationKey = key.json().reconciliation_key;
  assert.match(reconciliationKey, /^sandbox_reconcile_[\w-]{43}$/);

  const reconcile = (enabled = true) =>
    api.inject({
      method: "PUT",
      url: "/api/v1/application-tenants/self-signup-42",
      headers: { authorization: `Bearer ${reconciliationKey}` },
      payload: { name: "New School", enabled },
    });

  const first = await reconcile();
  assert.equal(first.statusCode, 200, first.body);
  assert.equal(first.json().namespace.name, "New School");
  assert.equal(first.json().domains[0].domain, "self-signup-42.sampleSchool.internal");
  assert.equal(
    first.json().sender,
    "no-reply@self-signup-42.sampleSchool.internal",
  );

  const second = await reconcile();
  assert.equal(second.statusCode, 200, second.body);
  assert.equal(second.json().namespace.id, first.json().namespace.id);

  const permissions = (
    await pool.query(
      `SELECT permission FROM consumer_namespace_permissions
       WHERE consumer_id=$1 AND namespace_id=$2 ORDER BY permission`,
      [sampleSchoolId, first.json().namespace.id],
    )
  ).rows.map((row) => row.permission);
  assert.deepEqual(permissions, ["api_submission", "tenant_status_read"]);

  const nextKey = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${sampleSchoolId}/submission-keys`,
    headers: headers(),
    payload: { name: "sample-school/staging-2" },
  });
  assert.equal(nextKey.statusCode, 201, nextKey.body);
  const nextSecret = nextKey.json().submission_key;

  const sent = await nativeSend(nextSecret, {
    tenant_ref: "self-signup-42",
    from: first.json().sender,
    to: ["nobody@example.invalid"],
    subject: "Self signup",
    text: "Captured only",
  });
  assert.equal(sent.statusCode, 200, sent.body);

  const disabled = await reconcile(false);
  assert.equal(disabled.statusCode, 200, disabled.body);
  assert.equal(disabled.json().active, false);
  assert.equal(
    (
      await nativeSend(nextSecret, {
        tenant_ref: "self-signup-42",
        from: first.json().sender,
        to: ["nobody@example.invalid"],
        subject: "Disabled",
        text: "No",
      })
    ).statusCode,
    403,
  );

  const revoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/applications/${sampleSchoolId}/reconciliation-keys/${reconciliationKeyId}`,
    headers: headers(),
  });
  assert.equal(revoke.statusCode, 204);
  assert.equal((await reconcile()).statusCode, 401);
});

test("Application reconciliation reuses a canonical shared Tenant and keeps external references Application-specific", async () => {
  const sampleTravel = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: headers(),
    payload: { name: "Sample-Travel", slug: "sample-travel" },
  });
  assert.equal(sampleTravel.statusCode, 201, sampleTravel.body);
  const sampleTravelId = sampleTravel.json().id as string;

  const capabilities = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleTravelId}/capabilities`,
    headers: headers(),
    payload: {
      capabilities: ["tenant_reconcile", "api_submission"],
    },
  });
  assert.equal(capabilities.statusCode, 200, capabilities.body);

  const reconcileKey = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${sampleTravelId}/reconciliation-keys`,
    headers: headers(),
    payload: { name: "sample-travel/onboarding" },
  });
  assert.equal(reconcileKey.statusCode, 201, reconcileKey.body);
  const reconcileSecret = reconcileKey.json().reconciliation_key as string;

  const reconciled = await api.inject({
    method: "PUT",
    url: "/api/v1/application-tenants/sample-travel-hogwarts",
    headers: { authorization: `Bearer ${reconcileSecret}` },
    payload: { name: "Hogwarts", enabled: true },
  });
  assert.equal(reconciled.statusCode, 200, reconciled.body);
  assert.equal(reconciled.json().namespace.id, hogwartsId);
  assert.equal(reconciled.json().domains[0].domain, "hogwarts.magic");

  const count = await pool.query(
    "SELECT count(*)::int AS count FROM tenant_namespaces WHERE lower(name)='hogwarts'",
  );
  assert.equal(count.rows[0].count, 1);

  const binding = (
    await pool.query(
      `SELECT external_ref
       FROM consumer_namespace_bindings
       WHERE consumer_id=$1 AND namespace_id=$2`,
      [sampleTravelId, hogwartsId],
    )
  ).rows[0];
  assert.equal(binding.external_ref, "sample-travel-hogwarts");

  const submission = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${sampleTravelId}/submission-keys`,
    headers: headers(),
    payload: { name: "sample-travel/staging" },
  });
  assert.equal(submission.statusCode, 201, submission.body);
  const sampleTravelSecret = submission.json().submission_key as string;

  const common = {
    from: "no-reply@hogwarts.magic",
    to: ["dumbledore@hogwarts.magic"],
    subject: "Canonical reuse",
    text: "Contained",
  };
  assert.equal(
    (
      await nativeSend(sampleTravelSecret, {
        ...common,
        tenant_ref: "hogwarts",
      })
    ).statusCode,
    403,
  );
  assert.equal(
    (
      await nativeSend(sampleTravelSecret, {
        ...common,
        tenant_ref: "sample-travel-hogwarts",
      })
    ).statusCode,
    200,
  );
});
