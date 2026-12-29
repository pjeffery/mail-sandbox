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

if (!process.env.TEST_DATABASE_URL ||
    !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test"))
  throw new Error("Dedicated TEST_DATABASE_URL ending in _test is required");
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "tenant-owner-onboarding-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let adminCookie = "";
let csrf = "";
let applicationId = "";
let secondaryApplicationId = "";
let secret = "";
let otherSecret = "";
let submissionSecret = "";

const platformHeaders = () => ({ cookie: adminCookie, "x-csrf-token": csrf });
const bearer = (value: string) => ({ authorization: `Bearer ${value}` });
const owner = (subject: string, email: string) => ({
  subject, email, verifiedAt: new Date().toISOString(),
});
const begin = (externalRef: string, name: string, who: ReturnType<typeof owner>,
  auth = secret, renew = false) => api.inject({
  method: "PUT",
  url: `/api/v1/application-tenants/${externalRef}/owner-onboarding`,
  headers: bearer(auth),
  payload: { name, owner: who, renew },
});
const claim = (ref: string, who: ReturnType<typeof owner>,
  claimToken: string, auth = secret) => api.inject({
  method: "POST",
  url: `/api/v1/application-tenants/${ref}/owner-claim`,
  headers: bearer(auth),
  payload: { owner: who, claimToken },
});

async function application(name: string, slug: string) {
  const created = await api.inject({
    method: "POST", url: "/api/v1/admin/consumers",
    headers: platformHeaders(), payload: { name, slug },
  });
  assert.equal(created.statusCode, 201, created.body);
  const id = created.json().id as string;
  const capabilities = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${id}/capabilities`,
    headers: platformHeaders(),
    payload: { capabilities: ["api_submission", "tenant_status_read", "tenant_reconcile"] },
  });
  assert.equal(capabilities.statusCode, 200, capabilities.body);
  const key = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${id}/reconciliation-keys`,
    headers: platformHeaders(),
    payload: { name: `${slug}/owner-claim-tests` },
  });
  assert.equal(key.statusCode, 201, key.body);
  return { id, secret: key.json().reconciliation_key as string };
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  const admin = await createAccount("platform", undefined, "admin.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [admin.id]);
  const login = await api.inject({
    method: "POST", url: "/api/v1/session",
    payload: { user: admin.user, pass: admin.pass },
  });
  assert.equal(login.statusCode, 200, login.body);
  adminCookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;
  const a = await application("Sample-School", "sample-school");
  applicationId = a.id;
  secret = a.secret;
  const b = await application("Sample-Travel", "sample-travel");
  secondaryApplicationId = b.id;
  otherSecret = b.secret;
  const submission = await api.inject({
    method: "POST",
    url: `/api/v1/admin/applications/${applicationId}/submission-keys`,
    headers: platformHeaders(),
    payload: { name: "owner-pending-tests" },
  });
  assert.equal(submission.statusCode, 201, submission.body);
  submissionSecret = submission.json().submission_key;
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("pending self-signup grants neither sending authority nor Tenant Admin", async () => {
  const who = owner("authenticated-subject-1", "owner-one@example.test");
  const prepared = await begin("school-green", "School Green", who);
  assert.equal(prepared.statusCode, 200, prepared.body);
  const body = prepared.json();
  assert.equal(body.active, false);
  assert.equal(body.onboarding.status, "pending_owner_claim");
  assert.ok(body.claim_token?.length >= 32);
  assert.equal(body.sender, null);
  assert.equal(body.domains[0].active, false);
  const ids = await pool.query(
    `SELECT n.disabled_at AS namespace_disabled,b.disabled_at AS binding_disabled,
       (SELECT count(*)::int FROM tenant_admin_assignments taa
         WHERE taa.namespace_id=n.id AND taa.revoked_at IS NULL) AS admins
       FROM tenant_namespaces n
       JOIN consumer_namespace_bindings b ON b.namespace_id=n.id
       WHERE b.consumer_id=$1 AND b.external_ref='school-green'`,
    [applicationId],
  );
  assert.equal(ids.rowCount, 1);
  assert.ok(ids.rows[0].namespace_disabled);
  assert.ok(ids.rows[0].binding_disabled);
  assert.equal(ids.rows[0].admins, 0);
  const rejectedMail = await api.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: bearer(submissionSecret),
    payload: {
      tenant_ref: "school-green",
      from: "no-reply@school-green.sampleSchool.internal",
      to: ["outside@example.test"],
      subject: "Pending owner must deny mail",
      text: "This must never be captured",
    },
  });
  assert.equal(rejectedMail.statusCode, 403, rejectedMail.body);
  const retry = await begin("school-green", "School Green", owner(
    "authenticated-subject-1", "owner-one@example.test",
  ));
  assert.equal(retry.statusCode, 200, retry.body);
  assert.equal(retry.json().claim_token, null);
  // The legacy reconciliation endpoint cannot bypass a pending owner.
  const bypass = await api.inject({
    method: "PUT",
    url: "/api/v1/application-tenants/another-ref",
    headers: bearer(secret),
    payload: { name: "School Green", enabled: true },
  });
  assert.equal(bypass.statusCode, 409, bypass.body);
  const canonicalCount = await pool.query(
    "SELECT count(*)::int AS n FROM tenant_namespaces WHERE name='School Green'",
  );
  assert.equal(canonicalCount.rows[0].n, 1);
});

test("a different Application or an unverified/mismatched actor cannot claim", async () => {
  const who = owner("authenticated-subject-1", "owner-one@example.test");
  const token = (await begin("school-green", "School Green", who, secret, true)).json().claim_token;
  const foreign = await claim("school-green", who, token, otherSecret);
  assert.equal(foreign.statusCode, 409, foreign.body);
  const mismatch = await claim("school-green",
    owner("wrong-user", "owner-one@example.test"), token);
  assert.equal(mismatch.statusCode, 409, mismatch.body);
  const stale = await claim("school-green", {
    ...who, verifiedAt: new Date(Date.now()-45*60_000).toISOString(),
  }, token);
  assert.equal(stale.statusCode, 409, stale.body);
  const invalid = await claim("school-green", who, "x".repeat(43));
  assert.equal(invalid.statusCode, 409, invalid.body);
});

test("claim activation is atomic, one-use and restricted to the intended owner", async () => {
  const who = owner("authenticated-subject-1", "owner-one@example.test");
  const invitation = await begin("school-green", "School Green", who, secret, true);
  assert.equal(invitation.statusCode, 200, invitation.body);
  const claimed = await claim("school-green", who, invitation.json().claim_token);
  assert.equal(claimed.statusCode, 200, claimed.body);
  const body = claimed.json();
  assert.equal(body.active, true);
  assert.equal(body.onboarding.status, "claimed");
  assert.equal(body.sender, "no-reply@school-green.sampleSchool.internal");
  assert.equal(body.owner.email, "owner-one@example.test");
  assert.equal(body.owner_credentials.user, "owner-one@example.test");
  assert.ok(body.owner_credentials.pass.length > 30);
  const account = await pool.query(
    `SELECT a.role,a.expires_at,taa.revoked_at FROM accounts a
       JOIN tenant_admin_assignments taa ON taa.account_id=a.id
       WHERE a.email_address=$1 AND taa.namespace_id=$2`,
    ["owner-one@example.test", body.namespace.id],
  );
  assert.equal(account.rowCount, 1);
  assert.equal(account.rows[0].role, "tenant_admin");
  assert.equal(account.rows[0].expires_at, null);
  assert.equal(account.rows[0].revoked_at, null);
  const successful = await api.inject({
    method: "POST", url: "/api/v1/session",
    payload: { user: body.owner_credentials.user, pass: body.owner_credentials.pass },
  });
  assert.equal(successful.statusCode, 200, successful.body);

  const replay = await claim("school-green", who, invitation.json().claim_token);
  assert.equal(replay.statusCode, 409, replay.body);
  const persisted = await pool.query(
    "SELECT token_hash,claimed_at FROM tenant_owner_claims WHERE namespace_id=$1",
    [body.namespace.id],
  );
  assert.equal(persisted.rows[0].token_hash, null);
  assert.ok(persisted.rows[0].claimed_at);
  const audit = await pool.query(
    `SELECT action,metadata FROM namespace_admin_events
       WHERE namespace_id=$1 AND action LIKE 'tenant-owner.%'`,
    [body.namespace.id],
  );
  assert.ok(audit.rows.some((x) => x.action === "tenant-owner.claim.complete"));
  assert.ok(!JSON.stringify(audit.rows).includes(invitation.json().claim_token));
});

test("a pending claim token may be rotated and old token is immediately invalid", async () => {
  const who = owner("authenticated-subject-2", "owner-two@example.test");
  const first = await begin("school-blue", "School Blue", who);
  assert.equal(first.statusCode, 200, first.body);
  const oldToken = first.json().claim_token;
  const rotated = await begin("school-blue", "School Blue", who, secret, true);
  assert.equal(rotated.statusCode, 200, rotated.body);
  assert.notEqual(rotated.json().claim_token, oldToken);
  assert.equal((await claim("school-blue", who, oldToken)).statusCode, 409);
  assert.equal((await claim("school-blue", who, rotated.json().claim_token)).statusCode, 200);
});

test("normal legacy reconciliation remains compatible until consumer migration", async () => {
  const previous = await api.inject({
    method: "PUT",
    url: "/api/v1/application-tenants/legacy-canonical",
    headers: bearer(secret),
    payload: { name: "Legacy Canonical", enabled: true },
  });
  assert.equal(previous.statusCode, 200, previous.body);
  assert.equal(previous.json().active, true);
  assert.ok(previous.json().sender);
  const forbidden = await begin("legacy-canonical", "Legacy Canonical",
    owner("attacker", "attacker@example.test"));
  assert.equal(forbidden.statusCode, 409, forbidden.body);
});
