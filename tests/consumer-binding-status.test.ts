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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-consumer-status-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { digest } = await import("../packages/shared/src/security.js");
const { authenticateConsumerReadKey } =
  await import("../packages/database/src/consumer-read-keys.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let cookie = "";
let csrf = "";
let consumerId = "";
let namespaceId = "";
let readKeyId = "";
let secret = "";

const adminHeaders = () => ({ cookie, "x-csrf-token": csrf });
const consumerHeaders = () => ({ authorization: `Bearer ${secret}` });

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  const admin = await createAccount(
    "consumer-status-admin",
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
  assert.equal(login.statusCode, 200);
  cookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;

  const consumer = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: adminHeaders(),
    payload: { name: "Sample-School", slug: "sample-school" },
  });
  assert.equal(consumer.statusCode, 201);
  consumerId = consumer.json().id;

  const namespace = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: adminHeaders(),
    payload: { name: "Degrassi" },
  });
  assert.equal(namespace.statusCode, 201);
  namespaceId = namespace.json().id;

  const domain = await api.inject({
    method: "POST",
    url: "/api/v1/admin/restricted-domains",
    headers: adminHeaders(),
    payload: { namespaceId, domain: "school.example", riskAcknowledged: true },
  });
  assert.equal(domain.statusCode, 201);

  const binding = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespace-bindings",
    headers: adminHeaders(),
    payload: { consumerId, namespaceId, externalRef: "degrassi" },
  });
  assert.equal(binding.statusCode, 201);

  const capability = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${consumerId}/capabilities`,
    headers: adminHeaders(),
    payload: { capabilities: ["tenant_status_read"] },
  });
  assert.equal(capability.statusCode, 200);

  const permission = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${consumerId}/${namespaceId}/permissions`,
    headers: adminHeaders(),
    payload: { permissions: ["tenant_status_read"] },
  });
  assert.equal(permission.statusCode, 200);

  const key = await api.inject({
    method: "POST",
    url: `/api/v1/admin/consumers/${consumerId}/read-keys`,
    headers: adminHeaders(),
    payload: { name: "Sample-School staging revocation sync" },
  });
  assert.equal(key.statusCode, 201);
  readKeyId = key.json().id;
  secret = key.json().consumer_key;
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("consumer read key is one-time and list responses never disclose its secret", async () => {
  assert.match(secret, /^sandbox_consumer_[A-Za-z0-9_-]{43}$/);
  const stored = await pool.query(
    "SELECT token_hash FROM consumer_read_keys WHERE id=$1",
    [readKeyId],
  );
  assert.equal(stored.rows.length, 1);
  assert.equal(stored.rows[0].token_hash, digest(secret));
  assert.ok(await authenticateConsumerReadKey(secret));

  const listing = await api.inject({
    method: "GET",
    url: `/api/v1/admin/consumers/${consumerId}/read-keys`,
    headers: { cookie },
  });
  assert.equal(listing.statusCode, 200);
  assert.equal(listing.json().keys.length, 1);
  assert.equal("consumer_key" in listing.json().keys[0], false);
});

test("scoped status returns only the credential consumer binding", async () => {
  const status = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/degrassi",
    headers: consumerHeaders(),
  });
  assert.equal(status.statusCode, 200);
  assert.equal(status.json().consumer.slug, "sample-school");
  assert.equal(status.json().external_ref, "degrassi");
  assert.equal(status.json().namespace.id, namespaceId);
  assert.deepEqual(status.json().domains, [
    { domain: "school.example", active: true },
  ]);
  assert.equal(status.json().active, true);

  const unrelated = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/not-sample-school",
    headers: consumerHeaders(),
  });
  assert.equal(unrelated.statusCode, 404);
});

test("binding and domain revocation are immediately observable", async () => {
  const disabledBinding = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespace-bindings/${consumerId}/${namespaceId}`,
    headers: adminHeaders(),
    payload: { disabled: true },
  });
  assert.equal(disabledBinding.statusCode, 200);

  let status = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/degrassi",
    headers: consumerHeaders(),
  });
  assert.equal(status.statusCode, 200);
  assert.equal(status.json().active, false);

  const enabledBinding = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespace-bindings/${consumerId}/${namespaceId}`,
    headers: adminHeaders(),
    payload: { disabled: false },
  });
  assert.equal(enabledBinding.statusCode, 200);

  const disabledDomain = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/restricted-domains/school.example",
    headers: adminHeaders(),
    payload: { disabled: true },
  });
  assert.equal(disabledDomain.statusCode, 200);

  status = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/degrassi",
    headers: consumerHeaders(),
  });
  assert.equal(status.statusCode, 200);
  assert.equal(status.json().active, false);
  assert.deepEqual(status.json().domains, [
    { domain: "school.example", active: false },
  ]);

  const enabledDomain = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/restricted-domains/school.example",
    headers: adminHeaders(),
    payload: { disabled: false },
  });
  assert.equal(enabledDomain.statusCode, 200);
});

test("Tenant status read permission is enforced server-side", async () => {
  const revokedPermission = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${consumerId}/${namespaceId}/permissions`,
    headers: adminHeaders(),
    payload: { permissions: [] },
  });
  assert.equal(revokedPermission.statusCode, 200);

  let denied = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/degrassi",
    headers: consumerHeaders(),
  });
  assert.equal(denied.statusCode, 404);

  const restoredPermission = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${consumerId}/${namespaceId}/permissions`,
    headers: adminHeaders(),
    payload: { permissions: ["tenant_status_read"] },
  });
  assert.equal(restoredPermission.statusCode, 200);

  const allowed = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/degrassi",
    headers: consumerHeaders(),
  });
  assert.equal(allowed.statusCode, 200);
});

test("revoked credential fails authentication closed", async () => {
  const revoked = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/consumers/${consumerId}/read-keys/${readKeyId}`,
    headers: adminHeaders(),
  });
  assert.equal(revoked.statusCode, 204);

  const denied = await api.inject({
    method: "GET",
    url: "/api/v1/consumer-bindings/degrassi",
    headers: consumerHeaders(),
  });
  assert.equal(denied.statusCode, 401);
});
