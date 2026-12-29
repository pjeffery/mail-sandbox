import {
  test,
  before,
  after,
} from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-tenant-adopt-"));

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { reconcileApplicationTenant } = await import(
  "../packages/database/src/application-tenant-reconciliation.js"
);

const consumerId = randomUUID();
const keyId = randomUUID();
const credential = { id: keyId, consumer_id: consumerId, consumer_slug: "school-app" };

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  await pool.query(
    "INSERT INTO consumers(id,slug,name) VALUES($1,'school-app','School App')",
    [consumerId],
  );
  for (const capability of ["tenant_reconcile", "api_submission", "tenant_status_read"])
    await pool.query(
      "INSERT INTO consumer_capabilities(consumer_id,capability) VALUES($1,$2)",
      [consumerId, capability],
    );
  await pool.query(
    "INSERT INTO application_reconciliation_keys(id,consumer_id,name,token_hash) VALUES($1,$2,'key','adopt-hash')",
    [keyId, consumerId],
  );
});

after(async () => {
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

async function tenant(name: string, domain: string, ref: string | null, disabled = false) {
  const id = randomUUID();
  await pool.query("INSERT INTO tenant_namespaces(id,name) VALUES($1,$2)", [id, name]);
  await pool.query(
    "INSERT INTO restricted_domains(domain,namespace_id,created_by) VALUES($1,$2,NULL)",
    [domain, id],
  );
  await pool.query(
    "INSERT INTO consumer_namespace_bindings(consumer_id,namespace_id,external_ref,disabled_at) VALUES($1,$2,$3,$4)",
    [consumerId, id, ref, disabled ? new Date() : null],
  );
  return id;
}

const binding = async (namespaceId: string) =>
  (
    await pool.query(
      "SELECT external_ref,disabled_at FROM consumer_namespace_bindings WHERE consumer_id=$1 AND namespace_id=$2",
      [consumerId, namespaceId],
    )
  ).rows[0];

const permissions = async (namespaceId: string) =>
  (
    await pool.query(
      "SELECT permission FROM consumer_namespace_permissions WHERE consumer_id=$1 AND namespace_id=$2 ORDER BY permission",
      [consumerId, namespaceId],
    )
  ).rows.map((row) => row.permission as string);

test("access without a reference records it and keeps its permissions", async () => {
  const id = await tenant("North College", "north.college", null);
  await pool.query(
    "INSERT INTO consumer_namespace_permissions(consumer_id,namespace_id,permission,granted_by) VALUES($1,$2,'tenant_status_read',NULL)",
    [consumerId, id],
  );

  const result = await reconcileApplicationTenant(credential, "north", "north college");

  assert.equal(result.namespace.id, id);
  assert.equal(result.sender, "no-reply@north.college");
  assert.equal((await binding(id)).external_ref, "north");
  assert.deepEqual(await permissions(id), ["tenant_status_read"]);
  const event = (
    await pool.query(
      "SELECT result,metadata FROM namespace_admin_events WHERE namespace_id=$1 AND action='application.tenant.reconcile'",
      [id],
    )
  ).rows[0];
  assert.equal(event.result, "updated");
  assert.equal(event.metadata.adoptedReference, true);

  // The next reconciliation takes the ordinary existing-access path.
  const again = await reconcileApplicationTenant(credential, "north", "North College");
  assert.equal(again.namespace.id, id);
  assert.deepEqual(await permissions(id), ["tenant_status_read"]);
});

test("disabled access without a reference stays refused", async () => {
  const id = await tenant("South College", "south.college", null, true);
  await assert.rejects(
    () => reconcileApplicationTenant(credential, "south", "South College"),
    /Tenant Access is disabled/,
  );
  const row = await binding(id);
  assert.equal(row.external_ref, null);
  assert.notEqual(row.disabled_at, null);
});

test("access bound under another reference is not rewritten", async () => {
  const id = await tenant("East College", "east.college", "east-original");
  await assert.rejects(
    () => reconcileApplicationTenant(credential, "east-other", "East College"),
    /already bound to this Application as east-original/,
  );
  assert.equal((await binding(id)).external_ref, "east-original");
});

test("a reference used for another Tenant cannot be adopted", async () => {
  const id = await tenant("West College", "west.college", null);
  await assert.rejects(
    () => reconcileApplicationTenant(credential, "north", "West College"),
    /different canonical Tenant name/,
  );
  assert.equal((await binding(id)).external_ref, null);
});
