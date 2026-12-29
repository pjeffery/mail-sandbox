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
import { randomUUID } from "node:crypto";

if (!process.env.TEST_DATABASE_URL)
  throw new Error("TEST_DATABASE_URL is required");
if (!new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test"))
  throw new Error("Refusing to use a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-tenants-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount, createManagedExternalAccount, authenticate } =
  await import("../packages/database/src/accounts.js");
const { assertConsumerNamespaceBinding, migrateExistingMailboxDomain } =
  await import("../packages/database/src/namespaces.js");
const { resolveLocalRecipients } =
  await import("../packages/database/src/recipient-rules.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let admin: Awaited<ReturnType<typeof createAccount>>;
let cookie = "";
let csrf = "";
let snake: Awaited<ReturnType<typeof createManagedExternalAccount>>;
let sampleTravelId = "";
let sampleSchoolId = "";
let degrassiId = "";
let hogwartsId = "";
let dumbledoreId = "";

const headers = () => ({ cookie, "x-csrf-token": csrf });

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  admin = await createAccount("tenant-test-admin", undefined, "admin.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
  snake = await createManagedExternalAccount(
    "snake@school.example",
    "legacy-sample-travel",
  );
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

test("platform admin creates canonical namespaces with explicit consumer bindings", async () => {
  const sampleTravel = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: headers(),
    payload: { name: "Sample-Travel", slug: "sample-travel" },
  });
  assert.equal(sampleTravel.statusCode, 201);
  sampleTravelId = sampleTravel.json().id;

  const sampleSchool = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: headers(),
    payload: { name: "Sample-School", slug: "sample-school" },
  });
  assert.equal(sampleSchool.statusCode, 201);
  sampleSchoolId = sampleSchool.json().id;

  const degrassi = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: headers(),
    payload: { name: "Degrassi" },
  });
  assert.equal(degrassi.statusCode, 201);
  degrassiId = degrassi.json().id;

  const hogwarts = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: headers(),
    payload: { name: "Hogwarts" },
  });
  assert.equal(hogwarts.statusCode, 201);
  hogwartsId = hogwarts.json().id;

  for (const payload of [
    {
      consumerId: sampleTravelId,
      namespaceId: degrassiId,
      externalRef: "sample-travel-school-degrassi",
    },
    {
      consumerId: sampleTravelId,
      namespaceId: hogwartsId,
      externalRef: "sample-travel-school-hogwarts",
    },
    {
      consumerId: sampleSchoolId,
      namespaceId: degrassiId,
      externalRef: "sample-school-org-degrassi",
    },
  ]) {
    const binding = await api.inject({
      method: "POST",
      url: "/api/v1/admin/namespace-bindings",
      headers: headers(),
      payload,
    });
    assert.equal(binding.statusCode, 201);
  }

  const duplicateBinding = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespace-bindings",
    headers: headers(),
    payload: {
      consumerId: sampleTravelId,
      namespaceId: degrassiId,
      externalRef: "another-ref",
    },
  });
  assert.equal(duplicateBinding.statusCode, 409);

  assert.equal(
    (await assertConsumerNamespaceBinding(sampleSchoolId, degrassiId)).external_ref,
    "sample-school-org-degrassi",
  );
  await assert.rejects(
    () => assertConsumerNamespaceBinding(sampleSchoolId, hogwartsId),
    /not actively bound/,
  );

  const listing = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie },
  });
  assert.equal(listing.statusCode, 200);
  const degrassiRow = listing
    .json()
    .namespaces.find((item: any) => item.id === degrassiId);
  assert.deepEqual(
    degrassiRow.bindings.map((binding: any) => binding.consumer_name).sort(),
    ["Sample-Travel", "Sample-School"],
  );
  assert.equal(
    degrassiRow.bindings.find(
      (binding: any) => binding.consumer_name === "Sample-Travel",
    ).external_ref,
    "sample-travel-school-degrassi",
  );
});

test("Application capabilities are explicit, audited and do not grant Tenant Access", async () => {
  const initial = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie },
  });
  assert.equal(initial.statusCode, 200);
  const initialBody = initial.json();
  assert.deepEqual(
    initialBody.application_capabilities.map((item: any) => item.key).sort(),
    ["api_submission", "smtp_submission", "tenant_reconcile", "tenant_status_read"],
  );
  assert.deepEqual(
    initialBody.consumers.find((item: any) => item.id === sampleTravelId).capabilities,
    [],
  );

  const unknown = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleTravelId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["invented_capability"] },
  });
  assert.equal(unknown.statusCode, 400);

  const updated = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleTravelId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["smtp_submission", "api_submission"] },
  });
  assert.equal(updated.statusCode, 200);
  assert.deepEqual(updated.json().capabilities, [
    "api_submission",
    "smtp_submission",
  ]);

  const stored = await pool.query(
    `SELECT capability
     FROM consumer_capabilities
     WHERE consumer_id=$1
     ORDER BY capability`,
    [sampleTravelId],
  );
  assert.deepEqual(
    stored.rows.map((row: any) => row.capability),
    ["api_submission", "smtp_submission"],
  );

  const event = await pool.query(
    `SELECT action,metadata
     FROM namespace_admin_events
     WHERE consumer_id=$1 AND action='application.capabilities.update'
     ORDER BY id DESC
     LIMIT 1`,
    [sampleTravelId],
  );
  assert.equal(event.rows[0].action, "application.capabilities.update");
  assert.deepEqual(event.rows[0].metadata.capabilities, [
    "api_submission",
    "smtp_submission",
  ]);

  const capabilityOnly = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: headers(),
    payload: { name: "Capability Only", slug: "capability-only" },
  });
  assert.equal(capabilityOnly.statusCode, 201);
  const capabilityOnlyId = capabilityOnly.json().id;
  const declared = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${capabilityOnlyId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["tenant_status_read"] },
  });
  assert.equal(declared.statusCode, 200);
  await assert.rejects(
    () => assertConsumerNamespaceBinding(capabilityOnlyId, degrassiId),
    /not actively bound/,
  );

  const listing = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie },
  });
  assert.deepEqual(
    listing
      .json()
      .consumers.find((item: any) => item.id === sampleTravelId)
      .capabilities,
    ["api_submission", "smtp_submission"],
  );
});

test("Tenant Access permissions require matching Application capabilities and remain binding-scoped", async () => {
  const mismatch = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleSchoolId}/${degrassiId}/permissions`,
    headers: headers(),
    payload: { permissions: ["tenant_status_read"] },
  });
  assert.equal(mismatch.statusCode, 409);
  assert.match(mismatch.json().error, /lacks capability/i);

  const credentialWithoutCapability = await api.inject({
    method: "POST",
    url: `/api/v1/admin/consumers/${sampleSchoolId}/read-keys`,
    headers: headers(),
    payload: { name: "should fail closed" },
  });
  assert.equal(credentialWithoutCapability.statusCode, 409);
  assert.match(
    credentialWithoutCapability.json().error,
    /must declare the Tenant status read capability/i,
  );

  const capability = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleSchoolId}/capabilities`,
    headers: headers(),
    payload: { capabilities: ["tenant_status_read"] },
  });
  assert.equal(capability.statusCode, 200);

  const granted = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleSchoolId}/${degrassiId}/permissions`,
    headers: headers(),
    payload: { permissions: ["tenant_status_read"] },
  });
  assert.equal(granted.statusCode, 200);
  assert.deepEqual(granted.json().permissions, ["tenant_status_read"]);

  const auditEvent = await pool.query(
    `SELECT action,metadata
     FROM namespace_admin_events
     WHERE consumer_id=$1
       AND namespace_id=$2
       AND action='tenant-access.permissions.update'
     ORDER BY id DESC
     LIMIT 1`,
    [sampleSchoolId, degrassiId],
  );
  assert.equal(auditEvent.rows[0].action, "tenant-access.permissions.update");
  assert.deepEqual(auditEvent.rows[0].metadata.permissions, [
    "tenant_status_read",
  ]);

  const listing = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie },
  });
  const degrassi = listing
    .json()
    .namespaces.find((item: any) => item.id === degrassiId);
  const sampleSchool = degrassi.bindings.find(
    (item: any) => item.consumer_id === sampleSchoolId,
  );
  const sampleTravel = degrassi.bindings.find(
    (item: any) => item.consumer_id === sampleTravelId,
  );
  assert.deepEqual(sampleSchool.permissions, ["tenant_status_read"]);
  assert.deepEqual(sampleTravel.permissions, []);
  assert.deepEqual(
    listing.json().tenant_access_permissions.map((item: any) => item.key),
    ["tenant_status_read", "api_submission", "smtp_submission"],
  );

  const blockedCapabilityRemoval = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleSchoolId}/capabilities`,
    headers: headers(),
    payload: { capabilities: [] },
  });
  assert.equal(blockedCapabilityRemoval.statusCode, 409);
  assert.match(blockedCapabilityRemoval.json().error, /permission is granted/i);

  const revoked = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleSchoolId}/${degrassiId}/permissions`,
    headers: headers(),
    payload: { permissions: [] },
  });
  assert.equal(revoked.statusCode, 200);

  const removedCapability = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleSchoolId}/capabilities`,
    headers: headers(),
    payload: { capabilities: [] },
  });
  assert.equal(removedCapability.statusCode, 200);
});

test("concurrent canonical namespace creation does not create duplicates", async () => {
  const create = () =>
    api.inject({
      method: "POST",
      url: "/api/v1/admin/namespaces",
      headers: headers(),
      payload: { name: "Concurrent School" },
    });
  const results = await Promise.all([create(), create()]);
  assert.deepEqual(
    results.map((result) => result.statusCode).sort(),
    [201, 409],
  );
  const stored = await pool.query(
    "SELECT count(*)::int AS count FROM tenant_namespaces WHERE lower(name)='concurrent school'",
  );
  assert.equal(stored.rows[0].count, 1);
});

test("binding revocation and consumer disablement fail closed without disabling the namespace", async () => {
  const revoked = await api.inject({
    method: "PATCH",
    url:
      "/api/v1/admin/namespace-bindings/" +
      encodeURIComponent(sampleSchoolId) +
      "/" +
      encodeURIComponent(degrassiId),
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(revoked.statusCode, 200);
  await assert.rejects(
    () => assertConsumerNamespaceBinding(sampleSchoolId, degrassiId),
    /not actively bound/,
  );
  assert.equal(
    (await assertConsumerNamespaceBinding(sampleTravelId, degrassiId)).namespace_id,
    degrassiId,
  );

  const restored = await api.inject({
    method: "PATCH",
    url:
      "/api/v1/admin/namespace-bindings/" +
      encodeURIComponent(sampleSchoolId) +
      "/" +
      encodeURIComponent(degrassiId),
    headers: headers(),
    payload: { disabled: false },
  });
  assert.equal(restored.statusCode, 200);

  const disabledConsumer = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/consumers/" + encodeURIComponent(sampleSchoolId),
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(disabledConsumer.statusCode, 200);
  await assert.rejects(
    () => assertConsumerNamespaceBinding(sampleSchoolId, degrassiId),
    /not actively bound/,
  );
  assert.equal(
    (await assertConsumerNamespaceBinding(sampleTravelId, degrassiId)).namespace_id,
    degrassiId,
  );
  const namespaceState = await pool.query(
    "SELECT disabled_at FROM tenant_namespaces WHERE id=$1",
    [degrassiId],
  );
  assert.equal(namespaceState.rows[0].disabled_at, null);

  const enabledConsumer = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/consumers/" + encodeURIComponent(sampleSchoolId),
    headers: headers(),
    payload: { disabled: false },
  });
  assert.equal(enabledConsumer.statusCode, 200);
  assert.equal(
    (await assertConsumerNamespaceBinding(sampleSchoolId, degrassiId)).namespace_id,
    degrassiId,
  );
});

test("tenant administration is restricted to platform administrators", async () => {
  const ordinary = await createAccount(
    "tenant-test-ordinary",
    undefined,
    "admin.internal",
  );
  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: ordinary.user, pass: ordinary.pass },
  });
  assert.equal(login.statusCode, 200);
  const ordinaryCookie = String(login.headers["set-cookie"]).split(";")[0];
  const ordinaryCsrf = login.json().csrf;

  const listing = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie: ordinaryCookie },
  });
  assert.equal(listing.statusCode, 403);

  const mutation = await api.inject({
    method: "POST",
    url: "/api/v1/admin/consumers",
    headers: { cookie: ordinaryCookie, "x-csrf-token": ordinaryCsrf },
    payload: { name: "Unauthorised", slug: "unauthorised" },
  });
  assert.equal(mutation.statusCode, 403);

  const capabilityMutation = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/applications/${sampleTravelId}/capabilities`,
    headers: { cookie: ordinaryCookie, "x-csrf-token": ordinaryCsrf },
    payload: { capabilities: ["api_submission"] },
  });
  assert.equal(capabilityMutation.statusCode, 403);

  const permissionMutation = await api.inject({
    method: "PUT",
    url: `/api/v1/admin/tenant-access/${sampleTravelId}/${degrassiId}/permissions`,
    headers: { cookie: ordinaryCookie, "x-csrf-token": ordinaryCsrf },
    payload: { permissions: [] },
  });
  assert.equal(permissionMutation.statusCode, 403);
});

test("legacy Degrassi mailbox migrates in place with credentials preserved", async () => {
  const beforeId = snake.id;
  assert.equal(await authenticate(snake.user, snake.pass), snake.id);
  const migrated = await migrateExistingMailboxDomain(
    admin.id,
    "snake@school.example",
    degrassiId,
    "school.example",
  );
  assert.equal(migrated.mailboxId, beforeId);
  assert.equal(migrated.domain, "school.example");
  assert.equal(await authenticate(snake.user, snake.pass), snake.id);

  const stored = await pool.query(
    "SELECT id,namespace_id FROM accounts WHERE email_address=$1",
    ["snake@school.example"],
  );
  assert.equal(stored.rows[0].id, beforeId);
  assert.equal(stored.rows[0].namespace_id, degrassiId);

  const domain = await pool.query(
    "SELECT namespace_id FROM restricted_domains WHERE domain='school.example'",
  );
  assert.equal(domain.rows[0].namespace_id, degrassiId);
});

test("generic and cross-tenant provisioning cannot use restricted domains", async () => {
  const generic = await api.inject({
    method: "POST",
    url: "/api/v1/admin/accounts",
    headers: headers(),
    payload: { domain: "school.example", requestor: "wrong-path" },
  });
  assert.equal(generic.statusCode, 400);

  const hogwartsDomain = await api.inject({
    method: "POST",
    url: "/api/v1/admin/restricted-domains",
    headers: headers(),
    payload: { namespaceId: hogwartsId, domain: "HOGWARTS.MAGIC", riskAcknowledged: true },
  });
  assert.equal(hogwartsDomain.statusCode, 201);
  assert.equal(hogwartsDomain.json().domain, "hogwarts.magic");

  const collision = await api.inject({
    method: "POST",
    url: "/api/v1/admin/restricted-domains",
    headers: headers(),
    payload: { namespaceId: degrassiId, domain: "Hogwarts.Magic", riskAcknowledged: true },
  });
  assert.equal(collision.statusCode, 409);

  const crossTenant = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-mailboxes",
    headers: headers(),
    payload: {
      namespaceId: degrassiId,
      email: "teacher@hogwarts.magic",
    },
  });
  assert.equal(crossTenant.statusCode, 409);

  const dumbledore = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-mailboxes",
    headers: headers(),
    payload: {
      namespaceId: hogwartsId,
      email: "dumbledore@hogwarts.magic",
      requestor: "sample-travel-hogwarts",
    },
  });
  assert.equal(dumbledore.statusCode, 201);
  dumbledoreId = dumbledore.json().id;
  assert.ok(dumbledore.json().pass.length >= 32);

  const ordinary = await api.inject({
    method: "POST",
    url: "/api/v1/admin/accounts",
    headers: headers(),
    payload: { domain: "admin.internal", requestor: "ordinary" },
  });
  assert.equal(ordinary.statusCode, 201);
  assert.equal(ordinary.json().role, "mailbox");
});

test("tenant mailbox lifecycle is explicit and deletion is dependency-safe", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-mailboxes",
    headers: headers(),
    payload: {
      namespaceId: degrassiId,
      email: "temporary@school.example",
      requestor: "lifecycle-test",
    },
  });
  assert.equal(created.statusCode, 201);
  const mailboxId = created.json().id;

  const disabled = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/tenant-mailboxes/${mailboxId}`,
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(disabled.statusCode, 200);
  assert.ok(disabled.json().disabled_at);

  const enabled = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/tenant-mailboxes/${mailboxId}`,
    headers: headers(),
    payload: { disabled: false },
  });
  assert.equal(enabled.statusCode, 200);
  assert.equal(enabled.json().disabled_at, null);

  const legacyRuleId = randomUUID();
  await pool.query(
    `INSERT INTO local_recipient_rules(id,pattern,target_mailbox_id,created_by)
     VALUES($1,$2,$3,$4)`,
    [legacyRuleId, "legacy+*@school.example", mailboxId, admin.id],
  );

  const listing = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie },
  });
  const listedMailbox = listing
    .json()
    .mailboxes.find((item: any) => item.id === mailboxId);
  assert.equal(listedMailbox.recipient_rule_count, 1);

  const globalRules = await api.inject({
    url: "/api/v1/admin/recipient-rules",
    headers: { cookie },
  });
  assert.equal(
    globalRules.json().rules.some((rule: any) => rule.id === legacyRuleId),
    false,
  );
  assert.deepEqual(
    await resolveLocalRecipients(["legacy+student@school.example"]),
    [],
  );

  const blockedDelete = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/tenant-mailboxes/${mailboxId}`,
    headers: headers(),
  });
  assert.equal(blockedDelete.statusCode, 409);
  assert.match(blockedDelete.json().error, /local-recipient routing rule/);

  await pool.query("DELETE FROM local_recipient_rules WHERE id=$1", [
    legacyRuleId,
  ]);
  const removed = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/tenant-mailboxes/${mailboxId}`,
    headers: headers(),
  });
  assert.equal(removed.statusCode, 204);
  const stored = await pool.query("SELECT id FROM accounts WHERE id=$1", [
    mailboxId,
  ]);
  assert.equal(stored.rowCount, 0);
});

test("tenant-owned mailboxes cannot be global local-recipient routing targets", async () => {
  for (const targetMailboxId of [snake.id, dumbledoreId]) {
    const blocked = await api.inject({
      method: "POST",
      url: "/api/v1/admin/recipient-rules",
      headers: headers(),
      payload: {
        pattern: "dumbledore+*@hogwarts.magic",
        targetMailboxId,
      },
    });
    assert.equal(blocked.statusCode, 409);
    assert.match(blocked.json().error, /Tenant-owned mailboxes cannot be targets/);
  }
});
test("restricted domain disable blocks provisioning and can be safely re-enabled", async () => {
  const disabled = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/restricted-domains/hogwarts.magic",
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(disabled.statusCode, 200);
  assert.ok(disabled.json().disabled_at);

  const blocked = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-mailboxes",
    headers: headers(),
    payload: {
      namespaceId: hogwartsId,
      email: "mcgonagall@hogwarts.magic",
    },
  });
  assert.equal(blocked.statusCode, 409);

  const enabled = await api.inject({
    method: "PATCH",
    url: "/api/v1/admin/restricted-domains/hogwarts.magic",
    headers: headers(),
    payload: { disabled: false },
  });
  assert.equal(enabled.statusCode, 200);
  assert.equal(enabled.json().disabled_at, null);
});

test("namespace disable blocks provisioning and domain removal is dependency-safe", async () => {
  const disabled = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespaces/${hogwartsId}`,
    headers: headers(),
    payload: { disabled: true },
  });
  assert.equal(disabled.statusCode, 200);

  const blocked = await api.inject({
    method: "POST",
    url: "/api/v1/admin/tenant-mailboxes",
    headers: headers(),
    payload: {
      namespaceId: hogwartsId,
      email: "mcgonagall@hogwarts.magic",
    },
  });
  assert.equal(blocked.statusCode, 409);

  // Reactivation is now forbidden without an effective initial admin.
  const initial = await createAccount("namespace-activation-admin", undefined, "admin.internal");
  const assignment = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-admins/${initial.id}/assignments`,
    headers: headers(),
    payload: { namespaceId: hogwartsId },
  });
  assert.equal(assignment.statusCode, 201, assignment.body);

  const enabled = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespaces/${hogwartsId}`,
    headers: headers(),
    payload: { disabled: false },
  });
  assert.equal(enabled.statusCode, 200);

  const removeBlocked = await api.inject({
    method: "DELETE",
    url: "/api/v1/admin/restricted-domains/hogwarts.magic",
    headers: headers(),
  });
  assert.equal(removeBlocked.statusCode, 409);
});
test("platform lists tenant context and privacy-minimised admin events", async () => {
  const accounts = await api.inject({
    url: "/api/v1/admin/accounts?q=snake",
    headers: { cookie },
  });
  assert.equal(accounts.statusCode, 200);
  const row = accounts.json().accounts[0];
  assert.equal(row.namespace_name, "Degrassi");
  assert.deepEqual(row.consumer_name.split(", ").sort(), [
    "Sample-Travel",
    "Sample-School",
  ]);
  assert.equal("pass" in row, false);

  const listing = await api.inject({
    url: "/api/v1/admin/namespaces",
    headers: { cookie },
  });
  assert.equal(listing.statusCode, 200);
  const body = listing.json();
  const degrassi = body.namespaces.find(
    (item: any) => item.name === "Degrassi",
  );
  assert.ok(degrassi.domains.includes("school.example"));
  assert.equal(degrassi.mailbox_count, 1);
  assert.ok(
    body.domains.some(
      (domain: any) =>
        domain.domain === "school.example" &&
        domain.namespace_id === degrassiId,
    ),
  );
  assert.ok(
    body.mailboxes.some(
      (mailbox: any) =>
        mailbox.email_address === "snake@school.example" &&
        mailbox.namespace_id === degrassiId,
    ),
  );
  assert.ok(body.events.length > 0);
  assert.equal(JSON.stringify(body).includes(snake.pass), false);
});

test("HLP-386: a tenant mailbox may name a person; a service mailbox has no name", async () => {
  const create = (payload: Record<string, unknown>) =>
    api.inject({
      method: "POST",
      url: "/api/v1/admin/tenant-mailboxes",
      headers: headers(),
      payload: { namespaceId: hogwartsId, ...payload },
    });
  assert.equal(
    (await create({ email: "jane@hogwarts.magic", firstName: "Jane", lastName: "O'Neil" })).statusCode,
    201,
  );
  assert.equal((await create({ email: "robot@hogwarts.magic" })).statusCode, 201);
  assert.equal((await create({ email: "half@hogwarts.magic", firstName: "Half" })).statusCode, 400);
  assert.equal(
    (await create({ email: "bad@hogwarts.magic", firstName: "a<b>", lastName: "c" })).statusCode,
    400,
  );
  const listed = (
    await api.inject({ method: "GET", url: "/api/v1/admin/namespaces", headers: headers() })
  ).json().mailboxes as { email_address: string; first_name: string; last_name: string }[];
  const names = (email: string) => {
    const found = listed.find((item) => item.email_address === email)!;
    return [found.first_name, found.last_name];
  };
  assert.deepEqual(names("jane@hogwarts.magic"), ["Jane", "O'Neil"]);
  assert.deepEqual(names("robot@hogwarts.magic"), ["", ""]);
});
