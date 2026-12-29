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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-tenant-admin-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let platform: Awaited<ReturnType<typeof createAccount>>;
let operator: Awaited<ReturnType<typeof createAccount>>;
let platformCookie = "";
let platformCsrf = "";
let operatorCookie = "";
let operatorCsrf = "";
let hogwartsId = "";
let degrassiId = "";
let hogwartsMailboxId = "";
let degrassiMailboxId = "";

const platformHeaders = () => ({
  cookie: platformCookie,
  "x-csrf-token": platformCsrf,
});
const operatorHeaders = () => ({
  cookie: operatorCookie,
  "x-csrf-token": operatorCsrf,
});

async function login(user: string, pass: string) {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user, pass },
  });
  assert.equal(response.statusCode, 200, response.body);
  return {
    cookie: String(response.headers["set-cookie"]).split(";")[0],
    csrf: response.json().csrf as string,
  };
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  platform = await createAccount("platform", undefined, "admin.internal");
  operator = await createAccount(
    "tenant-operator",
    undefined,
    "admin.internal",
  );
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    platform.id,
  ]);
  const p = await login(platform.user, platform.pass);
  platformCookie = p.cookie;
  platformCsrf = p.csrf;

  for (const [name, domain] of [
    ["Hogwarts", "hogwarts.magic"],
    ["Degrassi", "school.example"],
  ] as const) {
    const tenant = await api.inject({
      method: "POST",
      url: "/api/v1/admin/namespaces",
      headers: platformHeaders(),
      payload: { name },
    });
    assert.equal(tenant.statusCode, 201, tenant.body);
    const id = tenant.json().id as string;
    if (name === "Hogwarts") hogwartsId = id;
    else degrassiId = id;

    const restricted = await api.inject({
      method: "POST",
      url: "/api/v1/admin/restricted-domains",
      headers: platformHeaders(),
      payload: { namespaceId: id, domain, riskAcknowledged: true },
    });
    assert.equal(restricted.statusCode, 201, restricted.body);

    const mailbox = await api.inject({
      method: "POST",
      url: "/api/v1/admin/tenant-mailboxes",
      headers: platformHeaders(),
      payload: { namespaceId: id, email: `no-reply@${domain}` },
    });
    assert.equal(mailbox.statusCode, 201, mailbox.body);
    if (name === "Hogwarts") hogwartsMailboxId = mailbox.json().id;
    else degrassiMailboxId = mailbox.json().id;
  }
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("ordinary unreferenced old files are retired before any Tenant fence",async()=>{
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {readFile,utimes}=await import("node:fs/promises");
  const {cleanup}=await import("../packages/database/src/messages.js");
  const active=(await pool.query(
    "SELECT count(*)::int AS n FROM tenant_namespaces" +
    " WHERE deletion_fenced_at IS NOT NULL",
  )).rows[0].n;
  assert.equal(active,0,"Early fixture must start without Tenant deletion fences");
  const key=await writeBlob(Buffer.from("ordinary unreferenced pre-fence file"));
  const aged=new Date(Date.now()-4*86400000);
  await utimes(blobPath(key),aged,aged);
  await cleanup();
  await assert.rejects(()=>readFile(blobPath(key)),{code:"ENOENT"});
});

test("privileged permanent hold prevents both queued and aged orphan physical cleanup",async()=>{
  const {createHash}=await import("node:crypto");
  const {readFile,utimes}=await import("node:fs/promises");
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {cleanup,collectGarbage}=await import("../packages/database/src/messages.js");
  const {retireBlobIfUnreferenced}=await import("../packages/database/src/blob-retirement.js");
  const key=await writeBlob(Buffer.from("unknown historic file must remain preserved"));
  await utimes(blobPath(key),new Date(Date.now()-4*86400000),
    new Date(Date.now()-4*86400000));
  const evidence=createHash("sha256").update("unknown-owner:"+key).digest("hex");
  await pool.query(
    "INSERT INTO tenant_deletion_legacy_blob_holds"+
    "(storage_key,evidence_sha256,reason) VALUES($1,$2,$3)",
    [key,evidence,"Unattributed original owner; permanent preservation pending review"],
  );
  await assert.rejects(
    pool.query("INSERT INTO blob_garbage(storage_key) VALUES($1)",[key]),
    (e:any)=>e.code==="23514",
  );
  assert.equal(await retireBlobIfUnreferenced(key),"preserved");
  await collectGarbage();
  await cleanup();
  assert.match((await readFile(blobPath(key))).toString(),/unknown historic file/);
  const queued=await pool.query(
    "SELECT 1 FROM blob_garbage WHERE storage_key=$1",[key],
  );
  assert.equal(queued.rowCount,0,"Held blob cannot enter the garbage queue");
  await assert.rejects(
    pool.query("DELETE FROM tenant_deletion_legacy_blob_holds WHERE storage_key=$1",[key]),
    (e:any)=>e.code==="23514",
  );
  await assert.rejects(
    pool.query("UPDATE tenant_deletion_legacy_blob_holds SET reason=reason WHERE storage_key=$1",[key]),
    (e:any)=>e.code==="23514",
  );
  const key2=await writeBlob(Buffer.from("already retired cannot claim ownership safety"));
  await pool.query("INSERT INTO blob_retired_keys(storage_key) VALUES($1)",[key2]);
  await assert.rejects(
    pool.query(
      "INSERT INTO tenant_deletion_legacy_blob_holds"+
      "(storage_key,evidence_sha256,reason) VALUES($1,$2,$3)",
      [key2,evidence,"Attempt to retroactively preserve a retired key"],
    ),
    (e:any)=>e.code==="23514",
  );
});

test("historical preservation admission rejects live references and all cleanup intents",async()=>{
  const {createHash}=await import("node:crypto");
  const {writeBlob}=await import("../packages/mail/src/storage.js");
  const reason="Verified absent Tenant attribution; permanently preserve safely";
  const hold=async(key:string)=>pool.query(
    "INSERT INTO tenant_deletion_legacy_blob_holds"+
    "(storage_key,evidence_sha256,reason) VALUES($1,$2,$3)",
    [key,createHash("sha256").update(key).digest("hex"),reason],
  );
  const queuedKey=await writeBlob(Buffer.from("already queued"));
  await pool.query("INSERT INTO blob_garbage(storage_key) VALUES($1)",[queuedKey]);
  await assert.rejects(hold(queuedKey),(e:any)=>e.code==="23514");
  await pool.query("DELETE FROM blob_garbage WHERE storage_key=$1",[queuedKey]);

  const referencedKey=await writeBlob(Buffer.from("already referenced"));
  const inserted=await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'from@test','from@test',"+
    "'reference fixture','','','{}'::jsonb,$2,0) RETURNING id",
    [hogwartsMailboxId,referencedKey],
  );
  await assert.rejects(hold(referencedKey),(e:any)=>e.code==="23514");
  await pool.query("DELETE FROM messages WHERE id=$1",[inserted.rows[0].id]);

  const heldKey=await writeBlob(Buffer.from("held unknown owner"));
  await hold(heldKey);
  await assert.rejects(
    pool.query("INSERT INTO tenant_deletion_blob_cleanup"+
      "(operation_id,storage_key) VALUES(gen_random_uuid(),$1)",[heldKey]),
    (e:any)=>e.code==="23514",
  );
  await assert.rejects(
    pool.query("INSERT INTO messages(id,mailbox_id,preview_token,mail_from,"+
      "from_header,subject,text_body,html_body,headers,raw_message,size_bytes)"+
      " VALUES(gen_random_uuid(),$1,gen_random_uuid()::text,'x','x',"+
      "'held key','','','{}'::jsonb,$2,0)",[hogwartsMailboxId,heldKey]),
    (e:any)=>e.code==="23514",
  );
});

test("Platform Admin grants one explicit Tenant Admin assignment", async () => {
  const grant = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-admins/${operator.id}/assignments`,
    headers: platformHeaders(),
    payload: { namespaceId: hogwartsId },
  });
  assert.equal(grant.statusCode, 201, grant.body);
  assert.equal(grant.json().role, "tenant_admin");
  assert.equal(
    (await pool.query("SELECT role FROM accounts WHERE id=$1", [operator.id]))
      .rows[0].role,
    "tenant_admin",
  );

  const listed = await api.inject({
    url: `/api/v1/admin/tenant-admins/${operator.id}/assignments`,
    headers: { cookie: platformCookie },
  });
  assert.equal(listed.statusCode, 200);
  assert.equal(listed.json().assignments.length, 1);
  assert.equal(listed.json().assignments[0].namespace_id, hogwartsId);

  const o = await login(operator.user, operator.pass);
  operatorCookie = o.cookie;
  operatorCsrf = o.csrf;
});

test("only Platform Admin can inventory Tenants missing effective administrators", async () => {
  const report = await api.inject({
    url: "/api/v1/admin/tenant-admin-coverage",
    headers: { cookie: platformCookie },
  });
  assert.equal(report.statusCode, 200, report.body);
  assert.equal(
    report.json().tenants.find((item: any) => item.namespace_id === hogwartsId)
      .effective_admins,
    1,
  );
  assert.equal(
    report.json().tenants.find((item: any) => item.namespace_id === degrassiId)
      .requires_admin,
    true,
  );
  const denied = await api.inject({
    url: "/api/v1/admin/tenant-admin-coverage",
    headers: { cookie: operatorCookie },
  });
  assert.equal(denied.statusCode, 403);
});

test("Tenant Admin sees and mutates only the assigned Tenant", async () => {
  const tenants = await api.inject({
    url: "/api/v1/tenant-admin/tenants",
    headers: { cookie: operatorCookie },
  });
  assert.equal(tenants.statusCode, 200, tenants.body);
  assert.deepEqual(
    tenants.json().tenants.map((tenant: any) => tenant.name),
    ["Hogwarts"],
  );

  const created = await api.inject({
    method: "POST",
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/mailboxes`,
    headers: operatorHeaders(),
    payload: { email: "mcgonagall@hogwarts.magic" },
  });
  assert.equal(created.statusCode, 201, created.body);
  assert.ok(created.json().pass);

  const crossTenantCreate = await api.inject({
    method: "POST",
    url: `/api/v1/tenant-admin/tenants/${degrassiId}/mailboxes`,
    headers: operatorHeaders(),
    payload: { email: "student@school.example" },
  });
  assert.equal(crossTenantCreate.statusCode, 404);

  const crossTenantReset = await api.inject({
    method: "POST",
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/mailboxes/${degrassiMailboxId}/reset-password`,
    headers: operatorHeaders(),
  });
  assert.equal(crossTenantReset.statusCode, 404);

  const reset = await api.inject({
    method: "POST",
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/mailboxes/${hogwartsMailboxId}/reset-password`,
    headers: operatorHeaders(),
  });
  assert.equal(reset.statusCode, 200, reset.body);
  assert.ok(reset.json().pass);

  const key = await api.inject({
    method: "POST",
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/mailboxes/${hogwartsMailboxId}/api-keys`,
    headers: operatorHeaders(),
    payload: { name: "hogwarts/test" },
  });
  assert.equal(key.statusCode, 201, key.body);
  assert.match(key.json().api_key, /^sandbox_[\w-]{43}$/);

  const crossTenantKeys = await api.inject({
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/mailboxes/${degrassiMailboxId}/api-keys`,
    headers: { cookie: operatorCookie },
  });
  assert.equal(crossTenantKeys.statusCode, 404);
});

test("Tenant Admin can manage Tenant-owned email policy and view scoped activity", async () => {
  const saved = await api.inject({
    method: "PUT",
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/email-policies`,
    headers: operatorHeaders(),
    payload: {
      address: "no-reply@hogwarts.magic",
      submissionMailboxId: hogwartsMailboxId,
      replyMode: "not_accepted",
      replyDestination: null,
      fallback: false,
      owner: "Hogwarts",
      alternativeContact: "Contact the Hogwarts administrator",
      lifecycle: "active",
      expectedRevision: 0,
    },
  });
  assert.equal(saved.statusCode, 200, saved.body);
  assert.equal(saved.json().namespace_id, hogwartsId);

  const policies = await api.inject({
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/email-policies`,
    headers: { cookie: operatorCookie },
  });
  assert.equal(policies.statusCode, 200);
  assert.equal(policies.json().policies.length, 1);

  const crossTenantPolicies = await api.inject({
    url: `/api/v1/tenant-admin/tenants/${degrassiId}/email-policies`,
    headers: { cookie: operatorCookie },
  });
  assert.equal(crossTenantPolicies.statusCode, 404);

  const activity = await api.inject({
    url: `/api/v1/tenant-admin/tenants/${hogwartsId}/activity`,
    headers: { cookie: operatorCookie },
  });
  assert.equal(activity.statusCode, 200, activity.body);
  assert.ok(
    activity
      .json()
      .activity.some(
        (event: any) => event.action === "tenant-admin.mailbox.password-reset",
      ),
  );
});

test("the last effective Tenant Admin cannot be revoked, demoted, disabled or expired", async () => {
  const revoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/tenant-admins/${operator.id}/assignments/${hogwartsId}`,
    headers: platformHeaders(),
  });
  assert.equal(revoke.statusCode, 409, revoke.body);
  assert.match(revoke.json().error, /final active Tenant administrator/i);

  for (const payload of [{ role: "mailbox" }, { disabled: true }]) {
    const change = await api.inject({
      method: "PATCH",
      url: `/api/v1/admin/accounts/${operator.id}`,
      headers: platformHeaders(),
      payload,
    });
    assert.equal(change.statusCode, 409, change.body);
  }

  await assert.rejects(
    pool.query(
      "UPDATE accounts SET expires_at=now()+interval '1 hour' WHERE id=$1",
      [operator.id],
    ),
    (error: any) => error.code === "23514",
  );
  const active = await api.inject({
    url: "/api/v1/tenant-admin/tenants",
    headers: { cookie: operatorCookie },
  });
  assert.equal(active.statusCode, 200, active.body);
});

test("adding a replacement permits a deliberate handover without cross-Tenant changes", async () => {
  const replacement = await createAccount(
    "replacement-admin",
    undefined,
    "admin.internal",
  );
  const grant = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-admins/${replacement.id}/assignments`,
    headers: platformHeaders(),
    payload: { namespaceId: hogwartsId },
  });
  assert.equal(grant.statusCode, 201, grant.body);

  const revoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/tenant-admins/${operator.id}/assignments/${hogwartsId}`,
    headers: platformHeaders(),
  });
  assert.equal(revoke.statusCode, 204, revoke.body);
  const role = (
    await pool.query("SELECT role FROM accounts WHERE id=$1", [operator.id])
  ).rows[0].role;
  assert.equal(role, "mailbox");
  const denied = await api.inject({
    url: "/api/v1/tenant-admin/tenants",
    headers: { cookie: operatorCookie },
  });
  assert.equal(denied.statusCode, 403);
  const finalRevoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/tenant-admins/${replacement.id}/assignments/${hogwartsId}`,
    headers: platformHeaders(),
  });
  assert.equal(finalRevoke.statusCode, 409, finalRevoke.body);
});

test("concurrent removals cannot leave an active Tenant without an administrator", async () => {
  const restored = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-admins/${operator.id}/assignments`,
    headers: platformHeaders(),
    payload: { namespaceId: hogwartsId },
  });
  assert.equal(restored.statusCode, 201, restored.body);
  const admins = (
    await pool.query(
      "SELECT account_id FROM tenant_admin_assignments WHERE namespace_id=$1 AND revoked_at IS NULL",
      [hogwartsId],
    )
  ).rows;
  assert.equal(admins.length, 2);
  const responses = await Promise.all(
    admins.map((admin: any) =>
      api.inject({
        method: "DELETE",
        url: `/api/v1/admin/tenant-admins/${admin.account_id}/assignments/${hogwartsId}`,
        headers: platformHeaders(),
      }),
    ),
  );
  assert.deepEqual(
    responses.map((response) => response.statusCode).sort(),
    [204, 409],
  );
  const remaining = await pool.query(
    `SELECT count(*)::int AS total FROM tenant_admin_assignments taa
     JOIN accounts a ON a.id=taa.account_id
     WHERE taa.namespace_id=$1 AND taa.revoked_at IS NULL
       AND a.role='tenant_admin' AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())`,
    [hogwartsId],
  );
  assert.equal(remaining.rows[0].total, 1);
});


test("Tenant creation atomically assigns its chosen initial administrator", async () => {
  const initial = await createAccount("new-tenant-admin", undefined, "admin.internal");
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: platformHeaders(),
    payload: { name: "Arcadia", initialAdminAccountId: initial.id },
  });
  assert.equal(created.statusCode, 201, created.body);
  const coverage = await api.inject({
    url: "/api/v1/admin/tenant-admin-coverage",
    headers: { cookie: platformCookie },
  });
  assert.equal(coverage.statusCode, 200);
  const row = coverage.json().tenants.find((t: any) => t.namespace_id === created.json().id);
  assert.equal(row.effective_admins, 1);
  assert.equal(row.requires_admin, false);
  assert.equal((await pool.query("SELECT role FROM accounts WHERE id=$1", [initial.id])).rows[0].role, "tenant_admin");

  const invalid = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: platformHeaders(),
    payload: { name: "Invalid Admin Test", initialAdminAccountId: platform.id },
  });
  assert.equal(invalid.statusCode, 409, invalid.body);
  const absent = await pool.query("SELECT 1 FROM tenant_namespaces WHERE name='Invalid Admin Test'");
  assert.equal(absent.rowCount, 0);
});

test("pending manual Tenant cannot activate before a verified administrator is assigned", async () => {
  const pending = await api.inject({
    method: "POST",
    url: "/api/v1/admin/namespaces",
    headers: platformHeaders(),
    payload: { name: "Pending Administrative Coverage", pending: true },
  });
  assert.equal(pending.statusCode, 201, pending.body);
  const namespaceId = pending.json().id as string;
  const state = await pool.query(
    "SELECT disabled_at FROM tenant_namespaces WHERE id=$1",
    [namespaceId],
  );
  assert.ok(state.rows[0].disabled_at, "Pending creation must not activate an adminless Tenant");

  const premature = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespaces/${namespaceId}`,
    headers: platformHeaders(),
    payload: { disabled: false },
  });
  assert.equal(premature.statusCode, 409, premature.body);
  await assert.rejects(
    () => pool.query(
      "UPDATE tenant_namespaces SET disabled_at=NULL WHERE id=$1",
      [namespaceId],
    ),
    /active, non-expiring Tenant Admin is required/i,
  );

  const first = await createAccount("pending-first-admin", undefined, "admin.internal");
  const assigned = await api.inject({
    method: "POST",
    url: `/api/v1/admin/tenant-admins/${first.id}/assignments`,
    headers: platformHeaders(),
    payload: { namespaceId },
  });
  assert.equal(assigned.statusCode, 201, assigned.body);

  const activated = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/namespaces/${namespaceId}`,
    headers: platformHeaders(),
    payload: { disabled: false },
  });
  assert.equal(activated.statusCode, 200, activated.body);
  assert.equal(activated.json().disabled_at, null);

  const revoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/tenant-admins/${first.id}/assignments/${namespaceId}`,
    headers: platformHeaders(),
  });
  assert.equal(revoke.statusCode, 409, revoke.body);
});

test("Platform Admin-only deletion preflight is read-only and never authorises deletion", async () => {
  const before = await pool.query("SELECT count(*)::int AS total FROM messages");
  const inspect = await api.inject({
    url: "/api/v1/admin/namespaces/" + hogwartsId + "/deletion-preflight",
    headers: { cookie: platformCookie },
  });
  assert.equal(inspect.statusCode, 200, inspect.body);
  const preview = inspect.json();
  assert.equal(preview.tenant.id, hogwartsId);
  assert.equal(preview.tenant.active, true);
  assert.equal(preview.preview_only, true);
  assert.equal(preview.complete_manifest, false);
  assert.equal(preview.deletion_authorised, false);
  assert.ok(preview.counts.tenant_accounts >= 1);
  assert.ok(preview.counts.restricted_domains >= 1);
  assert.ok(preview.counts.tenant_admin_assignments >= 1);
  assert.ok(Array.isArray(preview.foreign_key_dependencies));
  assert.ok(preview.foreign_key_dependencies.some((fk: any) =>
    fk.parent_table === "tenant_namespaces" && fk.child_table === "accounts"
  ));
  assert.ok(preview.total_schema_foreign_keys > 0);
  assert.equal(preview.schema_dependencies.schema_contract_matched,true);
  assert.equal(preview.schema_dependencies.unknown_constraints.length,0);
  assert.equal(preview.schema_dependencies.missing_expected_constraints.length,0);
  assert.ok(preview.schema_dependencies.reachable_tables.includes("attachments"));
  assert.ok(preview.schema_dependencies.reachable_tables.includes("consumer_namespace_permissions"));
  assert.ok(preview.schema_dependencies.reachable_tables.includes("namespace_admin_events"));
  assert.equal(preview.schema_dependencies.destructive_plan_approved,false);
  assert.match(preview.inventory_fingerprint.digest, /^[a-f0-9]{64}$/);
  assert.equal(preview.inventory_fingerprint.algorithm, "sha256");
  assert.equal(preview.inventory_fingerprint.bounded_resource_sets_complete, true);
  assert.equal(preview.inventory_fingerprint.complete_manifest, false);
  assert.equal(preview.independent_external_transmission_copies, 0);
  assert.ok(Array.isArray(preview.application_dependencies));
  assert.ok(preview.blockers.length >= 1);
  assert.equal(JSON.stringify(preview).includes("preview_token"), false);
  assert.equal(JSON.stringify(preview).includes("storage_key"), false);
  const denied = await api.inject({
    url: "/api/v1/admin/namespaces/" + hogwartsId + "/deletion-preflight",
    headers: { cookie: operatorCookie },
  });
  assert.equal(denied.statusCode, 403);
  const missing = await api.inject({
    url: "/api/v1/admin/namespaces/00000000-0000-4000-8000-000000000000/deletion-preflight",
    headers: { cookie: platformCookie },
  });
  assert.equal(missing.statusCode, 404);
  const after = await pool.query("SELECT count(*)::int AS total FROM messages");
  assert.equal(after.rows[0].total, before.rows[0].total);
});


test("deletion preflight preserves independent cross-Tenant transmission copies", async () => {
  const sessionId = "preflight-independent-transmission";
  for (const mailboxId of [hogwartsMailboxId, degrassiMailboxId]) {
    await pool.query(
      "INSERT INTO messages(" +
      "id,mailbox_id,preview_token,message_id_header,smtp_session_id," +
      "mail_from,from_header,subject,text_body,html_body,headers,raw_message,size_bytes" +
      ") VALUES(gen_random_uuid(),$1,gen_random_uuid()::text,'test',$2," +
      "'sender@example.test','sender@example.test','preflight copy'," +
      "'','', '{}'::jsonb,gen_random_uuid()::text,0)",
      [mailboxId, sessionId],
    );
  }
  const hogwarts = await api.inject({
    url: "/api/v1/admin/namespaces/" + hogwartsId + "/deletion-preflight",
    headers: {cookie: platformCookie},
  });
  assert.equal(hogwarts.statusCode, 200, hogwarts.body);
  assert.equal(hogwarts.json().independent_external_transmission_copies, 1);
  assert.ok(hogwarts.json().blockers.some((v: string) => v.includes("independent copies")));
  assert.equal(hogwarts.json().deletion_authorised, false);
  const degrassi = await pool.query(
    "SELECT count(*)::int AS total FROM messages WHERE mailbox_id=$1",
    [degrassiMailboxId],
  );
  assert.equal(degrassi.rows[0].total, 1, "A second Tenant's independent copy must remain untouched");
});

test("blocked deletion review creates immutable per-resource audit without authorising deletion", async () => {
  const path = "/api/v1/admin/namespaces/" + hogwartsId + "/deletion-reviews";
  const existingCount = await pool.query(
    "SELECT count(*)::int AS count FROM messages WHERE mailbox_id=$1",
    [hogwartsMailboxId],
  );
  const denied = await api.inject({
    method: "POST", url: path, headers: operatorHeaders(), payload: {},
  });
  assert.equal(denied.statusCode, 403);
  const noCsrf = await api.inject({
    method: "POST", url: path, headers: {cookie:platformCookie}, payload: {},
  });
  assert.equal(noCsrf.statusCode, 403);
  const withInjectedCounts = await api.inject({
    method: "POST", url: path, headers: platformHeaders(),
    payload: { counts: { messages: 0 }, deletion_authorised: true },
  });
  assert.equal(withInjectedCounts.statusCode, 400);
  const result = await api.inject({
    method: "POST", url: path, headers: platformHeaders(), payload: {},
  });
  assert.equal(result.statusCode, 201, result.body);
  assert.equal(result.json().state, "blocked");
  assert.equal(result.json().deletion_authorised, false);
  assert.equal(result.json().checkpoints.completed_review_steps, 3);
  assert.equal(result.json().checkpoints.state, "blocked");
  const id = result.json().id as string;
  const checkpointRows = await pool.query(
    "SELECT step,result,evidence_sha256 FROM tenant_deletion_review_checkpoints" +
    " WHERE operation_id=$1 ORDER BY step",
    [id],
  );
  assert.equal(checkpointRows.rows.length, 3);
  assert.deepEqual(
    checkpointRows.rows.map((r: any) => [r.step,r.result]),
    [["blob_classification","observed"],["inventory","observed"],["safety_gate","blocked"]],
  );
  await assert.rejects(
    () => pool.query(
      "UPDATE tenant_deletion_review_checkpoints SET evidence_sha256=$2 WHERE operation_id=$1",
      [id, "0".repeat(64)],
    ),
    /append-only/,
  );
  await assert.rejects(
    () => pool.query(
      "UPDATE tenant_deletion_operations SET preflight_snapshot='{}'::jsonb WHERE id=$1",
      [id],
    ),
    /immutable/,
  );
  const retry = await api.inject({
    method: "POST",url: path + "/" + id + "/resume",
    headers: platformHeaders(), payload: {},
  });
  assert.equal(retry.statusCode,200,retry.body);
  assert.equal(retry.json().newly_recorded_steps,0);
  assert.equal(retry.json().deletion_authorised,false);
  const wrongTenant = await api.inject({
    method:"POST", url:"/api/v1/admin/namespaces/" + degrassiId +
      "/deletion-reviews/" + id + "/resume",
    headers:platformHeaders(),payload:{},
  });
  assert.equal(wrongTenant.statusCode,404,wrongTenant.body);
  const noAuthority = await api.inject({
    method:"POST",url:path + "/" + id + "/resume",
    headers:operatorHeaders(),payload:{},
  });
  assert.equal(noAuthority.statusCode,403,noAuthority.body);
  const missingCsrf = await api.inject({
    method:"POST",url:path + "/" + id + "/resume",
    headers:{cookie:platformCookie},payload:{},
  });
  assert.equal(missingCsrf.statusCode,403,missingCsrf.body);
  const forged = await api.inject({
    method:"POST",url:path + "/" + id + "/resume",
    headers:platformHeaders(),payload:{deletion_authorised:true},
  });
  assert.equal(forged.statusCode,400,forged.body);
  const events = await pool.query(
    "SELECT event_kind,resource_type,observed_count FROM tenant_deletion_resource_events" +
    " WHERE operation_id=$1 ORDER BY id",
    [id],
  );
  assert.ok(events.rows.length >= 20);
  assert.equal(events.rows.filter((row: any) => row.event_kind === "preflight_blocked").length, 1);
  assert.ok(events.rows.some((row: any) =>
    row.event_kind === "preflight_observed" && row.resource_type === "messages"
  ));
  assert.ok(events.rows.some((row: any) =>
    row.event_kind === "preflight_observed" &&
    row.resource_type === "blob_shared_with_other_tenants"
  ), "Blocked reviews must preserve aggregate cross-Tenant blob classifications");
  await assert.rejects(
    () => pool.query("DELETE FROM tenant_deletion_resource_events WHERE operation_id=$1",[id]),
    /append-only/,
  );
  await assert.rejects(
    () => pool.query("UPDATE tenant_deletion_operations SET state='completed' WHERE id=$1",[id]),
    /check constraint/,
  );
  const history = await api.inject({url:path,headers:platformHeaders()});
  assert.equal(history.statusCode, 200, history.body);
  const audit = history.json();
  assert.equal(audit.deletion_authorised, false);
  const reviewed = audit.reviews.find((review: any) => review.id === id);
  assert.equal(reviewed?.state, "blocked");
  assert.equal(reviewed?.checkpoint_count,3);
  assert.equal(reviewed?.preflight_snapshot?.blob_ownership?.physical_files_verified,false);
  assert.equal(typeof reviewed?.preflight_snapshot?.blob_ownership?.shared_with_other_tenants,"number");
  assert.equal(JSON.stringify(audit).includes("storage_key"), false);
  assert.equal(JSON.stringify(audit).includes("preview_token"), false);
  const tenantDenied = await api.inject({url:path,headers:{cookie:operatorCookie}});
  assert.equal(tenantDenied.statusCode, 403);
  const afterCount = await pool.query(
    "SELECT count(*)::int AS count FROM messages WHERE mailbox_id=$1",
    [hogwartsMailboxId],
  );
  assert.equal(afterCount.rows[0].count, existingCount.rows[0].count);
});

test("internal Tenant write fence blocks scoped writes but is explicitly reversible", async () => {
  const { prepareTenantDeletionFence, releaseTenantDeletionFence } =
    await import("../packages/database/src/tenant-deletion-fence.js");
  const owner = await createAccount("fence-owner", undefined, "admin.internal");
  const response = await api.inject({
    method: "POST", url: "/api/v1/admin/namespaces",
    headers: platformHeaders(),
    payload: { name: "Fence School", initialAdminAccountId: owner.id },
  });
  assert.equal(response.statusCode, 201, response.body);
  const namespaceId = response.json().id as string;
  const domain = await api.inject({
    method:"POST",url:"/api/v1/admin/restricted-domains",
    headers:platformHeaders(),
    payload:{namespaceId,domain:"fence.school",riskAcknowledged:true},
  });
  assert.equal(domain.statusCode, 201, domain.body);
  const mailbox = await api.inject({
    method:"POST",url:"/api/v1/admin/tenant-mailboxes",
    headers:platformHeaders(),
    payload:{namespaceId,email:"fence@fence.school"},
  });
  assert.equal(mailbox.statusCode, 201, mailbox.body);
  const mailboxId = mailbox.json().id as string;
  await assert.rejects(
    () => prepareTenantDeletionFence(namespaceId,operator.id,"Fence School"),
    /Only an active Platform Admin/,
  );
  await assert.rejects(
    () => prepareTenantDeletionFence(namespaceId,platform.id,"Wrong name"),
    /Typed Tenant confirmation/,
  );

  const captured = await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,smtp_session_id,mail_from," +
    "from_header,subject,text_body,html_body,headers,raw_message,size_bytes)" +
    " VALUES(gen_random_uuid(),$1,'before-fenced','fence-test','from@test.local'," +
    "'from@test.local','fence','','','{}'::jsonb,gen_random_uuid()::text,0) RETURNING id",
    [mailboxId],
  );
  const firstId = captured.rows[0].id as string;
  const fence = await prepareTenantDeletionFence(namespaceId,platform.id,"Fence School");
  assert.equal(fence.fenced,true);
  assert.equal(fence.deletion_authorised,false);
  const preview = await api.inject({
    url: "/api/v1/admin/namespaces/" + namespaceId + "/deletion-preflight",
    headers: platformHeaders(),
  });
  assert.equal(preview.statusCode,200,preview.body);
  assert.equal(preview.json().tenant.write_fenced,true);
  assert.equal(preview.json().deletion_authorised,false);
  const state = await pool.query(
    "SELECT disabled_at,deletion_fenced_at,deletion_fence_was_active FROM tenant_namespaces WHERE id=$1",
    [namespaceId],
  );
  assert.ok(state.rows[0].disabled_at);
  assert.ok(state.rows[0].deletion_fenced_at);
  assert.equal(state.rows[0].deletion_fence_was_active,true);

  // An SMTP session may have authenticated BEFORE this fence. Its later
  // DATA command must be refused before reading bytes or creating blobs,
  // instead of streaming an expensive orphan before SQL rejects the write.
  const {Readable}=await import("node:stream");
  const {capture}=await import("../packages/mail/src/capture.js");
  let streamReads=0;
  const incoming=new Readable({
    read(){
      streamReads++;
      this.push(Buffer.from("From: sender@example.test\\r\\nSubject: blocked\\r\\n\\r\\nbody"));
      this.push(null);
    },
  });
  await assert.rejects(
    ()=>capture(incoming,mailboxId,{from:"fence@fence.school",to:[]},"smtp:fence-after-auth"),
    /Mailbox not accepting messages/,
  );
  assert.equal(streamReads,0,"Fenced mailbox must refuse SMTP DATA before stream IO");

  await assert.rejects(
    () => pool.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header," +
      "subject,text_body,html_body,headers,raw_message,size_bytes)" +
      " VALUES(gen_random_uuid(),$1,'fenced-denied','x','x','x','','','{}'::jsonb,gen_random_uuid()::text,0)",
      [mailboxId],
    ), /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query(
      "INSERT INTO message_recipients(message_id,kind,address) VALUES($1,'to','victim@example.test')",
      [firstId],
    ), /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query(
      "INSERT INTO attachments(id,message_id,filename,content_type,content_disposition," +
      "size_bytes,storage_key) VALUES(gen_random_uuid(),$1,'a','text/plain','attachment',0,gen_random_uuid()::text)",
      [firstId],
    ), /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query("UPDATE tenant_namespaces SET disabled_at=NULL WHERE id=$1",[namespaceId]),
    /Fenced Tenant cannot activate|check constraint/,
  );
  await assert.rejects(
    () => releaseTenantDeletionFence(namespaceId,operator.id,"Fence School"),
    /Only an active Platform Admin/,
  );
  const release = await releaseTenantDeletionFence(namespaceId,platform.id,"Fence School");
  assert.equal(release.fenced,false);
  assert.equal(release.active,true);
  const restored = await pool.query(
    "SELECT disabled_at,deletion_fenced_at FROM tenant_namespaces WHERE id=$1",
    [namespaceId],
  );
  assert.equal(restored.rows[0].disabled_at,null);
  assert.equal(restored.rows[0].deletion_fenced_at,null);
  const resumed = await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header," +
    "subject,text_body,html_body,headers,raw_message,size_bytes)" +
    " VALUES(gen_random_uuid(),$1,'resumed-accepted','x','x','x','','','{}'::jsonb,gen_random_uuid()::text,0) RETURNING id",
    [mailboxId],
  );
  assert.ok(resumed.rows[0].id);
  const events = await pool.query(
    "SELECT action FROM namespace_admin_events WHERE namespace_id=$1 AND action LIKE 'tenant.deletion_fence.%' ORDER BY id",
    [namespaceId],
  );
  assert.deepEqual(events.rows.map((row: any) => row.action),
    ["tenant.deletion_fence.prepare","tenant.deletion_fence.release"]);
});

test("releasing a pending Tenant fence does not activate it", async () => {
  const {prepareTenantDeletionFence, releaseTenantDeletionFence} =
    await import("../packages/database/src/tenant-deletion-fence.js");
  const response = await api.inject({
    method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
    payload:{name:"Pending Fence School",pending:true},
  });
  assert.equal(response.statusCode,201,response.body);
  const id=response.json().id as string;
  assert.equal((await prepareTenantDeletionFence(id,platform.id,"Pending Fence School")).fenced,true);
  assert.equal((await releaseTenantDeletionFence(id,platform.id,"Pending Fence School")).active,false);
  const state = await pool.query(
    "SELECT disabled_at,deletion_fenced_at FROM tenant_namespaces WHERE id=$1",[id],
  );
  assert.ok(state.rows[0].disabled_at);
  assert.equal(state.rows[0].deletion_fenced_at,null);
});

test("indirect Tenant dependencies reject new writes when fenced without affecting another Tenant", async () => {
  const { prepareTenantDeletionFence, releaseTenantDeletionFence } =
    await import("../packages/database/src/tenant-deletion-fence.js");
  const owner = await createAccount("indirect-fence-owner",undefined,"admin.internal");
  const tenant = await api.inject({
    method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
    payload:{name:"Indirect Fence School",initialAdminAccountId:owner.id},
  });
  assert.equal(tenant.statusCode,201,tenant.body);
  const id=tenant.json().id as string;
  const domain=await api.inject({
    method:"POST",url:"/api/v1/admin/restricted-domains",headers:platformHeaders(),
    payload:{namespaceId:id,domain:"indirect.fence",riskAcknowledged:true},
  });
  assert.equal(domain.statusCode,201,domain.body);
  const account=await api.inject({
    method:"POST",url:"/api/v1/admin/tenant-mailboxes",headers:platformHeaders(),
    payload:{namespaceId:id,email:"test@indirect.fence"},
  });
  assert.equal(account.statusCode,201,account.body);
  const mailboxId=account.json().id as string;
  const policy=(await pool.query(
    "INSERT INTO email_policies(id,address,namespace_id,lifecycle,reply_mode,owner_ref)" +
    " VALUES(gen_random_uuid(),'sender@indirect.fence',$1,'active','monitored','fence-test') RETURNING id",
    [id],
  )).rows[0].id as string;
  await prepareTenantDeletionFence(id,platform.id,"Indirect Fence School");

  const blockedWrites: Array<[string,string,unknown[]]> = [
    ["local recipient rule",
      "INSERT INTO local_recipient_rules(id,pattern,target_mailbox_id)" +
      " VALUES(gen_random_uuid(),'fenced-indirect@example.test',$1)",[mailboxId]],
    ["email policy revision",
      "INSERT INTO email_policy_revisions(policy_id,revision,configuration)" +
      " VALUES($1,99,'{}'::jsonb)",[policy]],
    ["test session",
      "INSERT INTO mailbox_test_sessions(id,mailbox_id,created_by,launch_expires_at,expires_at)" +
      " VALUES(gen_random_uuid(),$1,$2,now()+interval '5 minutes',now()+interval '10 minutes')",
      [mailboxId,platform.id]],
    ["provider simulator settings",
      "INSERT INTO provider_simulator_settings(mailbox_id,api_enabled) VALUES($1,true)",
      [mailboxId]],
    ["retention event",
      "INSERT INTO mailbox_retention_events(mailbox_id,message_count) VALUES($1,1)",
      [mailboxId]],
    ["new admin assignment",
      "INSERT INTO tenant_admin_assignments(account_id,namespace_id,granted_by)" +
      " VALUES($1,$2,$3) ON CONFLICT DO NOTHING",[operator.id,id,platform.id]],
  ];
  for (const [label,sql,args] of blockedWrites) {
    await assert.rejects(() => pool.query(sql,args), /fenced for deletion preparation/,label);
  }

  const other=(await pool.query(
    "INSERT INTO local_recipient_rules(id,pattern,target_mailbox_id)" +
    " VALUES(gen_random_uuid(),'allowed-unrelated@example.test',$1) RETURNING id",
    [degrassiMailboxId],
  )).rows[0].id as string;
  assert.ok(other);
  await releaseTenantDeletionFence(id,platform.id,"Indirect Fence School");
  const restored=(await pool.query(
    "INSERT INTO local_recipient_rules(id,pattern,target_mailbox_id)" +
    " VALUES(gen_random_uuid(),'restored-indirect@example.test',$1) RETURNING id",
    [mailboxId],
  )).rows[0].id as string;
  assert.ok(restored);
});

test("an in-flight capture must commit before an exclusive Tenant deletion fence", async () => {
  const { prepareTenantDeletionFence, releaseTenantDeletionFence } =
    await import("../packages/database/src/tenant-deletion-fence.js");
  const owner=await createAccount("fence-race-owner",undefined,"admin.internal");
  const tenant=await api.inject({
    method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
    payload:{name:"Concurrent Fence School",initialAdminAccountId:owner.id},
  });
  assert.equal(tenant.statusCode,201,tenant.body);
  const id=tenant.json().id as string;
  const domain=await api.inject({
    method:"POST",url:"/api/v1/admin/restricted-domains",headers:platformHeaders(),
    payload:{namespaceId:id,domain:"concurrent.fence",riskAcknowledged:true},
  });
  assert.equal(domain.statusCode,201,domain.body);
  const mailbox=await api.inject({
    method:"POST",url:"/api/v1/admin/tenant-mailboxes",headers:platformHeaders(),
    payload:{namespaceId:id,email:"test@concurrent.fence"},
  });
  assert.equal(mailbox.statusCode,201,mailbox.body);
  const mailboxId=mailbox.json().id as string;
  const writer=await pool.connect();
  let committed=false;
  try {
    await writer.query("BEGIN");
    await writer.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header," +
      "subject,text_body,html_body,headers,raw_message,size_bytes)" +
      " VALUES(gen_random_uuid(),$1,'in-flight-write','x','x','x','','','{}'::jsonb," +
      "gen_random_uuid()::text,0)",
      [mailboxId],
    );
    let fenceCompleted=false;
    const fencing=prepareTenantDeletionFence(id,platform.id,"Concurrent Fence School")
      .then(result=>{fenceCompleted=true;return result;});
    await new Promise<void>((resolve)=>setTimeout(resolve,120));
    assert.equal(fenceCompleted,false,"Fence cannot commit ahead of an uncommitted capture");
    await writer.query("COMMIT");
    committed=true;
    assert.equal((await fencing).fenced,true);

    // The older Application reconciliation contract must never replace a
    // deliberately fenced canonical Tenant with a fresh active Tenant.
    const consumer=(await pool.query(
      "INSERT INTO consumers(id,slug,name)" +
      " VALUES(gen_random_uuid(),'fence-race-consumer','Fence Race Consumer') RETURNING id",
    )).rows[0].id as string;
    await pool.query(
      "INSERT INTO consumer_capabilities(consumer_id,capability,declared_by)" +
      " VALUES($1,'tenant_reconcile',NULL)",[consumer],
    );
    const reconciliationKey=(await pool.query(
      "INSERT INTO application_reconciliation_keys" +
      "(id,consumer_id,name,token_hash) VALUES(gen_random_uuid(),$1,'fence-race-key',$2)" +
      " RETURNING id",[consumer,'fence-race-key-hash'],
    )).rows[0].id as string;
    const {reconcileApplicationTenant} =
      await import("../packages/database/src/application-tenant-reconciliation.js");
    await assert.rejects(
      () => reconcileApplicationTenant(
        {id:reconciliationKey,consumer_id:consumer,consumer_slug:"fence-race-consumer"},
        "school-concurrent","Concurrent Fence School",true,
      ), /Canonical Tenant is disabled/,
    );
    assert.equal((await pool.query(
      "SELECT count(*)::int AS count FROM tenant_namespaces WHERE name=$1",
      ["Concurrent Fence School"],
    )).rows[0].count,1,"Legacy reconciliation must not create a duplicate Tenant");

    await assert.rejects(
      () => pool.query(
        "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header," +
        "subject,text_body,html_body,headers,raw_message,size_bytes)" +
        " VALUES(gen_random_uuid(),$1,'after-in-flight','x','x','x','','','{}'::jsonb," +
        "gen_random_uuid()::text,0)",[mailboxId],
      ),/fenced for deletion preparation/,
    );
    assert.equal((await pool.query(
      "SELECT count(*)::int AS count FROM messages WHERE mailbox_id=$1 AND preview_token='in-flight-write'",
      [mailboxId],
    )).rows[0].count,1,"The committed pre-fence message is preserved");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS count FROM messages WHERE mailbox_id=$1 AND preview_token='after-in-flight'",
      [mailboxId],
    )).rows[0].count,0);
    await releaseTenantDeletionFence(id,platform.id,"Concurrent Fence School");
  } finally {
    if (!committed) await writer.query("ROLLBACK").catch(()=>{});
    writer.release();
  }
});

test("deletion preflight classifies shared/queued blob keys without revealing keys or deleting another Tenant's file", async () => {
  const { writeBlob, blobPath } = await import("../packages/mail/src/storage.js");
  const { collectGarbage } = await import("../packages/database/src/messages.js");
  const { readFile } = await import("node:fs/promises");
  const sharedKey = await writeBlob(Buffer.from("Shared physical file must survive"));
  for (const mailboxId of [hogwartsMailboxId, degrassiMailboxId]) {
    await pool.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header," +
      "subject,text_body,html_body,headers,raw_message,size_bytes)" +
      " VALUES(gen_random_uuid(),$1,gen_random_uuid()::text,'from@test.local'," +
      "'from@test.local','same physical blob','','','{}'::jsonb,$2,29)",
      [mailboxId,sharedKey],
    );
  }
  const inspect = async (namespaceId: string) => api.inject({
    url: "/api/v1/admin/namespaces/" + namespaceId + "/deletion-preflight",
    headers:platformHeaders(),
  });
  const initial=await inspect(hogwartsId);
  assert.equal(initial.statusCode,200,initial.body);
  assert.ok(initial.json().blob_ownership.shared_with_other_tenants>=1);
  assert.ok(initial.json().blob_ownership.distinct_keys>=1);
  assert.equal(initial.json().blob_ownership.physical_files_verified,false);
  assert.equal(initial.json().deletion_authorised,false);
  assert.equal(initial.body.includes(sharedKey),false,"Storage keys must never leave the preflight API");
  await pool.query("INSERT INTO blob_garbage(storage_key) VALUES($1)",[sharedKey]);
  const queued=await inspect(hogwartsId);
  assert.equal(queued.json().blob_ownership.queued_shared_keys,1);
  assert.equal(queued.json().blob_ownership.queued_but_still_referenced>=1,true);
  assert.ok(queued.json().blockers.some((v:string)=>v.includes("global blob deletion queue")));
  await collectGarbage();
  assert.equal((await readFile(blobPath(sharedKey))).toString(),"Shared physical file must survive");
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM blob_garbage WHERE storage_key=$1",[sharedKey],
  )).rows[0].n,1,"Garbage must remain queued while another Tenant holds a reference");
  await pool.query(
    "DELETE FROM messages WHERE mailbox_id=$1 AND raw_message=$2",[hogwartsMailboxId,sharedKey],
  );
  await collectGarbage();
  assert.equal((await readFile(blobPath(sharedKey))).toString(),"Shared physical file must survive");
  const other=await inspect(degrassiId);
  assert.equal(other.json().blob_ownership.exclusively_referenced>=1,true);
  assert.equal(other.json().blob_ownership.queued_but_still_referenced>=1,true);
  assert.equal(other.json().blob_ownership.physical_files_verified,false);
  await pool.query(
    "DELETE FROM messages WHERE mailbox_id=$1 AND raw_message=$2",[degrassiMailboxId,sharedKey],
  );
  await collectGarbage();
  await assert.rejects(()=>readFile(blobPath(sharedKey)),{code:"ENOENT"});
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM blob_garbage WHERE storage_key=$1",[sharedKey],
  )).rows[0].n,0,"Queue entry is removed after the last reference is gone");
});

test("an interrupted blocked review resumes only its missing immutable checkpoints", async () => {
  const { previewTenantDeletion } = await import(
    "../packages/database/src/tenant-deletion-preflight.js"
  );
  const { recordTenantDeletionReview } = await import(
    "../packages/database/src/tenant-deletion-audit.js"
  );
  const { resumeBlockedTenantDeletionReview } = await import(
    "../packages/database/src/tenant-deletion-review-checkpoints.js"
  );
  const { createHash } = await import("node:crypto");
  const preview = await previewTenantDeletion(hogwartsId);
  assert.ok(preview);
  const created = await recordTenantDeletionReview(platform.id, preview!);
  assert.ok(created);
  const operationId = created!.id;
  const snapshot = (await pool.query(
    "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",
    [operationId],
  )).rows[0].preflight_snapshot;
  const evidence = {
    counts:snapshot.counts,
    ...(snapshot.inventory_fingerprint ? { inventory_fingerprint:snapshot.inventory_fingerprint } : {}),
    foreign_key_dependency_count:snapshot.foreign_key_dependency_count,
    independent_external_transmission_copies:
      snapshot.independent_external_transmission_copies,
  };
  const digest = createHash("sha256")
    .update(JSON.stringify(evidence)).digest("hex");
  await pool.query(
    "INSERT INTO tenant_deletion_review_checkpoints" +
      "(operation_id,step,result,evidence_sha256) VALUES($1,'inventory','observed',$2)",
    [operationId,digest],
  );

  // Simulate a process restart after only the first durable checkpoint.
  const resumed = await resumeBlockedTenantDeletionReview(hogwartsId,operationId);
  assert.equal(resumed.completed_review_steps,3);
  assert.equal(resumed.newly_recorded_steps,2);
  assert.equal(resumed.deletion_authorised,false);
  const repeated = await resumeBlockedTenantDeletionReview(hogwartsId,operationId);
  assert.equal(repeated.newly_recorded_steps,0);
  const concurrent = await Promise.all([
    resumeBlockedTenantDeletionReview(hogwartsId,operationId),
    resumeBlockedTenantDeletionReview(hogwartsId,operationId),
  ]);
  assert.deepEqual(concurrent.map((r)=>r.newly_recorded_steps),[0,0]);
  const audit = await pool.query(
    "SELECT step,result FROM tenant_deletion_review_checkpoints" +
    " WHERE operation_id=$1 ORDER BY step",
    [operationId],
  );
  assert.deepEqual(audit.rows.map((r: any)=>[r.step,r.result]),[
    ["blob_classification","observed"],
    ["inventory","observed"],
    ["safety_gate","blocked"],
  ]);
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM tenant_deletion_blob_cleanup WHERE operation_id=$1",
    [operationId],
  )).rows[0].n,0);
  assert.equal((await pool.query(
    "SELECT state FROM tenant_deletion_operations WHERE id=$1",[operationId],
  )).rows[0].state,"blocked");
});


test("deletion inventory fingerprint detects same-count message replacement and remains non-authorising", async () => {
  const url = "/api/v1/admin/namespaces/" + hogwartsId + "/deletion-preflight";
  const read = async () => {
    const response = await api.inject({url,headers:platformHeaders()});
    assert.equal(response.statusCode,200,response.body);
    return response.json();
  };
  const old = (await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,"+
    "gen_random_uuid()::text,0) RETURNING id",[hogwartsMailboxId],
  )).rows[0].id as string;
  const baseline=await read();
  await pool.query("DELETE FROM messages WHERE id=$1",[old]);
  await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,"+
    "gen_random_uuid()::text,0)",[hogwartsMailboxId],
  );
  const changed=await read();
  assert.equal(changed.counts.messages,baseline.counts.messages);
  assert.notEqual(changed.inventory_fingerprint.digest,baseline.inventory_fingerprint.digest);
  assert.equal(changed.inventory_fingerprint.complete_manifest,false);
  assert.equal(changed.deletion_authorised,false);
  assert.equal(changed.preview_only,true);
});

test("blocked review resume logs idempotent matching and stale inventory, never authorising deletion", async () => {
  const path = "/api/v1/admin/namespaces/" + hogwartsId + "/deletion-reviews";
  const read = async (url: string) => api.inject({
    method:"POST",url,headers:platformHeaders(),payload:{},
  });
  const initial = await read(path);
  assert.equal(initial.statusCode,201,initial.body);
  const id = initial.json().id as string;
  assert.equal(initial.json().freshness.outcome,"fingerprint_match");
  assert.equal(initial.json().freshness.deletion_authorised,false);

  const resumeUrl=path + "/" + id + "/resume";
  const repeat=await read(resumeUrl);
  assert.equal(repeat.statusCode,200,repeat.body);
  assert.equal(repeat.json().freshness.outcome,"fingerprint_match");
  assert.equal(repeat.json().freshness.newly_recorded_observation,false);

  const oldMessage=(await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,"+
    "gen_random_uuid()::text,0) RETURNING id",[hogwartsMailboxId],
  )).rows[0].id as string;
  const firstChanged=await read(resumeUrl);
  assert.equal(firstChanged.statusCode,200,firstChanged.body);
  assert.equal(firstChanged.json().freshness.outcome,"fingerprint_stale");
  assert.equal(firstChanged.json().freshness.inventory_fingerprint_match,false);
  assert.equal(firstChanged.json().freshness.complete_manifest,false);
  assert.equal(firstChanged.json().freshness.deletion_authorised,false);

  const sameRetry=await read(resumeUrl);
  assert.equal(sameRetry.json().freshness.outcome,"fingerprint_stale");
  assert.equal(sameRetry.json().freshness.newly_recorded_observation,false);

  // Count is the same as at the first changed observation, but the
  // resource identity differs. That must produce another stale digest.
  await pool.query("DELETE FROM messages WHERE id=$1",[oldMessage]);
  await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,"+
    "gen_random_uuid()::text,0)",[hogwartsMailboxId],
  );
  const replaced=await read(resumeUrl);
  assert.equal(replaced.json().freshness.outcome,"fingerprint_stale");
  assert.equal(replaced.json().freshness.newly_recorded_observation,true);
  const records=await pool.query(
    "SELECT outcome,observed_digest FROM tenant_deletion_review_revalidations"+
    " WHERE operation_id=$1 ORDER BY id",[id],
  );
  assert.equal(records.rowCount,3);
  assert.deepEqual(records.rows.map((row: any)=>row.outcome),[
    "fingerprint_match","fingerprint_stale","fingerprint_stale",
  ]);
  assert.notEqual(records.rows[1].observed_digest,records.rows[2].observed_digest);
  await assert.rejects(
    () => pool.query(
      "UPDATE tenant_deletion_review_revalidations SET outcome='unverifiable' WHERE operation_id=$1",
      [id],
    ),/append-only/,
  );
  const wrong=await read("/api/v1/admin/namespaces/"+degrassiId+"/deletion-reviews/"+id+"/resume");
  assert.equal(wrong.statusCode,404,wrong.body);
  const tenant=await api.inject({
    method:"POST",url:resumeUrl,headers:operatorHeaders(),payload:{},
  });
  assert.equal(tenant.statusCode,403);
  const noCsrf=await api.inject({
    method:"POST",url:resumeUrl,headers:{cookie:platformCookie},payload:{},
  });
  assert.equal(noCsrf.statusCode,403);
  const saved=(await pool.query(
    "SELECT state,preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",[id],
  )).rows[0];
  assert.equal(saved.state,"blocked");
  assert.equal(saved.preflight_snapshot.inventory_fingerprint.complete_manifest,false);
});

test("a legacy blocked review without fingerprint cannot be mistaken for fresh", async () => {
  const {previewTenantDeletion}=await import("../packages/database/src/tenant-deletion-preflight.js");
  const preview=await previewTenantDeletion(hogwartsId);
  assert.ok(preview);
  const legacySnapshot={
    preview_only:true,complete_manifest:false,counts:preview!.counts,
    blob_ownership:preview!.blob_ownership,blockers:preview!.blockers,
    foreign_key_dependency_count:preview!.foreign_key_dependencies.length,
    independent_external_transmission_copies:preview!.independent_external_transmission_copies,
  };
  const id=(await pool.query(
    "INSERT INTO tenant_deletion_operations(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)"+
    " VALUES(gen_random_uuid(),$1,$2,\x27blocked\x27,$3,$4::jsonb) RETURNING id",
    [hogwartsId,"Hogwarts",platform.id,JSON.stringify(legacySnapshot)],
  )).rows[0].id as string;
  const res=await api.inject({method:"POST",
    url:"/api/v1/admin/namespaces/"+hogwartsId+"/deletion-reviews/"+id+"/resume",
    headers:platformHeaders(),payload:{},
  });
  assert.equal(res.statusCode,200,res.body);
  assert.equal(res.json().freshness.outcome,"unverifiable");
  assert.equal(res.json().freshness.deletion_authorised,false);
  assert.equal(res.json().freshness.inventory_fingerprint_match,false);
  assert.equal((await pool.query(
    "SELECT count(*)::int AS total FROM tenant_deletion_review_revalidations"+
    " WHERE operation_id=$1 AND outcome=\x27unverifiable\x27",[id],
  )).rows[0].total,1);
});


test("FK graph preflight detects schema drift without allowing deletion", async () => {
  const url="/api/v1/admin/namespaces/"+hogwartsId+"/deletion-preflight";
  const baseline=await api.inject({url,headers:platformHeaders()});
  assert.equal(baseline.statusCode,200,baseline.body);
  assert.equal(baseline.json().schema_dependencies.schema_contract_matched,true);
  const classifier=await import("../packages/database/src/tenant-deletion-schema-graph.js");
  const fake=classifier.classifyTenantForeignKeys([{
    parent:"tenant_namespaces",child:"unexpected_tenant_writer",
    constraint:"unexpected_tenant_writer_fkey",deleteAction:"c",
    columns:"FOREIGN KEY(namespace_id) REFERENCES tenant_namespaces(id) ON DELETE CASCADE",
  }]);
  assert.equal(fake.schema_contract_matched,false);
  assert.ok(fake.unknown_constraints.some((edge: any)=>
    edge.child==="unexpected_tenant_writer"));
  assert.equal(fake.destructive_plan_approved,false);

  await pool.query(
    "CREATE TABLE unexpected_tenant_writer ("+
    "id uuid PRIMARY KEY, namespace_id uuid NOT NULL REFERENCES tenant_namespaces(id))",
  );
  try {
    const drift=await api.inject({url,headers:platformHeaders()});
    assert.equal(drift.statusCode,200,drift.body);
    const data=drift.json();
    assert.equal(data.schema_dependencies.schema_contract_matched,false);
    assert.ok(data.schema_dependencies.unknown_constraints.some((edge: any)=>
      edge.child==="unexpected_tenant_writer"));
    assert.ok(data.blockers.some((v: string)=>v.includes("Schema dependency contract drift")));
    assert.equal(data.complete_manifest,false);
    assert.equal(data.deletion_authorised,false);
  } finally {
    await pool.query("DROP TABLE IF EXISTS unexpected_tenant_writer");
  }
  const restored=await api.inject({url,headers:platformHeaders()});
  assert.equal(restored.statusCode,200,restored.body);
  assert.equal(restored.json().schema_dependencies.schema_contract_matched,true);
});

test("blocked review freshness rejects unknown schema changes even if resource identities stay constant", async () => {
  const path="/api/v1/admin/namespaces/"+hogwartsId+"/deletion-reviews";
  const review=await api.inject({method:"POST",url:path,headers:platformHeaders(),payload:{}});
  assert.equal(review.statusCode,201,review.body);
  assert.equal(review.json().freshness.outcome,"fingerprint_match");
  const id=review.json().id as string;
  const resume=()=>api.inject({
    method:"POST",url:path+"/"+id+"/resume",
    headers:platformHeaders(),payload:{},
  });
  const baseline=await resume();
  assert.equal(baseline.statusCode,200,baseline.body);
  assert.equal(baseline.json().freshness.outcome,"fingerprint_match");
  await pool.query(
    "CREATE TABLE schema_drift_review ("+
    "id uuid PRIMARY KEY, namespace_id uuid REFERENCES tenant_namespaces(id))",
  );
  try {
    const drift=await resume();
    assert.equal(drift.statusCode,200,drift.body);
    assert.equal(drift.json().freshness.outcome,"unverifiable");
    assert.equal(drift.json().freshness.deletion_authorised,false);
    assert.equal(drift.json().freshness.newly_recorded_observation,true);
    const repeated=await resume();
    assert.equal(repeated.json().freshness.outcome,"unverifiable");
    assert.equal(repeated.json().freshness.newly_recorded_observation,false);
  } finally {
    await pool.query("DROP TABLE IF EXISTS schema_drift_review");
  }
  const restored=await resume();
  assert.equal(restored.statusCode,200,restored.body);
  assert.equal(restored.json().freshness.outcome,"fingerprint_match");
  assert.equal(restored.json().freshness.newly_recorded_observation,false);
  const audit=await pool.query(
    "SELECT outcome FROM tenant_deletion_review_revalidations"+
    " WHERE operation_id=$1 ORDER BY id",[id],
  );
  assert.deepEqual(audit.rows.map((v: any)=>v.outcome),[
    "fingerprint_match","unverifiable",
  ]);
  assert.equal((await pool.query(
    "SELECT state FROM tenant_deletion_operations WHERE id=$1",[id],
  )).rows[0].state,"blocked");
});

test("row ownership ledger preserves external mailbox links and protects audit records", async () => {
  const url="/api/v1/admin/namespaces/"+hogwartsId+"/deletion-preflight";
  const get = async () => {
    const response=await api.inject({url,headers:platformHeaders()});
    assert.equal(response.statusCode,200,response.body);
    return response.json();
  };
  const before=await get();
  assert.equal(before.row_ownership.version,2);
  assert.equal(before.row_ownership.complete_manifest,false);
  assert.equal(before.row_ownership.deletion_authorised,false);
  assert.equal(before.row_ownership.sampled_families.length,17);
  assert.equal(before.row_ownership.bounded_complete,true);
  assert.ok(before.row_ownership.sampled_families.some((x:any)=>
    x.family==="namespace_admin_audit" && x.disposition==="retain_audit"));
  assert.equal(before.row_ownership.sampled_families.find((x:any)=>
    x.family==="mailboxes").observed_rows,before.counts.tenant_accounts);
  assert.match(before.row_ownership.digest,/^[a-f0-9]{64}$/);

  // A global policy is deliberately outside Hogwarts ownership, but points
  // to one of its mailboxes: removing that account would break global mail.
  const policyId=(await pool.query(
    "INSERT INTO email_policies(id,address,namespace_id,submission_mailbox_id,"+
    "lifecycle,reply_mode,owner_ref) VALUES(gen_random_uuid(),"+
    "'external-preserve@example.test',NULL,$1,'active','monitored','global-policy') RETURNING id",
    [hogwartsMailboxId],
  )).rows[0].id as string;
  try {
    const after=await get();
    assert.equal(after.row_ownership.external_dependencies.external_email_policy_mailbox_links,
      before.row_ownership.external_dependencies.external_email_policy_mailbox_links+1);
    assert.notEqual(after.row_ownership.digest,before.row_ownership.digest);
    assert.ok(after.blockers.some((v:string)=>v.includes("External account and resource references")));
    assert.equal(after.deletion_authorised,false);
    assert.equal(after.row_ownership.complete_manifest,false);
    assert.equal(after.row_ownership.shared_platform_records_preserved,true);
    assert.equal(JSON.stringify(after.row_ownership).includes(hogwartsMailboxId),false);
    assert.equal(JSON.stringify(after.row_ownership).includes(policyId),false);
    assert.equal(JSON.stringify(after.row_ownership).includes("global-policy"),false);
  } finally {
    await pool.query("DELETE FROM email_policies WHERE id=$1",[policyId]);
  }
  const cleaned=await get();
  assert.equal(cleaned.row_ownership.digest,before.row_ownership.digest);
});

test("blocked review becomes stale when a global policy links a Tenant mailbox", async () => {
  const path="/api/v1/admin/namespaces/"+hogwartsId+"/deletion-reviews";
  const review=await api.inject({method:"POST",url:path,headers:platformHeaders(),payload:{}});
  assert.equal(review.statusCode,201,review.body);
  assert.equal(review.json().freshness.outcome,"fingerprint_match");
  const id=review.json().id as string;
  const persisted=(await pool.query(
    "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",[id],
  )).rows[0].preflight_snapshot;
  assert.equal(persisted.row_ownership.complete_manifest,false);
  assert.equal(persisted.row_ownership.sampled_families.length,17);
  assert.ok((await pool.query(
    "SELECT count(*)::int AS total FROM tenant_deletion_resource_events"+
    " WHERE operation_id=$1 AND resource_type='rows_mailboxes'",[id],
  )).rows[0].total===1);

  const policyId=(await pool.query(
    "INSERT INTO email_policies(id,address,namespace_id,submission_mailbox_id,"+
    "lifecycle,reply_mode,owner_ref) VALUES(gen_random_uuid(),"+
    "'review-external-policy@example.test',NULL,$1,'active','monitored','external') RETURNING id",
    [hogwartsMailboxId],
  )).rows[0].id as string;
  const resume=()=>api.inject({
    method:"POST",url:path+"/"+id+"/resume",
    headers:platformHeaders(),payload:{},
  });
  try {
    const stale=await resume();
    assert.equal(stale.statusCode,200,stale.body);
    assert.equal(stale.json().freshness.outcome,"fingerprint_stale");
    assert.equal(stale.json().freshness.deletion_authorised,false);
    const repeated=await resume();
    assert.equal(repeated.json().freshness.newly_recorded_observation,false);
    assert.equal(repeated.json().freshness.outcome,"fingerprint_stale");
  } finally {
    await pool.query("DELETE FROM email_policies WHERE id=$1",[policyId]);
  }
  const restored=await resume();
  assert.equal(restored.statusCode,200,restored.body);
  assert.equal(restored.json().freshness.outcome,"fingerprint_match");
  assert.equal(restored.json().freshness.newly_recorded_observation,false);
  const after=(await pool.query(
    "SELECT state,preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",[id],
  )).rows[0];
  assert.equal(after.state,"blocked");
  assert.deepEqual(after.preflight_snapshot.row_ownership,persisted.row_ownership);
});

test("isolated deletion coordinator commits scoped SQL, preserves another Tenant, resumes blob cleanup", async () => {
  const {
    executeIsolatedTenantDeletionForTests,
    resumeIsolatedTenantBlobCleanupForTests,
  }=await import("../packages/database/src/tenant-deletion-execution.js");
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {readFile}=await import("node:fs/promises");
  await assert.rejects(
    ()=>executeIsolatedTenantDeletionForTests(hogwartsId,platform.id,"Hogwarts"),
    /disabled outside dedicated tests/,
  );
  // Test-only process gate, plus verified server-side _test DB name.
  process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION="1";
  try {
    const owner=await createAccount("end-to-end-owner",undefined,"admin.internal");
    const tenant=await api.inject({
      method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
      payload:{name:"Disposable Deletion School",initialAdminAccountId:owner.id},
    });
    assert.equal(tenant.statusCode,201,tenant.body);
    const id=tenant.json().id as string;
    const domain=await api.inject({
      method:"POST",url:"/api/v1/admin/restricted-domains",headers:platformHeaders(),
      payload:{namespaceId:id,domain:"deletion.integration",riskAcknowledged:true},
    });
    assert.equal(domain.statusCode,201,domain.body);
    const mailbox=await api.inject({
      method:"POST",url:"/api/v1/admin/tenant-mailboxes",headers:platformHeaders(),
      payload:{namespaceId:id,email:"mail@deletion.integration"},
    });
    assert.equal(mailbox.statusCode,201,mailbox.body);
    const account=mailbox.json().id as string;
    const key=await writeBlob(Buffer.from("Tenant-only raw message"));
    const attachment=await writeBlob(Buffer.from("Tenant-only attachment"));
    const otherKey=await writeBlob(Buffer.from("Other Tenant independent copy"));
    const inserted=await pool.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
      "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
      "gen_random_uuid(),$1,gen_random_uuid()::text,'source@test','source@test',"+
      "'test','','','{}'::jsonb,$2,10) RETURNING id",[account,key],
    );
    await pool.query(
      "INSERT INTO attachments(id,message_id,filename,content_type,content_disposition,"+
      "size_bytes,storage_key) VALUES(gen_random_uuid(),$1,'a','text/plain','attachment',1,$2)",
      [inserted.rows[0].id,attachment],
    );
    const physicalCheck=await import("../packages/database/src/tenant-deletion-physical-manifest.js");
    const {link,rename,symlink,unlink}=await import("node:fs/promises");
    const initialManifest=await physicalCheck.verifyTenantPhysicalManifest(id);
    assert.equal(initialManifest.verified_for_test_execution,true);
    assert.equal(initialManifest.present_files,2);
    // One key per page crosses two page boundaries and must preserve the
    // exact digest and sharing classification of the full snapshot.
    const smallPages=await physicalCheck.verifyTenantPhysicalManifest(id,{pageSize:1});
    assert.equal(smallPages.referenced_blob_keys,2);
    assert.equal(smallPages.complete_keyset_scan,true);
    assert.equal(smallPages.bounded_complete,true);
    assert.equal(smallPages.digest,initialManifest.digest);
    assert.equal(smallPages.present_files,initialManifest.present_files);
    assert.equal(smallPages.cross_tenant_shared_files,0);
    assert.equal(initialManifest.complete_production_manifest,false);
    const txClient=await pool.connect();
    try {
      await txClient.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      const txWitness=await physicalCheck.verifyTenantPhysicalManifest(id,{
        pageSize:1,client:txClient,
      });
      assert.equal(txWitness.verified_for_test_execution,true);
      assert.equal(txWitness.digest,initialManifest.digest);
      // The scanner must not commit or close the caller's transaction.
      const txState=await txClient.query("SELECT current_setting('transaction_isolation') AS iso");
      assert.equal(txState.rows[0].iso,"repeatable read");
      await txClient.query("ROLLBACK");
    } finally {
      txClient.release();
    }
    const held=blobPath(attachment)+".held";
    await rename(blobPath(attachment),held);
    try {
      const missing=await physicalCheck.verifyTenantPhysicalManifest(id);
      assert.equal(missing.missing_files,1);
      assert.equal(missing.verified_for_test_execution,false);
    } finally {
      await rename(held,blobPath(attachment));
    }
    await rename(blobPath(attachment),held);
    await symlink(held,blobPath(attachment));
    try {
      const unsafe=await physicalCheck.verifyTenantPhysicalManifest(id);
      assert.equal(unsafe.unsafe_files,1);
      assert.equal(unsafe.verified_for_test_execution,false);
    } finally {
      await unlink(blobPath(attachment));
      await rename(held,blobPath(attachment));
    }
    const hardlinkAlias=blobPath(attachment)+".hlp243-hardlink-test";
    await link(blobPath(attachment),hardlinkAlias);
    try {
      const hardlinked=await physicalCheck.verifyTenantPhysicalManifest(id);
      assert.equal(hardlinked.unsafe_files,1);
      assert.equal(hardlinked.verified_for_test_execution,false);
    } finally {
      await unlink(hardlinkAlias);
    }
    const independent=await pool.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
      "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
      "gen_random_uuid(),$1,gen_random_uuid()::text,'source@test','source@test',"+
      "'independent','','','{}'::jsonb,$2,10) RETURNING id",[degrassiMailboxId,otherKey],
    );
    await assert.rejects(
      ()=>executeIsolatedTenantDeletionForTests(id,platform.id,"Disposable Deletion School"),
      /must be fenced/,
    );
    const {prepareTenantDeletionFence}=await import("../packages/database/src/tenant-deletion-fence.js");
    await prepareTenantDeletionFence(id,platform.id,"Disposable Deletion School");
    await assert.rejects(
      ()=>executeIsolatedTenantDeletionForTests(id,operator.id,"Disposable Deletion School"),
      /Active Platform Admin required/,
    );
    const outcome=await executeIsolatedTenantDeletionForTests(id,platform.id,
      "Disposable Deletion School");
    assert.equal(outcome.state,"test_db_committed");
    const relational=(await pool.query(
      "SELECT preflight_snapshot->'relational_plan' AS policy" +
      " FROM tenant_deletion_operations WHERE id=$1",
      [outcome.operation_id],
    )).rows[0].policy;
    assert.equal(relational.relational_disposition_complete,true);
    assert.equal(relational.relation_count,43);
    assert.equal(relational.production_deletion_authorised,false);
    assert.equal(outcome.deleted.tenant,1);
    assert.equal(outcome.deleted.messages,1);
    assert.equal(outcome.queued_blobs,2);
    const manifest=(await pool.query(
      "SELECT preflight_snapshot->'physical_manifest' AS m" +
      " FROM tenant_deletion_operations WHERE id=$1",[outcome.operation_id],
    )).rows[0].m;
    const {verifiedPhysicalKeysMatch}=await import(
      "../packages/database/src/tenant-deletion-execution.js");
    assert.equal(verifiedPhysicalKeysMatch([key,attachment],manifest),true);
    assert.equal(verifiedPhysicalKeysMatch([key,otherKey],manifest),false,
      "Same-count foreign blob substitution must not pass");
    assert.equal(verifiedPhysicalKeysMatch([key,key],manifest),false,
      "Duplicated keys must not pass");
    for(const table of ["tenant_namespaces","accounts"]) {
      const query=table==="accounts"?
        "SELECT count(*)::int AS n FROM accounts WHERE namespace_id=$1":
        "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1";
      assert.equal((await pool.query(query,[id])).rows[0].n,0);
    }
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM messages WHERE id=$1",[independent.rows[0].id],
    )).rows[0].n,1,"Other Tenant's independent copy must survive");
    assert.equal((await readFile(blobPath(otherKey))).toString(),
      "Other Tenant independent copy");
    assert.equal((await readFile(blobPath(key))).toString(),"Tenant-only raw message");
    const counts=await pool.query(
      "SELECT resource_type,observed_count FROM tenant_deletion_resource_events"+
      " WHERE operation_id=$1 AND event_kind='test_deleted'",[outcome.operation_id],
    );
    assert.ok(counts.rows.some((r:any)=>r.resource_type==="messages"&&r.observed_count===1));
    assert.equal((await pool.query(
      "SELECT observed_count FROM tenant_deletion_resource_events WHERE operation_id=$1"+
      " AND event_kind='test_cascade_observed' AND resource_type='attachments'",
      [outcome.operation_id],
    )).rows[0].observed_count,1);
    await assert.rejects(
      ()=>resumeIsolatedTenantBlobCleanupForTests(outcome.operation_id,{failAfter:1}),
      /Injected cleanup interruption/,
    );
    const mid=(await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_blob_cleanup"+
      " WHERE operation_id=$1 AND status='completed'",[outcome.operation_id],
    )).rows[0].n;
    assert.equal(mid,1);
    // Simulate process loss after the remaining unlink but before its
    // completion COMMIT; the durable unlink-intent allows safe reconciliation.
    await assert.rejects(
      ()=>resumeIsolatedTenantBlobCleanupForTests(outcome.operation_id,{failAfterUnlink:0}),
      /Injected crash after filesystem unlink/,
    );
    const intent=(await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_blob_cleanup"+
      " WHERE operation_id=$1 AND status='unlink_intent'",[outcome.operation_id],
    )).rows[0].n;
    assert.equal(intent,1);
    const retries=await Promise.all([
      resumeIsolatedTenantBlobCleanupForTests(outcome.operation_id),
      resumeIsolatedTenantBlobCleanupForTests(outcome.operation_id),
    ]);
    assert.ok(retries.every(r=>r.state==="test_completed"));
    assert.equal(retries.reduce((total,r)=>total+r.completed,0),1,
      "Concurrent retries must process the remaining blob exactly once");
    const replay=await resumeIsolatedTenantBlobCleanupForTests(outcome.operation_id);
    assert.equal(replay.completed,0,"Completed cleanup should be idempotent");
    for(const deletedKey of [key,attachment])
      await assert.rejects(()=>readFile(blobPath(deletedKey)),{code:"ENOENT"});
    assert.equal((await readFile(blobPath(otherKey))).toString(),
      "Other Tenant independent copy");
    assert.equal((await pool.query(
      "SELECT state FROM tenant_deletion_operations WHERE id=$1",[outcome.operation_id],
    )).rows[0].state,"test_completed");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_resource_events WHERE"+
      " operation_id=$1 AND event_kind='test_blob_completed'",[outcome.operation_id],
    )).rows[0].n,1);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_resource_events WHERE"+
      " operation_id=$1 AND event_kind='test_blob_reconciled_missing'"+
      " AND storage_key_sha256 IS NOT NULL",[outcome.operation_id],
    )).rows[0].n,1);
    assert.equal((await pool.query(
      "SELECT prior_intent FROM tenant_deletion_resource_events WHERE"+
      " operation_id=$1 AND event_kind='test_blob_reconciled_missing'"+
      " AND storage_key_sha256 IS NOT NULL",[outcome.operation_id],
    )).rows[0].prior_intent,true);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_resource_events WHERE"+
      " operation_id=$1 AND event_kind='test_blob_unlink_intent'"+
      " AND storage_key_sha256 IS NOT NULL",[outcome.operation_id],
    )).rows[0].n,3);
    assert.ok((await pool.query(
      "SELECT finished_at FROM tenant_deletion_execution_checkpoints"+
      " WHERE operation_id=$1",[outcome.operation_id],
    )).rows[0].finished_at);
  } finally {
    delete process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION;
  }
});

test("isolated coordinator fails closed on cross-scope links and rolls back partial SQL", async () => {
  const {executeIsolatedTenantDeletionForTests}=await import(
    "../packages/database/src/tenant-deletion-execution.js");
  const {prepareTenantDeletionFence,releaseTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {readFile}=await import("node:fs/promises");
  process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION="1";
  try {
    const owner=await createAccount("rollback-owner",undefined,"admin.internal");
    const created=await api.inject({
      method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
      payload:{name:"Rollback Tenant School",initialAdminAccountId:owner.id},
    });
    assert.equal(created.statusCode,201,created.body);
    const id=created.json().id as string;
    const domain=await api.inject({
      method:"POST",url:"/api/v1/admin/restricted-domains",headers:platformHeaders(),
      payload:{namespaceId:id,domain:"rollback.integration",riskAcknowledged:true},
    });
    assert.equal(domain.statusCode,201,domain.body);
    const mailbox=await api.inject({
      method:"POST",url:"/api/v1/admin/tenant-mailboxes",headers:platformHeaders(),
      payload:{namespaceId:id,email:"capture@rollback.integration"},
    });
    assert.equal(mailbox.statusCode,201,mailbox.body);
    const account=mailbox.json().id as string;
    const key=await writeBlob(Buffer.from("preserve on failed DB transaction"));
    const saved=(await pool.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
      "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
      "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,$2,10) RETURNING id",
      [account,key],
    )).rows[0].id as string;

    // Cross-Tenant/global reference must block before any deletion.
    const foreign=(await pool.query(
      "INSERT INTO email_policies(id,address,submission_mailbox_id,lifecycle,"+
      "reply_mode,owner_ref) VALUES(gen_random_uuid(),'preserve-foreign@global.invalid',"+
      "$1,'active','monitored','external') RETURNING id",[account],
    )).rows[0].id as string;
    await prepareTenantDeletionFence(id,platform.id,"Rollback Tenant School");
    await assert.rejects(
      ()=>executeIsolatedTenantDeletionForTests(id,platform.id,"Rollback Tenant School"),
      /external preservation checks/,
    );
    await pool.query("DELETE FROM email_policies WHERE id=$1",[foreign]);
    await assert.rejects(
      ()=>executeIsolatedTenantDeletionForTests(id,platform.id,"Rollback Tenant School",
        {failAfterFamily:"messages"}),
      /Injected database-phase interruption/,
    );
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM messages WHERE id=$1",[saved],
    )).rows[0].n,1,"A mid-phase error rolls back all database deletions");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_operations WHERE namespace_id=$1"+
      " AND state<>'blocked'",[id],
    )).rows[0].n,0,"Failed transaction leaves no committed operation");
    assert.equal((await readFile(blobPath(key))).toString(),
      "preserve on failed DB transaction");
    await releaseTenantDeletionFence(id,platform.id,"Rollback Tenant School");
    assert.equal((await pool.query(
      "SELECT disabled_at FROM tenant_namespaces WHERE id=$1",[id],
    )).rows[0].disabled_at,null,"Fence release restores Tenant");
  } finally {
    delete process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION;
  }
});

test("scheduled retention preserves fenced Tenant resources but still expires unrelated accounts", async () => {
  const {cleanup}=await import("../packages/database/src/messages.js");
  const {prepareTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  const make=async(name:string,domain:string)=>{
    const owner=await createAccount("retention-"+name,undefined,"admin.internal");
    const created=await api.inject({
      method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
      payload:{name,initialAdminAccountId:owner.id},
    });
    assert.equal(created.statusCode,201,created.body);
    const id=created.json().id as string;
    const restricted=await api.inject({
      method:"POST",url:"/api/v1/admin/restricted-domains",headers:platformHeaders(),
      payload:{namespaceId:id,domain,riskAcknowledged:true},
    });
    assert.equal(restricted.statusCode,201,restricted.body);
    const mailbox=await api.inject({
      method:"POST",url:"/api/v1/admin/tenant-mailboxes",headers:platformHeaders(),
      payload:{namespaceId:id,email:"capture@"+domain},
    });
    assert.equal(mailbox.statusCode,201,mailbox.body);
    return {id,mailboxId:mailbox.json().id as string};
  };
  const fenced=await make("Retention Fence School","retention-fenced.integration");
  const control=await make("Retention Control School","retention-control.integration");
  const message=async(mailboxId:string)=> (await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,"+
    "gen_random_uuid()::text,0) RETURNING id",[mailboxId],
  )).rows[0].id as string;
  const protectedMessage=await message(fenced.mailboxId);
  const expiredMessage=await message(control.mailboxId);
  await pool.query(
    "UPDATE accounts SET expires_at=now()-interval '1 day' WHERE id=ANY($1::uuid[])",
    [[fenced.mailboxId,control.mailboxId]],
  );
  await prepareTenantDeletionFence(fenced.id,platform.id,"Retention Fence School");
  await cleanup();
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM messages WHERE id=$1",
    [protectedMessage])).rows[0].n,1);
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM accounts WHERE id=$1",
    [fenced.mailboxId])).rows[0].n,1);
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM messages WHERE id=$1",
    [expiredMessage])).rows[0].n,0);
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM accounts WHERE id=$1",
    [control.mailboxId])).rows[0].n,0);
});

test("fenced Tenant blocks credential auth and direct SQL message/account deletion",async()=>{
  const {authenticate}=await import("../packages/database/src/accounts.js");
  const {authenticateApiKey,createApiKey}=await import(
    "../packages/database/src/api-keys.js");
  const {prepareTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  const owner=await createAccount("fenced-access-owner",undefined,"admin.internal");
  const response=await api.inject({
    method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
    payload:{name:"Fence Authentication School",initialAdminAccountId:owner.id},
  });
  assert.equal(response.statusCode,201,response.body);
  const id=response.json().id as string;
  const domain=await api.inject({
    method:"POST",url:"/api/v1/admin/restricted-domains",headers:platformHeaders(),
    payload:{namespaceId:id,domain:"fenced-auth.integration",riskAcknowledged:true},
  });
  assert.equal(domain.statusCode,201,domain.body);
  const mailbox=await api.inject({
    method:"POST",url:"/api/v1/admin/tenant-mailboxes",headers:platformHeaders(),
    payload:{namespaceId:id,email:"capture@fenced-auth.integration"},
  });
  assert.equal(mailbox.statusCode,201,mailbox.body);
  const account=mailbox.json();
  const key=await createApiKey(account.id,"fence-preexisting-key");
  const {writeBlob}=await import("../packages/mail/src/storage.js");
  const raw=await writeBlob(Buffer.from("fenced protected message"));
  const msg=(await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,$2,10) RETURNING id",
    [account.id,raw],
  )).rows[0].id;
  assert.equal(await authenticate(account.user,account.pass),account.id);
  assert.ok(await authenticateApiKey(key.api_key));
  const bearer=await import("../packages/database/src/mailbox-test-sessions.js");
  const simulator=await import("../packages/database/src/provider-simulator.js");
  const launch=await bearer.createMailboxTestSession(platform.id,account.id);
  const exchanged=await bearer.exchangeMailboxTestSession(launch.id,launch.launchToken);
  await simulator.setSimulatorSettings(account.id,true,false);
  const simCredential=await simulator.createSimulatorCredential(account.id,"before-fence","api","unavailable");
  assert.ok(await bearer.authenticateMailboxTestSession(launch.id,exchanged.secret));
  assert.ok(await simulator.authenticateSimulatorCredential(simCredential.credential,"api"));
  assert.ok(await simulator.simulatorDecision(simCredential.id,"api"));
  await prepareTenantDeletionFence(id,platform.id,"Fence Authentication School");
  assert.equal(await authenticate(account.user,account.pass),null);
  assert.equal(await authenticateApiKey(key.api_key),null);
  assert.equal(await bearer.authenticateMailboxTestSession(launch.id,exchanged.secret),null);
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM tenant_deletion_credential_denials"+
    " WHERE session_id=$1 AND kind='bearer_rejected'",[launch.id],
  )).rows[0].n,1);
  // A direct SQL writer can no longer change scoped message content,
  // storage identities, simulator settings or account authority after
  // the fence. Earlier migrations guarded only ownership-column changes.
  await assert.rejects(
    () => pool.query("UPDATE messages SET subject='forged after fence' WHERE id=$1",[msg]),
    /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query("UPDATE messages SET raw_message=$2 WHERE id=$1",[msg,raw]),
    /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1",[account.id]),
    /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query("UPDATE provider_simulator_settings SET api_enabled=false WHERE mailbox_id=$1",[account.id]),
    /fenced for deletion preparation/,
  );
  await assert.rejects(
    () => pool.query("TRUNCATE tenant_deletion_authority_events"),
    /TRUNCATE|truncate|denied/,
  );
  // The different Tenant remains writable: the fence must not become global.
  const other=(await pool.query(
    "SELECT id FROM accounts WHERE id=$1",[degrassiMailboxId],
  )).rows[0];
  assert.ok(other,"Non-fenced control account exists");
  await pool.query("UPDATE accounts SET email_address=email_address WHERE id=$1",[degrassiMailboxId]);
  // The failed bearer use stays auditable while the Tenant write fence holds.
  assert.equal(await simulator.authenticateSimulatorCredential(simCredential.credential,"api"),null);
  assert.equal(await simulator.simulatorDecision(simCredential.id,"api"),null);
  const {listMessages}=await import("../packages/database/src/messages.js");
  const hidden=await listMessages(account.id,{q:"",subject:"",from:"",to:"",page:1,limit:10});
  assert.equal(hidden.total,0);
  await pool.query("DELETE FROM sessions WHERE mailbox_id=$1",[account.id]);
  await assert.rejects(()=>pool.query("DELETE FROM messages WHERE id=$1",[msg]),
    /Fenced Tenant records cannot be deleted/);
  await assert.rejects(()=>pool.query("DELETE FROM accounts WHERE id=$1",[account.id]),
    /Fenced Tenant records cannot be deleted/);
  // Foreign-key RESTRICT can reject a populated Tenant even before our
  // explicit root-delete trigger. Verify the trigger with an empty Tenant.
  await assert.rejects(()=>pool.query("DELETE FROM tenant_namespaces WHERE id=$1",[id]),
    /Fenced Tenant records cannot be deleted|violates RESTRICT/);
  const empty=(await pool.query(
    "INSERT INTO tenant_namespaces(id,name,disabled_at,deletion_fenced_at,"+
    "deletion_fence_was_active) VALUES(gen_random_uuid(),$1,now(),now(),false) RETURNING id",
    ["Fenced root trigger fixture"],
  )).rows[0].id as string;
  await assert.rejects(()=>pool.query("DELETE FROM tenant_namespaces WHERE id=$1",[empty]),
    /Fenced Tenant records cannot be deleted/);
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM messages WHERE id=$1",[msg]))
    .rows[0].n,1);
});

test("blob retirement serializes in-flight writer and rejects reuse after unlink",async()=>{
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {collectGarbage}=await import("../packages/database/src/messages.js");
  const {readFile}=await import("node:fs/promises");
  const key=await writeBlob(Buffer.from("pending writer must be preserved"));
  const writer=await pool.connect();
  let started=false;
  try {
    await writer.query("BEGIN");
    const id=(await writer.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
      "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
      "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,$2,10) RETURNING id",
      [degrassiMailboxId,key],
    )).rows[0].id;
    // Queue admission now serialises on the same advisory lock as the
    // in-flight writer. Start it concurrently instead of awaiting it before
    // committing the transaction holding that lock (a self-inflicted wait).
    const cleanup=pool.query(
      "INSERT INTO blob_garbage(storage_key) VALUES($1) ON CONFLICT DO NOTHING",
      [key],
    ).then(()=>collectGarbage());
    started=true;
    // Releasing the writer lock lets the queue admission inspect any newly
    // committed preservation evidence before the collector runs.
    await writer.query("COMMIT");
    await cleanup;
    assert.equal((await readFile(blobPath(key))).toString(),
      "pending writer must be preserved");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM blob_retired_keys WHERE storage_key=$1",[key],
    )).rows[0].n,0);
    await pool.query("DELETE FROM messages WHERE id=$1",[id]);
    await collectGarbage();
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM blob_retired_keys WHERE storage_key=$1",[key],
    )).rows[0].n,1);
    await assert.rejects(()=>readFile(blobPath(key)),{code:"ENOENT"});
    await assert.rejects(()=>pool.query(
      "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
      "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
      "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,$2,10)",
      [degrassiMailboxId,key],
    ),/Storage key is retired, held, or queued for removal/);
  } finally {
    if(!started)await writer.query("ROLLBACK").catch(()=>{});
    writer.release();
  }
});

test("retained shared blob becomes collectible after its last owner disappears",async()=>{
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {readFile}=await import("node:fs/promises");
  const {collectGarbage}=await import("../packages/database/src/messages.js");
  const {resumeIsolatedTenantBlobCleanupForTests}=await import(
    "../packages/database/src/tenant-deletion-execution.js");
  const key=await writeBlob(Buffer.from("shared last-owner cleanup"));
  const id=(await pool.query(
    "INSERT INTO messages(id,mailbox_id,preview_token,mail_from,from_header,"+
    "subject,text_body,html_body,headers,raw_message,size_bytes) VALUES("+
    "gen_random_uuid(),$1,gen_random_uuid()::text,'x','x','x','','','{}'::jsonb,$2,10) RETURNING id",
    [degrassiMailboxId,key],
  )).rows[0].id;
  const op=(await pool.query(
    "INSERT INTO tenant_deletion_operations(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)"+
    " VALUES(gen_random_uuid(),$1,'Retained test fixture','test_db_committed',$2,'{}'::jsonb) RETURNING id",
    [hogwartsId,platform.id],
  )).rows[0].id;
  await pool.query(
    "INSERT INTO tenant_deletion_execution_checkpoints(operation_id,resource_counts)"+
    " VALUES($1,'{}'::jsonb)",[op],
  );
  await pool.query(
    "INSERT INTO tenant_deletion_blob_cleanup(operation_id,storage_key,status)"+
    " VALUES($1,$2,'retained_referenced')",[op,key],
  );
  process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION="1";
  try {
    const state=await resumeIsolatedTenantBlobCleanupForTests(op);
    assert.equal(state.state,"test_completed_with_retained");
    assert.equal(state.retained,1);
    const stored=(await pool.query(
      "SELECT resource_counts->>'retained_blobs' AS retained FROM tenant_deletion_execution_checkpoints"+
      " WHERE operation_id=$1",[op],
    )).rows[0];
    assert.equal(stored.retained,"1");
    assert.equal((await readFile(blobPath(key))).toString(),"shared last-owner cleanup");
    // Simulate a second crash-interrupted operation: GC must not depend on
    // the historical operation having reached test_completed_with_retained.
    const pendingOp=(await pool.query(
      "INSERT INTO tenant_deletion_operations"+
      "(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)"+
      " VALUES(gen_random_uuid(),$1,'Retained pending fixture','test_cleanup_pending',$2,'{}'::jsonb) RETURNING id",
      [hogwartsId,platform.id],
    )).rows[0].id;
    await pool.query(
      "INSERT INTO tenant_deletion_blob_cleanup(operation_id,storage_key,status)"+
      " VALUES($1,$2,'retained_referenced')",[pendingOp,key],
    );
    await pool.query("DELETE FROM messages WHERE id=$1",[id]);
    assert.equal(await collectGarbage(),1);
    await assert.rejects(()=>readFile(blobPath(key)),{code:"ENOENT"});
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM blob_retired_keys WHERE storage_key=$1",[key],
    )).rows[0].n,1);
    assert.equal((await pool.query(
      "SELECT status FROM tenant_deletion_blob_cleanup WHERE operation_id=$1 AND storage_key=$2",
      [op,key],
    )).rows[0].status,"retained_referenced");
    // Original test-deletion outcome stays immutable. Later generic GC adds
    // separate terminal evidence, never a fabricated executor unlink.
    const finalAudit=await pool.query(
      "SELECT event_kind,storage_key_sha256 FROM tenant_deletion_resource_events"+
      " WHERE operation_id=$1 AND event_kind='test_blob_gc_finalised'",
      [op],
    );
    assert.equal(finalAudit.rowCount,1);
    assert.equal(finalAudit.rows[0].storage_key_sha256,
      (await import("node:crypto")).createHash("sha256").update(key).digest("hex"));
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_resource_events"+
      " WHERE operation_id=$1 AND event_kind='test_blob_gc_finalised'",[pendingOp],
    )).rows[0].n,1,"A crash-interrupted operation must receive its eventual GC evidence");
    assert.equal(await collectGarbage(),0);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_resource_events"+
      " WHERE operation_id=$1 AND event_kind='test_blob_gc_finalised'",[op],
    )).rows[0].n,1);
    assert.equal((await pool.query(
      "SELECT state FROM tenant_deletion_operations WHERE id=$1",[op],
    )).rows[0].state,"test_completed_with_retained");
  } finally {
    delete process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION;
  }
});

test("historical orphan sweep cannot unlink unknown blobs across a Tenant fence",async()=>{
  const {writeBlob,blobPath}=await import("../packages/mail/src/storage.js");
  const {readFile,utimes}=await import("node:fs/promises");
  const {cleanup}=await import("../packages/database/src/messages.js");
  const {prepareTenantDeletionFence,releaseTenantDeletionFence}=
    await import("../packages/database/src/tenant-deletion-fence.js");
  const owner=await createAccount("orphan-fence-owner",undefined,"admin.internal");
  const tenant=await api.inject({
    method:"POST",url:"/api/v1/admin/namespaces",headers:platformHeaders(),
    payload:{name:"Historical Orphan Fence School",initialAdminAccountId:owner.id},
  });
  assert.equal(tenant.statusCode,201,tenant.body);
  const id=tenant.json().id as string;
  const key=await writeBlob(Buffer.from("Unattributed historical data, do not unlink while fenced"));
  const aged=new Date(Date.now()-4*86400000);
  await utimes(blobPath(key),aged,aged);
  // Simulate an orphan sweeper already holding its critical section.
  // Tenant fencing must not commit while that worker could still unlink.
  const worker=await pool.connect();
  let sweepLockHeld=false;
  try {
    await worker.query(
      "SELECT pg_advisory_lock(hashtextextended('hlp243-orphan-sweep',243061))",
    );
    sweepLockHeld=true;
    let prepared=false;
    const racing=prepareTenantDeletionFence(
      id,platform.id,"Historical Orphan Fence School",
    ).then(result=>{prepared=true;return result;});
    try {
      await new Promise<void>(resolve=>setTimeout(resolve,120));
      assert.equal(prepared,false,
        "Tenant fence cannot commit while orphan-file unlink critical section is held");
    } finally {
      await worker.query(
        "SELECT pg_advisory_unlock(hashtextextended('hlp243-orphan-sweep',243061))",
      );
      sweepLockHeld=false;
    }
    assert.equal((await racing).fenced,true);
  }finally {
    if(sweepLockHeld)
      await worker.query(
        "SELECT pg_advisory_unlock(hashtextextended('hlp243-orphan-sweep',243061))",
      ).catch(()=>{});
    worker.release();
  }
  try {
    const outcome=await cleanup();
    assert.equal(outcome.orphans,0);
    assert.match((await readFile(blobPath(key))).toString(),/Unattributed historical data/);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM blob_garbage WHERE storage_key=$1",[key],
    )).rows[0].n,0,"No retirement or queue intent is generated while fenced");
  }finally {
    await releaseTenantDeletionFence(id,platform.id,"Historical Orphan Fence School");
  }
  // Another independent Tenant may remain fenced by an earlier test.
  // Releasing this one fence must NOT restart the sweep globally while any
  // other fenced Tenant still needs historical files preserved.
  const otherFences=Number((await pool.query(
    "SELECT count(*)::int AS n FROM tenant_namespaces" +
    " WHERE deletion_fenced_at IS NOT NULL",
  )).rows[0].n);
  await cleanup();
  if(otherFences>0)
    assert.match((await readFile(blobPath(key))).toString(),/Unattributed historical data/);
  else
    await assert.rejects(()=>readFile(blobPath(key)),{code:"ENOENT"});
});

test("explicit orphan queue persists intent before unlink and retries crash without losing audit",async()=>{
  const {writeBlob,blobPath,removeBlob}=await import("../packages/mail/src/storage.js");
  const {readFile,utimes}=await import("node:fs/promises");
  const {cleanup,collectGarbage}=await import("../packages/database/src/messages.js");
  const {retireBlobIfUnreferenced}=await import("../packages/database/src/blob-retirement.js");
  const addRetained=async(key:string)=>{
    const op=(await pool.query(
      "INSERT INTO tenant_deletion_operations"+
      "(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)"+
      " VALUES(gen_random_uuid(),$1,'Orphan crash fixture','test_cleanup_pending',$2,'{}'::jsonb) RETURNING id",
      [hogwartsId,platform.id],
    )).rows[0].id as string;
    await pool.query(
      "INSERT INTO tenant_deletion_blob_cleanup(operation_id,storage_key,status)"+
      " VALUES($1,$2,'retained_referenced')",[op,key],
    );
    return op;
  };
  const auditCount=async(op:string)=>Number((await pool.query(
    "SELECT count(*)::int AS n FROM tenant_deletion_resource_events"+
    " WHERE operation_id=$1 AND event_kind='test_blob_gc_finalised'",[op],
  )).rows[0].n);
  // A physically old retained key receives deliberate retirement intent
  // before unlink. Automatic age-based orphan scanning is suspended while
  // ANY Tenant remains fenced, but explicit queued GC remains crash safe.
  const swept=await writeBlob(Buffer.from("old unqueued retained blob"));
  const sweptOp=await addRetained(swept);
  const aged=new Date(Date.now()-3*86400000);
  await utimes(blobPath(swept),aged,aged);
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM blob_garbage WHERE storage_key=$1",[swept],
  )).rows[0].n,0);
  assert.equal(await retireBlobIfUnreferenced(
    swept,{queueForCleanup:true},
  ),"retired");
  assert.equal(await collectGarbage(),1);
  await assert.rejects(()=>readFile(blobPath(swept)),{code:"ENOENT"});
  assert.equal(await auditCount(sweptOp),1);
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM blob_garbage WHERE storage_key=$1",[swept],
  )).rows[0].n,0);

  // Simulate a process dying after the tombstone+outbox commit and unlink,
  // but before its audit transaction. A later GC must still find the queued
  // key, reconcile ENOENT, and write the previously missing terminal event.
  const interrupted=await writeBlob(Buffer.from("crash after orphan unlink"));
  const interruptedOp=await addRetained(interrupted);
  assert.equal(await retireBlobIfUnreferenced(interrupted,{queueForCleanup:true}),"retired");
  assert.equal((await pool.query(
    "SELECT count(*)::int AS n FROM blob_garbage WHERE storage_key=$1",[interrupted],
  )).rows[0].n,1,"Crash recovery intent must persist before unlink");
  await removeBlob(interrupted);
  assert.equal(await auditCount(interruptedOp),0);
  assert.equal(await collectGarbage(),1);
  assert.equal(await auditCount(interruptedOp),1);
  assert.equal(await collectGarbage(),0);
  assert.equal(await auditCount(interruptedOp),1);
});

test("historical actor and Tenant references survive FK nulling and audits stay immutable",async()=>{
  const actor=await createAccount("audit-preservation-actor",undefined,"admin.internal");
  const event=(await pool.query(
    "INSERT INTO namespace_admin_events(actor_id,namespace_id,action,object_type,object_ref,result)"+
    " VALUES($1,$2,'test.historical','tenant','archive','observed') RETURNING id",
    [actor.id,hogwartsId],
  )).rows[0].id;
  const registration=(await pool.query(
    "INSERT INTO domain_registration_audit(actor_id,namespace_id,domain,domain_category,"+
    "risk_class,risk_acknowledged,tld_snapshot)"+
    " VALUES($1,$2,'historic.example.invalid','restricted','unreserved',true,'invalid') RETURNING id",
    [actor.id,hogwartsId],
  )).rows[0].id;
  const op=(await pool.query(
    "INSERT INTO tenant_deletion_operations(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)"+
    " VALUES(gen_random_uuid(),$1,'Historical audit test','blocked',$2,'{}'::jsonb) RETURNING id",
    [hogwartsId,actor.id],
  )).rows[0].id;
  const review=(await pool.query(
    "INSERT INTO tenant_deletion_review_revalidations(operation_id,actor_id,observed_digest,outcome)"+
    " VALUES($1,$2,repeat('a',64),'fingerprint_match') RETURNING id",
    [op,actor.id],
  )).rows[0].id;
  await pool.query("DELETE FROM accounts WHERE id=$1",[actor.id]);
  const eventRow=(await pool.query(
    "SELECT actor_id,actor_id_at_event,namespace_id_at_event FROM namespace_admin_events"+
    " WHERE id=$1",[event],
  )).rows[0];
  assert.equal(eventRow.actor_id,null);
  assert.equal(eventRow.actor_id_at_event,actor.id);
  assert.equal(eventRow.namespace_id_at_event,hogwartsId);
  await assert.rejects(()=>pool.query(
    "UPDATE namespace_admin_events SET actor_id_at_event=gen_random_uuid() WHERE id=$1",
    [event],
  ),/Historical audit identity snapshots are immutable/);
  const d=(await pool.query(
    "SELECT actor_id_at_event,namespace_id_at_event FROM domain_registration_audit WHERE id=$1",
    [registration],
  )).rows[0];
  assert.equal(d.actor_id_at_event,actor.id);
  assert.equal(d.namespace_id_at_event,hogwartsId);
  await assert.rejects(()=>pool.query(
    "UPDATE domain_registration_audit SET namespace_id_at_event=gen_random_uuid() WHERE id=$1",
    [registration],
  ),/Historical audit identity snapshots are immutable/);
  const initiator=(await pool.query(
    "SELECT initiated_by,initiated_by_at_event FROM tenant_deletion_operations WHERE id=$1",
    [op],
  )).rows[0];
  assert.equal(initiator.initiated_by,null);
  assert.equal(initiator.initiated_by_at_event,actor.id);
  await assert.rejects(()=>pool.query(
    "UPDATE tenant_deletion_operations SET initiated_by_at_event=gen_random_uuid() WHERE id=$1",
    [op],
  ),/Historical audit identity snapshots are immutable/);
  const rev=(await pool.query(
    "SELECT actor_id,actor_id_at_event FROM tenant_deletion_review_revalidations WHERE id=$1",
    [review],
  )).rows[0];
  assert.equal(rev.actor_id,null);
  assert.equal(rev.actor_id_at_event,actor.id);
  await assert.rejects(()=>pool.query(
    "UPDATE tenant_deletion_review_revalidations SET outcome='fingerprint_stale' WHERE id=$1",
    [review],
  ),/immutable/);
});

test("TRUNCATE cannot bypass database Tenant deletion and audit guards",async()=>{
  await assert.rejects(()=>pool.query("TRUNCATE TABLE blob_garbage"),
    /Tenant-scoped TRUNCATE is prohibited/);
  await assert.rejects(()=>pool.query("TRUNCATE TABLE tenant_deletion_operations CASCADE"),
    /Tenant-scoped TRUNCATE is prohibited/);
});
