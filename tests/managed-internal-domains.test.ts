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

if (
  !process.env.TEST_DATABASE_URL ||
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test")
)
  throw new Error("Dedicated _test database required");
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(
  join(tmpdir(), "sandbox-domain-registration-"),
);
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal,legacy.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "true";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount, createManagedExternalAccount } =
  await import("../packages/database/src/accounts.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();
let cookie = "",
  csrf = "",
  tenantId = "";
const headers = () => ({ cookie, "x-csrf-token": csrf });
const post = async (
  url: string,
  payload: unknown,
  h: Record<string, string> = headers(),
) =>
  await api.inject({
    method: "POST",
    url,
    headers: h,
    payload: payload as any,
  });

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  const admin = await createAccount("domain-test", undefined, "admin.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
  const login = await post(
    "/api/v1/session",
    { user: admin.user, pass: admin.pass },
    { cookie: "", "x-csrf-token": "" },
  );
  assert.equal(login.statusCode, 200);
  cookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;
});
after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("Platform Admin adds an immediately usable reserved internal domain with no Tenant", async () => {
  const forbidden = await post(
    "/api/v1/admin/internal-domains",
    { domain: "mail-sandbox.internal" },
    { cookie },
  );
  assert.equal(forbidden.statusCode, 403);
  const created = await post("/api/v1/admin/internal-domains", {
    domain: "MAIL-SANDBOX.INTERNAL",
  });
  assert.equal(created.statusCode, 201);
  assert.equal(created.json().risk_class, "reserved");
  const visible = await api.inject("/api/v1/signup-domains");
  assert.ok(visible.json().domains.includes("mail-sandbox.internal"));
  assert.ok(visible.json().domains.includes("legacy.internal"));
  const mailbox = await post("/api/v1/admin/accounts", {
    domain: "mail-sandbox.internal",
  });
  assert.equal(mailbox.statusCode, 201);
  assert.match(mailbox.json().user, /@mail-sandbox\.internal$/);
  const listed = await api.inject({
    url: "/api/v1/admin/internal-domains",
    headers: { cookie },
  });
  assert.ok(
    listed
      .json()
      .managed.some((entry: any) => entry.domain === "mail-sandbox.internal"),
  );
  const same = await post("/api/v1/admin/internal-domains", {
    domain: "MAIL-SANDBOX.INTERNAL",
  });
  assert.equal(same.statusCode, 409);
});

test("delegated and unreserved domains must be explicitly acknowledged and audited", async () => {
  const publicRisk = await api.inject({
    url: "/api/v1/admin/domain-risk?domain=school.example",
    headers: { cookie },
  });
  assert.equal(publicRisk.statusCode, 200);
  assert.equal(publicRisk.json().riskClass, "delegated");
  const unknownRisk = await api.inject({
    url: "/api/v1/admin/domain-risk?domain=hogwarts.magic",
    headers: { cookie },
  });
  assert.equal(unknownRisk.json().riskClass, "unreserved");
  assert.equal(
    (await post("/api/v1/admin/internal-domains", { domain: "example.school" }))
      .statusCode,
    400,
  );
  const publicAdded = await post("/api/v1/admin/internal-domains", {
    domain: "example.school",
    riskAcknowledged: true,
  });
  assert.equal(publicAdded.statusCode, 201);
  const audit = await pool.query(
    "SELECT risk_class,risk_acknowledged,tld_snapshot FROM domain_registration_audit WHERE domain='example.school'",
  );
  assert.equal(audit.rows[0].risk_class, "delegated");
  assert.equal(audit.rows[0].risk_acknowledged, true);
  assert.match(audit.rows[0].tld_snapshot, /Version /);
  assert.equal(
    (
      await post("/api/v1/admin/internal-domains", {
        domain: "bad_label.internal",
        riskAcknowledged: true,
      })
    ).statusCode,
    400,
  );
});
test("tenant restriction uses same risk check and enforces both registry categories", async () => {
  const tenant = await post("/api/v1/admin/namespaces", { name: "Hogwarts" });
  assert.equal(tenant.statusCode, 201);
  tenantId = tenant.json().id;
  assert.equal(
    (
      await post("/api/v1/admin/restricted-domains", {
        namespaceId: tenantId,
        domain: "hogwarts.magic",
      })
    ).statusCode,
    400,
  );
  const created = await post("/api/v1/admin/restricted-domains", {
    namespaceId: tenantId,
    domain: "hogwarts.magic",
    riskAcknowledged: true,
  });
  assert.equal(created.statusCode, 201);
  assert.equal(
    (
      await post("/api/v1/admin/internal-domains", {
        domain: "hogwarts.magic",
        riskAcknowledged: true,
      })
    ).statusCode,
    409,
  );
  assert.equal(
    (
      await post("/api/v1/admin/restricted-domains", {
        namespaceId: tenantId,
        domain: "mail-sandbox.internal",
      })
    ).statusCode,
    409,
  );
  const parent = await createManagedExternalAccount("parent@gmail.com");
  assert.equal(parent.domain, "gmail.com");
});
test("concurrent managed-domain registration creates only one canonical record", async () => {
  const create = () =>
    post("/api/v1/admin/internal-domains", { domain: "concurrent.internal" });
  const results = await Promise.all([create(), create()]);
  assert.deepEqual(results.map((x) => x.statusCode).sort(), [201, 409]);
  const { rows } = await pool.query(
    "SELECT count(*)::int AS total FROM managed_internal_domains WHERE domain='concurrent.internal'",
  );
  assert.equal(rows[0].total, 1);
});
