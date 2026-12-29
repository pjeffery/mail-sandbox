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
process.env.DATA_DIR = await mkdtemp(
  join(tmpdir(), "sandbox-admin-provisioning-"),
);
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal,shortlink.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";
process.env.SMTP_PUBLIC_HOST = "standalone.example.test";

const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let admin: Awaited<ReturnType<typeof createAccount>>;
let cookie = "";
let csrf = "";

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  admin = await createAccount("test-bootstrap", undefined, "admin.internal");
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

test("ordinary public provisioning remains disabled while platform admin can create a mailbox", async () => {
  const blocked = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "anonymous" },
  });
  assert.equal(blocked.statusCode, 403);

  const created = await api.inject({
    method: "POST",
    url: "/api/v1/admin/accounts",
    headers: { cookie, "x-csrf-token": csrf },
    payload: {
      domain: "shortlink.internal",
      requestor: "shortlink-staging",
      version: "acceptance",
    },
  });
  assert.equal(created.statusCode, 201);
  const mailbox = created.json();
  assert.equal(mailbox.domain, "shortlink.internal");
  assert.equal(mailbox.role, "mailbox");
  assert.match(mailbox.user, /@shortlink\.internal$/);
  assert.equal(mailbox.smtp.host, "standalone.example.test");
  assert.ok(mailbox.pass.length >= 32);

  const stored = await pool.query(
    "SELECT role,password_hash,requestor,version FROM accounts WHERE id=$1",
    [mailbox.id],
  );
  assert.equal(stored.rows[0].role, "mailbox");
  assert.equal(stored.rows[0].requestor, "shortlink-staging");
  assert.equal(stored.rows[0].version, "acceptance");
  assert.notEqual(stored.rows[0].password_hash, mailbox.pass);
  assert.ok(!stored.rows[0].password_hash.includes(mailbox.pass));

  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: mailbox.user, pass: mailbox.pass },
  });
  assert.equal(login.statusCode, 200);

  const listed = await api.inject({
    url: "/api/v1/admin/accounts?q=shortlink-staging",
    headers: { cookie },
  });
  assert.equal(listed.statusCode, 200);
  assert.equal(listed.json().accounts.length, 1);
  assert.equal(listed.json().accounts[0].id, mailbox.id);
  assert.equal("pass" in listed.json().accounts[0], false);
});

test("platform mailbox creation is role- and CSRF-protected and validates domains", async () => {
  const missingCsrf = await api.inject({
    method: "POST",
    url: "/api/v1/admin/accounts",
    headers: { cookie },
    payload: { domain: "shortlink.internal" },
  });
  assert.equal(missingCsrf.statusCode, 403);

  const invalidDomain = await api.inject({
    method: "POST",
    url: "/api/v1/admin/accounts",
    headers: { cookie, "x-csrf-token": csrf },
    payload: { domain: "example.com" },
  });
  assert.equal(invalidDomain.statusCode, 400);
});
