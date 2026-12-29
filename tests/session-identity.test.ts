/** HLP-382: a page stays bound to the session it was loaded with. */
import "dotenv/config";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  mkdtemp,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  after,
  before,
  test,
} from "node:test";

if (
  !process.env.TEST_DATABASE_URL ||
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("Refusing to reset a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-session-identity-"));
process.env.SMTP_REQUIRE_TLS = "false";
process.env.PUBLIC_SIGNUP_ENABLED = "true";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
});
after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

async function account(role?: "platform_admin" | "tenant_admin") {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: `hlp382-${randomUUID().slice(0, 8)}` },
  });
  assert.equal(created.statusCode, 201);
  const body = created.json();
  if (role)
    await pool.query("UPDATE accounts SET role=$2 WHERE id=$1", [body.id, role]);
  return {
    id: body.id as string,
    csrf: body.csrf as string,
    cookie: String(created.headers["set-cookie"]).split(";")[0],
  };
}

async function assertStillSignedIn(cookie: string, id: string) {
  const session = await api.inject({
    url: "/api/v1/session",
    headers: { cookie },
  });
  assert.equal(session.statusCode, 200);
  assert.equal(session.json().mailboxId, id);
}

test("a stale page cannot read, write or sign out under the replacement session", async () => {
  const a = await account();
  const b = await account();
  const stale = { cookie: b.cookie, "x-csrf-token": a.csrf };
  const requests = [
    { method: "GET", url: "/api/v1/session" },
    { method: "GET", url: "/api/v1/me" },
    { method: "GET", url: "/api/v1/messages" },
    { method: "GET", url: "/api/v1/directory" },
    { method: "GET", url: "/api/v1/api-keys" },
    { method: "DELETE", url: "/api/v1/messages" },
    { method: "DELETE", url: "/api/v1/session" },
  ] as const;
  for (const request of requests) {
    const response = await api.inject({ ...request, headers: stale });
    assert.equal(response.statusCode, 403, `${request.method} ${request.url}`);
    assert.equal(response.json().error, "Session changed");
  }
  await assertStillSignedIn(b.cookie, b.id);
});

test("admin roles are bound too, and admin sign-out needs the live CSRF value", async () => {
  for (const [role, url] of [
    ["platform_admin", "/api/v1/admin/overview"],
    ["tenant_admin", "/api/v1/tenant-admin/tenants"],
  ] as const) {
    const a = await account(role);
    const b = await account(role);
    const stale = await api.inject({
      url,
      headers: { cookie: b.cookie, "x-csrf-token": a.csrf },
    });
    assert.equal(stale.statusCode, 403, url);
    assert.equal(stale.json().error, "Session changed");

    for (const headers of [
      { cookie: b.cookie },
      { cookie: b.cookie, "x-csrf-token": a.csrf },
    ]) {
      const denied = await api.inject({
        method: "DELETE",
        url: "/api/v1/admin/session",
        headers,
      });
      assert.equal(denied.statusCode, 403);
    }
    await assertStillSignedIn(b.cookie, b.id);

    const own = await api.inject({
      method: "DELETE",
      url: "/api/v1/admin/session",
      headers: { cookie: b.cookie, "x-csrf-token": b.csrf },
    });
    assert.equal(own.statusCode, 204);
  }
});

test("matching, unbound and expired requests keep their existing behaviour", async () => {
  const a = await account();
  const matching = await api.inject({
    url: "/api/v1/me",
    headers: { cookie: a.cookie, "x-csrf-token": a.csrf },
  });
  assert.equal(matching.statusCode, 200);
  await assertStillSignedIn(a.cookie, a.id);

  await pool.query("DELETE FROM sessions WHERE mailbox_id=$1", [a.id]);
  const ended = await api.inject({
    url: "/api/v1/me",
    headers: { cookie: a.cookie, "x-csrf-token": a.csrf },
  });
  assert.equal(ended.statusCode, 401);
});
