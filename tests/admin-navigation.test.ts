import "dotenv/config";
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
  throw new Error(
    "Set TEST_DATABASE_URL to a dedicated database whose name ends in _test. Tests reset its schema.",
  );
if (
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("Refusing to reset a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-admin-navigation-"));
process.env.INTERNAL_MAIL_DOMAINS = "admin.internal";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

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

test("platform dashboard sign-out clears an already-expired session and is repeatable", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "admin-navigation-test" },
  });
  assert.equal(created.statusCode, 201);
  const account = created.json();
  const cookie = String(created.headers["set-cookie"]).split(";")[0];

  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    account.id,
  ]);
  await pool.query("DELETE FROM sessions WHERE mailbox_id=$1", [account.id]);

  const first = await api.inject({
    method: "DELETE",
    url: "/api/v1/admin/session",
    headers: { cookie },
  });
  assert.equal(first.statusCode, 204);
  assert.match(String(first.headers["set-cookie"]), /sandbox_session=;/);

  const second = await api.inject({
    method: "DELETE",
    url: "/api/v1/admin/session",
    headers: { cookie },
  });
  assert.equal(second.statusCode, 204);

  const restored = await api.inject({
    url: "/api/v1/session",
    headers: { cookie },
  });
  assert.equal(restored.statusCode, 401);
});

test("mailbox sign-out keeps CSRF protection for a live session", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "mailbox-live-signout-test" },
  });
  assert.equal(created.statusCode, 201);
  const account = created.json();
  const cookie = String(created.headers["set-cookie"]).split(";")[0];

  const missingCsrf = await api.inject({
    method: "DELETE",
    url: "/api/v1/session",
    headers: { cookie },
  });
  assert.equal(missingCsrf.statusCode, 403);

  const crossSite = await api.inject({
    method: "DELETE",
    url: "/api/v1/session",
    headers: { cookie, origin: "https://evil.test", "x-csrf-token": account.csrf },
  });
  assert.equal(crossSite.statusCode, 403);

  const signedOut = await api.inject({
    method: "DELETE",
    url: "/api/v1/session",
    headers: { cookie, "x-csrf-token": account.csrf },
  });
  assert.equal(signedOut.statusCode, 204);
  assert.match(String(signedOut.headers["set-cookie"]), /sandbox_session=;/);
});

test("mailbox sign-out clears stale session state after restart and is repeatable", async () => {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "mailbox-stale-signout-test" },
  });
  assert.equal(created.statusCode, 201);
  const account = created.json();
  const cookie = String(created.headers["set-cookie"]).split(";")[0];

  // Model a restart/recovery that invalidated server-side session state while the
  // browser still retains its cookie and stale CSRF value in memory.
  await pool.query("DELETE FROM sessions WHERE mailbox_id=$1", [account.id]);

  const stale = await api.inject({
    method: "DELETE",
    url: "/api/v1/session",
    headers: { cookie, "x-csrf-token": account.csrf },
  });
  assert.equal(stale.statusCode, 204);
  assert.match(String(stale.headers["set-cookie"]), /sandbox_session=;/);

  const repeated = await api.inject({
    method: "DELETE",
    url: "/api/v1/session",
    headers: { cookie },
  });
  assert.equal(repeated.statusCode, 204);

  const restored = await api.inject({
    url: "/api/v1/session",
    headers: { cookie },
  });
  assert.equal(restored.statusCode, 401);
});
