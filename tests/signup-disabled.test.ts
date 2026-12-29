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
  throw new Error("TEST_DATABASE_URL is required");
if (!new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test"))
  throw new Error("Refusing to use a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(
  join(tmpdir(), "sandbox-signup-disabled-"),
);
process.env.PUBLIC_SIGNUP_ENABLED = "false";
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

test("shared deployment metadata does not advertise signup domains", async () => {
  const response = await api.inject({ url: "/api/v1/signup-domains" });
  assert.equal(response.statusCode, 200);
  assert.equal(response.json().enabled, false);
  assert.deepEqual(response.json().domains, []);
});

test("shared deployment rejects public account provisioning", async () => {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/signup",
    payload: { requestor: "web" },
  });
  assert.equal(response.statusCode, 403);
  assert.equal(response.json().error, "Public signup is disabled");
});

test("shared deployment also rejects legacy public account provisioning", async () => {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "legacy-client" },
  });
  assert.equal(response.statusCode, 403);
  assert.equal(response.json().error, "Public signup is disabled");
});
