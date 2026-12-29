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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-signup-"));
process.env.INTERNAL_MAIL_DOMAINS =
  "sampleApp.internal,sampleSchool.internal,sampleTravel.internal,freemail.example,cloudmail.internal";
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

test("web signup exposes the configured internal domain pool", async () => {
  const response = await api.inject({ url: "/api/v1/signup-domains" });
  assert.equal(response.statusCode, 200);
  assert.equal(response.json().enabled, true);
  assert.deepEqual(response.json().domains, [
    "sampleApp.internal",
    "sampleSchool.internal",
    "sampleTravel.internal",
    "freemail.example",
    "cloudmail.internal",
  ]);
});

test("web signup provisions the explicitly selected configured domain", async () => {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/signup",
    payload: { requestor: "web", domain: "freemail.example" },
  });
  assert.equal(response.statusCode, 201);
  assert.equal(response.json().domain, "freemail.example");
  assert.match(response.json().user, /@freemail\.example$/);
});

test("web signup without a domain keeps random assignment inside the configured pool", async () => {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/signup",
    payload: { requestor: "web" },
  });
  assert.equal(response.statusCode, 201);
  assert.ok(
    [
      "sampleApp.internal",
      "sampleSchool.internal",
      "sampleTravel.internal",
      "freemail.example",
      "cloudmail.internal",
    ].includes(response.json().domain),
  );
});

test("web signup rejects an unconfigured domain", async () => {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/signup",
    payload: { requestor: "web", domain: "gmail.com" },
  });
  assert.equal(response.statusCode, 400);
});
