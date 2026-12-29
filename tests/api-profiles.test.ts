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

const database = process.env.TEST_DATABASE_URL;
if (
  !database ||
  !new URL(database).pathname.endsWith("_test") ||
  database === process.env.DATABASE_URL
)
  throw new Error(
    "Set TEST_DATABASE_URL to a separate database ending in _test; its schema is reset",
  );

process.env.DATABASE_URL = database;
process.env.DATA_DIR = await mkdtemp(
  join(tmpdir(), "sandbox-api-profiles-test-"),
);
process.env.SMTP_HOST = "127.0.0.1";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
process.env.INTERNAL_MAIL_DOMAINS = "sampleApp.internal,freemail.example";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const app = await createApi();

let senderCookie = "";
let senderCsrf = "";
let senderMailbox = "";
let recipientMailbox = "";
let recipientEmail = "";
let secret = "";

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();

  for (let index = 0; index < 2; index++) {
    const response = await app.inject({
      method: "POST",
      url: "/api/v1/accounts",
      payload: {},
    });
    assert.equal(response.statusCode, 201, response.body);
    const account = response.json();
    if (index === 0) {
      senderMailbox = account.id;
      senderCookie = String(response.headers["set-cookie"]).split(";")[0];
      senderCsrf = account.csrf;
    } else {
      recipientMailbox = account.id;
      recipientEmail = account.user;
    }
  }

  const key = await app.inject({
    method: "POST",
    url: "/api/v1/api-keys",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload: { name: "profile-test" },
  });
  assert.equal(key.statusCode, 201, key.body);
  secret = key.json().api_key;
});

after(async () => {
  await app.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("submission profile registry advertises native and SMTP2GO adapters", async () => {
  const response = await app.inject({ url: "/api/v1/submission-profiles" });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(
    response
      .json()
      .profiles.map((profile: { id: string; endpoint: string }) => ({
        id: profile.id,
        endpoint: profile.endpoint,
      })),
    [
      { id: "mail_sandbox", endpoint: "/api/v1/send" },
      { id: "smtp2go", endpoint: "/v3/email/send" },
    ],
  );
});

test("native API uses bearer key and native payload shape", async () => {
  const response = await app.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${secret}` },
    payload: {
      from: "Sample-App <no-reply@sampleApp.internal>",
      reply_to: "Support <support@sampleApp.internal>",
      to: [recipientEmail],
      subject: "Native profile",
      text: "Provider-neutral payload",
      attachments: [
        {
          filename: "hello.txt",
          content_base64: "SGVsbG8=",
          content_type: "text/plain",
        },
      ],
    },
  });
  assert.equal(response.statusCode, 200, response.body);
  assert.equal(response.json().sandbox, true);
  assert.equal(response.json().data.status, "captured");
  assert.equal(response.json().data.recipients, 1);
  assert.equal(response.json().data.internal_deliveries, 1);

  const rows = await pool.query(
    "SELECT mailbox_id,subject,reply_to_header FROM messages WHERE subject=$1 ORDER BY mailbox_id",
    ["Native profile"],
  );
  assert.equal(rows.rowCount, 2);
  assert.ok(
    rows.rows.every((row) =>
      String(row.reply_to_header).includes("support@sampleApp.internal"),
    ),
  );
  assert.deepEqual(
    rows.rows.map((row) => row.mailbox_id).sort(),
    [senderMailbox, recipientMailbox].sort(),
  );
});

test("SMTP2GO adapter remains compatible with its header and payload", async () => {
  const response = await app.inject({
    method: "POST",
    url: "/v3/email/send",
    headers: { "x-smtp2go-api-key": secret },
    payload: {
      sender: "Sample-App <no-reply@sampleApp.internal>",
      to: [recipientEmail],
      subject: "SMTP2GO profile",
      text_body: "SMTP2GO-shaped payload",
    },
  });
  assert.equal(response.statusCode, 200, response.body);
  assert.equal(response.json().data.status, "captured");
  assert.equal(response.json().data.succeeded, 1);
});

test("payload and authentication shapes do not bleed between profiles", async () => {
  const smtp2goOnNative = await app.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${secret}` },
    payload: {
      sender: "a@example.test",
      to: ["b@example.test"],
      text_body: "wrong shape",
    },
  });
  assert.equal(smtp2goOnNative.statusCode, 400);

  const nativeOnSmtp2go = await app.inject({
    method: "POST",
    url: "/v3/email/send",
    headers: { "x-smtp2go-api-key": secret },
    payload: {
      from: "a@example.test",
      to: ["b@example.test"],
      text: "wrong shape",
    },
  });
  assert.equal(nativeOnSmtp2go.statusCode, 400);

  const wrongAuthForNative = await app.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { "x-smtp2go-api-key": secret },
    payload: {
      from: "a@example.test",
      to: ["b@example.test"],
      text: "wrong auth",
    },
  });
  assert.equal(wrongAuthForNative.statusCode, 401);
});
