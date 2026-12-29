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
import net from "node:net";
import nodemailer from "nodemailer";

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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-reply-origin-"));
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const { createSmtp } = await import("../apps/smtp/src/server.js");

const app = await createApi();
const smtp = createSmtp();
let port = 0;

type Account = {
  id: string;
  user: string;
  pass: string;
  cookie: string;
  csrf: string;
};

let origin: Account;
let recipient: Account;
let replyTarget: Account;

const headers = (account: Account) => ({
  cookie: account.cookie,
  "x-csrf-token": account.csrf,
});

async function provision(): Promise<Account> {
  const response = await app.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: {},
  });
  assert.equal(response.statusCode, 201, response.body);
  const body = response.json();
  return {
    id: body.id,
    user: body.user,
    pass: body.pass,
    csrf: body.csrf,
    cookie: String(response.headers["set-cookie"]).split(";")[0],
  };
}

async function inboxMessage(mailboxId: string, subject: string) {
  const { rows } = await pool.query(
    `SELECT id,message_id_header,in_reply_to_header,references_header
     FROM messages
     WHERE mailbox_id=$1 AND folder='inbox' AND subject=$2
     ORDER BY received_at DESC,id DESC
     LIMIT 1`,
    [mailboxId, subject],
  );
  assert.ok(rows[0], `Expected Inbox message: ${subject}`);
  return rows[0];
}

async function reply(account: Account, messageId: string, body = "Reply body") {
  return app.inject({
    method: "POST",
    url: `/api/v1/messages/${messageId}/reply`,
    headers: headers(account),
    payload: { body },
  });
}

function smtpTransport(account: Account) {
  return nodemailer.createTransport({
    host: "127.0.0.1",
    port,
    secure: false,
    ignoreTLS: true,
    auth: { user: account.user, pass: account.pass },
  });
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  await new Promise<void>((resolve) => smtp.listen(0, "127.0.0.1", resolve));
  port = (smtp.server.address() as net.AddressInfo).port;
  origin = await provision();
  recipient = await provision();
  replyTarget = await provision();
});

after(async () => {
  await app.close();
  await new Promise<void>((resolve) => smtp.close(() => resolve()));
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("SMTP application From falls back to authenticated submitting sandbox account", async () => {
  const transport = smtpTransport(origin);
  const sent = await transport.sendMail({
    from: "ShortLink <notifications@shortlink.local>",
    to: recipient.user,
    subject: "SMTP provenance fallback",
    text: "Application-generated message",
  });
  transport.close();
  assert.match(sent.response ?? "", /250/);

  const original = await inboxMessage(recipient.id, "SMTP provenance fallback");
  const provenance = await pool.query(
    "SELECT mailbox_id FROM message_submission_origins WHERE message_id=$1",
    [original.id],
  );
  assert.equal(provenance.rows[0]?.mailbox_id, origin.id);

  const response = await reply(recipient, original.id, "SMTP reply works");
  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().recipient.id, origin.id);

  const delivered = await inboxMessage(
    origin.id,
    "Re: SMTP provenance fallback",
  );
  assert.equal(delivered.in_reply_to_header, original.message_id_header);
  assert.ok(
    String(delivered.references_header ?? "").includes(
      original.message_id_header,
    ),
  );
});

test("explicit no-reply sender does not fall back to authenticated submission origin", async () => {
  const transport = smtpTransport(origin);
  const sent = await transport.sendMail({
    from: "ShortLink <no-reply@shortlink.internal>",
    to: recipient.user,
    subject: "SMTP explicit no-reply",
    text: "This message must not acquire a reply target from SMTP authentication.",
  });
  transport.close();
  assert.match(sent.response ?? "", /250/);

  const original = await inboxMessage(recipient.id, "SMTP explicit no-reply");
  const response = await reply(recipient, original.id);
  assert.equal(response.statusCode, 409, response.body);
  assert.match(response.body, /marked as no-reply/i);
});

test("Reply-To sandbox account takes precedence over submission-origin fallback", async () => {
  const transport = smtpTransport(origin);
  const sent = await transport.sendMail({
    from: "Application <notify@example.invalid>",
    replyTo: replyTarget.user,
    to: recipient.user,
    subject: "Reply-To precedence",
    text: "Reply-To should win",
  });
  transport.close();
  assert.match(sent.response ?? "", /250/);

  const original = await inboxMessage(recipient.id, "Reply-To precedence");
  const response = await reply(recipient, original.id, "Direct Reply-To wins");
  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().recipient.id, replyTarget.id);
});

test("From sandbox account takes precedence over submission-origin fallback", async () => {
  const transport = smtpTransport(origin);
  const sent = await transport.sendMail({
    from: replyTarget.user,
    to: recipient.user,
    subject: "From precedence",
    text: "From should win when Reply-To is absent",
  });
  transport.close();
  assert.match(sent.response ?? "", /250/);

  const original = await inboxMessage(recipient.id, "From precedence");
  const response = await reply(recipient, original.id, "Direct From wins");
  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().recipient.id, replyTarget.id);
});

test("native HTTP API application From also falls back to authenticated API-key account", async () => {
  const keyResponse = await app.inject({
    method: "POST",
    url: "/api/v1/api-keys",
    headers: headers(origin),
    payload: { name: "reply-provenance-test" },
  });
  assert.equal(keyResponse.statusCode, 201, keyResponse.body);
  const apiKey = keyResponse.json().api_key;

  const sendResponse = await app.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${apiKey}` },
    payload: {
      from: "Sample-App <notifications@sampleApp.local>",
      to: [recipient.user],
      subject: "API provenance fallback",
      text: "API-generated message",
    },
  });
  assert.equal(sendResponse.statusCode, 200, sendResponse.body);
  assert.equal(sendResponse.json().data.internal_deliveries, 1);

  const original = await inboxMessage(recipient.id, "API provenance fallback");
  const response = await reply(recipient, original.id, "API reply works");
  assert.equal(response.statusCode, 201, response.body);
  assert.equal(response.json().recipient.id, origin.id);
});

test("message without direct sandbox address or authoritative origin remains non-replyable", async () => {
  const transport = smtpTransport(origin);
  const sent = await transport.sendMail({
    from: "Legacy App <legacy@example.invalid>",
    to: recipient.user,
    subject: "Missing provenance",
    text: "Simulate a historical row without authenticated-origin metadata",
  });
  transport.close();
  assert.match(sent.response ?? "", /250/);

  const original = await inboxMessage(recipient.id, "Missing provenance");
  await pool.query(
    "DELETE FROM message_submission_origins WHERE message_id=$1",
    [original.id],
  );

  const response = await reply(recipient, original.id);
  assert.equal(response.statusCode, 409, response.body);
  assert.match(response.body, /Reply target is not an active sandbox account/);
});
