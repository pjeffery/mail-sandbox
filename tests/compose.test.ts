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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-compose-"));
process.env.INTERNAL_MAIL_DOMAINS = "sender.internal,recipient.internal";
process.env.MAIL_DOMAIN = "sender.internal";
process.env.SMTP_HOST = "127.0.0.1";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let sender: any;
let recipient: any;
let senderCookie = "";
let senderCsrf = "";
let recipientCookie = "";
let recipientCsrf = "";
let originalRecipientMessageId = "";

async function provision(domain: string) {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/signup",
    payload: { requestor: "compose-test", domain },
  });
  assert.equal(created.statusCode, 201);
  const account = created.json();
  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: account.user, pass: account.pass },
  });
  assert.equal(login.statusCode, 200);
  return {
    account,
    cookie: String(login.headers["set-cookie"]).split(";")[0],
    csrf: login.json().csrf as string,
  };
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  const a = await provision("sender.internal");
  sender = a.account;
  senderCookie = a.cookie;
  senderCsrf = a.csrf;
  const b = await provision("recipient.internal");
  recipient = b.account;
  recipientCookie = b.cookie;
  recipientCsrf = b.csrf;
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("directory exposes active sandbox recipients but not the current account", async () => {
  assert.equal(
    (await api.inject({ url: "/api/v1/directory" })).statusCode,
    401,
  );
  const response = await api.inject({
    url: "/api/v1/directory",
    headers: { cookie: senderCookie },
  });
  assert.equal(response.statusCode, 200);
  const users = response.json().users;
  assert.equal(users.length, 1);
  assert.equal(users[0].id, recipient.id);
  assert.equal(users[0].email, recipient.user);
  assert.ok(!users.some((user: any) => user.id === sender.id));
});

test("signed-in user can update profile details", async () => {
  const before = await api.inject({
    url: "/api/v1/me",
    headers: { cookie: senderCookie },
  });
  assert.equal(before.statusCode, 200);
  const original = before.json();

  const withoutCsrf = await api.inject({
    method: "PATCH",
    url: "/api/v1/me",
    headers: { cookie: senderCookie },
    payload: { firstName: "Sam", lastName: "Sender" },
  });
  assert.equal(withoutCsrf.statusCode, 403);

  const updated = await api.inject({
    method: "PATCH",
    url: "/api/v1/me",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload: { firstName: "Sam", lastName: "Sender" },
  });
  assert.equal(updated.statusCode, 200, updated.body);
  assert.equal(updated.json().email, sender.user);
  assert.equal(updated.json().firstName, "Sam");
  assert.equal(updated.json().lastName, "Sender");

  const restored = await api.inject({
    method: "PATCH",
    url: "/api/v1/me",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload: {
      firstName: original.firstName,
      lastName: original.lastName,
    },
  });
  assert.equal(restored.statusCode, 200);
});

test("signed-in user changes web and SMTP password with current-password verification", async () => {
  const nextPassword = "correct-horse-battery-staple-2026";

  const wrongCurrent = await api.inject({
    method: "POST",
    url: "/api/v1/me/password",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload: {
      currentPassword: "definitely-not-the-current-password",
      newPassword: nextPassword,
    },
  });
  assert.equal(wrongCurrent.statusCode, 403);
  assert.equal(wrongCurrent.json().error, "Current password is incorrect");

  const changed = await api.inject({
    method: "POST",
    url: "/api/v1/me/password",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload: { currentPassword: sender.pass, newPassword: nextPassword },
  });
  assert.equal(changed.statusCode, 200, changed.body);
  assert.equal(changed.json().changed, true);

  const currentSessionStillWorks = await api.inject({
    url: "/api/v1/me",
    headers: { cookie: senderCookie },
  });
  assert.equal(currentSessionStillWorks.statusCode, 200);

  const oldLogin = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: sender.user, pass: sender.pass },
  });
  assert.equal(oldLogin.statusCode, 401);

  const newLogin = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: sender.user, pass: nextPassword },
  });
  assert.equal(newLogin.statusCode, 200);
  sender.pass = nextPassword;
});

test("browser compose requires CSRF and creates Sent and unread Inbox copies", async () => {
  const payload = {
    recipientId: recipient.id,
    subject: "Hello from the mailbox UI",
    body: "This message was composed inside Mail Sandbox.",
    attachments: [
      {
        filename: "compose-notes.txt",
        content_base64: Buffer.from("compose attachment").toString("base64"),
        content_type: "text/plain",
      },
    ],
  };
  assert.equal(
    (
      await api.inject({
        method: "POST",
        url: "/api/v1/messages/send",
        headers: { cookie: senderCookie },
        payload,
      })
    ).statusCode,
    403,
  );

  const sent = await api.inject({
    method: "POST",
    url: "/api/v1/messages/send",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload,
  });
  assert.equal(sent.statusCode, 201);
  assert.equal(sent.json().recipient.id, recipient.id);
  assert.equal(sent.json().recipient.email, recipient.user);

  const rows = (
    await pool.query(
      `SELECT id,mailbox_id,mail_from,from_header,subject,text_body,folder,is_read,submission_source,message_id_header
       FROM messages
       WHERE subject=$1
       ORDER BY mailbox_id`,
      [payload.subject],
    )
  ).rows;
  assert.equal(rows.length, 2);
  assert.deepEqual(
    new Set(rows.map((row) => row.mailbox_id)),
    new Set([sender.id, recipient.id]),
  );
  assert.ok(rows.every((row) => row.mail_from === sender.user));
  assert.ok(rows.every((row) => row.subject === payload.subject));
  assert.ok(rows.every((row) => row.text_body.includes(payload.body)));
  assert.ok(rows.every((row) => row.submission_source === "web"));

  const senderCopy = rows.find((row) => row.mailbox_id === sender.id);
  const recipientCopy = rows.find((row) => row.mailbox_id === recipient.id);
  assert.equal(senderCopy.folder, "sent");
  assert.equal(senderCopy.is_read, true);
  assert.equal(recipientCopy.folder, "inbox");
  assert.equal(recipientCopy.is_read, false);
  assert.ok(recipientCopy.message_id_header);
  originalRecipientMessageId = recipientCopy.id;

  const recipientMessage = await api.inject({
    url: `/api/v1/messages/${recipientCopy.id}`,
    headers: { cookie: recipientCookie },
  });
  assert.equal(recipientMessage.statusCode, 200);
  assert.equal(recipientMessage.json().attachments.length, 1);
  assert.equal(
    recipientMessage.json().attachments[0].filename,
    "compose-notes.txt",
  );
  const composeAttachment = await api.inject({
    url: `/api/v1/messages/${recipientCopy.id}/attachments/${recipientMessage.json().attachments[0].id}`,
    headers: { cookie: recipientCookie },
  });
  assert.equal(composeAttachment.statusCode, 200);
  assert.deepEqual(
    composeAttachment.rawPayload,
    Buffer.from("compose attachment"),
  );
  const textPreview = await api.inject({
    url: `/api/v1/messages/${recipientCopy.id}/attachments/${recipientMessage.json().attachments[0].id}/preview`,
    headers: { cookie: recipientCookie },
  });
  assert.equal(textPreview.statusCode, 415);

  const recipientRows = await pool.query(
    `SELECT count(*)
     FROM message_recipients r
     JOIN messages m ON m.id=r.message_id
     WHERE m.subject=$1 AND r.kind='envelope-recipient' AND r.address=$2`,
    [payload.subject, recipient.user],
  );
  assert.equal(Number(recipientRows.rows[0].count), 2);

  const senderSent = await api.inject({
    url: "/api/v1/messages?folder=sent",
    headers: { cookie: senderCookie },
  });
  assert.equal(senderSent.statusCode, 200);
  assert.ok(
    senderSent
      .json()
      .messages.some((message: any) => message.id === senderCopy.id),
  );
  const senderInbox = await api.inject({
    url: "/api/v1/messages?folder=inbox",
    headers: { cookie: senderCookie },
  });
  assert.ok(
    !senderInbox
      .json()
      .messages.some((message: any) => message.id === senderCopy.id),
  );
});

test("authenticated open and explicit mutation keep read state mailbox-local", async () => {
  const opened = await api.inject({
    url: `/api/v1/messages/${originalRecipientMessageId}`,
    headers: { cookie: recipientCookie },
  });
  assert.equal(opened.statusCode, 200);
  assert.equal(opened.json().folder, "inbox");
  assert.equal(opened.json().is_read, true);

  const stored = await pool.query("SELECT is_read FROM messages WHERE id=$1", [
    originalRecipientMessageId,
  ]);
  assert.equal(stored.rows[0].is_read, true);

  const markUnread = await api.inject({
    method: "PATCH",
    url: `/api/v1/messages/${originalRecipientMessageId}/read`,
    headers: { cookie: recipientCookie, "x-csrf-token": recipientCsrf },
    payload: { read: false },
  });
  assert.equal(markUnread.statusCode, 200);
  assert.equal(markUnread.json().is_read, false);

  const senderCopy = await pool.query(
    "SELECT is_read FROM messages WHERE subject=$1 AND mailbox_id=$2",
    ["Hello from the mailbox UI", sender.id],
  );
  assert.equal(senderCopy.rows[0].is_read, true);
});

test("reply stays internal, creates Sent/Inbox copies and preserves threading metadata", async () => {
  const replied = await api.inject({
    method: "POST",
    url: `/api/v1/messages/${originalRecipientMessageId}/reply`,
    headers: { cookie: recipientCookie, "x-csrf-token": recipientCsrf },
    payload: {
      body: "Thanks — the reply path works.",
      attachments: [
        {
          filename: "reply-notes.txt",
          content_base64: Buffer.from("reply attachment").toString("base64"),
          content_type: "text/plain",
        },
      ],
    },
  });
  assert.equal(replied.statusCode, 201, replied.body);
  assert.equal(replied.json().recipient.id, sender.id);
  assert.equal(replied.json().subject, "Re: Hello from the mailbox UI");

  const rows = (
    await pool.query(
      `SELECT id,mailbox_id,folder,is_read,submission_source,subject,text_body,message_id_header,in_reply_to_header,references_header
       FROM messages
       WHERE subject=$1
       ORDER BY mailbox_id`,
      ["Re: Hello from the mailbox UI"],
    )
  ).rows;
  assert.equal(rows.length, 2);
  const sentCopy = rows.find((row) => row.mailbox_id === recipient.id);
  const inboxCopy = rows.find((row) => row.mailbox_id === sender.id);
  assert.equal(sentCopy.folder, "sent");
  assert.equal(sentCopy.is_read, true);
  assert.equal(inboxCopy.folder, "inbox");
  assert.equal(inboxCopy.is_read, false);
  assert.ok(rows.every((row) => row.submission_source === "web"));
  assert.ok(rows.every((row) => row.message_id_header));
  assert.ok(rows.every((row) => row.in_reply_to_header));
  assert.ok(rows.every((row) => row.references_header));
  // Regression: the mailbox list must expose reply headers to the thread UI.
  const listed = await api.inject({
    url: "/api/v1/messages?folder=inbox&page=1&limit=100",
    headers: { cookie: senderCookie },
  });
  assert.equal(listed.statusCode, 200, listed.body);
  const listedReply = listed.json().messages.find((m: { id: string }) => m.id === inboxCopy.id);
  assert.ok(listedReply);
  assert.equal(listedReply.message_id_header, inboxCopy.message_id_header);
  assert.equal(listedReply.in_reply_to_header, inboxCopy.in_reply_to_header);
  assert.equal(listedReply.references_header, inboxCopy.references_header);

  assert.ok(sentCopy.text_body.includes("Thanks — the reply path works."));
  assert.ok(
    sentCopy.text_body.includes(
      "This message was composed inside Mail Sandbox.",
    ),
  );

  const received = await api.inject({
    url: `/api/v1/messages/${inboxCopy.id}`,
    headers: { cookie: senderCookie },
  });
  assert.equal(received.statusCode, 200);
  assert.equal(received.json().attachments.length, 1);
  assert.equal(received.json().attachments[0].filename, "reply-notes.txt");
  assert.equal(received.json().attachments[0].content_type, "text/plain");

  const attachment = await api.inject({
    url: `/api/v1/messages/${inboxCopy.id}/attachments/${received.json().attachments[0].id}`,
    headers: { cookie: senderCookie },
  });
  assert.equal(attachment.statusCode, 200);
  assert.deepEqual(attachment.rawPayload, Buffer.from("reply attachment"));
});

test("disabled users disappear from directory and cannot be selected for compose", async () => {
  await pool.query("UPDATE accounts SET disabled_at=now() WHERE id=$1", [
    recipient.id,
  ]);
  const directory = await api.inject({
    url: "/api/v1/directory",
    headers: { cookie: senderCookie },
  });
  assert.equal(directory.statusCode, 200);
  assert.equal(directory.json().users.length, 0);

  const sent = await api.inject({
    method: "POST",
    url: "/api/v1/messages/send",
    headers: { cookie: senderCookie, "x-csrf-token": senderCsrf },
    payload: {
      recipientId: recipient.id,
      subject: "Should not send",
      body: "Disabled recipient",
    },
  });
  assert.equal(sent.statusCode, 404);
  assert.equal(
    Number(
      (
        await pool.query("SELECT count(*) FROM messages WHERE subject=$1", [
          "Should not send",
        ])
      ).rows[0].count,
    ),
    0,
  );
});
