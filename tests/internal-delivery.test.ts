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
  readFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import nodemailer from "nodemailer";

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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-delivery-"));
process.env.SMTP_SECURITY_LOG_FILE = join(
  process.env.DATA_DIR,
  "smtp-security.log",
);
process.env.INTERNAL_MAIL_DOMAINS = "sender.internal,recipient.internal";
process.env.MAIL_DOMAIN = "sender.internal";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const { createSmtp } = await import("../apps/smtp/src/server.js");
const { config } = await import("../packages/config/src/index.js");
const { blobPath } = await import("../packages/mail/src/storage.js");
const { createManagedExternalAccount } =
  await import("../packages/database/src/accounts.js");
const { createLocalRecipientRule } =
  await import("../packages/database/src/recipient-rules.js");

const api = await createApi();
const smtp = createSmtp();
let port = 0;
let sender: any;
let recipient: any;
let senderCookie = "";
let senderCsrf = "";
let recipientCookie = "";
let recipientCsrf = "";

const headers = (cookie: string, csrf: string) => ({
  cookie,
  "x-csrf-token": csrf,
});

async function provision(domain: string) {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/signup",
    payload: { requestor: "internal-delivery-test", domain },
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
  await new Promise<void>((resolve) => smtp.listen(0, "127.0.0.1", resolve));
  port = (smtp.server.address() as net.AddressInfo).port;
  config.SMTP_PORT = port;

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
  await new Promise<void>((resolve) => smtp.close(() => resolve()));
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("SMTP delivers independent copies to matching sandbox recipient accounts", async () => {
  const transport = nodemailer.createTransport({
    host: "127.0.0.1",
    port,
    secure: false,
    ignoreTLS: true,
    auth: { user: sender.user, pass: sender.pass },
  });
  const info = await transport.sendMail({
    from: `Alice <${sender.user}>`,
    to: [recipient.user, "outside@example.com"],
    subject: "Sandbox internal delivery",
    text: "Hello from one sandbox account to another.",
    attachments: [{ filename: "hello.txt", content: "independent attachment" }],
  });
  transport.close();
  assert.match(info.response ?? "", /250/);

  const messageId = encodeURIComponent(info.messageId);
  const senderList = (
    await api.inject({
      url: `/api/v1/messages?messageId=${messageId}`,
      headers: headers(senderCookie, senderCsrf),
    })
  ).json();
  const recipientList = (
    await api.inject({
      url: `/api/v1/messages?messageId=${messageId}`,
      headers: headers(recipientCookie, recipientCsrf),
    })
  ).json();

  assert.equal(senderList.total, 1);
  assert.equal(recipientList.total, 1);
  assert.notEqual(senderList.messages[0].id, recipientList.messages[0].id);
  assert.notEqual(
    senderList.messages[0].previewUrl,
    recipientList.messages[0].previewUrl,
  );

  const rows = (
    await pool.query(
      `SELECT id,mailbox_id,raw_message
       FROM messages
       WHERE message_id_header=$1
       ORDER BY mailbox_id`,
      [info.messageId],
    )
  ).rows;
  assert.equal(rows.length, 2);
  assert.notEqual(rows[0].raw_message, rows[1].raw_message);

  const attachmentRows = (
    await pool.query(
      `SELECT m.mailbox_id,a.storage_key
       FROM messages m
       JOIN attachments a ON a.message_id=m.id
       WHERE m.message_id_header=$1
       ORDER BY m.mailbox_id`,
      [info.messageId],
    )
  ).rows;
  assert.equal(attachmentRows.length, 2);
  assert.notEqual(attachmentRows[0].storage_key, attachmentRows[1].storage_key);

  const recipientId = recipientList.messages[0].id;
  const recipientBeforeDelete = await api.inject({
    url: `/api/v1/messages/${recipientId}`,
    headers: headers(recipientCookie, recipientCsrf),
  });
  assert.equal(recipientBeforeDelete.statusCode, 200);
  assert.equal(
    recipientBeforeDelete.json().subject,
    "Sandbox internal delivery",
  );
  assert.equal(recipientBeforeDelete.json().attachments.length, 1);

  const senderRow = rows.find((row) => row.mailbox_id === sender.id)!;
  const recipientRow = rows.find((row) => row.mailbox_id === recipient.id)!;
  const recipientAttachment = attachmentRows.find(
    (row) => row.mailbox_id === recipient.id,
  )!;

  const deleted = await api.inject({
    method: "DELETE",
    url: `/api/v1/messages/${senderList.messages[0].id}`,
    headers: headers(senderCookie, senderCsrf),
  });
  assert.equal(deleted.statusCode, 204);
  await assert.rejects(
    () => readFile(blobPath(senderRow.raw_message)),
    /ENOENT/,
  );

  assert.match(
    await readFile(blobPath(recipientRow.raw_message), "utf8"),
    /Sandbox internal delivery/,
  );
  assert.equal(
    await readFile(blobPath(recipientAttachment.storage_key), "utf8"),
    "independent attachment",
  );
  assert.equal(
    (
      await api.inject({
        url: `/api/v1/messages/${recipientId}`,
        headers: headers(recipientCookie, recipientCsrf),
      })
    ).statusCode,
    200,
  );
});

test("self-addressed sandbox mail is captured once, not duplicated", async () => {
  const transport = nodemailer.createTransport({
    host: "127.0.0.1",
    port,
    secure: false,
    ignoreTLS: true,
    auth: { user: sender.user, pass: sender.pass },
  });
  const info = await transport.sendMail({
    from: sender.user,
    to: sender.user.toUpperCase(),
    subject: "Self delivery",
    text: "Only one copy please.",
  });
  transport.close();

  const count = Number(
    (
      await pool.query(
        "SELECT count(*) FROM messages WHERE message_id_header=$1 AND mailbox_id=$2",
        [info.messageId, sender.id],
      )
    ).rows[0].count,
  );
  assert.equal(count, 1);
});
test("explicit Gmail-style recipient rule delivers tagged addresses locally and preserves the envelope", async () => {
  const managed = await createManagedExternalAccount(
    "developer@example.test",
    "HLP-120-test",
  );
  await createLocalRecipientRule("pjeffery+*@gmail.com", managed.id, sender.id);

  const transport = nodemailer.createTransport({
    host: "127.0.0.1",
    port,
    secure: false,
    ignoreTLS: true,
    auth: { user: sender.user, pass: sender.pass },
  });
  const info = await transport.sendMail({
    from: sender.user,
    to: "pjeffery+sample-school@gmail.com",
    subject: "Explicit tagged recipient",
    text: "Local only.",
  });
  transport.close();
  assert.match(info.response ?? "", /delivered 1 internal/);

  const recipientCopy = (
    await pool.query(
      `SELECT m.id FROM messages m
       WHERE m.message_id_header=$1 AND m.mailbox_id=$2`,
      [info.messageId, managed.id],
    )
  ).rows[0];
  assert.ok(recipientCopy);
  const envelope = (
    await pool.query(
      `SELECT address FROM message_recipients
       WHERE message_id=$1 AND kind='envelope-recipient'`,
      [recipientCopy.id],
    )
  ).rows.map((row) => row.address);
  assert.ok(envelope.includes("pjeffery+sample-school@gmail.com"));

  const exact = await nodemailer
    .createTransport({
      host: "127.0.0.1",
      port,
      secure: false,
      ignoreTLS: true,
      auth: { user: sender.user, pass: sender.pass },
    })
    .sendMail({
      from: sender.user,
      to: "developer@example.test",
      subject: "Exact external-style identity",
      text: "Exact local match.",
    });
  assert.equal(
    Number(
      (
        await pool.query(
          "SELECT count(*) FROM messages WHERE message_id_header=$1 AND mailbox_id=$2",
          [exact.messageId, managed.id],
        )
      ).rows[0].count,
    ),
    1,
  );

  const unmatched = await nodemailer
    .createTransport({
      host: "127.0.0.1",
      port,
      secure: false,
      ignoreTLS: true,
      auth: { user: sender.user, pass: sender.pass },
    })
    .sendMail({
      from: sender.user,
      to: "somebody+test@gmail.com",
      subject: "Unmatched Gmail",
      text: "Capture only.",
    });
  assert.doesNotMatch(unmatched.response ?? "", /delivered/);

  await pool.query("UPDATE accounts SET disabled_at=now() WHERE id=$1", [
    managed.id,
  ]);
  const disabled = await nodemailer
    .createTransport({
      host: "127.0.0.1",
      port,
      secure: false,
      ignoreTLS: true,
      auth: { user: sender.user, pass: sender.pass },
    })
    .sendMail({
      from: sender.user,
      to: "pjeffery+disabled@gmail.com",
      subject: "Disabled route target",
      text: "Capture only.",
    });
  assert.doesNotMatch(disabled.response ?? "", /delivered/);
});

test("recipient rule targeting the submitting mailbox does not duplicate its Sent copy", async () => {
  const senderDomain = sender.user.split("@")[1];
  await createLocalRecipientRule(
    `sender+*@${senderDomain}`,
    sender.id,
    sender.id,
  );
  const info = await nodemailer
    .createTransport({
      host: "127.0.0.1",
      port,
      secure: false,
      ignoreTLS: true,
      auth: { user: sender.user, pass: sender.pass },
    })
    .sendMail({
      from: sender.user,
      to: `sender+rule@${senderDomain}`,
      subject: "Rule self delivery",
      text: "One copy only.",
    });
  assert.equal(
    Number(
      (
        await pool.query(
          "SELECT count(*) FROM messages WHERE message_id_header=$1 AND mailbox_id=$2",
          [info.messageId, sender.id],
        )
      ).rows[0].count,
    ),
    1,
  );
});

test("SMTP security log records source and outcomes without AUTH secrets", async () => {
  await new Promise((resolve) => setTimeout(resolve, 50));
  const log = await readFile(process.env.SMTP_SECURITY_LOG_FILE!, "utf8");
  const events = log
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.ok(events.some((event) => event.event === "smtp_auth_success"));
  assert.ok(events.some((event) => event.event === "smtp_message_accepted"));
  assert.ok(
    events.some(
      (event) => event.sourceIp === "127.0.0.1" || event.sourceIp === "::1",
    ),
  );
  for (const event of events) {
    assert.equal("password" in event, false);
    assert.equal("auth" in event, false);
  }
});
