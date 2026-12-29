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
import { Readable } from "node:stream";

const database = process.env.TEST_DATABASE_URL;
if (!database || !new URL(database).pathname.endsWith("_test"))
  throw new Error("TEST_DATABASE_URL must name a dedicated _test database");
process.env.DATABASE_URL = database;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-folders-"));
process.env.INTERNAL_MAIL_DOMAINS = "sender.internal,recipient.internal";
process.env.MAIL_DOMAIN = "sender.internal";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { capture } = await import("../packages/mail/src/capture.js");
let sender: any;
let recipient: any;

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  sender = await createAccount("folder-test", "1", "sender.internal");
  recipient = await createAccount("folder-test", "1", "recipient.internal");
});

after(async () => {
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

async function exercise(sourceId: string, expectedSource: string) {
  const subject = `Folder ${expectedSource}`;
  await capture(
    Readable.from([
      Buffer.from(
        `From: Sender <${sender.user}>\r\nTo: ${recipient.user}\r\nSubject: ${subject}\r\n\r\nCaptured locally.`,
      ),
    ]),
    sender.id,
    { from: sender.user, to: [recipient.user] },
    sourceId,
  );
  const rows = (
    await pool.query(
      `SELECT mailbox_id,folder,is_read,submission_source
       FROM messages WHERE subject=$1`,
      [subject],
    )
  ).rows;
  assert.equal(rows.length, 2);
  const sent = rows.find((row) => row.mailbox_id === sender.id);
  const inbox = rows.find((row) => row.mailbox_id === recipient.id);
  assert.deepEqual(
    { folder: sent.folder, read: sent.is_read, source: sent.submission_source },
    { folder: "sent", read: true, source: expectedSource },
  );
  assert.deepEqual(
    { folder: inbox.folder, read: inbox.is_read, source: inbox.submission_source },
    { folder: "inbox", read: false, source: expectedSource },
  );
}

test("SMTP capture creates Sent and Inbox copies", async () => {
  await exercise("smtp-test-session", "smtp");
});

test("native API capture provenance is durable", async () => {
  await exercise("api:mail_sandbox:test", "api:mail_sandbox");
});

test("SMTP2GO API capture provenance is durable", async () => {
  await exercise("api:smtp2go:test", "api:smtp2go");
});