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
  readdir,
  rename,
  writeFile,
  unlink,
} from "node:fs/promises";
import net from "node:net";
import dns from "node:dns";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";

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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-api-test-"));
process.env.MAX_MESSAGE_SIZE_MB = "0.02";
process.env.MAX_ATTACHMENTS = "2";
const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const { config } = await import("../packages/config/src/index.js");
const { capture } = await import("../packages/mail/src/capture.js");
const { blobDir } = await import("../packages/mail/src/storage.js");
const app = await createApi();
let mailbox: string,
  cookie: string,
  csrf: string,
  otherCookie: string,
  otherCsrf: string;
let keyId: string, secret: string;
const body = {
  sender: "Sender <sender@example.test>",
  to: ["recipient@gmail.com"],
  subject: "API capture",
  text_body: "Plain body",
};
const auth = () => ({ cookie, "x-csrf-token": csrf });
const send = (payload: object = body, apiKey = secret) =>
  app.inject({
    method: "POST",
    url: "/v3/email/send",
    headers: { "x-smtp2go-api-key": apiKey },
    payload,
  });
before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  await migrate(); // Upgrade is repeatable.
  for (const other of [false, true]) {
    const r = await app.inject({
      method: "POST",
      url: "/api/v1/accounts",
      payload: {},
    });
    assert.equal(r.statusCode, 201);
    const c = String(r.headers["set-cookie"]).split(";")[0];
    if (other) {
      otherCookie = c;
      otherCsrf = r.json().csrf;
    } else {
      mailbox = r.json().id;
      cookie = c;
      csrf = r.json().csrf;
    }
  }
});
after(async () => {
  await app.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("API keys require session and CSRF, are shown once and are mailbox scoped", async () => {
  const create = (headers = {}) =>
    app.inject({
      method: "POST",
      url: "/api/v1/api-keys",
      headers,
      payload: { name: "sample-travel/staging" },
    });
  assert.equal((await create()).statusCode, 401);
  assert.equal((await create({ cookie })).statusCode, 403);
  const r = await create(auth());
  assert.equal(r.statusCode, 201);
  ({ id: keyId, api_key: secret } = r.json());
  assert.match(secret, /^sandbox_[\w-]{43}$/);
  const stored = (
    await pool.query("SELECT * FROM api_keys WHERE id=$1", [keyId])
  ).rows[0];
  assert.notEqual(stored.token_hash, secret);
  assert.equal(stored.token_hash.length, 64);
  const list = await app.inject({
    url: "/api/v1/api-keys",
    headers: { cookie },
  });
  assert.equal(list.json().keys.length, 1);
  assert.ok(!list.body.includes(secret));
  assert.ok(!list.body.includes("token_hash"));
  assert.deepEqual(
    (
      await app.inject({
        url: "/api/v1/api-keys",
        headers: { cookie: otherCookie },
      })
    ).json().keys,
    [],
  );
  assert.equal(
    (
      await app.inject({
        method: "DELETE",
        url: `/api/v1/api-keys/${keyId}`,
        headers: { cookie: otherCookie, "x-csrf-token": otherCsrf },
      })
    ).statusCode,
    404,
  );
});

test("API capture persists MIME, envelope, preview and binary attachment in its mailbox", async () => {
  const r = await send({
    ...body,
    cc: ["Copy <copy@example.test>"],
    bcc: ["hidden@example.test"],
    html_body: "<p>Hello</p>",
    attachments: [
      {
        filename: "bytes.bin",
        fileblob: "AAEC/w==",
        mimetype: "application/octet-stream",
      },
    ],
  });
  assert.equal(r.statusCode, 200, r.body);
  const data = r.json().data;
  assert.equal(data.status, "captured");
  assert.equal(data.sandbox, true);
  assert.equal(data.succeeded, 3);
  assert.equal(data.failed, 0);
  const message = await app.inject({
    url: `/api/v1/messages/${data.email_id}`,
    headers: { cookie },
  });
  assert.equal(message.statusCode, 200);
  assert.equal(message.json().subject, body.subject);
  assert.equal(message.json().text_body, body.text_body);
  const recipients = (
    await pool.query(
      "SELECT kind,address FROM message_recipients WHERE message_id=$1",
      [data.email_id],
    )
  ).rows;
  assert.deepEqual(
    recipients
      .filter((r) => r.kind === "envelope-recipient")
      .map((r) => r.address)
      .sort(),
    ["copy@example.test", "hidden@example.test", "recipient@gmail.com"],
  );
  const raw = await app.inject({
    url: `/api/v1/messages/${data.email_id}/raw`,
    headers: { cookie },
  });
  assert.match(raw.body, /MIME-Version: 1.0/);
  assert.doesNotMatch(raw.body, /^Bcc:/m);
  const aid = message.json().attachments[0].id;
  const attachment = await app.inject({
    url: `/api/v1/messages/${data.email_id}/attachments/${aid}`,
    headers: { cookie },
  });
  assert.deepEqual(attachment.rawPayload, Buffer.from([0, 1, 2, 255]));
  assert.equal(
    (
      await app.inject({
        url: `/api/v1/messages/${data.email_id}`,
        headers: { cookie: otherCookie },
      })
    ).statusCode,
    404,
  );
  const previewToken = data.preview_url.split("/").pop();
  assert.equal(
    (await app.inject({ url: `/api/v1/preview/${previewToken}` })).statusCode,
    200,
  );
  assert.ok(
    (await pool.query("SELECT last_used_at FROM api_keys WHERE id=$1", [keyId]))
      .rows[0].last_used_at,
  );
});

test("body key works; cookies, bad keys and conflicting credentials cannot submit", async () => {
  assert.equal(
    (
      await app.inject({
        method: "POST",
        url: "/v3/email/send",
        payload: { ...body, api_key: secret },
      })
    ).statusCode,
    200,
  );
  assert.equal((await send(body, "invalid")).statusCode, 401);
  assert.equal((await send({ ...body, api_key: "different" })).statusCode, 401);
  assert.equal(
    (
      await app.inject({
        method: "POST",
        url: "/v3/email/send",
        headers: auth(),
        payload: body,
      })
    ).statusCode,
    401,
  );
  assert.equal(
    (
      await app.inject({
        url: "/api/v1/messages",
        headers: { "x-smtp2go-api-key": secret },
      })
    ).statusCode,
    401,
  );
});

test("strict validation rejects unsupported features and oversized MIME without capture", async () => {
  const count = async () =>
    Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count);
  const beforeCount = await count();
  for (const payload of [
    {
      ...body,
      attachments: [{ filename: "x", url: "http://127.0.0.1/secret" }],
    },
    { ...body, attachments: [{ filename: "x", fileblob: "bad base64" }] },
    {
      ...body,
      attachments: [{ filename: "x", fileblob: "eA==", path: "/etc/passwd" }],
    },
    { ...body, sender: "a@example.test\r\nBcc: b@example.test" },
    { ...body, to: ["a@example.test, b@example.test"] },
    { ...body, template_id: "external-template" },
    { ...body, fastaccept: true },
    { ...body, text_body: "", html_body: "" },
  ])
    assert.equal((await send(payload)).statusCode, 400);
  // Input text fits the configured character bound, but generated UTF-8 MIME exceeds bytes.
  assert.equal(
    (await send({ ...body, text_body: "é".repeat(15000) })).statusCode,
    413,
  );
  const tooBig = await send({ ...body, text_body: "x".repeat(120000) });
  assert.equal(tooBig.statusCode, 413);
  assert.equal(tooBig.json().data.sandbox, true);
  assert.equal(await count(), beforeCount);
  assert.equal((await app.inject({ url: "/v3/unknown" })).statusCode, 404);
});

test("concurrent use of the same key succeeds without lock-up and capacity is bounded", async () => {
  const results = await Promise.all([send(), send()]);
  for (const r of results) assert.equal(r.statusCode, 200, r.body);
  const original = config.API_MAX_CAPTURES;
  try {
    config.API_MAX_CAPTURES = 0;
    const r = await send();
    assert.equal(r.statusCode, 429);
    assert.equal(r.headers["retry-after"], "1");
  } finally {
    config.API_MAX_CAPTURES = original;
  }
});

test("API capture makes no outbound connection, DNS lookup or fetch", async () => {
  const connect = net.Socket.prototype.connect,
    resolveMx = dns.resolveMx,
    reverse = dns.reverse,
    fetch = globalThis.fetch;
  let attempts = 0;
  const denied = () => {
    attempts++;
    throw new Error("Outbound access attempted");
  };
  net.Socket.prototype.connect = function (this: net.Socket, ...args: any[]) {
    const input = Array.isArray(args[0]) ? args[0] : args;
    const options =
      typeof input[0] === "object"
        ? input[0]
        : { port: input[0], host: input[1] };
    const db = new URL(database!);
    if (
      Number(options.port) !== Number(db.port || 5432) ||
      (options.host && options.host !== db.hostname)
    )
      return denied();
    return (connect as any).apply(this, args);
  } as typeof connect;
  dns.resolveMx = denied as any;
  dns.reverse = denied as any;
  globalThis.fetch = denied as any;
  syncBuiltinESMExports();
  try {
    const r = await send({
      ...body,
      html_body: '<img src="https://example.com/remote.png">',
    });
    assert.equal(r.statusCode, 200, r.body);
    assert.equal(attempts, 0);
  } finally {
    net.Socket.prototype.connect = connect;
    dns.resolveMx = resolveMx;
    dns.reverse = reverse;
    globalThis.fetch = fetch;
    syncBuiltinESMExports();
  }
});

test("storage failure returns a temporary failure without a success response", async () => {
  await rename(blobDir, `${blobDir}.saved`);
  try {
    await writeFile(blobDir, "not a directory");
    const r = await send();
    assert.equal(r.statusCode, 503, r.body);
    assert.equal(r.json().data.error_code, "CAPTURE_UNAVAILABLE");
    assert.ok(!r.body.includes(blobDir));
    assert.ok(!r.body.includes(secret));
  } finally {
    await unlink(blobDir);
    await rename(`${blobDir}.saved`, blobDir);
  }
});

test("disabled/expired accounts and revoked keys stop API capture", async () => {
  await pool.query("UPDATE accounts SET disabled_at=now() WHERE id=$1", [
    mailbox,
  ]);
  assert.equal((await send()).statusCode, 401);
  await pool.query(
    "UPDATE accounts SET disabled_at=NULL,expires_at=now()-interval '1 minute' WHERE id=$1",
    [mailbox],
  );
  assert.equal((await send()).statusCode, 401);
  await pool.query("UPDATE accounts SET expires_at=NULL WHERE id=$1", [
    mailbox,
  ]);
  // Capture rechecks a key after composition rather than trusting an earlier auth lookup.
  const files = (await readdir(blobDir)).sort();
  const r = await app.inject({
    method: "DELETE",
    url: `/api/v1/api-keys/${keyId}`,
    headers: auth(),
  });
  assert.equal(r.statusCode, 204);
  assert.equal((await send()).statusCode, 401);
  await assert.rejects(
    capture(
      Readable.from([
        Buffer.from("From: a@example.test\r\nTo: b@example.test\r\n\r\nHello"),
      ]),
      mailbox,
      { from: "a@example.test", to: ["b@example.test"] },
      "api:revoked",
      keyId,
    ),
    /API key unavailable/,
  );
  assert.deepEqual((await readdir(blobDir)).sort(), files);
});
