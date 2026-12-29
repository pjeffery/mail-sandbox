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
  utimes,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import dns from "node:dns";
import { syncBuiltinESMExports } from "node:module";
import { Readable } from "node:stream";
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
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-integration-"));
process.env.MAX_MESSAGE_SIZE_MB = "0.02";
process.env.MAX_ATTACHMENTS = "2";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
process.env.SMTP_HOST = "127.0.0.1";
const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const { createSmtp } = await import("../apps/smtp/src/server.js");
const { config } = await import("../packages/config/src/index.js");
const { cleanup } = await import("../packages/database/src/messages.js");
const { blobPath, writeBlob } = await import("../packages/mail/src/storage.js");
const api = await createApi(),
  smtp = createSmtp();
let port = 0;
let cookie = "",
  csrf = "",
  account: any,
  otherCookie = "",
  otherCsrf = "",
  message: any;
const auth = () => ({ cookie, "x-csrf-token": csrf });
before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  await new Promise<void>((r) => smtp.listen(0, "127.0.0.1", r));
  port = (smtp.server.address() as net.AddressInfo).port;
  config.SMTP_PORT = port;
});
after(async () => {
  await api.close();
  await new Promise<void>((r) => smtp.close(() => r()));
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});
test("public service info exposes the authoritative package version", async () => {
  const packageJson = JSON.parse(
    await readFile(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };
  const response = await api.inject({ method: "GET", url: "/api/v1/info" });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    name: "Mail Sandbox",
    version: packageJson.version,
  });
});

test("create account, return credentials once, login and secure cookies", async () => {
  const res = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: "integration", version: "test" },
  });
  assert.equal(res.statusCode, 201);
  account = res.json();
  cookie = String(res.headers["set-cookie"]).split(";")[0];
  csrf = account.csrf;
  assert.match(String(res.headers["set-cookie"]), /HttpOnly/);
  assert.match(String(res.headers["set-cookie"]), /SameSite=Strict/);
  assert.match(account.pass, /^[\w-]{43}$/);
  const row = (
    await pool.query("SELECT * FROM accounts WHERE id=$1", [account.id])
  ).rows[0];
  assert.ok(account.firstName);
  assert.ok(account.lastName);
  assert.equal(row.first_name, account.firstName);
  assert.equal(row.last_name, account.lastName);
  assert.equal(row.email_address, account.user);
  assert.equal(account.user.split("@")[1], config.MAIL_DOMAIN.toLowerCase());
  assert.notEqual(row.password_hash, account.pass);
  assert.equal(row.pass, undefined);
  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: account.user, pass: account.pass },
  });
  assert.equal(login.statusCode, 200);
  cookie = String(login.headers["set-cookie"]).split(";")[0];
  csrf = login.json().csrf;
  const bad = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: account.user, pass: "wrong" },
  });
  assert.equal(bad.statusCode, 401);
  const second = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: {},
  });
  otherCookie = String(second.headers["set-cookie"]).split(";")[0];
  otherCsrf = second.json().csrf;
});
test("Nodemailer captures arbitrary recipients, HTML/text and CID attachment with no outbound network or DNS", async () => {
  const originalConnect = net.Socket.prototype.connect,
    originalResolveMx = dns.resolveMx,
    originalReverse = dns.reverse;
  const databaseUrl = new URL(config.DATABASE_URL);
  const databaseHost = databaseUrl.hostname;
  const databasePort = Number(databaseUrl.port || 5432);
  const allowedConnection = (hostValue: unknown, portValue: unknown) => {
    const host = typeof hostValue === "string" && hostValue ? hostValue : "localhost";
    const targetPort = Number(portValue);
    return (
      (targetPort === port &&
        ["127.0.0.1", "localhost"].includes(host)) ||
      (targetPort === databasePort && host === databaseHost)
    );
  };
  assert.equal(allowedConnection(databaseHost, databasePort), true);
  assert.equal(allowedConnection("external.invalid", databasePort), false);
  assert.equal(allowedConnection(databaseHost, 443), false);

  let blocked = 0;
  net.Socket.prototype.connect = function (this: net.Socket, ...args: any[]) {
    const input = Array.isArray(args[0]) ? args[0] : args;
    const opt =
      typeof input[0] === "object"
        ? input[0]
        : { port: input[0], host: input[1] };
    if (!allowedConnection(opt.host, opt.port)) {
      blocked++;
      throw new Error("External connection attempted");
    }
    return (originalConnect as any).apply(this, args);
  } as typeof originalConnect;
  dns.resolveMx = (() => {
    blocked++;
    throw new Error("MX lookup attempted");
  }) as unknown as typeof dns.resolveMx;
  dns.reverse = (() => {
    blocked++;
    throw new Error("Reverse lookup attempted");
  }) as typeof dns.reverse;
  syncBuiltinESMExports();
  try {
    const transport = nodemailer.createTransport({
      host: "127.0.0.1",
      port,
      secure: false,
      ignoreTLS: true,
      auth: { user: account.user, pass: account.pass },
    });
    const info = await transport.sendMail({
      from: "Tester <sender@sampleApp.test>",
      to: ["real-looking-address@gmail.com", "second@example.com"],
      cc: "copy@example.net",
      bcc: "hidden@example.org",
      subject: "Local only",
      text: "Plain capture body",
      html: '<h1>HTML capture body</h1><img src="cid:logo"><script>bad()</script><img src="https://evil.invalid/a">',
      attachments: [
        {
          filename: "../../logo.png",
          content: Buffer.from([137, 80, 78, 71]),
          cid: "logo",
        },
      ],
    });
    transport.close();
    assert.match(info.response ?? "", /250/);
    assert.equal(blocked, 0);
    const list = await api.inject({ url: "/api/v1/messages", headers: auth() });
    assert.equal(list.statusCode, 200);
    assert.equal(list.json().total, 1);
    const id = list.json().messages[0].id;
    message = (
      await api.inject({ url: `/api/v1/messages/${id}`, headers: auth() })
    ).json();
    assert.equal(message.subject, "Local only");
    assert.match(message.text_body, /Plain capture/);
    assert.equal(message.message_id_header, info.messageId);
    assert.equal(
      message.recipients.filter((r: any) => r.kind === "envelope-recipient")
        .length,
      4,
    );
    assert.equal(
      message.recipients.filter((r: any) => r.kind === "bcc").length,
      0,
    );
    assert.equal(message.attachments.length, 1);
  } finally {
    net.Socket.prototype.connect = originalConnect;
    dns.resolveMx = originalResolveMx;
    dns.reverse = originalReverse;
    syncBuiltinESMExports();
  }
});
test("protocol-level SMTP preserves exact DATA bytes and envelope/header differences", async () => {
  const socket = net.createConnection({ host: "127.0.0.1", port });
  socket.setEncoding("utf8");
  let buffer = "";
  let wake: (() => void) | undefined;
  socket.on("data", (chunk) => {
    buffer += chunk;
    wake?.();
  });
  async function response() {
    for (;;) {
      const lines = buffer.split("\r\n");
      const last = lines.findIndex((line) => /^\d{3} /.test(line));
      if (last >= 0) {
        const result = lines.slice(0, last + 1).join("\r\n");
        buffer = lines.slice(last + 1).join("\r\n");
        return result;
      }
      await new Promise<void>((r, reject) => {
        const timer = setTimeout(
          () => reject(new Error("SMTP response timeout")),
          3000,
        );
        wake = () => {
          clearTimeout(timer);
          r();
        };
      });
    }
  }
  const command = async (line: string, code: number) => {
    socket.write(`${line}\r\n`);
    assert.match(await response(), new RegExp(`^${code}`));
  };
  const raw =
    "From: sender@test.local\r\nTo: visible@test.local\r\nBcc: header-bcc@test.local\r\nSubject: Protocol exact\r\nMessage-ID: <protocol-exact@test.local>\r\n\r\nHello\r\n.dot line\r\n";
  try {
    assert.match(await response(), /^220/);
    await command("EHLO test.local", 250);
    await command(
      `AUTH PLAIN ${Buffer.from(`\0${account.user}\0${account.pass}`).toString("base64")}`,
      235,
    );
    await command("MAIL FROM:<envelope@test.local>", 250);
    await command("RCPT TO:<arbitrary@gmail.com>", 250);
    await command("DATA", 354);
    socket.write(raw.replace(/(^|\r\n)\./g, "$1..") + ".\r\n");
    assert.match(await response(), /^250/);
    await command("QUIT", 221);
  } finally {
    socket.destroy();
  }
  const list = (
    await api.inject({
      url: "/api/v1/messages?messageId=%3Cprotocol-exact%40test.local%3E",
      headers: auth(),
    })
  ).json();
  assert.equal(list.total, 1);
  const m = (
    await api.inject({
      url: `/api/v1/messages/${list.messages[0].id}`,
      headers: auth(),
    })
  ).json();
  const source = await api.inject({
    url: `/api/v1/messages/${m.id}/raw`,
    headers: auth(),
  });
  assert.equal(source.body, raw);
  assert.equal(m.mail_from, "envelope@test.local");
  assert.ok(
    m.recipients.some(
      (r: any) => r.kind === "bcc" && r.address === "header-bcc@test.local",
    ),
  );
  assert.ok(
    m.recipients.some(
      (r: any) =>
        r.kind === "envelope-recipient" && r.address === "arbitrary@gmail.com",
    ),
  );
});
test("SMTP rejects invalid auth, missing auth, oversize DATA and attachment overflow", async () => {
  const make = (auth?: { user: string; pass: string }) =>
    nodemailer.createTransport({
      host: "127.0.0.1",
      port,
      secure: false,
      ignoreTLS: true,
      auth,
    });
  const bad = make({ user: account.user, pass: "wrong" });
  await assert.rejects(() =>
    bad.sendMail({ from: "a@test.local", to: "b@gmail.com", text: "no" }),
  );
  bad.close();
  const anon = make();
  await assert.rejects(() =>
    anon.sendMail({ from: "a@test.local", to: "b@gmail.com", text: "no" }),
  );
  anon.close();
  const good = make(account);
  await assert.rejects(
    () =>
      good.sendMail({
        from: "a@test.local",
        to: "b@gmail.com",
        text: "x".repeat(30000),
      }),
    /552/,
  );
  await assert.rejects(
    () =>
      good.sendMail({
        from: "a@test.local",
        to: "b@gmail.com",
        attachments: [1, 2, 3].map((n) => ({
          filename: `${n}.txt`,
          content: "x",
        })),
      }),
    /552/,
  );
  good.close();
  assert.equal(
    Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count),
    2,
  );
});
test("ownership, CSRF, preview token, safe HTML and attachment endpoints", async () => {
  const base = `/api/v1/messages/${message.id}`;
  for (const path of [
    base,
    `${base}/raw`,
    `${base}/html`,
    `${base}/attachments/${message.attachments[0].id}`,
    `${base}/attachments/${message.attachments[0].id}/preview`,
  ]) {
    assert.equal((await api.inject({ url: path })).statusCode, 401);
    assert.equal(
      (await api.inject({ url: path, headers: { cookie: otherCookie } }))
        .statusCode,
      404,
    );
  }
  assert.equal(
    (
      await api.inject({
        url: "/api/v1/messages",
        headers: { cookie: otherCookie },
      })
    ).json().total,
    0,
  );
  assert.equal(
    (await api.inject({ method: "DELETE", url: base, headers: { cookie } }))
      .statusCode,
    403,
  );
  assert.equal(
    (
      await api.inject({
        method: "DELETE",
        url: base,
        headers: { cookie: otherCookie, "x-csrf-token": otherCsrf },
      })
    ).statusCode,
    404,
  );
  assert.equal(
    (
      await api.inject({
        method: "POST",
        url: "/api/v1/session",
        headers: { origin: "https://evil.test" },
        payload: { user: account.user, pass: account.pass },
      })
    ).statusCode,
    403,
  );
  const token = new URL(message.previewUrl).pathname.split("/").pop();
  const preview = `/api/v1/preview/${token}`;
  assert.equal((await api.inject({ url: preview })).json().id, message.id);
  assert.equal(
    (await api.inject({ url: `/api/v1/preview/${"a".repeat(43)}` })).statusCode,
    404,
  );
  const html = await api.inject({ url: `${preview}/html` });
  assert.equal(html.statusCode, 200);
  assert.match(String(html.headers["content-security-policy"]), /sandbox/);
  assert.ok(!html.body.includes("<script"));
  assert.ok(!html.body.includes('src="https'));
  assert.match(html.body, /data:image\/png;base64/);
  const download = await api.inject({
    url: `${preview}/attachments/${message.attachments[0].id}`,
  });
  assert.deepEqual(download.rawPayload, Buffer.from([137, 80, 78, 71]));
  assert.equal(download.headers["content-type"], "application/octet-stream");
  assert.match(String(download.headers["content-disposition"]), /^attachment;/);

  const attachmentPreview = await api.inject({
    url: `${preview}/attachments/${message.attachments[0].id}/preview`,
  });
  assert.equal(attachmentPreview.statusCode, 200);
  assert.equal(attachmentPreview.headers["content-type"], "image/png");
  assert.equal(attachmentPreview.headers["content-disposition"], "inline");
  assert.deepEqual(
    attachmentPreview.rawPayload,
    Buffer.from([137, 80, 78, 71]),
  );
  assert.equal(
    (await api.inject({ url: "/api/v1/messages/not-a-uuid", headers: auth() }))
      .statusCode,
    400,
  );
  const lookup = await api.inject({
    url: `/api/v1/messages/by-message-id/${encodeURIComponent(message.message_id_header)}`,
    headers: auth(),
  });
  assert.equal(lookup.json().messages[0].previewUrl, message.previewUrl);
  assert.equal(
    (
      await api.inject({
        url: "/api/v1/messages?subject=Local&from=Tester&to=gmail",
        headers: auth(),
      })
    ).json().total,
    1,
  );
});
test("persistence failure yields temporary SMTP failure", async () => {
  await pool.query("ALTER TABLE messages RENAME TO messages_offline");
  const t = nodemailer.createTransport({
    host: "127.0.0.1",
    port,
    ignoreTLS: true,
    auth: account,
  });
  try {
    await assert.rejects(
      () =>
        t.sendMail({
          from: "x@test.local",
          to: "x@gmail.com",
          text: "must fail",
        }),
      /451/,
    );
  } finally {
    t.close();
    await pool.query("ALTER TABLE messages_offline RENAME TO messages");
  }
});
test("deletion invalidates preview and removes associated blob files", async () => {
  const row = (
    await pool.query("SELECT raw_message FROM messages WHERE id=$1", [
      message.id,
    ])
  ).rows[0];
  const blob = (
    await pool.query(
      "SELECT storage_key FROM attachments WHERE message_id=$1",
      [message.id],
    )
  ).rows[0];
  const response = await api.inject({
    method: "DELETE",
    url: `/api/v1/messages/${message.id}`,
    headers: auth(),
  });
  assert.equal(response.statusCode, 204);
  await assert.rejects(() => readFile(blobPath(row.raw_message)), /ENOENT/);
  await assert.rejects(() => readFile(blobPath(blob.storage_key)), /ENOENT/);
  assert.equal(
    (
      await api.inject({
        url: `/api/v1/preview/${new URL(message.previewUrl).pathname.split("/").pop()}`,
      })
    ).statusCode,
    404,
  );
});
test("lost COMMIT acknowledgement retains files for the possibly committed message", async () => {
  const originalConnect = pool.connect.bind(pool);
  (pool as any).connect = (...args: any[]) => {
    if (args.length) return (originalConnect as any)(...args);
    return originalConnect().then((client) => {
      const query = client.query.bind(client);
      (client as any).query = async (...queryArgs: any[]) => {
        const result = await (query as any)(...queryArgs);
        if (queryArgs[0] === "COMMIT")
          throw new Error("Simulated lost commit response");
        return result;
      };
      return client;
    });
  };
  try {
    const { capture } = await import("../packages/mail/src/capture.js");
    await assert.rejects(
      () =>
        capture(
          Readable.from(
            Buffer.from(
              "Subject: Uncertain commit\r\n\r\nKeep these bytes\r\n",
            ),
          ),
          account.id,
          { from: "a@test.local", to: ["b@gmail.com"] },
          "commit-test",
        ),
      /commit acknowledgement/,
    );
  } finally {
    pool.connect = originalConnect;
  }
  const result = await pool.query(
    "SELECT id,raw_message FROM messages WHERE mailbox_id=$1 AND subject='Uncertain commit'",
    [account.id],
  );
  assert.equal(result.rowCount, 1);
  assert.match(
    await readFile(blobPath(result.rows[0].raw_message), "utf8"),
    /Keep these bytes/,
  );
  await pool.query("DELETE FROM messages WHERE id=$1", [result.rows[0].id]);
  const { collectGarbage } =
    await import("../packages/database/src/messages.js");
  await collectGarbage();
});
test("cleanup handles zero retention, expiry, and stale orphan blobs", async () => {
  await pool.query("UPDATE messages SET received_at=now()-interval '20 days'");
  config.MESSAGE_RETENTION_DAYS = 0;
  await cleanup();
  assert.equal(
    Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count),
    1,
  );
  const orphan = await writeBlob(Buffer.from("orphan"));
  await utimes(blobPath(orphan), new Date(0), new Date(0));
  config.MESSAGE_RETENTION_DAYS = 15;
  // Old messages are kept when their owner was recently active.
  await pool.query("UPDATE accounts SET last_used_at=now() WHERE id=$1", [account.id]);
  await cleanup();
  assert.equal(
    Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count),
    1,
  );
  // An explicitly exempt mailbox keeps old mail despite inactivity.
  await pool.query("UPDATE accounts SET retention_exempt=true,created_at=now()-interval '20 days',last_used_at=now()-interval '16 days' WHERE id=$1", [account.id]);
  await cleanup();
  assert.equal(Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count), 1);
  // Role-based exemption is dynamic and requires no separate flag.
  await pool.query("UPDATE accounts SET retention_exempt=false,role='platform_admin' WHERE id=$1", [account.id]);
  await cleanup();
  assert.equal(Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count), 1);
  await pool.query("UPDATE accounts SET role='mailbox' WHERE id=$1", [account.id]);
  // Only an account idle for the full window has its mailbox cleared.
  await pool.query("UPDATE accounts SET created_at=now()-interval '17 days', last_used_at=now()-interval '16 days' WHERE id=$1", [account.id]);
  await cleanup();
  assert.equal(
    Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count),
    0,
  );
  await assert.rejects(() => readFile(blobPath(orphan)), /ENOENT/);
  const history = (await pool.query(
    "SELECT cleared_at,message_count FROM mailbox_retention_events WHERE mailbox_id=$1",
    [account.id],
  )).rows[0];
  assert.ok(history?.cleared_at);
  assert.equal(history.message_count, 1);
  await cleanup();
  const unchanged = (await pool.query(
    "SELECT cleared_at,message_count FROM mailbox_retention_events WHERE mailbox_id=$1",
    [account.id],
  )).rows[0];
  assert.equal(unchanged.cleared_at.toISOString(), history.cleared_at.toISOString());
  assert.equal(unchanged.message_count, 1);
  await pool.query("UPDATE accounts SET expires_at=now() WHERE id=$1", [
    account.id,
  ]);
  assert.equal(
    (await api.inject({ url: "/api/v1/messages", headers: auth() })).statusCode,
    401,
  );
  await cleanup();
  assert.equal(
    (await pool.query("SELECT 1 FROM accounts WHERE id=$1", [account.id]))
      .rowCount,
    0,
  );
});
