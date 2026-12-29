import "dotenv/config";
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  readFile,
  rm,
} from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import nodemailer from "nodemailer";
if (
  !process.env.TEST_DATABASE_URL ||
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("Separate TEST_DATABASE_URL ending in _test required");
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
const dir = await mkdtemp(join(tmpdir(), "sandbox-tls-"));
process.env.DATA_DIR = dir;
process.env.SMTP_HOST = "127.0.0.1";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
const { config } = await import("../packages/config/src/index.js");
const { pool } = await import("../packages/database/src/index.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { collectGarbage } = await import("../packages/database/src/messages.js");
const { createSmtp } = await import("../apps/smtp/src/server.js");
const { createApi } = await import("../apps/api/src/server.js");
test("real STARTTLS requires encryption, validates host certificate and captures mail", async () => {
  const cert = join(dir, "cert.pem"),
    key = join(dir, "key.pem");
  await promisify(execFile)("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    key,
    "-out",
    cert,
    "-days",
    "1",
    "-subj",
    "/CN=localhost",
    "-addext",
    "subjectAltName=DNS:localhost",
  ]);
  config.SMTP_TLS_CERT = cert;
  config.SMTP_TLS_KEY = key;
  config.SMTP_REQUIRE_TLS = true;
  config.PUBLIC_BASE_URL = "https://localhost";
  const account = await createAccount("tls-test"),
    server = createSmtp();
  const api = await createApi();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.server.address() as AddressInfo).port;
  try {
    const insecure = nodemailer.createTransport({
      host: "127.0.0.1",
      port,
      ignoreTLS: true,
      auth: account,
    });
    await assert.rejects(() => insecure.verify(), /STARTTLS|538|530/);
    insecure.close();
    const secure = nodemailer.createTransport({
      host: "127.0.0.1",
      port,
      requireTLS: true,
      tls: { ca: await readFile(cert), servername: "localhost" },
      auth: account,
    });
    const info = await secure.sendMail({
      from: "tls@test.local",
      to: "local@gmail.com",
      subject: "TLS capture",
      text: "encrypted capture",
    });
    secure.close();
    assert.match(info.response ?? "", /250/);
    assert.equal(
      Number(
        (
          await pool.query(
            "SELECT count(*) FROM messages WHERE mailbox_id=$1",
            [account.id],
          )
        ).rows[0].count,
      ),
      1,
    );
    const login = await api.inject({
      method: "POST",
      url: "/api/v1/session",
      headers: { origin: "https://localhost" },
      payload: { user: account.user, pass: account.pass },
    });
    assert.equal(login.statusCode, 200);
    assert.match(String(login.headers["set-cookie"]), /; Secure/);
  } finally {
    await api.close();
    await new Promise<void>((r) => server.close(() => r()));
    await pool.query("DELETE FROM accounts WHERE id=$1", [account.id]);
    await collectGarbage();
  }
});
test.after(async () => {
  await pool.end();
  await rm(dir, { recursive: true, force: true });
});
