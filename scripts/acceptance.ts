/**
 * End-to-end local acceptance command. Requires a migrated application database
 * and a built frontend. Starts temporary loopback listeners on available ports,
 * provisions a mailbox, sends through SMTP and both HTTP payload profiles, verifies
 * HTTP results, then removes its test account.
 */
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import nodemailer from "nodemailer";
import { pool } from "../packages/database/src/index.js";
import { config } from "../packages/config/src/index.js";
import { createApi } from "../apps/api/src/server.js";
import { createSmtp } from "../apps/smtp/src/server.js";
import {
  createTestAccount,
  getTestMessageUrl,
} from "../packages/shared/src/client.js";
import { collectGarbage } from "../packages/database/src/messages.js";
const app = await createApi(),
  smtp = createSmtp();
let accountId: string | undefined,
  started = false;
try {
  await pool.query("SELECT 1 FROM messages LIMIT 0");
  console.log("✓ PostgreSQL and migrations ready");
  await app.listen({ host: "127.0.0.1", port: 0 });
  config.PUBLIC_BASE_URL = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  await new Promise<void>((r) => smtp.listen(0, "127.0.0.1", r));
  started = true;
  config.SMTP_PORT = (smtp.server.address() as AddressInfo).port;
  config.SMTP_PUBLIC_HOST = "127.0.0.1";
  const account = await createTestAccount({
    baseUrl: config.PUBLIC_BASE_URL,
    requestor: "acceptance",
  });
  accountId = (
    await pool.query("SELECT id FROM accounts WHERE username=$1", [account.user])
  ).rows[0].id;
  console.log("✓ Account created");

  const transport = nodemailer.createTransport({
    host: account.smtp.host,
    port: account.smtp.port,
    secure: false,
    requireTLS: account.smtp.requireTLS,
    ignoreTLS: !account.smtp.starttls,
    // This listener is deliberately rebound to 127.0.0.1 on an ephemeral port while
    // reusing the deployment STARTTLS certificate. Certificate identity/chain validation
    // is therefore not meaningful here; production clients retain normal TLS verification.
    tls: account.smtp.starttls ? { rejectUnauthorized: false } : undefined,
    auth: { user: account.user, pass: account.pass },
  });
  const info = await transport.sendMail({
    from: "Acceptance <sender@test.local>",
    to: "real-looking-address@gmail.com",
    subject: "Sandbox acceptance",
    text: "Only local capture",
    html: "<p>Only local capture</p>",
    attachments: [
      { filename: "acceptance.txt", content: "attachment verified" },
    ],
  });
  transport.close();
  assert.match(info.response ?? "", /250/);
  console.log("✓ Authenticated SMTP DATA accepted");

  const previewUrl = await getTestMessageUrl({
    baseUrl: config.PUBLIC_BASE_URL,
    account,
    messageId: info.messageId,
  });
  assert.ok(previewUrl);
  const token = new URL(previewUrl).pathname.split("/").pop();
  const response = await fetch(`${config.PUBLIC_BASE_URL}/api/v1/preview/${token}`);
  assert.equal(response.status, 200);
  const m = (await response.json()) as any;
  assert.equal(m.subject, "Sandbox acceptance");
  assert.match(m.text_body, /Only local capture/);
  assert.ok(
    m.recipients.some((r: any) => r.address === "real-looking-address@gmail.com"),
  );
  const attachment = await fetch(
    `${config.PUBLIC_BASE_URL}/api/v1/preview/${token}/attachments/${m.attachments[0].id}`,
  );
  assert.equal(await attachment.text(), "attachment verified");
  const html = await fetch(`${config.PUBLIC_BASE_URL}/api/v1/preview/${token}/html`);
  assert.match(await html.text(), /Only local capture/);
  assert.match(html.headers.get("content-security-policy")!, /sandbox/);
  const web = await fetch(previewUrl);
  assert.equal(web.status, 200);
  assert.match(await web.text(), /Mail Sandbox/);

  // Exercise the operator CLI and both provider-shaped HTTP endpoints.
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ["--import", "tsx", "scripts/api-key.ts", "--name", "acceptance/api"],
    {
      env: {
        ...process.env,
        PUBLIC_BASE_URL: config.PUBLIC_BASE_URL,
        MAIL_SANDBOX_USER: account.user,
        MAIL_SANDBOX_PASS: account.pass,
      },
      timeout: 30000,
    },
  );
  const key = JSON.parse(stdout) as { api_key: string };

  const profiles = await fetch(
    `${config.PUBLIC_BASE_URL}/api/v1/submission-profiles`,
  );
  assert.equal(profiles.status, 200);
  assert.deepEqual(
    ((await profiles.json()) as any).profiles.map((profile: any) => profile.id),
    ["mail_sandbox", "smtp2go"],
  );

  const nativeSend = await fetch(`${config.PUBLIC_BASE_URL}/api/v1/send`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${key.api_key}`,
    },
    body: JSON.stringify({
      from: "sender@example.test",
      to: ["recipient@example.test"],
      subject: "Native API acceptance",
      text: "Captured through provider-neutral HTTP",
      attachments: [
        {
          filename: "native.txt",
          content_base64: Buffer.from("Native API attachment").toString("base64"),
          content_type: "text/plain",
        },
      ],
    }),
    signal: AbortSignal.timeout(10000),
  });
  assert.equal(nativeSend.status, 200);
  const nativeResult = (await nativeSend.json()) as {
    data: { status: string; preview_url: string };
  };
  assert.equal(nativeResult.data.status, "captured");
  const nativeToken = new URL(nativeResult.data.preview_url).pathname
    .split("/")
    .pop();
  const nativePreview = await fetch(
    `${config.PUBLIC_BASE_URL}/api/v1/preview/${nativeToken}`,
  );
  assert.equal(nativePreview.status, 200);
  const nativeMessage = (await nativePreview.json()) as any;
  assert.equal(nativeMessage.subject, "Native API acceptance");

  const smtp2goSend = await fetch(`${config.PUBLIC_BASE_URL}/v3/email/send`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Smtp2go-Api-Key": key.api_key,
    },
    body: JSON.stringify({
      sender: "sender@example.test",
      to: ["recipient@example.test"],
      subject: "SMTP2GO API acceptance",
      text_body: "Captured through SMTP2GO-shaped HTTP",
      attachments: [
        {
          filename: "smtp2go.txt",
          fileblob: Buffer.from("SMTP2GO API attachment").toString("base64"),
        },
      ],
    }),
    signal: AbortSignal.timeout(10000),
  });
  assert.equal(smtp2goSend.status, 200);
  const smtp2goResult = (await smtp2goSend.json()) as {
    data: { status: string; preview_url: string };
  };
  assert.equal(smtp2goResult.data.status, "captured");
  const smtp2goToken = new URL(smtp2goResult.data.preview_url).pathname
    .split("/")
    .pop();
  const smtp2goPreview = await fetch(
    `${config.PUBLIC_BASE_URL}/api/v1/preview/${smtp2goToken}`,
  );
  assert.equal(smtp2goPreview.status, 200);
  const smtp2goMessage = (await smtp2goPreview.json()) as any;
  assert.equal(smtp2goMessage.subject, "SMTP2GO API acceptance");

  assert.equal(
    Number(
      (
        await pool.query("SELECT count(*) FROM sessions WHERE mailbox_id=$1", [
          accountId,
        ])
      ).rows[0].count,
    ),
    1,
  );
  console.log(
    "✓ API key CLI, profile discovery, native API and SMTP2GO-compatible API verified",
  );
  console.log(
    "✓ SMTP and HTTP submissions remain local; unmatched recipients are capture metadata only\nAcceptance passed.",
  );
} finally {
  if (accountId) {
    await pool.query("DELETE FROM accounts WHERE id=$1", [accountId]);
    await collectGarbage();
  }
  if (started) await new Promise<void>((r) => smtp.close(() => r()));
  await app.close();
  await pool.end();
}
