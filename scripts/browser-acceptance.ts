/**
 * Real Chromium acceptance of the mailbox UI, isolated HTML and public previews.
 * Starts temporary API/SMTP listeners and uses one disposable account, removed in
 * finally. Screenshots go under ignored var/screenshots; no real user login is needed.
 */
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import {
  chromium,
  type Browser,
} from "playwright";
import nodemailer from "nodemailer";
import { createApi } from "../apps/api/src/server.js";
import { createSmtp } from "../apps/smtp/src/server.js";
import { config } from "../packages/config/src/index.js";
import { pool } from "../packages/database/src/index.js";
import { collectGarbage } from "../packages/database/src/messages.js";

const app = await createApi(),
  smtp = createSmtp();
let browser: Browser | undefined,
  accountId: string | undefined,
  started = false;
try {
  await pool.query("SELECT 1 FROM messages LIMIT 0");
  await app.listen({ host: "127.0.0.1", port: 0 });
  config.PUBLIC_BASE_URL = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  await new Promise<void>((r) => smtp.listen(0, "127.0.0.1", r));
  started = true;
  config.SMTP_PORT = (smtp.server.address() as AddressInfo).port;
  config.SMTP_PUBLIC_HOST = "127.0.0.1";
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH,
  });
  const context = await browser.newContext({
      viewport: { width: 1365, height: 1000 },
    }),
    page = await context.newPage();
  const errors: string[] = [],
    remote: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("request", (r) => {
    if (
      !r.url().startsWith(config.PUBLIC_BASE_URL) &&
      !r.url().startsWith("data:")
    )
      remote.push(r.url());
  });
  await page.goto(config.PUBLIC_BASE_URL);
  await page.getByRole("button", { name: "Create test account" }).waitFor();
  const created = page.waitForResponse(
    (r) =>
      r.url().endsWith("/api/v1/accounts") && r.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Create test account" }).click();
  const account = await (await created).json();
  accountId = account.id;
  await page.getByRole("heading", { name: "Your test account" }).waitFor();
  assert.equal(await page.getByText(account.pass, { exact: true }).count(), 1);
  assert.equal(await page.evaluate(() => localStorage.length), 0);
  await page.getByRole("button", { name: "Open mailbox" }).click();
  const transport = nodemailer.createTransport({
    host: "127.0.0.1",
    port: config.SMTP_PORT,
    secure: false,
    ignoreTLS: true,
    auth: { user: account.user, pass: account.pass },
  });
  await transport.sendMail({
    from: "Browser Sender <sender@test.local>",
    to: "real-looking-address@gmail.com",
    subject: "Browser smoke",
    text: "Browser plain text",
    html: '<h1>Browser HTML</h1><script>window.PREVIEW_SCRIPT_RAN=true</script><img src="https://blocked.invalid/beacon"><img src="cid:logo"><a href="https://blocked.invalid/">blocked link</a>',
    attachments: [
      { filename: "report.txt", content: "browser attachment" },
      {
        filename: "logo.png",
        cid: "logo",
        content: Buffer.from(
          "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aZfkAAAAASUVORK5CYII=",
          "base64",
        ),
      },
    ],
  });
  transport.close();
  await page
    .getByRole("button", { name: "Browser smoke", exact: true })
    .click({ timeout: 10000 });
  await page
    .frameLocator("iframe")
    .getByRole("heading", { name: "Browser HTML" })
    .waitFor();
  assert.equal(await page.locator("iframe").getAttribute("sandbox"), "");
  const frame = page.frames().find((f) => f.url().endsWith("/html"));
  assert.ok(frame);
  assert.equal(
    await frame.evaluate(() => "PREVIEW_SCRIPT_RAN" in window),
    false,
  );
  assert.equal(await frame.locator("a").getAttribute("href"), null);
  await mkdir("var/screenshots", { recursive: true });
  await page.screenshot({
    path: "var/screenshots/inspector-desktop.png",
    fullPage: true,
  });
  await page.getByRole("tab", { name: "Plain text", exact: true }).click();
  await page.getByText("Browser plain text", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Source", exact: true }).click();
  await page
    .locator("pre")
    .filter({ hasText: "Subject: Browser smoke" })
    .waitFor();
  await page.getByRole("tab", { name: "Headers", exact: true }).click();
  await page.getByText("Subject: Browser smoke", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Envelope", exact: true }).click();
  await page.getByText("SMTP RCPT TO", { exact: true }).waitFor();
  await page.getByRole("tab", { name: "Attachments (2)", exact: true }).click();
  await page.getByText("report.txt", { exact: true }).waitFor();
  const download = page.waitForEvent("download");
  await page
    .getByRole("link", { name: "Download", exact: true })
    .first()
    .click();
  const file = await download;
  assert.ok(await file.path());
  const list = await page.request.get(
    `${config.PUBLIC_BASE_URL}/api/v1/messages`,
  );
  const data = await list.json();
  const preview = data.messages[0].previewUrl;
  const privateContext = await browser.newContext();
  const privatePage = await privateContext.newPage();
  await privatePage.goto(preview);
  await privatePage
    .getByRole("heading", { name: "Browser smoke", exact: true })
    .waitFor();
  assert.equal(
    await privatePage
      .getByRole("button", { name: "Delete message", exact: true })
      .count(),
    0,
  );
  await privateContext.close();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({
    path: "var/screenshots/inspector-mobile.png",
    fullPage: true,
  });
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  );
  await page
    .getByRole("button", { name: "Delete message", exact: true })
    .click();
  await page
    .getByRole("button", { name: "Confirm delete", exact: true })
    .click();
  await page
    .getByRole("heading", { name: "No captured messages yet" })
    .waitFor();
  const gone = await page.request.get(
    `${config.PUBLIC_BASE_URL}/api/v1/preview/${new URL(preview).pathname.split("/").pop()}`,
  );
  assert.equal(gone.status(), 404);
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByLabel("Username", { exact: true }).fill(account.user);
  await page.getByLabel("Password", { exact: true }).fill(account.pass);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page
    .getByRole("heading", { name: "No captured messages yet" })
    .waitFor();
  assert.deepEqual(errors, []);
  assert.deepEqual(remote, []);
  console.log(
    "Browser acceptance passed: provisioning, SMTP refresh, all inspector views, CID isolation, download, public preview, mobile layout, deletion, sign-out and login.",
  );
} finally {
  await browser?.close();
  if (accountId) {
    await pool.query("DELETE FROM accounts WHERE id=$1", [accountId]);
    await collectGarbage();
  }
  if (started) await new Promise<void>((r) => smtp.close(() => r()));
  await app.close();
  await pool.end();
}
