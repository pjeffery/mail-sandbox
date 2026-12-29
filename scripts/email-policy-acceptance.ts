import "dotenv/config";
import assert from "node:assert/strict";
import {
  mkdtemp,
  rm,
} from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { AddressInfo } from "node:net";
import { chromium } from "playwright";

const database = process.env.TEST_DATABASE_URL;
if (
  !database ||
  !new URL(database).pathname.endsWith("_test") ||
  database === process.env.DATABASE_URL
)
  throw new Error("Separate test database required: schema is reset");
process.env.DATABASE_URL = database;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "hlp160-browser-"));
process.env.SMTP_HOST = "127.0.0.1";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("./migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const { config } = await import("../packages/config/src/index.js");
await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
await migrate();
const app = await createApi();
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH,
});
try {
  const account = (
    await app.inject({ method: "POST", url: "/api/v1/accounts", payload: {} })
  ).json();
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    account.id,
  ]);
  await app.listen({ host: "127.0.0.1", port: 0 });
  config.PUBLIC_BASE_URL = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  const context = await browser.newContext({
    viewport: { width: 1365, height: 900 },
  });
  const page = await context.newPage();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(config.PUBLIC_BASE_URL);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByLabel("Username", { exact: true }).fill(account.user);
  await page.getByLabel("Password", { exact: true }).fill(account.pass);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page
    .locator(".platform-admin-menu-action")
    .waitFor({ state: "attached" });
  await page.goto(config.PUBLIC_BASE_URL + "/platform.html#email-policies");
  await page
    .getByRole("heading", { name: "No-reply policies", exact: true })
    .waitFor();
  await page
    .locator("#email-policy-submitter option")
    .nth(1)
    .waitFor({ state: "attached" });
  await page
    .getByLabel("Sender address", { exact: true })
    .fill("no-reply@browser-policy.test");
  await page.getByLabel("Responsible owner", { exact: true }).click();
  assert.equal(
    await page.locator("#email-policy-mode").inputValue(),
    "not_accepted",
  );
  await page
    .getByLabel("Submitting mailbox", { exact: true })
    .selectOption(account.id);
  await page
    .getByLabel("Responsible owner", { exact: true })
    .fill("Browser test operator");
  await page
    .getByLabel("Alternative contact information", { exact: true })
    .fill("Use application support");
  await page.getByRole("button", { name: "Save policy", exact: true }).click();
  await page
    .getByText("Email policy saved and audited.", { exact: true })
    .waitFor();
  await page
    .getByRole("button", { name: "Simulate SMTP recipient", exact: true })
    .click();
  await page.waitForFunction(() =>
    document
      .querySelector("#email-policy-test-result")
      ?.textContent?.includes("simulated SMTP 550"),
  );
  assert.equal(
    (await pool.query("SELECT count(*) FROM messages")).rows[0].count,
    "0",
  );
  for (const width of [1365, 390]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      "Policy editor must fit viewport",
    );
    await page.screenshot({
      path: `/tmp/hlp160-policy-${width}.png`,
      fullPage: true,
    });
  }
  await page
    .getByLabel("Reply policy", { exact: true })
    .selectOption("redirected");
  await page
    .getByLabel("Monitored destination", { exact: true })
    .selectOption(account.user);
  await page.getByRole("button", { name: "Save policy", exact: true }).click();
  await page.waitForFunction(() =>
    document
      .querySelector("#email-policy-heading")
      ?.textContent?.includes("revision 2"),
  );
  await page
    .getByRole("button", { name: "Simulate reply", exact: true })
    .click();
  await page.waitForFunction(() =>
    document
      .querySelector("#email-policy-test-result")
      ?.textContent?.includes("Policy permits replies"),
  );
  assert.deepEqual(errors, []);
  console.log(
    "Policy browser acceptance passed: admin create/edit, name suggestion, revision 2, rejection simulation without mail, desktop/mobile layout, no script errors.",
  );
} finally {
  await browser.close();
  await app.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
}
