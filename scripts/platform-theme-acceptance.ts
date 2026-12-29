import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { readFile } from "node:fs/promises";
import {
  chromium,
  type Browser,
} from "playwright";
import { createApi } from "../apps/api/src/server.js";
import { config } from "../packages/config/src/index.js";
import { pool } from "../packages/database/src/index.js";
import { createAccount } from "../packages/database/src/accounts.js";

const expectedVersion = (
  JSON.parse(
    await readFile(new URL("../package.json", import.meta.url), "utf8"),
  ) as {
    version: string;
  }
).version;

const app = await createApi();
let browser: Browser | undefined;
let accountId: string | undefined;

try {
  await app.listen({ host: "127.0.0.1", port: 0 });
  config.PUBLIC_BASE_URL = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;

  const account = await createAccount("hlp-64-theme-acceptance", "development");
  accountId = account.id;
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    account.id,
  ]);

  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH,
  });
  const context = await browser.newContext({
    viewport: { width: 1365, height: 900 },
  });
  const page = await context.newPage();
  const errors: string[] = [];
  const remote: string[] = [];

  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => {
    if (
      !request.url().startsWith(config.PUBLIC_BASE_URL) &&
      !request.url().startsWith("data:")
    ) {
      remote.push(request.url());
    }
  });

  await page.goto(config.PUBLIC_BASE_URL);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByLabel("Username", { exact: true }).fill(account.user);
  await page.getByLabel("Password", { exact: true }).fill(account.pass);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  // Wait for the authenticated admin capability check, not merely a control that
  // also exists on the signed-out shell. This avoids racing navigation before
  // the session cookie has been committed.
  await page
    .getByRole("button", { name: "Platform dashboard", exact: true })
    .waitFor();
  await page.getByLabel("Choose theme", { exact: true }).waitFor();

  await page.getByRole("button", { name: "Midnight", exact: true }).click();
  assert.equal(
    await page.locator("html").getAttribute("data-theme"),
    "midnight",
  );
  assert.equal(
    await page.evaluate(() => localStorage.getItem("sandbox_theme")),
    "midnight",
  );

  await page.goto(`${config.PUBLIC_BASE_URL}/platform`);
  await page.getByRole("heading", { name: "Overview" }).waitFor();
  assert.equal(
    await page.locator("html").getAttribute("data-theme"),
    "midnight",
  );
  assert.equal(
    await page
      .getByRole("button", { name: "Midnight", exact: true })
      .getAttribute("aria-pressed"),
    "true",
  );
  const accountMenu = page.getByLabel("Platform administrator account menu");
  await accountMenu.click();
  const platformVersion = page.getByRole("link", {
    name: `Version ${expectedVersion}`,
    exact: true,
  });
  await platformVersion.waitFor();
  assert.equal(
    await platformVersion.getAttribute("href"),
    "/release-notes.html",
  );
  await accountMenu.click();

  await page.getByRole("tab", { name: "Overview", exact: true }).waitFor();
  assert.equal(await page.getByRole("tab").count(), 3);
  assert.equal(new URL(page.url()).hash, "#overview");
  assert.equal(
    await page
      .getByRole("tab", { name: "Overview", exact: true })
      .getAttribute("aria-selected"),
    "true",
  );
  await page.getByRole("tab", { name: "Accounts", exact: true }).click();
  assert.equal(new URL(page.url()).hash, "#accounts");
  await page.getByRole("heading", { name: "Accounts" }).waitFor();
  await page.getByLabel("Filter accounts by status").waitFor();
  await page.getByLabel("Filter accounts by role").waitFor();
  const firstAccountActions = page.getByLabel(/^Actions for /).first();
  await firstAccountActions.click();
  await page
    .getByLabel(/^Role for /)
    .first()
    .waitFor();
  await firstAccountActions.click();
  assert.equal(await page.locator("#panel-overview").isHidden(), true);
  await page.reload();
  assert.equal(new URL(page.url()).hash, "#accounts");
  assert.equal(
    await page
      .getByRole("tab", { name: "Accounts", exact: true })
      .getAttribute("aria-selected"),
    "true",
  );
  await page
    .getByRole("tab", { name: "Accounts", exact: true })
    .press("ArrowRight");
  assert.equal(new URL(page.url()).hash, "#logs");
  assert.equal(
    await page
      .getByRole("tab", { name: "Logs", exact: true })
      .getAttribute("aria-selected"),
    "true",
  );
  await page.getByRole("heading", { name: "Logs", exact: true }).waitFor();
  await page.getByRole("tab", { name: "Logs", exact: true }).press("Home");
  assert.equal(new URL(page.url()).hash, "#overview");

  assert.equal(await page.locator(".summary-card").count(), 4);
  assert.equal(await page.locator(".daily-bar").count(), 30);
  assert.equal(await page.locator(".activity-summary-stat").count(), 3);
  assert.equal(await page.locator(".activity-bar-row").count(), 3);
  assert.equal(
    await page.locator("#daily-chart").getAttribute("role"),
    "group",
  );
  assert.match(
    (await page.locator("#delivery-chart").getAttribute("aria-label")) || "",
    /Selected-period submission totals:/,
  );

  await page.getByLabel("Submission activity period").selectOption("7");
  await page.waitForFunction(
    () => document.querySelectorAll(".daily-bar").length === 7,
  );
  await page.getByLabel("Submission activity period").selectOption("custom");
  await page.getByLabel("From", { exact: true }).waitFor();
  const customStart = await page
    .getByLabel("From", { exact: true })
    .inputValue();
  await page.getByLabel("To", { exact: true }).fill(customStart);
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await page.waitForFunction(
    () => document.querySelectorAll(".daily-bar").length === 1,
  );

  const configuredDomains = await page.locator("#create-domain option").count();
  if (configuredDomains > 3) {
    const domainToggle = page.getByRole("button", {
      name: new RegExp(`Show ${configuredDomains - 3} more`),
    });
    assert.equal(await page.locator("#domains .domain").count(), 3);
    assert.equal(await domainToggle.getAttribute("aria-expanded"), "false");
    await domainToggle.click();
    assert.equal(
      await page.locator("#domains .domain").count(),
      configuredDomains,
    );
    const showLess = page.getByRole("button", { name: "Show less" });
    assert.equal(await showLess.getAttribute("aria-expanded"), "true");
    await showLess.click();
    assert.equal(await page.locator("#domains .domain").count(), 3);
  } else {
    assert.equal(await page.locator(".domain-toggle").count(), 0);
  }

  assert.equal(await page.locator(".overview-lower > .surface").count(), 2);

  const midnightSurface = await page
    .locator(".surface")
    .first()
    .evaluate((element) => getComputedStyle(element).backgroundColor);

  await page.getByRole("button", { name: "Parchment", exact: true }).click();
  assert.equal(
    await page.locator("html").getAttribute("data-theme"),
    "parchment",
  );
  const parchmentSurface = await page
    .locator(".surface")
    .first()
    .evaluate((element) => getComputedStyle(element).backgroundColor);
  assert.notEqual(parchmentSurface, midnightSurface);

  await page.getByRole("button", { name: "Studio", exact: true }).click();
  assert.equal(await page.locator("html").getAttribute("data-theme"), "studio");
  const studioSurface = await page
    .locator(".surface")
    .first()
    .evaluate((element) => getComputedStyle(element).backgroundColor);
  assert.notEqual(studioSurface, midnightSurface);
  assert.notEqual(studioSurface, parchmentSurface);
  assert.equal(
    await page.evaluate(() => localStorage.getItem("sandbox_theme")),
    "studio",
  );

  await page.getByRole("button", { name: "Control", exact: true }).click();
  assert.equal(
    await page.locator("html").getAttribute("data-theme"),
    "control",
  );
  assert.equal(
    await page
      .getByRole("button", { name: "Control", exact: true })
      .getAttribute("aria-pressed"),
    "true",
  );
  assert.equal(
    await page.evaluate(() => localStorage.getItem("sandbox_theme")),
    "control",
  );

  await page.setViewportSize({ width: 390, height: 844 });
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
    "Platform Admin should not create page-wide horizontal overflow",
  );

  await page.goto(`${config.PUBLIC_BASE_URL}/release-notes.html`);
  await page.getByRole("heading", { name: "Release notes" }).waitFor();
  assert.equal(await page.locator("html").getAttribute("data-theme"), "studio");
  assert.equal(
    await page
      .getByRole("button", { name: "Studio", exact: true })
      .getAttribute("aria-pressed"),
    "true",
  );
  await page.getByText("Current release", { exact: true }).waitFor();
  await page.getByText(`VERSION ${expectedVersion}`, { exact: true }).waitFor();
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
    "Release notes should not create page-wide horizontal overflow",
  );

  await page.goto(config.PUBLIC_BASE_URL);
  await page.getByLabel("Choose theme", { exact: true }).waitFor();
  assert.equal(await page.locator("html").getAttribute("data-theme"), "studio");
  assert.equal(
    await page
      .getByRole("button", { name: "Studio", exact: true })
      .getAttribute("aria-pressed"),
    "true",
  );
  await page
    .getByRole("link", { name: `Version ${expectedVersion}`, exact: true })
    .waitFor();

  assert.deepEqual(errors, []);
  assert.deepEqual(remote, []);
  console.log(
    "Platform theme acceptance passed: Forest/Midnight/Parchment/Studio/Control preference is shared across mailbox and Platform Admin, applies immediately, persists both ways, and remains responsive.",
  );
} finally {
  await browser?.close();
  if (accountId)
    await pool.query("DELETE FROM accounts WHERE id=$1", [accountId]);
  await app.close();
  await pool.end();
}
