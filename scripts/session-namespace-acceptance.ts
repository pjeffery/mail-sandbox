/**
 * HLP-381 acceptance in real Chromium: a browser tab and an app window (/app/) in
 * ONE browser context, so they share a cookie jar as an installed PWA can. This
 * does not replace testing an installed app on Windows and iOS/iPadOS.
 */
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import {
  chromium,
  type BrowserContext,
  type Page,
} from "playwright";
import { createApi } from "../apps/api/src/server.js";
import { config } from "../packages/config/src/index.js";
import { pool } from "../packages/database/src/index.js";

config.PUBLIC_SIGNUP_ENABLED = true;
// A fresh server per scenario keeps the sign-in rate limit out of the results.
let app: Awaited<ReturnType<typeof createApi>>;
let base = "";
async function startServer() {
  app = await createApi();
  await app.listen({ host: "127.0.0.1", port: 0 });
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  config.PUBLIC_BASE_URL = base;
}
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
const ids: string[] = [];

type User = { id: string; user: string; pass: string };
async function account(role?: string): Promise<User> {
  const response = await app.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: `hlp381-${randomUUID().slice(0, 8)}` },
  });
  const created = response.json();
  ids.push(created.id);
  if (role)
    await pool.query("UPDATE accounts SET role=$2 WHERE id=$1", [created.id, role]);
  return created;
}
const signIn = (page: Page, user: User) =>
  page.evaluate(async (credentials) => {
    const response = await fetch("/api/v1/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(credentials),
    });
    return response.status;
  }, { user: user.user, pass: user.pass });
const sessionOf = (page: Page) =>
  page.evaluate(async () => {
    const response = await fetch("/api/v1/session");
    return response.ok ? (await response.json()).mailboxId : response.status;
  });
async function scenario(
  name: string,
  run: (context: BrowserContext) => Promise<void>,
) {
  await startServer();
  const context = await browser.newContext();
  const errors: string[] = [];
  context.on("page", (page) =>
    page.on("pageerror", (error) => errors.push(error.message)));
  await run(context);
  assert.deepEqual(errors, [], `${name}: page errors`);
  await context.close();
  await app.close();
  console.log(`PASS ${name}`);
}

/** Sign in through the landing page, as a person would. */
async function signInByForm(page: Page, user: User) {
  await page.getByRole("button", { name: "Sign in" }).first().click();
  await page.getByLabel(/user|email/i).first().fill(user.user);
  await page.getByLabel(/password/i).first().fill(user.pass);
  await page.getByRole("button", { name: "Sign in" }).last().click();
  await page.locator("details.account-menu summary").waitFor();
}
const appSession = (page: Page) =>
  page.evaluate(async () => {
    const response = await fetch("/app/api/v1/session");
    return response.ok ? (await response.json()).mailboxId : response.status;
  });
const signedInAs = async (page: Page) => {
  await page.locator("details.account-menu summary").waitFor();
  return page.evaluate(async (base) => {
    const response = await fetch(`${base}/api/v1/session`);
    return response.ok ? (await response.json()).mailboxId : response.status;
  }, new URL(page.url()).pathname.startsWith("/app/") ? "/app" : "");
};

try {
  for (const order of ["browser first", "app first"] as const) {
    await scenario(`independent sign-ins, ${order}`, async (context) => {
      const a = await account(), b = await account();
      const tab = await context.newPage();
      const pwa = await context.newPage();
      await tab.goto(`${base}/`);
      await pwa.goto(`${base}/app/`);
      const steps = [() => signInByForm(tab, a), () => signInByForm(pwa, b)];
      if (order === "app first") steps.reverse();
      for (const step of steps) await step();
      await tab.reload();
      await pwa.reload();
      assert.equal(await signedInAs(tab), a.id);
      assert.equal(await signedInAs(pwa), b.id);
      assert.equal(await tab.getByRole("alert").count(), 0);
      assert.equal(await pwa.getByRole("alert").count(), 0);
      // Relaunch.
      await pwa.close();
      const relaunched = await context.newPage();
      await relaunched.goto(`${base}/app/`);
      assert.equal(await signedInAs(relaunched), b.id);
      // Signing out of the app leaves the tab alone.
      await relaunched.locator("details.account-menu summary").click();
      await relaunched.getByRole("button", { name: "Sign out" }).click();
      await relaunched.getByRole("button", { name: "Sign in" }).first().waitFor();
      assert.equal(await appSession(relaunched), 401);
      await tab.reload();
      assert.equal(await signedInAs(tab), a.id);
    });
  }

  await scenario("an installation that starts at / moves to /app/", async (context) => {
    await context.addInitScript(() => {
      const real = window.matchMedia.bind(window);
      window.matchMedia = (query: string) =>
        query === "(display-mode: standalone)"
          ? ({ ...real(query), matches: true } as MediaQueryList)
          : real(query);
    });
    const page = await context.newPage();
    await page.goto(`${base}/?from=old-install`);
    await page.waitForURL(`${base}/app/?from=old-install`);
  });

  await scenario("app downloads and admin pages stay in the app sign-in", async (context) => {
    const admin = await account("platform_admin"), user = await account();
    const tab = await context.newPage();
    const pwa = await context.newPage();
    await tab.goto(`${base}/`);
    await signInByForm(tab, user);
    await pwa.goto(`${base}/app/`);
    await signInByForm(pwa, admin);
    const sent = await tab.evaluate(async (recipientId) => {
      const session = await (await fetch("/api/v1/session")).json();
      const response = await fetch("/api/v1/messages/send", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-csrf-token": session.csrf },
        body: JSON.stringify({ recipientId, subject: "For the app admin", body: "hello" }),
      });
      return response.status;
    }, admin.id);
    assert.ok(sent < 300, `send ${sent}`);
    await pwa.reload();
    await pwa.getByText("For the app admin").first().click();
    await pwa.getByRole("tab", { name: "Source" }).click();
    const link = pwa.getByRole("link", { name: "Download original .eml" });
    await link.waitFor();
    const href = await link.getAttribute("href");
    assert.ok(href?.startsWith("/app/api/v1/"), href ?? "");
    assert.equal(await pwa.evaluate(async (url) => (await fetch(url)).status, href!), 200);
    // The browser's account cannot fetch it from its own path.
    assert.equal(
      await tab.evaluate(async (url) => (await fetch(url)).status, href!.slice(4)),
      404,
    );
    // The Source tab shows the captured message, not the app's own page.
    await pwa.locator("#message-view pre").getByText("Subject: For the app admin").waitFor();
    for (const path of ["platform", "tenant-admin"]) {
      const response = await pwa.request.get(`${base}/app/${path}`, { maxRedirects: 0 });
      assert.equal(new URL(response.headers().location, response.url()).pathname, `/app/${path}.html`);
    }
    const loaded = pwa.waitForResponse((response) =>
      response.url().includes("/app/api/v1/admin/overview") && response.status() === 200);
    await pwa.locator("details.account-menu summary").click();
    await pwa.getByRole("button", { name: "Platform dashboard" }).click();
    await pwa.waitForURL(`${base}/app/platform.html`);
    await loaded;
    await pwa.locator("#dashboard").waitFor();
    assert.equal(await pwa.locator("a.brand").getAttribute("href"), "/app/");
    assert.equal(await pwa.getByRole("alert").getByText(/session/i).count(), 0);
    await tab.reload();
    assert.equal(await signedInAs(tab), user.id);
  });

  for (const path of ["/", "/app/"]) {
    await scenario(`installable from ${path}`, async (context) => {
      const page = await context.newPage();
      await page.goto(`${base}${path}`);
      await page.evaluate(() => navigator.serviceWorker.ready.then(() => true));
      const cdp = await context.newCDPSession(page);
      const manifest = await cdp.send("Page.getAppManifest");
      assert.deepEqual(manifest.errors, []);
      const { installabilityErrors } = await cdp.send("Page.getInstallabilityErrors");
      console.log(path, JSON.stringify(installabilityErrors.map((e) => e.errorId)));
    });
  }
} finally {
  await browser.close();
  if (ids.length)
    await pool.query("DELETE FROM sessions WHERE mailbox_id=ANY($1)", [ids]);
  await pool.end();
}
