/**
 * HLP-382 acceptance in real Chromium: two pages in ONE browser context (one
 * cookie jar) and two disposable accounts, A and B. Separate contexts would hide
 * the defect. Set TEST_DATABASE_URL or DATABASE_URL to a disposable database.
 */
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import {
  chromium,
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
    payload: { requestor: `hlp382-${randomUUID().slice(0, 8)}` },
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
const changed = (page: Page) =>
  page.getByRole("alert").getByText("Your session changed in another window");

async function scenario(name: string, run: (A: Page, B: Page) => Promise<void>) {
  await startServer();
  const context = await browser.newContext();
  const A = await context.newPage();
  const B = await context.newPage();
  const errors: string[] = [];
  A.on("pageerror", (error) => errors.push(error.message));
  await B.goto(`${base}/release-notes.html`);
  await run(A, B);
  assert.deepEqual(errors, [], `${name}: page errors`);
  await context.close();
  await app.close();
  console.log(`PASS ${name}`);
}

/** Sign A in, then deliver one message into A's Inbox and open it. */
async function openInbox(A: Page, a: User, from: User) {
  await A.goto(base);
  assert.equal(await signIn(A, from), 200);
  const sent = await A.evaluate(async (recipientId) => {
    const session = await (await fetch("/api/v1/session")).json();
    const response = await fetch("/api/v1/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": session.csrf },
      body: JSON.stringify({ recipientId, subject: "For account A only", body: "hello" }),
    });
    return response.status;
  }, a.id);
  assert.ok(sent < 300, `send ${sent}`);
  assert.equal(await signIn(A, a), 200);
  await A.reload();
  await A.getByText("For account A only").first().waitFor();
}

try {
  for (const view of ["compose draft", "inspector"] as const) {
    await scenario(`open ${view} closes when B takes the cookie`, async (A, B) => {
      const a = await account(), b = await account();
      await openInbox(A, a, b);
      if (view === "compose draft") {
        await A.getByRole("button", { name: "New message" }).click();
        await A.getByRole("dialog").getByRole("textbox").last().fill("Unsent draft from A");
      } else {
        await A.getByText("For account A only").first().click();
        await A.getByRole("button", { name: "Confirm delete" }).waitFor({ state: "detached" });
        await A.getByText("Plain text", { exact: true }).waitFor();
      }
      const writes: string[] = [];
      A.on("request", (request) => {
        if (request.method() !== "GET") writes.push(request.url());
      });
      assert.equal(await signIn(B, b), 200);
      // The inspector does not poll, so returning to the window triggers the check.
      await A.evaluate(() => window.dispatchEvent(new Event("focus")));
      await changed(A).waitFor({ timeout: 8000 });
      const text = await A.locator("body").innerText();
      for (const secret of ["For account A only", "Unsent draft from A", b.user, a.user])
        assert.ok(!text.includes(secret), `still shows ${secret}`);
      assert.equal(await A.getByRole("dialog").count(), 0);
      assert.deepEqual(writes, []);
      assert.equal(await sessionOf(B), b.id);
      await A.getByRole("button", { name: "Continue with the current sign-in" }).click();
      await A.locator("details.account-menu summary").waitFor();
      assert.equal(await sessionOf(A), b.id);
    });
  }

  await scenario("sign out in a stale page leaves B signed in", async (A, B) => {
    const a = await account(), b = await account();
    await A.goto(base);
    await signIn(A, a);
    await A.reload();
    await A.locator("details.account-menu summary").click();
    // Hold back polling so that the sign-out itself is the first stale request.
    await A.route(/\/api\/v1\/messages\?/, () => {});
    await signIn(B, b);
    // Dispatch without focusing the window, which would run the focus check first.
    await A.getByRole("button", { name: "Sign out" }).dispatchEvent("click");
    await changed(A).waitFor();
    assert.equal(await sessionOf(B), b.id);
  });

  await scenario("revoked session clears the page", async (A) => {
    const a = await account();
    await A.goto(base);
    await signIn(A, a);
    await A.reload();
    await A.locator("details.account-menu summary").waitFor();
    await pool.query("DELETE FROM sessions WHERE mailbox_id=$1", [a.id]);
    await A.getByRole("alert").getByText("Your session has ended").waitFor({ timeout: 8000 });
  });

  await scenario("normal sign out still reaches the landing page", async (A) => {
    const a = await account();
    await A.goto(base);
    await signIn(A, a);
    await A.reload();
    await A.locator("details.account-menu summary").click();
    await A.getByRole("button", { name: "Sign out" }).click();
    await A.getByRole("button", { name: "Sign in" }).waitFor();
    assert.equal(await A.getByRole("alert").count(), 0);
  });

  for (const [role, path] of [
    ["platform_admin", "/platform.html"],
    ["tenant_admin", "/tenant-admin.html"],
  ]) {
    await scenario(`${role} page closes when another admin takes the cookie`, async (A, B) => {
      const a = await account(role), b = await account(role);
      // Let the signed-out landing page settle before signing in behind it.
      await A.goto(base);
      await A.getByRole("button", { name: "Create test account" }).waitFor();
      await signIn(A, a);
      const api = role === "platform_admin" ? "admin/overview" : "tenant-admin/tenants";
      const loaded = A.waitForResponse((response) =>
        response.url().includes(`/api/v1/${api}`) && response.status() === 200);
      await A.goto(`${base}${path}`);
      await loaded;
      // The dashboard stays hidden for a tenant admin with no tenants, so settle briefly.
      await A.waitForTimeout(1000);
      await signIn(B, b);
      await A.evaluate(() => window.dispatchEvent(new Event("focus")));
      await changed(A).waitFor();
      assert.equal(await sessionOf(B), b.id);
    });
  }
} finally {
  await browser.close();
  if (ids.length)
    await pool.query("DELETE FROM sessions WHERE mailbox_id=ANY($1)", [ids]);
  await pool.end();
}
