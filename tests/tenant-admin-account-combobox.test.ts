import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const { JSDOM } = createRequire(import.meta.url)("jsdom");

test("tenant account combobox supports search, keyboard, selection and guarded assignment", async () => {
  const html = readFileSync("apps/web/public/platform.html", "utf8");
  const source = readFileSync("apps/web/public/platform.js", "utf8");
  const dom = new JSDOM(html, { pretendToBeVisual: true });
  const { document, Event, KeyboardEvent } = dom.window;
  const $ = (id: string) => document.getElementById(id)!;
  const trigger = document.createElement("button");
  document.body.append(trigger);
  type Pending = { path: string; resolve: (value: unknown) => void; reject: (error: Error) => void };
  const pending: Pending[] = [];
  const posts: (Pending & { opts: { body: string } })[] = [];
  let refreshes = 0;
  const context = {
    document, URLSearchParams, $, setTimeout, clearTimeout,
    requestAnimationFrame: (cb: () => void) => cb(),
    createPanel: $("create-panel"), createForm: $("create-form"),
    createMailboxButton: $("create-mailbox"), createDomain: $("create-domain"),
    tenantData: { namespaces: [{ id: "ns-a", name: "Synthetic A" }, { id: "ns-b", name: "Synthetic B" }] },
    request: (path: string) => new Promise((resolve, reject) => pending.push({ path, resolve, reject })),
    extensionRequest: (path: string, opts: { body: string }) => new Promise((resolve, reject) => posts.push({ path, opts, resolve, reject })),
    loadTenantAdmin: async () => { refreshes++; }, trigger,
  };
  runInNewContext(source.slice(source.indexOf("const creationFlyoutBackdrop"), source.indexOf("const createdCredentials")), context);
  runInNewContext(source.slice(source.indexOf("  let tenantAdminAssignment = null;"), source.indexOf("  async function submitTenantForm(")), context);
  const open = (id: string) => runInNewContext("assignMissingTenantAdmin(" + JSON.stringify(id) + ",trigger)", context);
  const form = $("tenant-admin-assignment-form");
  const input = $("tenant-admin-account-search") as HTMLInputElement;
  const list = $("tenant-admin-account-list");
  const popup = $("tenant-admin-account-popup");
  const toggle = $("tenant-admin-account-toggle") as HTMLButtonElement;
  const confirm = $("tenant-admin-authority-confirmed") as HTMLInputElement;
  const submit = $("tenant-admin-assignment-submit") as HTMLButtonElement;
  const change = () => confirm.dispatchEvent(new Event("change"));
  const send = () => form.dispatchEvent(new Event("submit", { cancelable: true }));
  const key = (key: string) => input.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
  const type = (value: string) => { input.value = value; input.dispatchEvent(new Event("input")); };
  const tick = () => new Promise<void>(resolve => setImmediate(resolve));
  const delay = () => new Promise<void>(resolve => setTimeout(resolve, 240));
  const acct = (id: string, role = "mailbox", extra = {}) => ({ id, email_address: id + "@example.test", role, ...extra });
  try {
    open("ns-a");
    assert.equal(form.hidden, false);
    assert.equal(input.getAttribute("aria-expanded"), "true");
    assert.equal(submit.disabled, true);
    type("ali"); await delay();
    assert.match(pending[1].path, /q=ali/);
    pending[1].resolve({ accounts: [acct("alice"), acct("alicia", "tenant_admin"), acct("bob"), acct("ali-root", "platform_admin"), acct("ali-old", "mailbox", { expires_at: "2027-01-01" }), acct("ali-disabled", "mailbox", { disabled_at: "2026-12-01" })] });
    await tick();
    assert.deepEqual([...list.children].map(el => el.textContent), ["alice@example.test", "alicia@example.test"]);
    pending[0].resolve({ accounts: [acct("stale")] }); await tick();
    assert.equal(list.children[0].textContent, "alice@example.test");
    confirm.checked = true; change(); send(); assert.equal(posts.length, 0);
    key("ArrowDown"); assert.equal(input.getAttribute("aria-activedescendant"), list.children[0].id);
    key("ArrowDown"); key("Enter");
    assert.equal(input.value, "alicia@example.test"); assert.equal(popup.hidden, true);
    assert.equal(confirm.checked, false); assert.equal(submit.disabled, true);
    confirm.checked = true; change(); assert.equal(submit.disabled, false);
    toggle.click(); assert.equal(popup.hidden, false); assert.match(pending[2].path, /q=$/);
    pending[2].resolve({ accounts: [acct("alice"), acct("alicia")] }); await tick();
    (list.children[0] as HTMLElement).click();
    assert.equal(input.value, "alice@example.test"); assert.equal(confirm.checked, false);
    confirm.checked = true; change();
    type("unselected@example.test"); assert.equal(confirm.checked, false); assert.equal(submit.disabled, true);
    confirm.checked = true; change(); send(); assert.equal(posts.length, 0);
    key("Escape"); assert.equal(popup.hidden, true); assert.equal(form.hidden, false);
    type("alice"); await delay(); pending[3].resolve({ accounts: [acct("alice")] }); await tick();
    key("ArrowUp"); key("Enter"); confirm.checked = true; change();
    send(); send(); assert.equal(posts.length, 1);
    assert.equal(posts[0].path, "/api/v1/admin/tenant-admins/alice/assignments");
    assert.deepEqual(JSON.parse(posts[0].opts.body), { namespaceId: "ns-a" });
    $("tenant-admin-assignment-close").click(); assert.equal(form.hidden, false);
    posts[0].reject(new Error("synthetic error")); await tick();
    assert.match($("tenant-admin-assignment-status").textContent!, /Assignment failed/); assert.equal(submit.disabled, false);
    send(); posts[1].resolve({}); await tick();
    assert.equal(form.hidden, true); assert.equal(refreshes, 1);
    assert.match($("tenant-status").textContent!, /alice@example.test.*Synthetic A/);
    open("ns-b"); assert.equal(confirm.checked, false); assert.equal(submit.disabled, true);
    pending[4].reject(new Error("offline")); await tick();
    assert.match($("tenant-admin-account-results").textContent!, /Accounts unavailable/);
    type("none"); await delay(); pending[5].resolve({ accounts: [] }); await tick();
    assert.match($("tenant-admin-account-results").textContent!, /No matching/);
    $("tenant-admin-assignment-cancel").click(); assert.equal(form.hidden, true);
    assert.equal(posts.length, 2);
  } finally { dom.window.close(); }
});
