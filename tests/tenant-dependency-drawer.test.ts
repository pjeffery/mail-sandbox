import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const { JSDOM } = createRequire(import.meta.url)("jsdom");

test("dependency review drawer preserves read-only preflight and blocked-review safeguards", async () => {
  const source = readFileSync("apps/web/public/platform.js", "utf8");
  const dom = new JSDOM(readFileSync("apps/web/public/platform.html", "utf8"), { pretendToBeVisual: true });
  const { document, KeyboardEvent } = dom.window;
  const $ = (id: string) => document.getElementById(id)!;
  const trigger = document.createElement("button");
  document.body.append(trigger);
  const requests: { path: string; opts?: { method: string; body: string }; resolve: (value: unknown) => void; reject: (error: Error) => void }[] = [];
  const context = {
    document, $, trigger, requestAnimationFrame: (cb: () => void) => cb(),
    createPanel: $("create-panel"), createForm: $("create-form"),
    createMailboxButton: $("create-mailbox"), createDomain: $("create-domain"),
    tenantData: { namespaces: [{ id: "a", name: "Synthetic A" }, { id: "b", name: "Synthetic B" }] },
    tenantEditorState: null, showError: (error: Error) => { throw error; },
    escapeHtml: (value: unknown) => String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;"),
    extensionRequest: (path: string, opts?: { method: string; body: string }) => new Promise((resolve, reject) => requests.push({ path, opts, resolve, reject })),
    window: { prompt: () => "Synthetic A" },
  };
  runInNewContext(source.slice(source.indexOf("const creationFlyoutBackdrop"), source.indexOf("const createdCredentials")), context);
  runInNewContext(source.slice(source.indexOf("  let deletionReviewNamespaceId = null;"), source.indexOf("  let tenantEditorState = null;")), context);
  runInNewContext(source.slice(source.indexOf("  async function openTenantDeletionReview("), source.indexOf("  let tenantAdminAssignment = null;")), context);
  const open = (id: string) => runInNewContext("void openTenantDeletionReview(" + JSON.stringify(id) + ", trigger)", context);
  const drawer = $("tenant-deletion-review-dialog");
  const details = $("tenant-deletion-review-details");
  const close = $("tenant-deletion-review-close") as HTMLButtonElement;
  const record = $("tenant-deletion-review-record") as HTMLButtonElement;
  const load = $("tenant-deletion-authority-load") as HTMLButtonElement;
  const consent = $("tenant-deletion-authority-request") as HTMLButtonElement;
  const status = $("tenant-deletion-review-status");
  const tick = () => new Promise<void>(resolve => setImmediate(resolve));
  const preview = (name: string) => ({ tenant: { name, active: true }, counts: { mailboxes: 3 }, blockers: ["incomplete manifest"], application_dependencies: [{ application_name: "<unsafe>", active: true }] });
  try {
    trigger.focus(); open("a");
    assert.equal(drawer.hidden, false); assert.equal(document.activeElement, close);
    assert.match(details.textContent!, /Loading dependencies/);
    assert.equal(record.disabled, true); assert.equal(requests[0].opts, undefined);
    assert.equal(requests[0].path, "/api/v1/admin/namespaces/a/deletion-preflight");
    close.click(); assert.equal(drawer.hidden, true); assert.equal(document.activeElement, trigger);
    open("a");
    requests[0].reject(new Error("stale failure")); await tick();
    assert.match(details.textContent!, /Loading dependencies/);
    requests[1].resolve(preview("Synthetic A")); await tick();
    assert.match(details.textContent!, /Deletion is not authorised/);
    assert.match(details.textContent!, /<unsafe>/);
    assert.equal(record.disabled, false);
    record.click(); record.click(); load.click();
    assert.equal(requests.length, 3);
    assert.equal(requests[2].path, "/api/v1/admin/namespaces/a/deletion-reviews");
    assert.equal(requests[2].opts?.method, "POST");
    close.click(); assert.equal(drawer.hidden, false);
    requests[2].resolve({ id: "review-a", freshness: { outcome: "fingerprint_match" } }); await tick();
    assert.match(status.textContent!, /Nothing was deleted or scheduled for deletion/);
    assert.equal(consent.disabled, false);
    consent.click();
    assert.match(requests[3].path, /a\/deletion-reviews\/review-a\/authority-request$/);
    assert.deepEqual(JSON.parse(requests[3].opts!.body), { typedName: "Synthetic A" });
    requests[3].resolve({}); await tick();
    requests[4].resolve({ stage: "owner_consent_recorded" }); await tick();
    assert.match(status.textContent!, /This is not deletion approval/);
    close.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    assert.equal(drawer.hidden, true);
    open("b"); requests[5].resolve(preview("Synthetic B")); await tick();
    assert.match(details.textContent!, /Synthetic B/); assert.equal(consent.disabled, true);
    assert.equal(requests.filter(r => r.opts?.method === "POST").length, 2);
    close.click(); assert.equal(drawer.hidden, true);
  } finally { dom.window.close(); }
});
