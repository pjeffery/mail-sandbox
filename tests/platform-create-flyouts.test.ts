import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const html = await readFile("apps/web/public/platform.html", "utf8");
const script = await readFile("apps/web/public/platform.js", "utf8");
const css = await readFile("apps/web/public/platform.css", "utf8");

test("account and application creation use flyouts while tenant setup reuses the edit drawer", () => {
  const dialogs = [
    ["create-panel", "create-account-heading"],
    ["consumer-form", "create-application-heading"],
  ];

  for (const [id, heading] of dialogs) {
    const element = html.match(new RegExp('id="' + id + '"[^>]*>'))?.[0];
    assert.ok(element, id + " exists");
    assert.match(element, /class="[^"]*creation-flyout/);
    assert.match(element, /role="dialog"/);
    assert.match(element, /aria-modal="true"/);
    assert.ok(element.includes('aria-labelledby="' + heading + '"'));
    assert.match(element, /\bhidden\b/);
    assert.ok(html.includes('id="' + heading + '"'));
  }
  for (const id of ["create-mailbox", "create-application", "create-tenant"]) {
    assert.ok(html.includes('id="' + id + '"'), id + " trigger is available");
  }
  assert.match(css, /\.creation-flyout:not\(\[hidden\]\) \{[\s\S]*position: fixed/);
  assert.match(css, /\.creation-flyout\[hidden\] \{ display: none !important; \}/);
  assert.match(css, /width: min\(500px, 100vw\)/);
  assert.match(html, /id="tenant-wizard"[^>]*hidden/);
  assert.match(html, /id="tenant-editor"[^>]*class="tenant-editor"/);
  assert.match(html, /id="namespace-form"[^>]*data-tenant-wizard-form="1"/);
});

test("creation flyouts and tenant wizard support dismissal and keyboard focus restoration", () => {
  for (const id of ["consumer-close", "create-panel-close", "tenant-editor-close"]) {
    assert.ok(html.includes('id="' + id + '"'));
  }
  assert.match(script, /creationFlyoutBackdrop\.addEventListener\("click"/);
  assert.match(script, /event\.key === "Escape"/);
  assert.match(script, /event\.key !== "Tab"/);
  assert.match(script, /\.filter\(\(element\) => element\.getClientRects\(\)\.length > 0/);
  assert.match(script, /returnFocus\?\.isConnected \? returnFocus : trigger/);
  assert.match(script, /creationFlyoutBackdrop\.hidden = true/);
  assert.match(script, /document\.body\.classList\.remove\("creation-flyout-open"\)/);
  assert.match(script, /closeCreationFlyout\(\{ reset: true \}\)/);
  assert.match(script, /closeTenantWizard\(\)/);
  assert.match(script, /tenantEditorReturnFocus\?\.focus\?\.\(\)/);
});

test("creation continues to submit to existing governed endpoints and surface errors inside flyouts", () => {
  assert.match(script, /request\("\/admin\/accounts", \{/);
  assert.match(script, /"\/api\/v1\/admin\/consumers"/);
  assert.match(script, /"\/api\/v1\/admin\/namespaces"/);
  assert.match(script, /showCreatedCredentials\(account\)/);
  assert.match(script, /Application created\. Next: create a Tenant/);
  assert.match(script, /Tenant created with an initial administrator\. Next: grant an Application access/);
  assert.match(script, /tenantWizardState\.namespaceId = created\.id/);
  for (const id of ["create-account-status", "consumer-create-status"]) {
    assert.ok(html.includes('id="' + id + '"'));
    assert.ok(script.includes('$("' + id + '").textContent = error.message'));
  }
});


test("all creation flyouts expose the tenant-style X without duplicate Cancel actions", () => {
  for (const id of ["tenant-editor-close", "create-panel-close", "consumer-close", "email-policy-close"]) {
    const markup = html.match(new RegExp(`<button\\s+id="${id}"[\\s\\S]*?<\\/button>`))?.[0];
    assert.ok(markup, `${id} close button exists`);
    assert.match(markup, /flyout-close-button/);
    assert.match(markup, /aria-label="Close/);
    assert.match(markup, /<svg[\s\S]*?<path d="M5 5 19 19 M19 5 5 19"/);
    assert.doesNotMatch(markup, />\s*(Close|Cancel)\s*<\/button>/);
  }
  assert.doesNotMatch(html, /id="create-cancel"|id="consumer-cancel"/);
  assert.doesNotMatch(script, /\$\("create-cancel"\)|\$\("consumer-cancel"\)/);
  for (const id of ["recipient-routing-close", "platform-simulator-close"]) {
    const markup = script.match(new RegExp(`<button id="${id}"[^>]*>[^<]*<svg[\\s\\S]*?<\\/button>`))?.[0];
    assert.ok(markup, `${id} generated flyout close button exists`);
    assert.match(markup, /flyout-close-button/);
    assert.match(markup, /aria-label="Close/);
  }
  assert.match(css, /\.flyout-close-button \{/);
  assert.match(css, /\.flyout-close-button svg \{/);
});
