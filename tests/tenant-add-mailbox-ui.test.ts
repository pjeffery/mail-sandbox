import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const js = await readFile("apps/web/public/platform.js", "utf8");

// HLP-384: only the setup wizard could create a Tenant mailbox.
test("The editor of an existing Tenant can add a service mailbox", () => {
  assert.match(js, /\$\{tenantAddMailboxMarkup\(draft\)\}/);
  assert.match(js, /data-add-mailbox-form/);
  assert.match(js, /async function addTenantMailbox\(\)/);
  assert.match(js, /email: `\$\{localPart\}@\$\{form\.domain\}`/);
});

test("Only saved, enabled domains are offered and errors are shown", () => {
  assert.match(js, /saved\.domain === domain\.domain && !saved\.disabled/);
  assert.match(js, /form\.error = error\.message/);
  assert.match(js, /role="alert">\$\{escapeHtml\(form\.error\)\}/);
  assert.match(js, /The password will not be shown again/);
});

// HLP-386
test("Mailbox and service mailbox are offered and told apart", () => {
  assert.match(js, /Mailbox \(a person\)/);
  assert.match(js, /Service mailbox \(an application\)/);
  assert.match(js, />Manage<\/button>/);
  assert.doesNotMatch(js, /Review details/);
});
