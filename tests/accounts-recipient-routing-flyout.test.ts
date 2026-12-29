import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const html = await readFile("apps/web/public/platform.html", "utf8");
const script = await readFile("apps/web/public/platform.js", "utf8");
const css = await readFile("apps/web/public/platform.css", "utf8");

test("Accounts opens recipient routing from setup while refresh stays with the directory", () => {
  const accounts = html.split('id="panel-accounts"')[1].split('id="panel-applications"')[0];
  const actions = accounts.split('id="account-setup-heading"')[1].split("</section>")[0];
  const directory = accounts.split('id="account-directory-heading"')[1].split('class="account-filters"')[0];
  assert.match(actions, /id="create-mailbox"/);
  assert.match(actions, /id="open-recipient-routing"[^>]*aria-controls="recipient-routing-surface"[^>]*aria-expanded="false"/);
  assert.doesNotMatch(actions, /id="refresh"/);
  assert.match(directory, /id="refresh"/);
  assert.match(script, /id="recipient-routing-surface" class="[^"]*creation-flyout"/);
  assert.match(script, /role="dialog" aria-modal="true" aria-labelledby="recipient-routing-heading" hidden/);
  assert.match(script, /id="recipient-routing-close"/);
  assert.match(css, /#recipient-routing-surface\.creation-flyout:not\(\[hidden\]\)/);
  assert.match(css, /#recipient-routing-surface \.routing-workflow \{ grid-template-columns: minmax\(0, 1fr\)/);
  assert.match(css, /#recipient-routing-surface \.routing-flow \{ display: none; \}/);
});

test("Routing flyout uses shared overlay, focus return and close safeguards", () => {
  assert.match(script, /creationFlyouts\.routing = \{/);
  assert.match(script, /openCreationFlyout\("routing"\)/);
  assert.match(script, /if \(activeCreationFlyout === creationFlyouts\.routing\) void loadRecipientRouting\(\)/);
  assert.match(script, /\$\("recipient-routing-close"\)\?\.addEventListener\("click", \(\) => closeCreationFlyout\(\)\)/);
  assert.match(script, /creationFlyoutBackdrop\.addEventListener\("click"/);
  assert.match(script, /if \(event\.key === "Escape"\)/);
  assert.match(script, /\(returnFocus\?\.isConnected \? returnFocus : trigger\)\?\.focus\(\)/);
  assert.match(script, /activeCreationFlyout\.beforeClose\?\.\(\) === false/);
  assert.match(script, /The new mailbox password is shown only once/);
  assert.match(script, /textContent === "Copied"/);
  assert.match(script, /result\.replaceChildren\(\)/);
  assert.match(script, /activeCreationFlyout\.onClose\?\.\(\)/);
});

test("Existing managed mailbox and routing rule API workflows are preserved", () => {
  for (const id of ["external-identity-form", "recipient-rule-form", "recipient-rules-list", "external-identity-result"]) {
    assert.match(script, new RegExp('id="' + id + '"'));
  }
  assert.match(script, /"\/api\/v1\/admin\/external-mailboxes"/);
  assert.match(script, /"\/api\/v1\/admin\/recipient-rules"/);
  assert.match(script, /data-delete-recipient-rule/);
  assert.match(script, /data-copy-created-password/);
  assert.match(script, /await loadRecipientRouting\(\)/);
  assert.match(script, /accountsPanel\.append\(footer\)/);
});

test("Recipient routing Remove actions remain on one line inside the flyout", () => {
  assert.match(script, /data-delete-recipient-rule/);
  assert.match(css, /#recipient-routing-surface \.routing-rules-list th:nth-child\(4\) \{ width: 112px; \}/);
  assert.match(css, /#recipient-routing-surface \.routing-rule-action \{ white-space: nowrap; \}/);
  assert.match(css, /#recipient-routing-surface \.routing-rule-action button \{[\s\S]*white-space: nowrap;[\s\S]*overflow-wrap: normal;[\s\S]*word-break: normal;[\s\S]*min-width: max-content;/);
});

test("All Platform Admin dropdown styles preserve at least 12px of left label spacing", () => {
  assert.match(css, /\.admin-shell select \{[\s\S]*?padding-left: 12px;/);
  assert.match(css, /#recipient-routing-surface\.creation-flyout:not\(\[hidden\]\)/);
  assert.match(script, /<select id="recipient-rule-target" required><\/select>/);
  for (const pattern of [
    /\.theme-picker select \{[^}]*padding: 0 28px 0 12px;/,
    /\.tenant-action-card select \{[^}]*padding: 8px 12px;/,
    /\.activity-range-control select \{[^}]*padding: 7px 42px 7px 12px;/,
    /\.inline-control select \{[^}]*padding-left: 12px;/,
    /\.account-filters select \{[^}]*padding: 0 30px 0 12px;/,
    /\.create-field select \{[^}]*padding-left: 12px;/,
    /\.menu-field select \{[^}]*padding: 0 12px;/,
    /\.page-size-control select \{[^}]*padding: 0 28px 0 12px;/,
    /#email-policy-form select \{[^}]*padding: 8px 12px;/,
    /\.security-field input,[\s\S]*?\.security-field select \{[^}]*padding: 9px 12px;/,
  ]) assert.match(css, pattern);
  assert.match(css, /\.admin-shell select \{[^}]*padding-right: 42px !important;/);
});
