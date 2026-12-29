import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { readFileSync } from "node:fs";

const root = new URL("../apps/web/public/", import.meta.url);
const mailboxCss = await readFile(
  new URL("../apps/web/src/mailbox-ux.css", import.meta.url),
  "utf8",
);
const [html, css, js] = await Promise.all(
  ["platform.html", "platform.css", "platform.js"].map((path) =>
    readFile(new URL(path, root), "utf8"),
  ),
);

test("the seven admin tabs remain connected to their panels", () => {
  for (const id of [
    "overview", "accounts", "applications", "tenants",
    "email-policies", "security", "logs",
  ]) {
    assert.match(html, new RegExp('id="tab-' + id + '"'));
    assert.match(html, new RegExp('id="panel-' + id + '"'));
    assert.match(html, new RegExp('aria-controls="panel-' + id + '"'));
  }
});

test("tenant directory and setup remain separate, accessible surfaces", () => {
  assert.match(html, /class="surface tenant-setup-surface" aria-labelledby="tenant-setup-heading"/);
  assert.match(html, /class="surface tenant-directory-surface" aria-labelledby="tenant-directory-heading"/);
  assert.match(html, /id="tenant-directory-heading">Current tenants/);
  for (const id of ["create-tenant", "refresh-tenants", "tenant-namespace-filter", "tenant-list", "tenant-editor-layer"]) {
    assert.match(html, new RegExp('id="' + id + '"'));
  }
});

test("every server-gated Tenant action is retained", () => {
  for (const action of [
    "data-edit-namespace", "data-deletion-preflight",
    "data-backfill-tenant-admin", "data-setup-namespace",
  ]) {
    assert.ok(js.includes(action), "Missing delegated action " + action);
  }
  assert.match(js, /class="tenant-row-more"/);
  assert.match(js, /escapeHtml\(namespace\.name\)/);
  assert.match(js, /tenant-coverage-count/);
});

test("responsive design, focus cues and theme palette are shared", () => {
  assert.match(css, /Platform Admin design system refresh/);
  assert.match(css, /var\(--admin-accent\)/);
  assert.match(css, /\.tenant-row-more summary:focus-visible/);
  assert.match(css, /@media \(max-width: 760px\)/);
  assert.match(css, /@media \(min-width: 761px\) and \(max-width: 1100px\)/);
  assert.match(css, /prefers-reduced-motion: reduce/);
  assert.match(css, /#panel-accounts \.accounts-surface/);
  assert.match(css, /#panel-applications \.applications-surface/);
  assert.match(css, /#panel-security \.security-card/);
  assert.match(css, /#panel-logs \.logs-surface/);
});


test("all remaining sections have a meaningful page hierarchy", () => {
  for (const id of ["overview", "accounts", "applications", "email-policies", "security", "logs"]) {
    const panel = html.split('id="panel-' + id + '"')[1].split('data-admin-panel="' + id + '"')[1];
    assert.ok(panel, "missing panel " + id);
    assert.match(panel, /<h1[^>]*>/, id + " should have a page title");
  }
  for (const id of ["account-setup-heading", "application-setup-heading", "policy-setup-heading"]) {
    assert.match(html, new RegExp('aria-labelledby="' + id + '"'));
    assert.match(html, new RegExp('id="' + id + '"'));
  }
  for (const id of ["account-directory-heading", "application-directory-heading", "policy-directory-heading"]) {
    assert.match(html, new RegExp('aria-labelledby="' + id + '"'));
    assert.match(html, new RegExp('id="' + id + '"'));
  }
  assert.match(html, /id="overview-metrics-heading"/);
  assert.match(html, /id="cards" class="summary-grid" role="group" aria-labelledby="overview-metrics-heading"/);
  assert.match(html, /id="policy-test-heading"/);
  assert.match(html, /Classification, not blocking/);
  assert.match(html, /Views are read-only and bounded by server retention/);
});

test("existing admin controls and overlays are not duplicated by the layout change", () => {
  for (const id of [
    "create-mailbox", "open-recipient-routing", "refresh", "search",
    "create-panel", "accounts-table-wrap", "create-application",
    "refresh-applications", "consumer-form", "application-list",
    "email-policy-new", "email-policies-refresh", "email-policy-list",
    "email-policy-form", "email-policy-test-reply", "email-policy-test-smtp",
    "security-known-form", "security-refresh", "security-history-list",
    "refresh-logs", "application-log",
  ]) {
    const occurences = [...html.matchAll(new RegExp('id="' + id + '"', "g"))].length;
    assert.equal(occurences, 1, id + " must remain unique");
  }
  assert.match(css, /Page-specific follow-through/);
  assert.match(css, /\.admin-workflow-hero/);
  assert.match(css, /@media \(max-width: 600px\)/);
});


test("Logs audit disclosure follows both log views after SMTP panel mounting", () => {
  const logs = html.split('id="panel-logs"')[1];
  assert.equal((logs.match(/id="logs-events"/g) || []).length, 1);
  assert.match(logs, /<summary>Recent platform administration activity<\/summary>/);
  const dynamicSmtp = js.indexOf('id="smtp-security-surface"');
  const footerMove = js.indexOf('logsPanel.append(logsActivityFooter)');
  assert.ok(dynamicSmtp >= 0, "SMTP security view must be dynamically mounted");
  assert.ok(footerMove > dynamicSmtp, "audit disclosure must move after dynamic log view");
  assert.match(js, /const logsActivityFooter = \$\("logs-events"\)\?\.closest\("details\.admin-about"\)/);
  assert.match(js, /logsActivityFooter\?\.parentElement === logsPanel/);
  assert.match(js, /const validLogViews = \["application", "smtp-security", "port-activity"\]/);
  assert.match(logs, /id="port-activity-surface"/);
  assert.match(logs, /id="log-view-tab-port-activity"/);
  assert.match(html, /id="security-port-summary"/);
  assert.match(js, /port-activity:inspect-source/);
});

test("all Platform Admin select variants retain the shared dropdown chevron", () => {
  // The parent selector supplies appearance:none and a three-layer split-arrow.
  // Using background: shorthand in a later rule silently erases the arrow.
  assert.match(css, /\.admin-shell select\s*\{[^}]*appearance: none;[^}]*background-image:/s);
  for (const selector of [
    ".activity-range-control select",
    ".account-filters select",
    ".inline-control select",
    ".create-field select",
    ".menu-field select",
    ".page-size-control select",
  ]) {
    const start = css.indexOf(selector + " {");
    assert.ok(start !== -1, "Missing dropdown style for " + selector);
    const rule = css.slice(start, css.indexOf("}", start));
    assert.doesNotMatch(rule, /(?:^|\n)\s*background\s*:/,
      selector + " must not erase the shared split-arrow background");
  }
  for (const selector of [
    ".account-filters select",
    ".menu-field select",
    ".page-size-control select",
  ]) {
    const start = css.indexOf(selector + " {");
    assert.match(css.slice(start, css.indexOf("}", start)),
      /background-color:\s*var\(--admin-surface\)/);
  }
  assert.match(html, /<select id="accounts-page-size" aria-label="Rows per page">/);
  assert.match(css, /\.page-size-control select\s*\{[^}]*min-width: 86px;/s);
});

test("mailbox rows-per-page dropdown also has a visible split-arrow in all themes", () => {
  const start = mailboxCss.indexOf(".mailbox-page-size select {");
  assert.ok(start !== -1, "Missing mailbox page-size control");
  const rule = mailboxCss.slice(start, mailboxCss.indexOf("}", start));
  assert.match(rule, /appearance: none;/);
  assert.match(rule, /min-width: 86px;/);
  assert.match(rule, /background-image:/);
  assert.match(rule, /background-position:/);
  assert.match(rule, /background-repeat: no-repeat;/);
  assert.doesNotMatch(rule, /(?:^|\n)\s*background\s*:/);
});

test('HLP-278 shared Mail Sandbox focus token and tight-glow stylesheet cover all four surfaces', () => {
  const read = rel => readFileSync(new URL(`../apps/web/${rel}`, import.meta.url), 'utf8');
  const themes = read('public/theme.css');
  const studio = themes.split(':root[data-theme="studio"] {')[1].split('/* Control —')[0];
  assert.match(studio, /--focus:\s*#9874db;/);
  assert.doesNotMatch(studio, /--focus:\s*#e07748;/);
  const glow = read('public/focus-glow.css');
  assert.match(glow, /outline: 2px solid var\(--focus\);/);
  assert.match(glow, /outline-offset: 0;/);
  assert.match(glow, /--focus-glow:/);
  assert.match(glow, /\.release-select-wrap:focus-within/);
  assert.match(glow, /\.tenant-switch input:focus-visible \+ \.tenant-switch-track/);
  for(const entry of ['index.html','public/platform.html','public/tenant-admin.html','public/release-notes.html']) {
    const html=read(entry);
    assert.match(html, /href="\/focus-glow\.css"/, `${entry} lacks shared focus treatment`);
    const i=html.indexOf('href="/focus-glow.css"');
    assert.ok(i>html.indexOf('href="/theme.css"'),`${entry} loads focus before theme`);
  }
  assert.match(read('public/platform.css'), /--admin-orange: #e67c55;/, 'warning orange must remain semantic');
});

test("Manage is the first tenant More actions item and restores focus to the visible menu", () => {
  assert.match(js, /<span class="tenant-row-action-menu">\s*<button type="button" data-edit-namespace=[^\n]+>Manage<\/button>\s*<button type="button" data-deletion-preflight=/);
  assert.doesNotMatch(js, /class="secondary-action tenant-details-button"/);
  assert.match(js, /const menu = namespace\.closest\("details"\);\s*if \(menu\) menu\.open = false;\s*openTenantEditor\(\s*"namespace",\s*namespace\.dataset\.editNamespace,\s*menu\?\.querySelector\("summary"\) \|\| namespace,/);
});
