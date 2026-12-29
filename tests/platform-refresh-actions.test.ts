import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const html = await readFile("apps/web/public/platform.html", "utf8");
const css = await readFile("apps/web/public/platform.css", "utf8");
const script = await readFile("apps/web/public/platform.js", "utf8");


test("Accounts separates setup actions from directory refresh", () => {
  const accounts = html.split('id="panel-accounts"')[1].split('id="panel-applications"')[0];
  const setup = accounts.split('id="account-setup-heading"')[1].split("</section>")[0];
  const directory = accounts.split('id="account-directory-heading"')[1].split('class="account-filters"')[0];
  const filters = accounts.split('class="account-filters"')[1].split("</div>")[0];
  assert.match(setup, /id="create-mailbox"/);
  assert.match(setup, /id="open-recipient-routing"/);
  assert.match(directory, /id="refresh" class="secondary-action"/);
  assert.doesNotMatch(filters, /id="refresh"/);
  assert.equal((accounts.match(/id="refresh"/g) || []).length, 1);
  assert.match(script, /\$\("refresh"\)\.addEventListener\("click", \(\) => void load\(\)\)/);
});

test("Applications separates creation from directory refresh; Tenants keeps setup actions", () => {
  const apps = html.split('id="panel-applications"')[1].split('id="panel-tenants"')[0];
  const setup = apps.split('id="application-setup-heading"')[1].split("</section>")[0];
  const directory = apps.split('id="application-directory-heading"')[1].split('class="tenant-action-grid"')[0];
  assert.match(setup, /id="create-application"/);
  assert.match(directory, /id="refresh-applications"/);
  assert.equal((apps.match(/id="create-application"/g) || []).length, 1);
  assert.equal((apps.match(/id="refresh-applications"/g) || []).length, 1);
  const tenants = html.split('id="panel-tenants"')[1].split('id="panel-email-policies"')[0];
  assert.match(tenants, /class="section-actions"[\s\S]*id="create-tenant"[\s\S]*id="refresh-tenants"/);
  assert.match(css, /\.admin-workflow-hero > \.section-actions/);
  assert.match(css, /\.admin-directory-surface > \.section-heading/);
  assert.match(script, /\$\("refresh-applications"\)\?\.addEventListener\("click", \(\) => void loadTenantAdmin\(\)\)/);
  assert.match(script, /\$\("refresh-tenants"\)\?\.addEventListener\("click", \(\) => void loadTenantAdmin\(\)\)/);
});

test("Mailbox test sessions retain separate Refresh for distinct dataset", () => {
  assert.match(html, /class="surface mailbox-test-sessions"[\s\S]*id="test-sessions-refresh"/);
  assert.match(script, /\$\("test-sessions-refresh"\)\?\.addEventListener/);
});

test("Email Policies keeps a single setup action and directory refresh", () => {
  const policies = html.split('id="panel-email-policies"')[1].split('id="panel-security"')[0];
  const setup = policies.split('id="policy-setup-heading"')[1].split("</section>")[0];
  const directory = policies.split('id="policy-directory-heading"')[1].split('id="email-policy-list"')[0];
  assert.match(setup, /id="email-policy-new"[^>]*class="primary-action"/);
  assert.match(directory, /id="email-policies-refresh"[^>]*class="secondary-action"/);
  assert.match(directory, /<span aria-hidden="true">↻<\/span> Refresh/);
  assert.equal((policies.match(/id="email-policy-new"/g) || []).length, 1);
  assert.equal((policies.match(/id="email-policies-refresh"/g) || []).length, 1);
  assert.doesNotMatch(script, /newButton\.textContent = "New policy"/);
  assert.match(script, /\$\("email-policy-new"\)\?\.addEventListener\("click", \(\) => editEmailPolicy\(\)\)/);
  assert.match(script, /\$\("email-policies-refresh"\)\?\.addEventListener\("click", loadEmailPolicies\)/);
  assert.match(css, /#panel-email-policies \.policy-directory-surface/);
});
