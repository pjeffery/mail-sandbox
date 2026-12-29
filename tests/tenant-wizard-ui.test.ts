import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const html = await readFile("apps/web/public/platform.html", "utf8");
const js = await readFile("apps/web/public/platform.js", "utf8");
const css = await readFile("apps/web/public/platform.css", "utf8");

test("Tenant setup is a four-step wizard inside the existing Tenant editor", () => {
  assert.match(html, /id="tenant-editor"\s+class="tenant-editor"/);
  assert.match(html, /id="tenant-wizard" class="tenant-wizard"/);
  for (let step = 1; step <= 4; step++) {
    assert.match(html, new RegExp('data-tenant-wizard-step="' + step + '"'));
    assert.match(html, new RegExp('data-tenant-wizard-form="' + step + '" hidden'));
  }
  assert.match(js, /openTenantWizard\(\)/);
  assert.match(js, /renderTenantWizard\(\)/);
  assert.match(css, /\.tenant-wizard-progress button:disabled/);
  assert.match(css, /\.tenant-wizard \.tenant-action-card\[hidden\]/);
  assert.match(css, /#tenant-editor-content\[hidden\]/);
});

test("Step availability follows persisted active Tenant, Access and domain", () => {
  assert.match(js, /function tenantWizardProgress\(\)/);
  assert.match(js, /tenantData\.namespaces\.find/);
  assert.match(js, /!item\.disabled_at && !item\.consumer_disabled_at/);
  assert.match(js, /item\.namespace_id === namespaceId && !item\.disabled_at/);
  assert.match(js, /available: !binding \? 2 : !domain \? 3 : 4/);
  assert.match(js, /button\.disabled = state\.saving \|\| step > progress\.available/);
  assert.match(js, /state\.step = Math\.min\(state\.step, progress\.available\)/);
  assert.match(js, /if \(!tenantWizardState \|\| tenantWizardState\.saving \|\| tenantWizardState\.namespaceId\) return/);
  assert.match(js, /tenantWizardState\.namespaceId = created\.id/);
  assert.match(js, /const targets = \[null, "namespace-name", "binding-consumer", "restricted-domain", "tenant-mailbox-local-part"\]/);
  assert.match(js, /if \(!tenantWizardState \|\| tenantWizardState\.saving \|\| tenantWizardProgress\(\)\.binding\) return/);
  assert.match(js, /Grant application access before adding a domain/);
  assert.match(js, /Add a restricted domain before creating a mailbox/);
});

test("Incomplete tenants can resume, and one-time service mailbox credentials remain in the wizard", () => {
  assert.match(js, /data-setup-namespace/);
  assert.match(js, /openTenantWizard\(resume\.dataset\.setupNamespace, resume\)/);
  assert.match(html, /id="tenant-wizard-created-password"/);
  assert.match(html, /Copy these credentials now\. The password will not be shown again/);
  assert.match(js, /tenantWizardState\.credentials = \{/);
  assert.match(js, /\$\("tenant-wizard-created-password"\)\.textContent = state\.credentials\.pass/);
  assert.match(js, /if \(tenantWizardState\.saving\)/);
  assert.match(js, /Please wait for the current step to finish before closing/);
  assert.match(js, /\$\(id\)\.textContent = ""/);
  assert.match(js, /tenantEditorReturnFocus\?\.focus\?\.\(\)/);
});
