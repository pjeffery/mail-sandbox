import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const html = await readFile("apps/web/public/platform.html", "utf8");
const script = await readFile("apps/web/public/platform.js", "utf8");
const css = await readFile("apps/web/public/platform.css", "utf8");

test("platform admin presents Applications and Tenants as first-class concepts", () => {
  assert.match(html, /data-admin-tab="applications"/);
  assert.match(html, /data-admin-panel="applications"/);
  assert.match(html, /data-admin-tab="tenants"/);
  assert.match(html, /data-admin-panel="tenants"/);
  assert.match(html, /Applications are systems that use Mail Sandbox/);
  assert.match(html, /Create a tenant through four guided steps/);
  assert.match(html, /Applications and tenants remain independent/);
  assert.match(html, /Create application/);
  assert.match(html, /Create tenant/);
  assert.match(html, /Grant application access/);
  assert.match(html, /Step 1 of 4/);
  assert.match(html, /Step 2 of 4/);
  assert.match(html, /Step 3 of 4/);
  assert.match(html, /Step 4 of 4/);
  assert.match(html, /Advanced integration metadata/);
  assert.match(html, /It is not the Tenant's[\s\S]*identity or display name/);
  assert.doesNotMatch(html, />Create consumer</);
  assert.doesNotMatch(html, />Bind consumer</);
  assert.match(html, /id="tenant-namespace-filter"/);
  assert.match(html, /id="tenant-list"/);
  assert.match(html, /id="tenant-admin-coverage"/);
  assert.match(html, /<aside id="tenant-deletion-review-dialog" class="tenant-deletion-review-dialog creation-flyout"\s+role="dialog" aria-modal="true"[^>]*hidden>/);
  assert.match(html, /id="tenant-deletion-review-close" class="flyout-close-button creation-flyout-close"/);
  assert.match(script, /openCreationFlyout\("tenantDeletionReview"\)/);
  assert.match(script, /serial !== deletionReviewSerial/);
  assert.match(html, /Record blocked review/);
  assert.match(script, /data-deletion-preflight/);
  assert.match(script, /deletion-preflight/);
  assert.match(script, /Blob ownership — database references only/);
  assert.match(script, /blob_ownership\?\.shared_with_other_tenants/);
  assert.match(script, /Physical files not verified/);
  assert.match(script, /Row ownership — partial review inventory/);
  assert.match(script, /row_ownership\?\.external_dependencies/);
  assert.match(script, /Scoped rows are review candidates only/);
  assert.match(script, /Database dependency contract/);
  assert.match(script, /schema_dependencies\?\.schema_contract_matched/);
  assert.match(script, /Matching schema does not establish row ownership/);
  assert.match(script, /deletion-reviews/);
  assert.match(script, /Nothing was deleted or scheduled for deletion/);
  assert.match(script, /review.freshness\?\.outcome/);
  assert.match(script, /inventory changed; fresh review needed/);
  assert.match(script, /review checkpoints stored/);
  assert.match(script, /safety gate remains blocked/);
  assert.doesNotMatch(html, /id="tenant-delete-confirm"/);
  assert.match(script, /\/api\/v1\/admin\/tenant-admin-coverage/);
  assert.match(script, /data-backfill-tenant-admin/);
  assert.match(script, /assignMissingTenantAdmin/);
  assert.match(html, /id="tenant-events"/);
  assert.match(html, /id="overview-events"/);
  assert.match(html, /id="accounts-events"/);
  assert.match(html, /id="application-events"/);
  assert.match(html, /id="email-policy-events"/);
  assert.match(html, /id="logs-events"/);
  assert.match(html, /Recent platform administration activity/);
  assert.match(html, /Recent account administration activity/);
  assert.match(html, /Recent application administration activity/);
  assert.match(html, /Recent email policy administration activity/);
  assert.match(script, /\/admin\/administration-activity/);
  assert.match(script, /administrationEventMatchesArea/);
  assert.match(script, /renderAdministrationActivity/);
  assert.match(html, /Create service mailbox/);
  assert.match(html, /id="tenant-mailbox-local-part"/);
  assert.match(html, /id="tenant-mailbox-domain"/);
  assert.match(html, /id="tenant-mailbox-preview"/);
  assert.match(html, /class="tenant-action-grid tenant-wizard-forms"/);
  assert.match(html, /Application directory/);
  assert.match(html, /Current tenants/);
  assert.match(html, /id="namespace-binding-form"/);
  assert.match(html, /id="binding-consumer"/);
  assert.match(html, /id="binding-namespace"/);
  assert.match(html, /id="binding-external-ref"/);
  assert.match(html, /Tenant filter/);
  assert.doesNotMatch(html, /id="tenant-mailbox-email"/);
});

test("tenant admin UI uses governed endpoints with draft slide-over editing", () => {
  assert.match(script, /\/api\/v1\/admin\/namespaces/);
  assert.match(script, /\/api\/v1\/admin\/namespace-bindings/);
  assert.match(script, /\/api\/v1\/admin\/restricted-domains/);
  assert.match(script, /\/api\/v1\/admin\/tenant-mailboxes/);
  assert.match(html, /id="namespace-initial-admin"/);
  assert.match(script, /initialAdminAccountId: \$\("namespace-initial-admin"\)\.value/);
  assert.match(script, /tenantWizardState\.credentials = \{/);
  assert.match(script, /tenant-wizard-created-password/);
  assert.match(script, /updateServiceMailboxAddress/);
  assert.match(script, /domain\.namespace_id === namespaceId/);
  assert.match(script, /!domain\.disabled_at/);
  assert.match(script, /email: `\$\{localPart\}@\$\{domain\}`/);
  assert.match(script, /Service mailbox created\./);
  assert.match(script, /tenantActivityLabel/);
  assert.match(script, /Application created\. Next: create a Tenant/);
  assert.match(script, /Tenant created with an initial administrator\. Next: grant an Application access/);
  assert.match(script, /Application access granted\. Next: configure the Tenant mail domain/);
  assert.match(script, /Application capabilities updated/);
  assert.match(script, /Tenant Access permissions updated/);

  assert.match(html, /id="tenant-editor-layer"/);
  assert.match(html, /id="tenant-editor-close"/);
  assert.match(html, /id="tenant-editor-update"/);
  assert.match(html, /id="tenant-editor-dirty"/);
  assert.match(script, /data-edit-application/);
  assert.match(script, /data-edit-namespace/);
  assert.match(script, /Applications with access/);
  assert.match(script, /Tenant access/);
  assert.match(script, /Capabilities/);
  assert.match(script, /application-capability/);
  assert.match(script, /application_capabilities/);
  assert.match(
    script,
    /\/api\/v1\/admin\/applications\/\$\{encodeURIComponent\(desired\.id\)\}\/capabilities/,
  );
  assert.match(script, /None declared/);
  assert.match(script, /data-edit-tenant-access/);
  assert.match(script, /Tenant Access/);
  assert.match(script, /tenant_access_permissions/);
  assert.match(script, /tenant-access-permission/);
  assert.match(
    script,
    /\/api\/v1\/admin\/tenant-access\/\$\{encodeURIComponent\(desired\.consumerId\)\}\/\$\{encodeURIComponent\(desired\.namespaceId\)\}\/permissions/,
  );
  assert.match(script, /Application capability/);
  assert.match(script, /Tenant permission/);
  assert.match(script, /Enable that capability in the Application editor first/);
  assert.match(script, /Update or discard the current draft before opening Tenant Access/);
  assert.match(script, /data-editor-toggle/);
  assert.match(script, /role="switch"/);
  assert.match(script, /data-stage-domain-remove/);
  assert.match(script, /data-stage-mailbox-delete/);
  assert.match(
    script,
    /You have unsaved changes\. Discard them and close the editor\?/,
  );
  assert.match(script, /Applying changes…/);
  assert.match(script, /tenantEditorHasChanges/);

  assert.match(css, /\.tenant-overview-table \{/);
  assert.match(css, /\.tenant-table-wrap \{[\s\S]*overflow: visible/);
  assert.match(css, /\.tenant-editor-layer \{[\s\S]*position: fixed/);
  assert.match(css, /\.tenant-switch input:checked \+ \.tenant-switch-track/);
  assert.match(css, /\.tenant-editor-footer \.primary-action/);
  assert.match(css, /\.tenant-access-kind\.is-capability/);
  assert.match(css, /\.tenant-access-kind\.is-permission/);
  assert.match(css, /\.tenant-access-relationship/);
  assert.match(css, /\.tenant-editor-content \{[\s\S]*overflow-x: hidden/);

  assert.match(script, /Delete unavailable:/);
  assert.match(script, /!account\.namespace_id/);
  assert.match(script, /tenant-namespace-filter/);
  assert.match(script, /method: "PATCH"/);
  assert.match(script, /method: "DELETE"/);
  assert.doesNotMatch(html, /sign in as mailbox/i);
});

test("all Platform Admin checkbox inputs are accessible switch controls", () => {
  for (const id of ["internal-domain-ack", "restricted-domain-ack", "email-policy-fallback"]) {
    assert.match(html, new RegExp('id="' + id + '" type="checkbox" role="switch" class="settings-switch"'));
  }
  const controls = [
    ...html.matchAll(/<input\b[^>]*type="checkbox"[^>]*>/g),
    ...script.matchAll(/<input\b[^>]*type="checkbox"[^>]*>/g),
  ];
  assert.ok(controls.length >= 6, "domain, email policy, tenant and simulator controls are covered");
  for (const [markup] of controls) {
    assert.match(markup, /role="switch"/, "no unlabeled checkbox semantics should remain");
  }
  assert.match(css, /\.domain-risk-ack input\.settings-switch:checked/);
  assert.match(css, /#email-policy-form input\.settings-switch:checked/);
  assert.match(css, /input\.settings-switch:focus-visible/);
  assert.match(css, /input\.settings-switch:disabled/);
  assert.match(css, /prefers-reduced-motion: reduce/);
});

test("domain risk switches retain explicit acknowledgement and reset safeguards", () => {
  for (const id of ["internal-domain-ack", "restricted-domain-ack"]) {
    assert.match(html, new RegExp('id="' + id + '" type="checkbox" role="switch"'));
  }
  assert.match(script, /risk\.requiresAcknowledgement && !\$\("internal-domain-ack"\)\.checked/);
  assert.match(script, /risk\.requiresAcknowledgement && !\$\("restricted-domain-ack"\)\.checked/);
  assert.match(script, /\$\("internal-domain-form"\)\.reset\(\)/);
  assert.match(script, /\$\("restricted-domain-ack"\)\.checked = false/);
  assert.match(css, /\.domain-risk-ack\[hidden\] \{ display: none; \}/);
});

test("policy fallback switch keeps conditional disabling and submit behaviour", () => {
  assert.match(html, /id="email-policy-fallback" type="checkbox" role="switch" class="settings-switch"/);
  assert.match(script, /\$\("email-policy-fallback"\)\.disabled = blocked/);
  assert.match(script, /if \(blocked\) \{ \$\("email-policy-fallback"\)\.checked = false/);
  assert.match(script, /fallback:\$\("email-policy-fallback"\)\.checked/);
});

test("tenant editor Close icon and Update label are centred", () => {
  const close = html.match(/<button\s+id="tenant-editor-close"[\s\S]*?<\/button>/)?.[0];
  assert.ok(close, "Close control exists");
  assert.match(close, /aria-label="Close editor"/);
  assert.match(close, /<svg\s+viewBox="0 0 24 24"/);
  assert.match(close, /aria-hidden="true"/);
  assert.match(close, /<path d="M5 5 19 19 M19 5 5 19"/);
  assert.doesNotMatch(close, />×<\/button>/);

  const closeRule = css.match(/\.tenant-editor-close,\s*\.flyout-close-button\s*\{([^}]*)\}/)?.[1];
  assert.ok(closeRule);
  assert.match(closeRule, /display:\s*grid/);
  assert.match(closeRule, /place-items:\s*center/);
  assert.match(css, /\.tenant-editor-close svg,\s*\.flyout-close-button svg\s*\{[^}]*display:\s*block;[^}]*width:\s*18px;[^}]*height:\s*18px;/);

  const updateRule = css.match(/\.tenant-editor-footer \.primary-action\s*\{([^}]*)\}/)?.[1];
  assert.ok(updateRule);
  assert.match(updateRule, /justify-content:\s*center/);
  assert.match(updateRule, /text-align:\s*center/);
  assert.match(html, /id="tenant-editor-update"[\s\S]*?>Update<\/button>/);
});

test("missing tenant administrator assignment uses a searchable existing-account drawer", () => {
  assert.match(html, /id="tenant-admin-assignment-form"[^>]*creation-flyout[\s\S]*?role="dialog"/);
  assert.match(html, /id="tenant-admin-account-search" type="text" role="combobox"/);
  assert.match(html, /id="tenant-admin-account-list" role="listbox"/);
  assert.doesNotMatch(html, /id="tenant-admin-account-select"/);
  assert.match(html, /id="tenant-admin-authority-confirmed" type="checkbox" role="switch" class="settings-switch" required/);
  const assignment = script.slice(script.indexOf("let tenantAdminAssignment = null"), script.indexOf("async function submitTenantForm"));
  assert.match(assignment, /request\("\/admin\/accounts\?" \+ new URLSearchParams/);
  assert.match(assignment, /!account.disabled_at && !account.expires_at/);
  assert.match(assignment, /option.textContent = account.email_address/);
  assert.match(assignment, /state.selected/);
  assert.match(assignment, /aria-activedescendant/);
  assert.match(assignment, /serial !== tenantAdminSearchSerial/);
  assert.match(assignment, /!assignmentConfirmed.checked/);
  assert.match(assignment, /namespaceId: state.tenant.id/);
  assert.match(assignment, /openCreationFlyout\("tenantAdminAssignment"\)/);
  assert.doesNotMatch(assignment, /window\.(prompt|confirm)/);
});
