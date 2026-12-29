import { readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";

const root = new URL("../", import.meta.url);
const source = (path: string) => readFile(new URL(path, root), "utf8");

test("Platform Admin groups the dashboard into accessible hash-backed tabs", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  for (const name of ["overview", "accounts", "applications", "tenants", "logs"]) {
    assert.match(html, new RegExp(`data-admin-tab="${name}"`));
    assert.match(html, new RegExp(`data-admin-panel="${name}"`));
  }
  assert.match(html, /role="tablist"/);
  assert.match(html, /role="tab"/);
  assert.match(html, /role="tabpanel"/);
  assert.match(script, /window\.location\.hash/);
  assert.match(script, /ArrowRight/);
  assert.match(script, /ArrowLeft/);
  assert.match(script, /event\.key === "Home"/);
  assert.match(script, /event\.key === "End"/);
  assert.match(
    script,
    /details\.account-menu\[open\], details\.row-menu\[open\]/,
  );
  assert.match(script, /document\.addEventListener\("click"/);
  assert.match(script, /menu\.contains\(target\)/);
  assert.match(css, /\.admin-tab\[aria-selected="true"\]/);
  assert.match(
    css,
    /\.admin-tabs \[role="tablist"\] \{[\s\S]*overflow: visible;/,
  );
  assert.match(css, /\.tab-panel\[hidden\]/);
});

test("Platform Admin accounts paginate from 10 rows and keep the table viewport-bounded", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /id="accounts-table-wrap"/);
  assert.match(html, /id="accounts-page-size" aria-label="Rows per page"/);
  assert.match(html, /<option value="10" selected>10<\/option>/);
  for (const value of ["25", "50", "100", "all"]) {
    assert.match(html, new RegExp(`<option value="${value}"`));
  }

  assert.match(script, /let accountsPerPage = 10;/);
  assert.match(
    script,
    /accountPageSize\.value === "all"[\s\S]*Number\.POSITIVE_INFINITY/,
  );
  assert.match(script, /Number\.isFinite\(accountsPerPage\)/);
  assert.match(script, /accountTableWrap\.scrollTop = 0;/);

  assert.match(
    css,
    /#panel-accounts:not\(\[hidden\]\) \.accounts-surface \{[\s\S]*height: auto;[\s\S]*min-height: 0;[\s\S]*display: flex;/,
  );
  assert.match(
    css,
    /#panel-accounts \.table-wrap \{[\s\S]*flex: 0 1 auto;[\s\S]*max-height: calc\(100dvh - 260px\);/,
  );
  assert.match(css, /\.table-wrap \{[\s\S]*overflow: auto;/);
  assert.match(css, /\.table-wrap th \{[\s\S]*position: sticky;[\s\S]*top: 0;/);
});

test("Platform Admin log tail is bounded, quiet-refreshing and pinned to the newest entries", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /class="logs-page-heading"/);
  assert.match(html, /class="log-panel-heading"/);
  assert.match(html, /id="log-lines" aria-label="Lines"/);
  assert.match(html, /id="refresh-logs"/);
  assert.match(html, /id="log-tail-badge"/);

  assert.match(script, /let logRequestSerial = 0;/);
  assert.match(script, /let logHasLoaded = false;/);
  assert.match(script, /requestSerial !== logRequestSerial/);
  assert.match(
    script,
    /applicationLog\.scrollTop = applicationLog\.scrollHeight/,
  );
  assert.match(script, /logTailBadge\.hidden = !result\.truncated/);
  assert.match(
    script,
    /if \(!logHasLoaded\) \{[\s\S]*applicationLog\.hidden = true;[\s\S]*logMeta\.replaceChildren\(\);[\s\S]*\}/,
  );

  assert.match(
    css,
    /\.application-log \{[\s\S]*height: clamp\(360px, calc\(100dvh - 520px\), 680px\);[\s\S]*overflow: auto;/,
  );
  assert.match(css, /\.log-panel-controls \{[\s\S]*align-items: flex-end;/);
  assert.match(
    css,
    /@media \(max-width: 700px\)[\s\S]*\.application-log \{[\s\S]*height: clamp\(320px, calc\(100dvh - 430px\), 560px\);/,
  );
});


test("Logs line-count selector keeps the shared split-arrow dropdown styling", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);
  assert.match(html, /<select id="log-lines" aria-label="Lines">/);
  for (const option of ['value="100"', 'value="200" selected', 'value="500"']) {
    assert.ok(html.includes(option), `preserves ${option}`);
  }
  assert.match(script, /logLines\.addEventListener\("change", \(\) => void loadLogs\(\)\)/);
  assert.match(css, /\.admin-shell select \{[\s\S]*?background-image:/);
  const localRule = css.match(/\.inline-control select \{([^}]*)\}/)?.[1];
  assert.ok(localRule, "Logs select override exists");
  assert.match(localRule, /min-width:\s*105px/);
  assert.doesNotMatch(localRule, /\bbackground\s*:/, "must not erase shared split-arrow background");
  assert.doesNotMatch(localRule, /padding-right/, "must retain shared chevron padding");
});

test("Platform Admin nests Application log and SMTP security as accessible Logs tabs", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /<h1 class="page-title">Logs<\/h1>/);
  assert.match(html, /data-log-view-tab="application"/);
  assert.match(html, /data-log-view-tab="smtp-security"/);
  assert.match(html, /data-log-view-panel="application"/);
  assert.match(script, /data-log-view-panel="smtp-security" hidden/);
  assert.match(script, /const validLogViews = \["application", "smtp-security", "port-activity"\]/);
  assert.match(html, /data-log-view-tab="port-activity"/);
  assert.match(html, /data-log-view-panel="port-activity"/);
  assert.match(script, /function selectLogView\(/);
  assert.match(script, /function moveLogViewTab\(/);
  assert.match(script, /selectLogView\("application"\)/);
  assert.match(css, /\.logs-view-tab\[aria-selected="true"\]::after/);
  assert.match(css, /\[data-log-view-panel\]\[hidden\] \{ display: none; \}/);
});


test("Platform Admin SMTP security counters reuse Overview card hierarchy", async () => {
  const [script, css] = await Promise.all([
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(script, /function metricIconMarkup\(/);
  assert.match(script, /class="summary-card security-counter"/);
  assert.match(script, /class="summary-copy"/);
  assert.match(script, /"connections", "Connections"/);
  assert.match(script, /"auth-success", "Auth success"/);
  assert.match(script, /"accepted", "Accepted"/);
  assert.match(css, /\.security-counter-grid \{[\s\S]*minmax\(155px, 1fr\)[\s\S]*gap: 12px;[\s\S]*margin-top: 12px;/);
  assert.match(css, /\.summary-card \{[\s\S]*grid-template-columns: 38px minmax\(0, 1fr\)/);
  assert.match(css, /\.metric-icon \{[\s\S]*background: var\(--admin-accent-soft\)/);
});


test("Platform Admin presents local recipient routing as a two-step managed-identity workflow", async () => {
  const [script, css] = await Promise.all([
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(script, /class="routing-workflow"/);
  assert.match(script, /Create a local mailbox/);
  assert.match(script, /Route matching recipients/);
  assert.match(script, /Active routing rules/);
  assert.match(script, /account\.managed_external_identity/);
  assert.match(script, /!account\.namespace_id/);
  assert.match(script, /!account\.disabled_at/);
  assert.match(script, /Create a local mailbox first/);
  assert.match(script, /This local mailbox already exists/);
  assert.match(script, /data-copy-created-password/);
  assert.match(css, /\.routing-workflow \{[\s\S]*grid-template-columns:/);
  assert.match(css, /\.routing-step \{/);
  assert.match(css, /\.routing-rules-section \{/);
  assert.match(css, /@media \(max-width: 900px\)[\s\S]*\.routing-workflow/);
});


test("Platform Admin keeps account columns aligned across paginated pages", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(
    css,
    /#panel-accounts \.table-wrap \{[\s\S]*scrollbar-gutter: stable;/,
  );
  assert.match(
    css,
    /\.table-wrap\.fill-ten-rows \{[\s\S]*scrollbar-gutter: stable;/,
  );
  assert.match(
    css,
    /\.table-wrap th:first-child,[\s\S]*\.table-wrap th:last-child \{[\s\S]*border-top-right-radius: 0;/,
  );
});

test("Platform Admin keeps paginated account pages at a stable viewport height", async () => {
  const [script, css] = await Promise.all([
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(
    script,
    /const reservePageHeight =[\s\S]*Number\.isFinite\(accountsPerPage\) && visible\.length > 0/,
  );
  assert.match(
    script,
    /classList\.toggle\([\s\S]*"reserve-page-height"[\s\S]*reservePageHeight/,
  );
  assert.match(
    script,
    /const tenRowLayout = accountsPerPage === 10 && visible\.length > 0/,
  );
  assert.match(
    script,
    /classList\.toggle\("ten-row-layout", tenRowLayout\)/,
  );
  assert.match(
    script,
    /const fillTenRows =[\s\S]*tenRowLayout && pageAccounts\.length === 10/,
  );
  assert.match(
    css,
    /\.table-wrap\.reserve-page-height \{[\s\S]*height: clamp\(620px, calc\(100dvh - 300px\), 820px\);[\s\S]*overflow-y: auto;/,
  );
  assert.match(
    css,
    /\.table-wrap\.ten-row-layout tbody tr \{[\s\S]*height: calc\([\s\S]*clamp\(620px, calc\(100dvh - 300px\), 820px\)[\s\S]*\/ 10[\s\S]*\);/,
  );
  assert.match(
    css,
    /@media \(max-height: 780px\)[\s\S]*\.table-wrap\.reserve-page-height \{[\s\S]*height: calc\(100dvh - 260px\);/,
  );
});

test("Platform Admin accounts table stays viewport-bounded and search keeps a single control border", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(css, /#panel-accounts:not\(\[hidden\]\) \.accounts-surface \{[\s\S]*height: auto;[\s\S]*min-height: 0;/);
  assert.match(css, /#panel-accounts \.table-wrap \{[\s\S]*flex: 0 1 auto;[\s\S]*max-height: calc\(100dvh - 260px\);/);
  assert.match(css, /\.table-footer \{[\s\S]*min-height: 36px;[\s\S]*padding: 6px 2px 0;/);
  assert.match(css, /\.admin-shell \.search-field input\[type="search"\] \{[\s\S]*border: 0;[\s\S]*background: transparent;[\s\S]*box-shadow: none;/);
  assert.match(css, /\.admin-shell \.search-field input\[type="search"\]:focus[\s\S]*box-shadow: none;/);
});

test("Platform Admin routing data stays compact without desktop horizontal overflow", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(css, /\.routing-rules-section \{[\s\S]*padding: 0\.85rem 0 0\.15rem;/);
  assert.match(css, /\.routing-rules-list \{[\s\S]*overflow-x: hidden;/);
  assert.match(css, /\.routing-rules-list th:nth-child\(4\) \{ width: 112px; \}/);
  assert.match(css, /\.routing-rules-list th,[\s\S]*padding-block: 0\.38rem;/);
});

test("Platform Admin text fields use the shared themed control treatment", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(css, /\.admin-shell input:not\(\[type\]\),[\s\S]*\.admin-shell input\[type="text"\],[\s\S]*\.admin-shell textarea \{/);
  assert.match(css, /min-height: 36px;/);
  assert.match(css, /border-radius: 8px;/);
  assert.match(css, /\.admin-shell input:not\(\[type\]\):hover:not\(:disabled\)/);
  assert.match(css, /\.admin-shell input:not\(\[type\]\):focus/);
  assert.match(css, /\.admin-shell input::placeholder/);
  assert.match(css, /\.admin-shell input:disabled/);
});

test("Platform Admin dropdowns use the shared themed select treatment", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(css, /\.admin-shell select \{[\s\S]*appearance: none;/);
  assert.match(css, /background-image:[\s\S]*linear-gradient/);
  assert.match(css, /\.admin-shell select:hover:not\(:disabled\)/);
  assert.match(css, /\.admin-shell select:focus-visible/);
  assert.match(css, /\.admin-shell select option \{/);
});

test("Overview period selector retains the shared dropdown chevron", async () => {
  const css = await source("apps/web/public/platform.css");
  const selector = css.match(/\.activity-range-control select \{([^}]*)\}/)?.[1];
  assert.ok(selector);
  assert.match(selector, /background-color: var\(--admin-surface\)/);
  assert.doesNotMatch(selector, /(?:^|\n)\s*background:/);
  assert.match(css, /:root\[data-theme="control"\] \.activity-range-control select,[\s\S]*background-color: #0b1317/);
});

test("Overview daily bars switch the figures to a day and back to period totals", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /id="activity-selection-status"/);
  assert.match(html, /id="activity-selection-status"[\s\S]*role="status"/);
  assert.match(script, /bar\.addEventListener\("click", \(\) => selectActivityDay\(day\.date\)\)/);
  assert.match(script, /bar\.setAttribute\("aria-pressed", String\(day\.date === selectedActivityDay\)\)/);
  assert.match(script, /selectedActivityDay = selectedActivityDay === date \? null : date/);
  assert.match(script, /currentActivity\.days\.find\(/);
  assert.match(script, /renderPeriodTotals\(day, /);
  assert.match(script, /renderPeriodTotals\(currentActivity\.totals\)/);
  assert.match(script, /selectedActivityDay = null;[\s\S]*renderDailyActivity\(activity\.days\)/);
  assert.match(css, /\.daily-bar\[aria-pressed="true"\]/);
  assert.match(css, /\.daily-bar:focus-visible/);
  assert.match(css, /min-width: 24px/);
});

test("Overview activity previews hovered days and exposes a restore action", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /id="activity-reset"/);
  assert.match(html, /Restore period totals/);
  assert.match(script, /bar\.addEventListener\("pointerenter", \(\) => previewActivityDay\(day\.date\)\)/);
  assert.match(script, /bar\.addEventListener\("pointerleave", \(\) => clearActivityPreview\(day\.date\)\)/);
  assert.match(script, /bar\.addEventListener\("focus", \(\) => previewActivityDay\(day\.date\)\)/);
  assert.match(script, /bar\.addEventListener\("blur", \(\) => clearActivityPreview\(day\.date\)\)/);
  assert.match(script, /hoveredActivityDay \?\? selectedActivityDay/);
  assert.match(script, /\$\("activity-reset"\)\.addEventListener\("click", resetActivitySelection\)/);
  assert.match(script, /function resetActivitySelection\(\)/);
  assert.match(script, /hoveredActivityDay = null;/);
  assert.match(css, /\.activity-selection-toolbar \{/);
  assert.match(css, /\.activity-reset:disabled \{/);
});

test("Platform Admin mailbox creation uses a structured responsive form", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /class="provision create-account-panel creation-flyout"/);
  assert.match(html, /class="create-field-grid"/);
  assert.match(html, /class="provision-security-note"/);
  assert.match(html, /class="actions provision-actions"/);
  assert.match(css, /\.create-field-grid \{[\s\S]*grid-template-columns:/);
  assert.match(css, /@media \(max-width: 860px\)[\s\S]*\.create-field-grid/);
  assert.match(script, /function setCreatePanelOpen\(/);
  assert.match(script, /if \(open\) openCreationFlyout\("account"\)/);
});


test("Platform Admin exposes confirmed deletion only for a selected email policy", async () => {
  const [html, script] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
  ]);

  assert.match(html, /id="email-policy-delete"[^>]*hidden[^>]*disabled/);
  assert.match(script, /\$\("email-policy-delete"\)\.hidden = !p/);
  assert.match(script, /window\.confirm\(\`Delete \$\{selected\.address\}/);
  assert.match(script, /method: "DELETE"/);
  assert.match(script, /expectedRevision: selected\.revision/);
  assert.match(script, /Existing captured message snapshots were retained/);
});


test("Email Policy editor can be opened, cancelled and reopened", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);
  assert.match(html, /<form id="email-policy-form" class="surface" hidden>/);
  assert.match(html, /id="email-policy-close"[^>]*type="button"/);
  assert.match(html, /id="email-policy-new"[^>]*class="primary-action"/);
  assert.match(script, /\$\("email-policy-new"\)\?\.addEventListener\("click", \(\) => editEmailPolicy\(\)\)/);
  assert.match(script, /\$\("email-policy-form"\)\.hidden = false/);
  assert.match(script, /\$\("email-policy-close"\)\?\.addEventListener\("click"/);
  assert.match(script, /function closeEmailPolicyEditor\(\)/);
  assert.match(script, /form\.hidden = true/);
  assert.match(script, /focusTarget\?\.focus\(\)/);
  assert.match(script, /emailPolicyBackdrop\.addEventListener\("click", closeEmailPolicyEditor\)/);
  assert.match(css, /#email-policy-form\[hidden\] \{ display: none; \}/);
  assert.match(script, /edit\.addEventListener\("click", \(\) => \{\s*editEmailPolicy\(p\)/);
});

test("Email Policies list uses a labelled administration table with editable rows", async () => {
  const [html, script, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);
  assert.match(html, /id="email-policy-list"/);
  assert.match(script, /table\.setAttribute\("aria-label", "Saved email policies"\)/);
  assert.match(script, /for \(const label of \["Sender", "Tenant", "Reply policy", "Status", "Owner", "Destination", ""\]\)/);
  assert.match(script, /th\.scope = "col"/);
  assert.match(script, /edit\.setAttribute\("aria-label", `Edit policy for \$\{p.address\}`\)/);
  assert.match(script, /edit\.addEventListener\("click", \(\) => \{\s*editEmailPolicy\(p\)/);
  assert.match(script, /p\.owner_ref \|\| "—"/);
  assert.match(script, /p\.reply_destination \|\| "—"/);
  assert.match(script, /"All mail remains capture-only\. Bounce verification is pending\."/);
  assert.doesNotMatch(script, /item\.append\(button, document\.createTextNode\(` ·/);
  assert.match(css, /\.email-policy-table-wrap/);
  assert.match(css, /overflow-x: auto/);
});

test("Email Policies renders an accessible three-path, theme-aware reply diagram", async () => {
  const [html, css, guidance] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.css"),
    source("docs/diagram-design.md"),
  ]);

  assert.match(html, /<figure[\s\S]*class="surface admin-diagram email-policy-diagram"/);
  assert.match(html, /aria-labelledby="email-policy-diagram-title"/);
  assert.match(html, /aria-describedby="email-policy-diagram-note"/);
  assert.match(html, /<figcaption class="admin-diagram__caption">/);
  assert.match(html, /<ol class="admin-diagram__paths">/);
  const diagram = html.split('<figure\n            class="surface admin-diagram email-policy-diagram"')[1]
    ?.split("</figure>")[0];
  assert.ok(diagram);
  assert.equal((diagram.match(/<li class="admin-diagram__path /g) || []).length, 3);
  for (const mode of ["Replies monitored", "Replies redirected", "Replies not accepted"]) {
    assert.match(diagram, new RegExp(mode));
  }
  assert.match(diagram, /only available[\s\S]*when no Reply-To is declared/);
  assert.match(diagram, /Captured headers stay unchanged/);
  assert.ok(html.indexOf('class="surface admin-diagram email-policy-diagram"') <
    html.indexOf('id="email-policy-help"'));
  assert.match(css, /\.admin-diagram__paths\s*\{[\s\S]*grid-template-columns: repeat\(3, minmax\(0, 1fr\)\)/);
  assert.match(css, /@media \(max-width: 760px\)[\s\S]*\.admin-diagram__paths\s*\{\s*grid-template-columns: 1fr/);
  for (const token of ["--admin-surface", "--admin-border", "--admin-text", "--admin-muted",
    "--admin-success", "--admin-info", "--admin-danger"]) {
    assert.ok(css.includes("var(" + token + ")"));
  }
  assert.match(guidance, /## Accessibility and responsive behaviour/);
  assert.match(guidance, /## Acceptance checklist/);
});

test("Platform Admin gives Email Policies contextual operator help", async () => {
  const [html, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(html, /id="email-policy-help"/);
  assert.match(html, /<summary>How email policies work<\/summary>/);
  assert.match(html, /An email policy controls reply behaviour for one sender address/);
  for (const field of [
    "Sender address",
    "Submitting mailbox",
    "Replies monitored",
    "Replies redirected",
    "Replies not accepted",
    "Submission-origin fallback",
    "Responsible owner",
    "Alternative contact",
    "Lifecycle",
  ]) {
    assert.match(html, new RegExp(field));
  }
  assert.match(html, /No-reply sender:/);
  assert.match(html, /Monitored notifications:/);
  assert.match(html, /Fixed support destination:/);
  assert.match(html, /Retire, delete or test\?/);
  assert.match(html, /does not create a mailbox, change normal capture, or enable external delivery/);
  assert.match(css, /\.email-policy-help > summary/);
  assert.match(css, /\.email-policy-help-fields > div/);
  assert.match(css, /@media \(max-width: 700px\)[\s\S]*\.email-policy-help-fields > div/);
});


test("Tenant setup dropdowns start unselected with contextual non-value prompts", async () => {
  const [script, css] = await Promise.all([
    source("apps/web/public/platform.js"),
    source("apps/web/public/platform.css"),
  ]);

  assert.match(
    script,
    /function selectPromptMarkup\(label\) \{[\s\S]*value="" disabled selected/,
  );
  for (const prompt of [
    "Select an application",
    "Select a tenant",
    "Select a restricted domain",
    "Select a tenant first",
  ]) {
    assert.match(script, new RegExp(prompt));
  }
  assert.match(script, /bindingConsumer\.disabled = activeConsumers\.length === 0/);
  assert.match(script, /bindingNamespace\.disabled = activeNamespaces\.length === 0/);
  assert.match(script, /restrictedDomainNamespace\.disabled = activeNamespaces\.length === 0/);
  assert.match(script, /serviceNamespace\.disabled = activeNamespaces\.length === 0/);
  assert.match(script, /domainSelect\.disabled = true/);
  assert.match(script, /throw new Error\("Select an application\."\)/);
  assert.match(script, /tenantWizardState\.namespaceId/);
  assert.match(script, /Grant application access before adding a domain/);
  assert.match(css, /\.tenant-action-card select:required:invalid/);
  assert.match(css, /var\(--admin-accent\)/);
  assert.match(css, /var\(--admin-accent-soft\)/);
});

test("Tenant list filter keeps All tenants as an intentional valid filter", async () => {
  const script = await source("apps/web/public/platform.js");
  assert.match(
    script,
    /filter\.innerHTML =[\s\S]*'<option value="">All tenants<\/option>'/,
  );
});


test("Tenant setup dropdowns match the Email Policies control treatment", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(
    css,
    /\.tenant-action-card select \{[\s\S]*min-height: 36px;[\s\S]*padding: 8px 12px;[\s\S]*padding-right: 42px !important;[\s\S]*border: 1px solid var\(--admin-border-strong\);/,
  );
  assert.match(
    css,
    /\.tenant-action-card select:required:invalid \{[\s\S]*color: var\(--admin-muted\);[\s\S]*font-style: normal;/,
  );
  assert.doesNotMatch(
    css,
    /\.tenant-action-card select:required:invalid \{[\s\S]*font-style: italic;/,
  );
});


test("Tenant setup selects preserve the shared right-hand dropdown affordance", async () => {
  const css = await source("apps/web/public/platform.css");

  assert.match(
    css,
    /\.admin-shell select \{[\s\S]*background-image:[\s\S]*linear-gradient/,
  );
  assert.match(
    css,
    /\.create-field input,[\s\S]*\.create-field select \{[\s\S]*background-color: var\(--admin-surface\);/,
  );
  assert.doesNotMatch(
    css,
    /\.create-field input,[^}]*\.create-field select \{[^}]*background: var\(--admin-surface\);/,
  );
});

test("Email Policies create mode uses non-value contextual select prompts", async () => {
  const [html, script] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
  ]);

  assert.match(
    html,
    /id="email-policy-mode"[^>]*required[^>]*>[\s\S]*<option value="" disabled selected>Select a reply policy<\/option>/,
  );
  assert.match(
    html,
    /id="email-policy-lifecycle"[^>]*required[^>]*>[\s\S]*<option value="" disabled selected>Select a lifecycle state<\/option>/,
  );
  assert.match(
    html,
    /id="email-policy-destination"[^>]*>[\s\S]*<option value="" disabled selected>Select an active mailbox<\/option>/,
  );
  assert.match(script, /\$\("email-policy-mode"\)\.value = p\?\.reply_mode \|\| "";/);
  assert.match(script, /\$\("email-policy-lifecycle"\)\.value = p\?\.lifecycle \|\| "";/);
  assert.match(script, /prompt\.disabled = true;/);
  assert.match(script, /prompt\.selected = true;/);
});
