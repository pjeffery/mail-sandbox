import { readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";

const html = await readFile(new URL("../apps/web/public/platform.html", import.meta.url), "utf8");
const script = await readFile(new URL("../apps/web/public/platform.js", import.meta.url), "utf8");
const css = await readFile(new URL("../apps/web/public/platform.css", import.meta.url), "utf8");

test("known addresses stay listed while creation moves into a tenant-style dialog", () => {
  const knownCard = html.split('aria-labelledby="security-known-heading"')[1].split('</section>')[0];
  assert.match(knownCard, /id="security-known-open"/);
  assert.match(knownCard, /id="security-known-list"/);
  assert.doesNotMatch(knownCard, /id="security-known-form"/);
  const editor = html.match(/<dialog id="security-known-dialog"[\s\S]*?<\/dialog>/)?.[0];
  assert.ok(editor);
  assert.match(editor, /aria-labelledby="security-known-dialog-heading"/);
  assert.match(editor, /id="security-known-close" class="flyout-close-button"[^>]*aria-label="Close known IP editor"/);
  assert.match(editor, /<svg[^>]*aria-hidden="true"/);
  assert.match(editor, /id="security-known-form"/);
  assert.match(editor, /id="security-known-network"/);
  assert.match(editor, /id="security-known-label"/);
  assert.match(editor, /id="security-known-feedback"[^>]*role="status"/);
  assert.match(script, /securityKnownDialog\.showModal\(\)/);
  assert.match(script, /securityKnownDialog\.close\(\)/);
  assert.match(script, /securityKnownForm\.reset\(\)/);
  assert.match(script, /securityKnownOpen\.focus\(\)/);
  assert.match(script, /securityKnownFeedback\.textContent = error\.message/);
  assert.match(css, /#security-known-dialog\.security-known-dialog \{[\s\S]*?width: min\(500px, 100vw\)/);
  assert.match(css, /#security-known-dialog::backdrop/);
  assert.match(css, /#security-known-dialog:not\(\[open\]\)/);
});

test("port and foreign histories are accessible mutually exclusive tabs", () => {
  assert.match(html, /role="tablist" aria-label="Security activity"/);
  const tabs = [
    ["ports", "security-port-panel"],
    ["foreign", "security-history-panel"],
  ];
  for (const [tab, panel] of tabs) {
    assert.match(html, new RegExp(`id="security-activity-tab-${tab}"[^>]*role="tab"[^>]*aria-controls="${panel}"`));
    assert.match(html, new RegExp(`id="${panel}"[^>]*role="tabpanel"[^>]*aria-labelledby="security-activity-tab-${tab}"[^>]*data-security-activity-panel="${tab}"`));
  }
  assert.match(html, /id="security-history-panel"[^>]*hidden/);
  assert.doesNotMatch(html, /id="security-port-panel"[^>]*hidden/);
  assert.match(script, /panel\.hidden = panel\.dataset\.securityActivityPanel !== selected/);
  assert.match(script, /button\.setAttribute\("aria-selected", String\(active\)\)/);
  assert.match(script, /button\.tabIndex = active \? 0 : -1/);
  for (const key of ["ArrowRight", "ArrowLeft", "Home", "End"]) assert.ok(script.includes(`event.key === "${key}"`));
  assert.match(css, /\[data-security-activity-panel\]\[hidden\] \{ display: none !important; \}/);
  for (const id of ["security-port-refresh", "security-port-summary", "security-port-list", "security-refresh", "security-history-days", "security-history-list", "security-history-previous", "security-history-next"]) {
    assert.ok(html.includes(`id="${id}"`), `existing control ${id} retained`);
  }
  assert.match(script, /smtp-security:inspect-source/);
  assert.match(script, /port-activity:inspect-source/);
});
