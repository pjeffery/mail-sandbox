import { readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";

test("Platform Admin security view is tabbed and offers persistent foreign history", async () => {
  const html = await readFile(new URL("../apps/web/public/platform.html", import.meta.url), "utf8");
  const script = await readFile(new URL("../apps/web/public/platform.js", import.meta.url), "utf8");
  assert.match(html, /data-admin-tab="security"/);
  assert.match(html, /data-admin-panel="security"/);
  assert.match(html, /security-known-form/);
  assert.match(html, /security-history-days/);
  assert.match(script, /admin\/security\/known-ips/);
  assert.match(script, /admin\/security\/foreign-connections/);
  assert.match(script, /securityHistoryPageSize = 100/);
});

test("Security form and history use a responsive, accessible table layout", async () => {
  const [html, script, css] = await Promise.all([
    readFile(new URL("../apps/web/public/platform.html", import.meta.url), "utf8"),
    readFile(new URL("../apps/web/public/platform.js", import.meta.url), "utf8"),
    readFile(new URL("../apps/web/public/platform.css", import.meta.url), "utf8"),
  ]);
  assert.match(html, /aria-labelledby="security-known-heading"/);
  assert.match(html, /id="security-history-heading"/);
  assert.match(html, /id="security-history-panel"[^>]*aria-labelledby="security-activity-tab-foreign"/);
  assert.match(html, /class="security-field" for="security-known-network"/);
  assert.match(html, /class="security-field" for="security-known-label"/);
  assert.match(html, /id="security-pagination-controls"[^>]*hidden/);
  assert.match(script, /table\.className = "security-table"/);
  assert.match(script, /heading\.scope = "col"/);
  assert.match(script, /security-pagination-controls"\)\.hidden = securityHistoryOffset === 0 && !history\.hasMore/);
  assert.match(script, /securityLoadSerial/);
  assert.match(css, /\.security-management\.security-card \{[\s\S]*?padding: 22px 24px 20px;/);
  assert.match(css, /\.security-table th,[\s\S]*?\.security-table td \{/);
  assert.match(css, /\.security-pagination-controls\[hidden\] \{[\s\S]*?display: none;/);
  assert.match(css, /@media \(max-width: 620px\) \{[\s\S]*?\.security-known-form \{/);
});


test("Foreign SMTP sources drill into IP-filtered historical security events", async () => {
  const [script, css] = await Promise.all([
    readFile(new URL("../apps/web/public/platform.js", import.meta.url), "utf8"),
    readFile(new URL("../apps/web/public/platform.css", import.meta.url), "utf8"),
  ]);
  assert.match(script, /smtp-security-ip/);
  assert.match(script, /smtp-security-day/);
  assert.match(script, /smtp-security-older/);
  assert.match(script, /new CustomEvent\("smtp-security:inspect-source"/);
  assert.match(script, /selectLogView\("smtp-security"\)/);
  assert.match(script, /q\.set\("before", String\(smtpSecurityCursor\)\)/);
  assert.match(css, /\.smtp-security-filters/);
});
