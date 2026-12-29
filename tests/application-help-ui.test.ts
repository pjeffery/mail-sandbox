import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";

const html = readFileSync("apps/web/public/platform.html", "utf8");
const script = readFileSync("apps/web/public/platform.js", "utf8");
const styles = readFileSync("apps/web/public/platform.css", "utf8");

test("HLP-189 adds a compact accessible Application help control", () => {
  assert.match(html, /id="application-help-toggle"/);
  assert.match(html, /aria-label="Application help"/);
  assert.match(html, /aria-controls="application-help"/);
  assert.match(html, /aria-expanded="false"/);
  assert.match(html, /class="svg-inline--fa fa-question"/);
  assert.match(html, /data-icon="question"/);
  assert.match(html, /id="application-help"[^>]*hidden/s);
});

test("HLP-189 Application help explains the credential and authority model", () => {
  assert.match(html, /Start with one normal Application credential/);
  assert.match(html, /Capabilities/);
  assert.match(html, /Tenant Access/);
  assert.match(html, /Restricted credential/);
  assert.match(html, /Advanced \/ legacy/);
  assert.match(script, /applicationHelpToggle\.setAttribute\("aria-expanded", String\(nextOpen\)\)/);
});

test("HLP-189 keeps Application help visually lighter than the Email Policies guide", () => {
  assert.match(styles, /\.application-help-toggle/);
  assert.match(styles, /\.application-help-panel/);
  assert.doesNotMatch(html, /id="application-help" class="surface/);
});
