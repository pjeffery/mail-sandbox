import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";

const guide = readFileSync("docs/application-credentials.md", "utf8");
const platformAdmin = readFileSync("docs/platform-admin.md", "utf8");
const api = readFileSync("docs/api.md", "utf8");
const apiSend = readFileSync("docs/api-send.md", "utf8");
const tenantDocs = readFileSync("docs/tenant-namespaces.md", "utf8");

test("HLP-189 documents one canonical Application credential as the normal model", () => {
  assert.match(guide, /one Application credential by default/i);
  assert.match(guide, /sandbox_application_/);
  assert.match(guide, /credential restriction[\s\S]*current Application capabilities[\s\S]*Tenant Access permissions/);
  assert.match(guide, /Capability changes do not require reissue/);
});

test("HLP-189 documents restricted credentials as optional least privilege", () => {
  assert.match(guide, /Restricted Application credentials/);
  assert.match(guide, /can never add authority/i);
  assert.match(platformAdmin, /optional least-privilege credentials/i);
});

test("HLP-189 marks separate credential classes as legacy compatibility", () => {
  for (const source of [guide, platformAdmin, api, apiSend, tenantDocs]) {
    assert.match(source, /legacy|migration/i);
  }
  assert.doesNotMatch(
    platformAdmin,
    /Platform Admin may issue and revoke two Application-scoped credential classes/
  );
  assert.doesNotMatch(api, /These credentials are deliberately separate/);
});

test("HLP-189 endpoint docs prefer the canonical Application credential", () => {
  assert.match(api, /sandbox_application_/);
  assert.match(apiSend, /canonical Application credential/);
  assert.match(tenantDocs, /one canonical Application credential/);
});
