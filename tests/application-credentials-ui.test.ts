import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";

const platformSource = readFileSync("apps/web/public/platform.js", "utf8");

test("HLP-188 makes the canonical Application credential the primary workflow", () => {
  assert.match(platformSource, /Normally use one Application credential/);
  assert.match(platformSource, /data-app-credential-create="application"/);
  assert.match(platformSource, /data-app-credential-manage="application"/);
  assert.match(platformSource, /\/credentials/);
  assert.match(platformSource, /result\.application_key/);
  assert.match(platformSource, /current capabilities and the target Tenant Access permissions on every request/);
});

test("HLP-188 keeps separate credentials only as advanced legacy compatibility", () => {
  assert.match(platformSource, /Advanced \/ legacy compatibility credentials/);
  assert.match(platformSource, /New integrations should use an Application credential above/);
  assert.match(platformSource, /Legacy submission credentials/);
  assert.match(platformSource, /Legacy Tenant reconciliation credentials/);
  assert.doesNotMatch(
    platformSource,
    /Submission and Tenant reconciliation remain separate authorities and are shown only once when created/
  );
});

test("HLP-188 exposes optional restricted Application credentials", () => {
  assert.match(platformSource, /data-app-credential-create="restricted"/);
  assert.match(platformSource, /Optional least-privilege credential limited to a subset/);
  assert.match(platformSource, /scope_mode === "restricted"/);
});
