import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const source = (path: string) => readFile(path, "utf8");

test("Platform Admin exposes bounded mailbox test-session controls", async () => {
  const [html, script] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
  ]);

  assert.match(html, /Mailbox test sessions/);
  assert.match(html, /id="test-sessions-list"/);
  assert.match(script, /Open test mailbox/);
  assert.match(script, /\/admin\/test-sessions/);
  assert.match(script, /revokeMailboxTestSession/);
  assert.match(script, /window\.open\("about:blank", "_blank"\)/);
});

test("mailbox shell clearly distinguishes isolated test sessions", async () => {
  const [app, client, inspector] = await Promise.all([
    source("apps/web/src/App.tsx"),
    source("apps/web/src/mailbox-client.ts"),
    source("apps/web/src/Inspector.tsx"),
  ]);

  assert.match(app, /TEST SESSION/);
  assert.match(app, /End test session/);
  assert.match(app, /mailbox-only test authority/);
  assert.match(client, /#/, "launch material is sourced from the URL fragment");
  assert.match(client, /history\.replaceState/);
  assert.match(client, /x-mail-sandbox-test-session/);
  assert.match(client, /sessionStorage/);
  assert.match(inspector, /apiAssetUrl/);
  assert.match(inspector, /isTestSession/);
  assert.match(inspector, /previewUrl/);
});
