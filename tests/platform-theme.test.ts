import { readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";

const root = new URL("../", import.meta.url);

async function source(path: string) {
  return readFile(new URL(path, root), "utf8");
}

test("mailbox and Platform Admin share the same theme palette asset", async () => {
  const [index, platform, palette, appStyle] = await Promise.all([
    source("apps/web/index.html"),
    source("apps/web/public/platform.html"),
    source("apps/web/public/theme.css"),
    source("apps/web/src/style.css"),
  ]);

  assert.match(index, /href="\/theme\.css"/);
  assert.match(platform, /href="\/theme\.css"/);
  assert.match(index, /src="\/theme-bootstrap\.js"/);
  assert.match(platform, /src="\/theme-bootstrap\.js"/);
  assert.match(palette, /data-theme="midnight"/);
  assert.match(palette, /data-theme="parchment"/);
  assert.match(appStyle, /Theme palettes are shared from \/theme\.css/);
  assert.doesNotMatch(appStyle, /data-theme="midnight"/);
});

test("Platform Admin exposes and persists the existing Mail Sandbox theme choices", async () => {
  const [platform, script, bootstrap, css] = await Promise.all([
    source("apps/web/public/platform.html"),
    source("apps/web/public/platform.js"),
    source("apps/web/public/theme-bootstrap.js"),
    source("apps/web/public/platform.css"),
  ]);

  for (const theme of [
    "forest",
    "midnight",
    "parchment",
    "studio",
    "control",
  ]) {
    assert.match(platform, new RegExp(`data-theme-option="${theme}"`));
    assert.match(script, new RegExp(`"${theme}"`));
    assert.match(bootstrap, new RegExp(`"${theme}"`));
  }
  assert.match(platform, /class="ui-picker"/);
  assert.match(platform, /aria-label="Choose theme"/);
  assert.match(script, /sandbox_theme/);
  assert.match(bootstrap, /sandbox_theme/);
  assert.match(css, /var\(--page\)/);
  assert.match(css, /var\(--surface\)/);
  assert.doesNotMatch(css, /prefers-color-scheme/);
});


test("Studio is the fallback for both surfaces without overwriting a saved theme", async () => {
  const [bootstrap, reactTheme, platformScript] = await Promise.all([
    source("apps/web/public/theme-bootstrap.js"),
    source("apps/web/src/theme.tsx"),
    source("apps/web/public/platform.js"),
  ]);
  const { runInNewContext } = await import("node:vm");
  for (const [stored, expected] of [
    [null, "studio"],
    ["invalid", "studio"],
    ["forest", "forest"],
    ["midnight", "midnight"],
    ["parchment", "parchment"],
    ["control", "control"],
  ]) {
    const element = { dataset: {} as Record<string, string> };
    runInNewContext(bootstrap, {
      document: { documentElement: element },
      localStorage: { getItem: (key: string) => key === "sandbox_theme" ? stored : null },
    });
    assert.equal(element.dataset.theme, expected, `saved=${stored}`);
  }
  const noStorage = { dataset: {} as Record<string, string> };
  runInNewContext(bootstrap, {
    document: { documentElement: noStorage },
    localStorage: { getItem: () => { throw Error("storage blocked"); } },
  });
  assert.equal(noStorage.dataset.theme, "studio");
  assert.match(reactTheme, /\?\? "studio"/);
  assert.match(platformScript, /const restoredTheme =[\s\S]*?: "studio";/);
});


test("mailbox folder tabs meet edge-to-edge without affecting other tab groups", async () => {
  const [workflow, mailbox, root] = await Promise.all([
    source("apps/web/src/mailbox-workflow.css"),
    source("apps/web/src/mailbox-ux.css"),
    source("apps/web/src/main.tsx"),
  ]);
  assert.match(workflow, /\.mailbox-folder-tabs\s*\{[^}]*gap:\s*0\s*;/);
  assert.match(workflow, /\.mailbox-folder-tabs button \+ button\s*\{[^}]*margin-left:\s*-1px\s*;/);
  assert.match(mailbox, /\.mailbox-folder-tabs button\[aria-selected="true"\]/);
  assert.ok(root.indexOf('"./mailbox-ux.css"') < root.indexOf('"./mailbox-workflow.css"'));
});
