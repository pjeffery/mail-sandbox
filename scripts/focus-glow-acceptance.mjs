import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import {
  dirname,
  extname,
  resolve,
  sep,
} from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

// Serves the compiled web client and the actual Platform/Tenant/Release pages.
// Test controls are local fixtures; no production account or server access.
const root = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../apps/web/dist",
);
const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".webmanifest": "application/manifest+json",
};
const server = createServer(async (req, res) => {
  const path = new URL(req.url, "http://localhost").pathname;
  if (path.startsWith("/api/")) {
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end("{}");
    return;
  }
  const target = resolve(root, "." + (path === "/" ? "/index.html" : path));
  if (!target.startsWith(root + sep)) {
    res.writeHead(403);
    res.end();
    return;
  }
  try {
    const bytes = await readFile(target);
    res.writeHead(200, {
      "Content-Type": types[extname(target)] ?? "application/octet-stream",
    });
    res.end(bytes);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const origin = `http://127.0.0.1:${server.address().port}`;
const themes = {
  forest: "#b37410",
  midnight: "#f1cc7b",
  parchment: "#9c542d",
  studio: "#9874db",
  control: "#7ee4ca",
};
const browser = await chromium.launch({
  headless: true,
  args: ["--no-sandbox"],
});
let checked = 0;
function rgb(hex) {
  return `rgb(${[1, 3, 5].map((n) => parseInt(hex.slice(n, n + 2), 16)).join(", ")})`;
}
async function check(page, selector, theme, label, expected = selector) {
  const control = page.locator(selector).first();
  await page.keyboard.press("Tab");
  await control.focus();
  const value = await page
    .locator(expected)
    .first()
    .evaluate((el) => {
      const s = getComputedStyle(el);
      return {
        style: s.outlineStyle,
        color: s.outlineColor,
        width: s.outlineWidth,
        offset: s.outlineOffset,
        shadow: s.boxShadow,
      };
    });
  assert.equal(
    value.style,
    "solid",
    `${theme} ${label} has no visible outline: ${JSON.stringify(value)}`,
  );
  assert.equal(
    value.color,
    rgb(themes[theme]),
    `${theme} ${label} focus colour mismatch: ${JSON.stringify(value)}`,
  );
  assert.equal(
    value.width,
    "2px",
    `${theme} ${label} should be tight: ${JSON.stringify(value)}`,
  );
  assert.equal(
    value.offset,
    "0px",
    `${theme} ${label} detached outline: ${JSON.stringify(value)}`,
  );
  assert.notEqual(value.shadow, "none", `${theme} ${label} should glow`);
  checked++;
}
try {
  for (const theme of Object.keys(themes)) {
    const context = await browser.newContext({
      viewport: { width: 1100, height: 820 },
    });
    await context.addInitScript(
      (theme) => localStorage.setItem("sandbox_theme", theme),
      theme,
    );
    const page = await context.newPage();
    // Keep static admin pages from performing unauthenticated requests.
    await page.route("**/platform.js", (r) => r.abort());
    await page.route("**/tenant-admin.js", (r) => r.abort());
    await page.route("**/release-notes.js", (r) => r.abort());
    await page.goto(origin + "/platform.html", {
      waitUntil: "domcontentloaded",
    });
    await page.waitForFunction(() => document.documentElement.dataset.theme);
    await page.evaluate(
      (theme) => (document.documentElement.dataset.theme = theme),
      theme,
    );
    await page.evaluate(() => {
      const f = document.createElement("section");
      f.id = "focus-fixtures";
      f.setAttribute("aria-label", "CSS acceptance controls");
      f.style.cssText =
        "position:relative;margin:20px;padding:22px;background:var(--admin-surface);";
      f.innerHTML = `<div class="admin-shell"><button id="focus-button" type="button">Focus button</button><label>Focus input<input id="focus-input" /></label><label>Focus select<select id="focus-select"><option>First</option></select></label><div class="search-field"><input id="focus-search" aria-label="Search" /></div><div class="tenant-switch"><input id="focus-switch" type="checkbox" aria-label="Switch" /><span class="tenant-switch-track"></span></div></div>`;
      document.body.prepend(f);
    });
    assert.equal(
      await page.locator('link[href="/focus-glow.css"]').count(),
      1,
      "Platform focus stylesheet not linked",
    );
    await check(page, "#focus-button", theme, "platform button");
    await check(page, "#focus-input", theme, "platform input");
    await check(page, "#focus-select", theme, "platform select");
    await check(
      page,
      "#focus-switch",
      theme,
      "tenant enabled switch",
      "#focus-fixtures .tenant-switch-track",
    );
    await check(
      page,
      "#focus-search",
      theme,
      "search wrapper",
      "#focus-fixtures .search-field",
    );
    if (theme === "studio" && process.env.MAIL_SANDBOX_FOCUS_SHOTS === "1")
      await page.screenshot({
        path: "/tmp/mail-sandbox-focus-studio-platform.png",
      });
    assert.equal(
      await page
        .locator("#focus-search")
        .evaluate((el) => getComputedStyle(el).outlineStyle),
      "none",
      "search draws duplicate inner ring",
    );
    await page.goto(origin + "/release-notes.html", {
      waitUntil: "domcontentloaded",
    });
    await page.evaluate((theme) => {
      document.documentElement.dataset.theme = theme;
      document.querySelector("#release-version").disabled = false;
      document.querySelector("#release-version").innerHTML =
        "<option>0.2.85</option>";
    }, theme);
    await check(
      page,
      "#release-version",
      theme,
      "release version cap",
      ".release-select-wrap",
    );
    assert.equal(
      await page
        .locator("#release-version")
        .evaluate((el) => getComputedStyle(el).outlineStyle),
      "none",
      "release version clipped inner outline",
    );
    if (theme === "studio" && process.env.MAIL_SANDBOX_FOCUS_SHOTS === "1")
      await page.screenshot({
        path: "/tmp/mail-sandbox-focus-studio-release.png",
      });
    assert.equal(
      await page.locator('link[href="/focus-glow.css"]').count(),
      1,
      "Release focus stylesheet not linked",
    );
    await page.goto(origin + "/tenant-admin.html", {
      waitUntil: "domcontentloaded",
    });
    assert.equal(
      await page.locator('link[href="/focus-glow.css"]').count(),
      1,
      "Tenant focus stylesheet not linked",
    );
    await page.goto(origin + "/", { waitUntil: "domcontentloaded" });
    await page.evaluate((theme) => {
      document.documentElement.dataset.theme = theme;
      const div = document.createElement("div");
      div.id = "mailbox-focus-fixtures";
      div.innerHTML = `<button id="mailbox-focus-button">Mailbox button</button><input id="mailbox-focus-input" aria-label="Mailbox text"/><select id="mailbox-focus-select"><option>Mailbox select</option></select><div class="compose-recipient-select"><select class="compose-recipient-control" id="mailbox-recipient"><option>Recipient</option></select></div><div class="api-profile-select"><select class="api-profile-control" id="mailbox-api"><option>API key</option></select></div>`;
      document.body.prepend(div);
    }, theme);
    await page.waitForFunction(
      () => document.querySelector('link[href*="/assets/"]') != null,
    );
    await check(page, "#mailbox-focus-button", theme, "mailbox button");
    await check(page, "#mailbox-focus-input", theme, "mailbox input");
    await check(page, "#mailbox-focus-select", theme, "mailbox select");
    await check(
      page,
      "#mailbox-recipient",
      theme,
      "compose recipient selector",
    );
    await check(page, "#mailbox-api", theme, "API profile selector");
    assert.equal(
      await page.locator('link[href="/focus-glow.css"]').count(),
      1,
      "Mailbox focus stylesheet not linked",
    );
    await context.close();
    console.log(
      `PASS ${theme}: 11 real CSS focus treatments, release, tenant and mailbox asset links`,
    );
  }
  console.log(
    `FOCUS GLOW PASS: ${checked} focus assertions across five themes`,
  );
} finally {
  await browser.close();
  await new Promise((done) => server.close(done));
}
