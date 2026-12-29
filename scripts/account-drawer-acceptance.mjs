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
  const file = resolve(root, "." + (path === "/" ? "/index.html" : path));
  if (!file.startsWith(root + sep)) {
    res.writeHead(403);
    res.end();
    return;
  }
  try {
    const bytes = await readFile(file);
    res.writeHead(200, {
      "Content-Type": types[extname(file)] || "application/octet-stream",
    });
    res.end(bytes);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const browser = await chromium.launch({
  headless: true,
  args: ["--no-sandbox"],
});
const base = `http://127.0.0.1:${server.address().port}`;
let checks = 0;
try {
  for (const theme of [
    "forest",
    "midnight",
    "parchment",
    "studio",
    "control",
  ]) {
    for (const width of [390, 1280]) {
      const page = await browser.newPage({ viewport: { width, height: 800 } });
      await page.goto(base + "/", { waitUntil: "domcontentloaded" });
      await page.evaluate((theme) => {
        document.documentElement.dataset.theme = theme;
        document.body.innerHTML = `<div class="profile-backdrop account-drawer-backdrop"><section class="profile-dialog panel account-drawer-panel" role="dialog" aria-modal="true" aria-labelledby="title"><header class="account-drawer-header"><div><span class="eyebrow">ACCOUNT</span><h1 id="title">Profile</h1></div><div class="spacer"></div><button class="account-drawer-close" aria-label="Close profile"><svg viewBox="0 0 24 24"><path d="M5 5 19 19 M19 5 5 19"></path></svg></button></header><form class="profile-section"><h2>Profile details</h2><label>First name<input value="Alex" /></label><label>Last name<input value="Smith" /></label><button>Save profile</button></form><section class="profile-section"><h2>Change password</h2>${["Current password", "New password", "Confirm new password"].map((name) => `<label>${name}<span class="profile-password-field"><input type="password" /><button class="subtle password-reveal" type="button" aria-label="Show ${name.toLowerCase()}"><svg class="svg-inline--fa fa-eye" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12zm11-4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z"/></svg></button></span></label>`).join("")}${"<p>Secure password setting</p>".repeat(50)}</section></section></div>`;
      }, theme);
      const actual = await page.evaluate(() => {
        const panel = document.querySelector(".account-drawer-panel"),
          header = document.querySelector(".account-drawer-header"),
          close = document.querySelector(".account-drawer-close");
        const r = panel.getBoundingClientRect(),
          style = getComputedStyle(panel),
          cs = getComputedStyle(close),
          hs = getComputedStyle(header);
        return {
          x: r.x,
          right: r.right,
          width: r.width,
          height: r.height,
          radius: style.borderTopRightRadius,
          overflow: style.overflowY,
          position: hs.position,
          closeWidth: close.getBoundingClientRect().width,
          closeRadius: cs.borderTopLeftRadius,
          viewport: innerWidth,
          docScroll: document.documentElement.scrollWidth,
        };
      });
      assert.ok(
        Math.abs(actual.right - width) < 1,
        `drawer not right-aligned ${theme} ${width}: ${JSON.stringify(actual)}`,
      );
      assert.ok(
        Math.abs(actual.height - 800) < 2,
        `drawer not full-height ${theme} ${width}`,
      );
      assert.equal(actual.radius, "0px");
      assert.equal(actual.overflow, "auto");
      assert.equal(actual.position, "sticky");
      assert.equal(actual.closeWidth, 36);
      // Main-page Studio and Control header rules must not narrow or
      // reshape any of the three nested account drawer headers.
      for (const variant of [
        "profile-dialog",
        "api-access-dialog",
        "provider-simulator-dialog",
      ]) {
        const header = await page.evaluate((variant) => {
          const panel = document.querySelector(".account-drawer-panel");
          panel.className = `panel account-drawer-panel ${variant}`;
          const bar = panel.querySelector(".account-drawer-header");
          const close = bar.querySelector(".account-drawer-close");
          const p = panel.getBoundingClientRect();
          const h = bar.getBoundingClientRect();
          const c = close.getBoundingClientRect();
          const cs = getComputedStyle(bar);
          return {
            panelLeft: p.left, panelRight: p.right, panelTop: p.top,
            headerLeft: h.left, headerRight: h.right, headerTop: h.top,
            closeRight: c.right, radius: cs.borderTopRightRadius,
            position: cs.position, direction: cs.flexDirection,
            shadow: cs.boxShadow,
          };
        }, variant);
        assert.ok(
          Math.abs(header.headerLeft - header.panelLeft) <= 2 &&
            Math.abs(header.headerRight - header.panelRight) <= 2,
          `${variant} header not flush ${theme} ${width}: ${JSON.stringify(header)}`,
        );
        assert.ok(
          Math.abs(header.headerTop - header.panelTop) <= 2,
          `${variant} top inset ${theme} ${width}: ${JSON.stringify(header)}`,
        );
        assert.ok(
          Math.abs(header.panelRight - header.closeRight) <=
            (width === 390 ? 20 : 30),
          `${variant} X misaligned ${theme} ${width}: ${JSON.stringify(header)}`,
        );
        assert.equal(header.position, "sticky");
        assert.equal(header.radius, "0px");
        assert.equal(header.direction, "row");
        assert.equal(header.shadow, "none");
      }

      const toggles = await page
        .locator(".profile-password-field .password-reveal")
        .evaluateAll((buttons) =>
          buttons.map((button) => {
            const icon = button.querySelector("svg");
            const b = button.getBoundingClientRect(),
              i = icon.getBoundingClientRect();
            return {
              buttonWidth: b.width,
              buttonHeight: b.height,
              iconWidth: i.width,
              iconHeight: i.height,
              centerX: i.x + i.width / 2 - (b.x + b.width / 2),
              centerY: i.y + i.height / 2 - (b.y + b.height / 2),
            };
          }),
        );
      assert.equal(
        toggles.length,
        3,
        `missing password toggles ${theme} ${width}`,
      );
      for (const toggle of toggles) {
        assert.deepEqual(
          [toggle.iconWidth, toggle.iconHeight],
          [16, 16],
          `eye icon should be small ${theme} ${width}`,
        );
        assert.ok(
          toggle.buttonWidth >= 36 && toggle.buttonHeight >= 36,
          `click target too small ${theme} ${width}`,
        );
        assert.ok(
          Math.abs(toggle.centerX) < 1 && Math.abs(toggle.centerY) < 1,
          `eye not centred ${theme} ${width}`,
        );
      }

      assert.ok(
        actual.docScroll <= width,
        `horizontal overflow ${theme} ${width}: ${JSON.stringify(actual)}`,
      );
      if (width === 390)
        assert.ok(
          Math.abs(actual.width - width) < 1,
          `mobile drawer must be full-width: ${JSON.stringify(actual)}`,
        );
      else
        assert.ok(
          actual.width >= 600 && actual.width <= 620,
          `desktop drawer must be appropriately narrow ${JSON.stringify(actual)}`,
        );
      if (theme === "studio" && width === 1280)
        await page.screenshot({
          path: "/tmp/mail-sandbox-account-drawer-desktop.png",
        });
      if (theme === "studio" && width === 390)
        await page.screenshot({
          path: "/tmp/mail-sandbox-account-drawer-mobile.png",
        });
      // The sign-in password eye uses the shared icon rule as well.
      await page.evaluate(() => {
        const fixture = document.createElement("div");
        fixture.className = "password-field";
        fixture.innerHTML =
          '<input type="password" /><button class="password-reveal" aria-label="Show password"><svg class="svg-inline--fa fa-eye" viewBox="0 0 24 24"><path fill="currentColor" d="M1 12h22v2H1z"/></svg></button>';
        document.body.appendChild(fixture);
      });
      const signInIcon = await page
        .locator(".password-field .password-reveal svg")
        .evaluate((icon) => [
          icon.getBoundingClientRect().width,
          icon.getBoundingClientRect().height,
        ]);
      assert.deepEqual(
        signInIcon,
        [16, 16],
        `sign-in eye icon should match ${theme} ${width}`,
      );
      checks++;
      await page.close();
    }
  }
  console.log(`DRAWER LAYOUT PASS: ${checks} theme-and-viewport combinations`);
} finally {
  await browser.close();
  await new Promise((done) => server.close(done));
}
