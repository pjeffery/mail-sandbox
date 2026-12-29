import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const css = await Promise.all(
  [
    "apps/web/public/theme.css",
    "apps/web/public/focus-glow.css",
    "apps/web/src/style.css",
    "apps/web/src/compose-message.css",
    "apps/web/src/api-access.css",
    "apps/web/src/profile.css",
    "apps/web/src/mailbox-ux.css",
    "apps/web/src/mailbox-workflow.css",
    "apps/web/src/account-drawer.css",
  ].map((path) => readFile(path, "utf8")),
);
// Isolated signed-in header matching App.tsx; no session or account data.
const header =
  '<div id="root"><header><a class="brand" href="/">▣ <span>Mail Sandbox</span></a><div class="header-actions"><span class="safety" role="status">● Sandbox · external delivery disabled</span><details class="account-menu mailbox-account-menu"><summary aria-label="Account menu"><span class="avatar-notification-anchor"><span class="viewer-avatar">AS</span></span><span class="account-menu-label">Account</span><span class="account-chevron"></span></summary><div class="account-menu-popover"><span class="account-identity">Signed in as Alex Smith<small class="account-email-row"><span class="account-email-text" data-email="alex.smith.with.a.long.address@example.test"></span><span class="sr-only">alex.smith.with.a.long.address@example.test</span><button type="button" class="account-email-copy subtle" aria-label="Copy email address">Copy</button></small></span><div class="account-menu-actions"><button class="menu-action">Profile</button><button class="menu-action">API access</button><button class="menu-action">Provider simulation</button></div><button class="account-signout">Sign out</button></div></details></div></header><main><section class="panel"><h1>Inbox</h1></section></main></div>';
const browser = await chromium.launch({
  headless: true,
  args: ["--no-sandbox"],
});
let checks = 0;
try {
  for (const theme of [
    "studio",
    "forest",
    "midnight",
    "parchment",
    "control",
  ]) {
    for (const width of [320, 375, 390, 414, 430, 700, 1280]) {
      const page = await browser.newPage({
        viewport: { width, height: 844 },
        isMobile: width <= 700,
        deviceScaleFactor: width <= 700 ? 3 : 1,
        hasTouch: width <= 700,
      });
      try {
        await page.setContent(
          '<!doctype html><html data-theme="' +
            theme +
            '"><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>' +
            css.join("\n") +
            "</style></head><body>" +
            header +
            "</body></html>",
        );
        await page.locator(".mailbox-account-menu > summary").click();
        const actual = await page.evaluate(() => {
          const menu = document.querySelector(".account-menu-popover");
          const r = menu.getBoundingClientRect();
          const anchor = document
            .querySelector(".mailbox-account-menu > summary")
            .getBoundingClientRect();
          return {
            left: r.left,
            right: r.right,
            top: r.top,
            bottom: r.bottom,
            anchorBottom: anchor.bottom,
            viewport: innerWidth,
            documentWidth: document.documentElement.scrollWidth,
            signOut: menu
              .querySelector(".account-signout")
              .getBoundingClientRect().right,
            actions: [...menu.querySelectorAll("button")].map((b) => {
              const r = b.getBoundingClientRect();
              return [r.left, r.right];
            }),
          };
        });
        assert.ok(
          actual.left >= 0 && actual.right <= width + 1,
          "menu clipped: " + JSON.stringify({ theme, width, ...actual }),
        );
        assert.ok(
          actual.top >= actual.anchorBottom - 1,
          "menu overlaps trigger: " +
            JSON.stringify({ theme, width, ...actual }),
        );
        assert.ok(
          actual.documentWidth <= width + 1,
          "document overflow: " + JSON.stringify({ theme, width, ...actual }),
        );
        assert.ok(
          actual.actions.every(
            ([left, right]) => left >= 0 && right <= width + 1,
          ),
          "actions clipped: " + JSON.stringify({ theme, width, ...actual }),
        );
        await page.locator(".mailbox-account-menu > summary").click();
        assert.equal(
          await page.locator(".mailbox-account-menu").getAttribute("open"),
          null,
        );
        checks++;
      } finally {
        await page.close();
      }
    }
  }
  console.log(
    "MAILBOX_ACCOUNT_MENU_LAYOUT_PASS " +
      checks +
      " theme/viewport combinations",
  );
} finally {
  await browser.close();
}
