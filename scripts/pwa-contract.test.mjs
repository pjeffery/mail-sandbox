import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const read = (path) => readFileSync(path, "utf8");
const manifest = JSON.parse(read("apps/web/public/manifest.webmanifest"));

test("manifest defines an installable standalone Mail Sandbox app", () => {
  assert.equal(manifest.name, "Mail Sandbox");
  assert.equal(manifest.id, "/");
  assert.equal(manifest.start_url, "/app/");
  assert.equal(manifest.scope, "/app/");
  assert.equal(manifest.display, "standalone");
  for (const size of [192, 512]) {
    const icon = manifest.icons.find((entry) => entry.sizes === `${size}x${size}`);
    assert.ok(icon, `Missing ${size}px icon`);
    assert.equal(icon.type, "image/png");
    const bytes = readFileSync(`apps/web/public/pwa-icon-${size}.png`);
    assert.equal(bytes.subarray(1, 4).toString(), "PNG");
    assert.equal(bytes.readUInt32BE(16), size);
    assert.equal(bytes.readUInt32BE(20), size);
  }
  const html = read("apps/web/index.html");
  assert.match(html, /rel="manifest" href="\/manifest.webmanifest"/);
  assert.ok(html.includes('rel="apple-touch-icon" href="/pwa-icon-192.png?v=studio-20261117"'));
  assert.match(read("apps/web/src/main.tsx"), /import "\.\/pwa"/);
});

test("installed PWA window chrome and icons follow Studio colours", () => {
  const studio = "#6a4bb4";
  const svg = read("apps/web/public/pwa-icon.svg");
  const html = read("apps/web/index.html");
  assert.equal(manifest.theme_color, studio);
  assert.equal(manifest.background_color, "#f8f5fb");
  assert.match(html, /name="theme-color" content="#6a4bb4"/);
  assert.match(svg, /fill="#6a4bb4"/);
  assert.match(svg, /fill="#eee6fb"/);
  assert.doesNotMatch(svg, /#1e6657/i);
  for (const icon of manifest.icons) {
    assert.ok(icon.src.endsWith("?v=studio-20261117"));
    assert.ok(icon.src.startsWith("/pwa-icon"));
  }
  assert.ok(html.includes('href="/pwa-icon.svg?v=studio-20261117"'));
  assert.ok(html.includes('href="/pwa-icon-192.png?v=studio-20261117"'));
  // Existing inbox and session data must not be cached by a PWA redesign.
  assert.ok(!read("apps/web/public/sw.js").includes("caches.open"));
});

test("service worker is network-only and returns an offline notice", async () => {
  const listeners = {};
  let fetchCount = 0;
  let connected = true;
  const self = {
    location: { origin: "https://sandbox.example" },
    addEventListener: (name, callback) => { listeners[name] = callback; },
    skipWaiting: () => {},
    clients: { claim: () => Promise.resolve() },
  };
  runInNewContext(read("apps/web/public/sw.js"), {
    self,
    URL,
    Response,
    fetch: async () => {
      ++fetchCount;
      if (!connected) throw new Error("network unavailable");
      return new Response("fresh network content", { status: 200 });
    },
  });
  assert.equal(typeof listeners.fetch, "function");
  const request = { mode: "navigate", url: "https://sandbox.example/message/secret-preview" };
  const navigate = (req) => {
    let response;
    listeners.fetch({ request: req, respondWith: (p) => { response = p; } });
    return response;
  };
  assert.equal(await (await navigate(request)).text(), "fresh network content");
  assert.equal(await (await navigate(request)).text(), "fresh network content");
  assert.equal(fetchCount, 2, "Navigations must always reach the network");
  assert.equal(navigate({ mode: "cors", url: "https://sandbox.example/api/session" }), undefined);
  assert.equal(navigate({ mode: "navigate", url: "https://sandbox.example/app/api/v1/messages/x/raw" }), undefined);
  connected = false;
  const offline = await navigate(request);
  assert.equal(offline.status, 503);
  assert.match(await offline.text(), /not saved for offline use/);
  assert.equal(fetchCount, 3);
});

test("build publishes PWA files without runtime dependencies", () => {
  const dist = "apps/web/dist";
  const built = read(`${dist}/index.html`);
  assert.match(built, /manifest.webmanifest/);
  for (const path of ["sw.js", "app-context.js", "manifest.webmanifest", "pwa-icon.svg", "pwa-icon-192.png", "pwa-icon-512.png"]) {
    assert.ok(readFileSync(`${dist}/${path}`).length > 0, `Missing built ${path}`);
  }
});
