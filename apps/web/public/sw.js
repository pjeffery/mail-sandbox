/* Network-only PWA shell: authenticated mail, previews and APIs must never be cached. */
self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  if (event.request.mode !== "navigate") return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin ||
      url.pathname.startsWith("/api/") ||
      url.pathname.startsWith("/v3/") ||
      url.pathname.startsWith("/app/api/")) return;

  event.respondWith(
    fetch(event.request).catch(() =>
      new Response(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
          '<meta name="viewport" content="width=device-width,initial-scale=1">' +
          '<title>Mail Sandbox — Offline</title></head>' +
          '<body style="font:16px system-ui,sans-serif;margin:3rem auto;padding:0 1rem;max-width:34rem">' +
          '<h1>Mail Sandbox is offline</h1>' +
          '<p>Connect to the network and reload to access your mailboxes.</p>' +
          '<p>Mail messages and account data are not saved for offline use.</p>' +
          '</body></html>',
        {
          status: 503,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
          },
        },
      ),
    ),
  );
});
