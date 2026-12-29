/** Register the network-only service worker when the origin permits PWAs.
 * Insecure LAN HTTP is intentionally not eligible; use HTTPS or localhost. */
if ("serviceWorker" in navigator && window.isSecureContext) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker
      .register("/sw.js", { scope: "/", updateViaCache: "none" })
      .catch((error: unknown) => {
        console.warn("Mail Sandbox PWA registration failed", error);
      });
  }, { once: true });
}
