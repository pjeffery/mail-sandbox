/**
 * The installed app lives under /app so that it keeps a sign-in separate from
 * ordinary browser tabs (HLP-381). An installation made before that change still
 * starts at /, so move a standalone window across. This is a convenience only: the
 * server selects the session from the request path, never from the display mode.
 */
(() => {
  const { pathname, search, hash } = window.location;
  const inApp = pathname === "/app" || pathname.startsWith("/app/");
  const standalone =
    window.matchMedia?.("(display-mode: standalone)").matches ||
    window.navigator.standalone === true;
  // Test-session windows and shared previews have their own access rules.
  if (!inApp && standalone && !/^\/(test-session|message)\//.test(pathname)) {
    window.location.replace(`/app${pathname}${search}${hash}`);
    return;
  }
  window.mailSandboxBase = inApp ? "/app" : "";
  if (!inApp) return;
  document.addEventListener("DOMContentLoaded", () => {
    for (const link of document.querySelectorAll('a[href^="/"]')) {
      const href = link.getAttribute("href");
      if (!href.startsWith("//") && !/^\/app(?=$|\/)/.test(href))
        link.setAttribute("href", `/app${href}`);
    }
  });
})();
