/**
 * Session binding for the standalone admin pages (HLP-382). Every authenticated
 * request names the session the page was loaded with. Once the shared cookie
 * belongs to another session, or the session ends, the page is cleared.
 */
(() => {
  let lost = "";
  let bound = "";

  function show(message) {
    if (lost) return;
    lost = message;
    const section = document.createElement("section");
    section.setAttribute("role", "alert");
    const heading = document.createElement("h1");
    heading.textContent = message;
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Continue";
    button.addEventListener("click", () => window.location.replace(`${window.mailSandboxBase ?? ""}/`));
    section.append(heading, button);
    document.body.replaceChildren(section);
  }

  async function guardedFetch(url, options = {}, csrf = "") {
    if (lost) throw new Error(lost);
    if (csrf) bound = csrf;
    const response = await fetch(
      `${window.mailSandboxBase ?? ""}${url}`,
      csrf
        ? { ...options, headers: { ...options.headers, "x-csrf-token": csrf } }
        : options,
    );
    if (csrf && response.status === 401) show("Your session has ended");
    if (csrf && response.status === 403) {
      const body = await response
        .clone()
        .json()
        .catch(() => null);
      if (body?.error === "Session changed")
        show("Your session changed in another window");
    }
    if (lost) throw new Error(lost);
    return response;
  }

  function check() {
    if (document.visibilityState !== "visible" || !bound || lost) return;
    void guardedFetch("/api/v1/session", { cache: "no-store" }, bound).catch(
      () => {},
    );
  }

  window.addEventListener("focus", check);
  document.addEventListener("visibilitychange", check);
  window.mailSandboxSession = { fetch: guardedFetch, lost: () => Boolean(lost) };
})();
