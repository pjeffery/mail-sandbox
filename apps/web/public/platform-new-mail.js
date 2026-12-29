/**
 * Platform Dashboard counterpart to the mailbox's in-app new-mail notification.
 * Only the signed-in viewer's own Inbox is observed; admin authority is not used
 * to inspect other mailboxes. No browser Notification API or push subscriptions.
 */
export function startPlatformNewMail({ mailboxId, request, document, window, navigate = (url) => window.location.assign(url) }) {
  if (!mailboxId) return () => {};
  const avatar = document.getElementById("platform-new-mail-count");
  const toast = document.getElementById("platform-new-mail-toast");
  const heading = document.getElementById("platform-new-mail-heading");
  const details = document.getElementById("platform-new-mail-details");
  const view = document.getElementById("platform-new-mail-view");
  const dismiss = document.getElementById("platform-new-mail-dismiss");
  const menu = document.querySelector(".app-header details.account-menu > summary");
  if (!avatar || !toast || !heading || !details || !view || !dismiss || !menu)
    return () => {};

  let active = true;
  let busy = false;
  let established = false;
  let latest = null;
  let timeout;
  const observed = new Set();
  const pending = new Set();

  function hideToast() {
    if (timeout) window.clearTimeout(timeout);
    timeout = undefined;
    toast.hidden = true;
  }

  function renderBadge() {
    avatar.hidden = pending.size === 0;
    avatar.textContent = pending.size > 9 ? "9+" : String(pending.size);
    const label = pending.size
      ? `Platform administrator account menu, ${pending.size} new emails`
      : "Platform administrator account menu";
    menu.setAttribute("aria-label", label);
  }

  function acknowledge() {
    pending.clear();
    hideToast();
    renderBadge();
  }

  function notify(arrivals) {
    for (const message of arrivals) pending.add(message.id);
    latest = arrivals[0];
    heading.textContent = arrivals.length === 1
      ? "New email received"
      : `${arrivals.length} new emails received`;
    details.textContent = `${latest.from_header || latest.mail_from || "Unknown sender"} — ${latest.subject || "(No subject)"}`;
    renderBadge();
    hideToast();
    toast.hidden = false;
    timeout = window.setTimeout(hideToast, 5000);
  }

  async function poll() {
    if (!active || busy || document.visibilityState !== "visible") return;
    busy = true;
    try {
      // The authenticated mailbox API enforces req.mailboxId; never query
      // platform-admin account listings or an arbitrary mailbox identifier.
      const response = await request("/messages?folder=inbox&page=1&limit=100");
      if (!active || !Array.isArray(response?.messages)) return;
      const messages = response.messages;
      const arrivals = established
        ? messages.filter((message) => message?.id && !observed.has(message.id))
        : [];
      for (const message of messages) {
        if (!message?.id) continue;
        observed.add(message.id);
        if (observed.size > 2000)
          observed.delete(observed.values().next().value);
      }
      established = true;
      if (arrivals.length) notify(arrivals);
    } catch {
      // Failed polls do not establish a baseline or fabricate an arrival.
    } finally {
      busy = false;
    }
  }

  function openLatest() {
    if (!latest) return;
    pending.delete(latest.id);
    renderBadge();
    navigate(`${window.mailSandboxBase ?? ""}/?openMessage=${encodeURIComponent(latest.id)}`);
  }

  view.addEventListener("click", openLatest);
  dismiss.addEventListener("click", hideToast);
  menu.addEventListener("click", acknowledge);
  const onVisibilityChange = () => {
    if (document.visibilityState === "visible") void poll();
  };
  document.addEventListener("visibilitychange", onVisibilityChange);
  renderBadge();
  hideToast();
  void poll();
  const timer = window.setInterval(() => void poll(), 3000);

  return () => {
    active = false;
    window.clearInterval(timer);
    hideToast();
    pending.clear();
    renderBadge();
    view.removeEventListener("click", openLatest);
    dismiss.removeEventListener("click", hideToast);
    menu.removeEventListener("click", acknowledge);
    document.removeEventListener("visibilitychange", onVisibilityChange);
  };
}
