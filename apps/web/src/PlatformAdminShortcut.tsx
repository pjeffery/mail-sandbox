import {
  appPath,
  sessionFetch,
} from "./mailbox-client";
import {
  useEffect,
  useState,
} from "react";
import { createPortal } from "react-dom";

/**
 * Surface the platform control plane only when the current browser session can
 * actually read the protected admin overview endpoint. This keeps role knowledge
 * server-side and avoids showing an unusable admin control to ordinary mailboxes.
 *
 * The App swaps its direct <main> child as users move between landing/login/mailbox,
 * so watching that one level gives us an immediate re-check after sign-in/out without
 * polling every mailbox refresh.
 */
export function PlatformAdminShortcut() {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [allowed, setAllowed] = useState(false);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let observer: MutationObserver | undefined;

    const check = async () => {
      try {
        const response = await sessionFetch("/api/v1/admin/overview", {
          cache: "no-store",
        });
        if (active) setAllowed(response.ok);
      } catch {
        if (active) setAllowed(false);
      }
    };

    const locateAndCheck = () => {
      setTarget(
        document.querySelector<HTMLElement>("#platform-admin-action-slot"),
      );
      void check();
    };

    const scheduleCheck = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(locateAndCheck, 25);
    };

    const header = document.querySelector<HTMLElement>("header");
    const main = document.querySelector<HTMLElement>("main");
    locateAndCheck();

    observer = new MutationObserver(scheduleCheck);
    if (header) observer.observe(header, { childList: true, subtree: true });
    if (main) observer.observe(main, { childList: true });
    window.addEventListener("focus", scheduleCheck);

    return () => {
      active = false;
      observer?.disconnect();
      if (timer) clearTimeout(timer);
      window.removeEventListener("focus", scheduleCheck);
    };
  }, []);

  if (!target || !allowed) return null;

  return createPortal(
    <button
      type="button"
      className="menu-action platform-admin-menu-action"
      onClick={() => window.location.assign(appPath("/platform"))}
    >
      Platform dashboard
    </button>,
    target,
  );
}
