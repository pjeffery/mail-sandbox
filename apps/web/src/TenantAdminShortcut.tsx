import {
  appPath,
  sessionFetch,
} from "./mailbox-client";
import {
  useEffect,
  useState,
} from "react";
import { createPortal } from "react-dom";

/** Surface Tenant administration only when the signed-in account has live Tenant scope. */
export function TenantAdminShortcut() {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [allowed, setAllowed] = useState(false);

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let observer: MutationObserver | undefined;

    const check = async () => {
      try {
        const response = await sessionFetch("/api/v1/tenant-admin/tenants", {
          cache: "no-store",
        });
        if (active) setAllowed(response.ok);
      } catch {
        if (active) setAllowed(false);
      }
    };

    const locateAndCheck = () => {
      setTarget(
        document.querySelector<HTMLElement>("#tenant-admin-action-slot"),
      );
      void check();
    };
    const schedule = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(locateAndCheck, 25);
    };

    locateAndCheck();
    const header = document.querySelector<HTMLElement>("header");
    const main = document.querySelector<HTMLElement>("main");
    observer = new MutationObserver(schedule);
    if (header) observer.observe(header, { childList: true, subtree: true });
    if (main) observer.observe(main, { childList: true });
    window.addEventListener("focus", schedule);

    return () => {
      active = false;
      observer?.disconnect();
      if (timer) clearTimeout(timer);
      window.removeEventListener("focus", schedule);
    };
  }, []);

  if (!target || !allowed) return null;
  return createPortal(
    <button
      type="button"
      className="menu-action tenant-admin-menu-action"
      onClick={() => window.location.assign(appPath("/tenant-admin"))}
    >
      Tenant administration
    </button>,
    target,
  );
}
