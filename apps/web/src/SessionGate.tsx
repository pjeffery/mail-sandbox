import {
  useEffect,
  useState,
  type ReactNode,
} from "react";
import {
  appPath,
  api,
  isSessionBound,
  onSessionLost,
  type SessionLoss,
} from "./mailbox-client";

/**
 * Unmounts the whole application when this page's session is replaced or ends, so
 * no mailbox, draft, attachment, admin view, poller or notification survives into
 * another identity (HLP-382). Continuing is an explicit reload.
 */
export function SessionGate({ children }: { children: ReactNode }) {
  const [loss, setLoss] = useState<SessionLoss | null>(null);

  useEffect(() => onSessionLost(setLoss), []);

  // Notice a replaced session as soon as the person returns to this window.
  useEffect(() => {
    const check = () => {
      if (document.visibilityState === "visible" && isSessionBound())
        void api("/session").catch(() => {});
    };
    window.addEventListener("focus", check);
    document.addEventListener("visibilitychange", check);
    return () => {
      window.removeEventListener("focus", check);
      document.removeEventListener("visibilitychange", check);
    };
  }, []);

  if (!loss) return <>{children}</>;

  return (
    <main>
      <section className="panel login" role="alert">
        <h1>
          {loss === "ended"
            ? "Your session has ended"
            : "Your session changed in another window"}
        </h1>
        <p>
          {loss === "ended"
            ? "Sign in again to continue."
            : "This page was closed so that nothing is shown or done under a different sign-in."}
        </p>
        <button type="button" onClick={() => window.location.assign(appPath("/"))}>
          {loss === "ended" ? "Sign in" : "Continue with the current sign-in"}
        </button>
      </section>
    </main>
  );
}
