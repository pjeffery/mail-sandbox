import {
  useEffect,
  useState,
} from "react";
import {
  api,
  type Message,
} from "./mailbox-client";

const POLL_MS = 3000;
const TOAST_MS = 5000;
const MAX_KNOWN_IDS = 2000;

export type NewMailToast = {
  nonce: number;
  count: number;
  latest: Message;
};

/**
 * Observe authenticated Inbox arrivals, independent of the displayed folder,
 * page and filters. Local UI awareness only; never changes server read state.
 */
export function useNewMailNotifications(mailboxId: string | null, enabled: boolean) {
  const [toast, setToast] = useState<NewMailToast | null>(null);
  const [pendingIds, setPendingIds] = useState<string[]>([]);

  useEffect(() => {
    // Identity is the isolation boundary. A new account always starts clean.
    setToast(null);
    setPendingIds([]);
    if (!enabled || !mailboxId) return;

    let alive = true;
    let busy = false;
    let baselineReady = false;
    let nonce = 0;
    const observed = new Set<string>();

    const poll = async () => {
      if (busy || document.visibilityState !== "visible") return;
      busy = true;
      try {
        const result = await api("/messages?folder=inbox&page=1&limit=100");
        if (!alive || !Array.isArray(result?.messages)) return;

        const messages = result.messages as Message[];
        const fresh = baselineReady
          ? messages.filter((item) => item.id && !observed.has(item.id))
          : [];
        for (const item of messages) {
          if (!item.id) continue;
          observed.add(item.id);
          // Bounded by recent observed IDs; repeated polls cannot re-alert.
          if (observed.size > MAX_KNOWN_IDS)
            observed.delete(observed.values().next().value!);
        }
        baselineReady = true;

        if (fresh.length) {
          setPendingIds((pending) => [
            ...pending,
            ...fresh.map((item) => item.id).filter((id) => !pending.includes(id)),
          ]);
          setToast({ nonce: ++nonce, count: fresh.length, latest: fresh[0] });
        }
      } catch {
        // Transient polling/auth errors must not create false notifications.
      } finally {
        busy = false;
      }
    };

    void poll();
    const timer = window.setInterval(() => void poll(), POLL_MS);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [enabled, mailboxId]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), TOAST_MS);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const dismiss = () => setToast(null);
  const acknowledge = (id?: string) => {
    if (!id) {
      setPendingIds([]);
      setToast(null);
      return;
    }
    setPendingIds((pending) => pending.filter((item) => item !== id));
    setToast((current) => (current?.latest.id === id ? null : current));
  };

  return { toast, pendingCount: pendingIds.length, dismiss, acknowledge };
}
