export type Recipient = { kind: string; address: string; name: string };

export type Message = {
  id: string;
  subject: string;
  from_header: string;
  mail_from: string;
  received_at: string;
  size_bytes: number;
  recipients: Recipient[];
  previewUrl: string;
  text_body: string;
  html_body: string;
  headers: { key: string; line: string }[];
  date_header: string | null;
  message_id_header: string | null;
  folder?: string;
  authority?: "native_imap";
  uid?: number;
  uidValidity?: number;
  flags?: string[];
  is_read?: boolean;
  submission_source?: string;
  reply_policy?: { source: "explicit" | "legacy"; replyMode: "monitored" | "redirected" | "not_accepted"; destination: string; actualDestination: string; resolution: string; available: boolean; reason: string; alternativeContact: string; revision?: number };
  reply_to_header?: string | null;
  in_reply_to_header?: string | null;
  references_header?: string | null;
  attachments: {
    id: string;
    filename: string;
    content_type: string;
    content_id: string | null;
    size_bytes: number;
  }[];
};

/** "/app" in the installed app, which has its own sign-in (HLP-381). */
export function appPath(path: string) {
  const inApp =
    typeof window !== "undefined" &&
    /^\/app(?=$|\/)/.test(window.location.pathname);
  return inApp && !path.startsWith("/app/") ? `/app${path}` : path;
}

const detectedTestSessionId =
  typeof window === "undefined"
    ? ""
    : (window.location.pathname.match(
        /^\/test-session\/([0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\/?$/i,
      )?.[1] ?? "");

const testSessionCsrfStorageKey = detectedTestSessionId
  ? `mail-sandbox:test-session:${detectedTestSessionId}:csrf`
  : "";

function readStoredTestSessionCsrf() {
  if (!testSessionCsrfStorageKey || typeof window === "undefined") return "";
  try {
    return window.sessionStorage.getItem(testSessionCsrfStorageKey) ?? "";
  } catch {
    return "";
  }
}

let csrf = readStoredTestSessionCsrf();
let pendingTestSessionExchange: Promise<any> | null = null;

export type SessionLoss = "changed" | "ended";

let sessionLoss: SessionLoss | null = null;
let signingOut = false;
const sessionLossListeners = new Set<(loss: SessionLoss) => void>();

export function onSessionLost(listener: (loss: SessionLoss) => void) {
  sessionLossListeners.add(listener);
  if (sessionLoss) listener(sessionLoss);
  return () => {
    sessionLossListeners.delete(listener);
  };
}

export function isSessionBound() {
  return Boolean(csrf) && !detectedTestSessionId;
}

/** Test seam: a real page only leaves the lost state by reloading. */
export function resetSessionBinding() {
  sessionLoss = null;
  signingOut = false;
  csrf = "";
}

function loseSession(loss: SessionLoss) {
  if (sessionLoss) return;
  sessionLoss = loss;
  sessionLossListeners.forEach((listener) => listener(loss));
}

const sessionLossError = () =>
  new Error(
    sessionLoss === "ended"
      ? "Your session has ended"
      : "Your session changed in another window",
  );

/**
 * fetch() for authenticated requests. It names the session this page was loaded
 * with, and stops the page for good once that session is replaced or ends. A
 * response that arrives after that point is discarded.
 */
export async function sessionFetch(input: string, options: RequestInit = {}) {
  // Test-session windows are already bound per window by the server.
  if (detectedTestSessionId) return fetch(input, options);
  if (sessionLoss) throw sessionLossError();
  const used = csrf;
  const signOut = options.method === "DELETE" && input === "/api/v1/session";
  if (signOut) signingOut = true;
  try {
    const response = await fetch(
      appPath(input),
      used
        ? {
            ...options,
            headers: {
              ...(options.headers as Record<string, string> | undefined),
              "x-csrf-token": used,
            },
          }
        : options,
    );
    // Only judge a response against the binding it was sent with.
    if (used && used === csrf) {
      if (response.status === 401 && (signOut || !signingOut))
        loseSession("ended");
      else if (response.status === 403) {
        const body = await response
          .clone()
          .json()
          .catch(() => null);
        if (body?.error === "Session changed") loseSession("changed");
      }
    }
    if (sessionLoss) throw sessionLossError();
    return response;
  } finally {
    if (signOut) signingOut = false;
  }
}

export function isTestSession() {
  return Boolean(detectedTestSessionId);
}

export function currentTestSessionId() {
  return detectedTestSessionId || null;
}

export function apiAssetUrl(path: string) {
  return appPath(`/api/v1${path}`);
}

export async function establishTestSession() {
  if (!detectedTestSessionId) return null;

  const launchToken =
    typeof window === "undefined"
      ? ""
      : new URLSearchParams(window.location.hash.replace(/^#/, "")).get(
          "launch",
        ) ?? "";

  if (launchToken) {
    window.history.replaceState(null, "", window.location.pathname);
    if (!pendingTestSessionExchange) {
      pendingTestSessionExchange = fetch(
        `/api/v1/test-sessions/${encodeURIComponent(
          detectedTestSessionId,
        )}/exchange`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ launchToken }),
        },
      ).then(async (response) => {
        if (!response.ok) {
          let message = `Request failed (${response.status})`;
          try {
            message = (await response.json()).error ?? message;
          } catch {}
          throw new Error(message);
        }
        return response.json();
      });
    }
    const session = await pendingTestSessionExchange;
    setCsrf(session.csrf ?? "");
    return session;
  }

  if (pendingTestSessionExchange) {
    const session = await pendingTestSessionExchange;
    setCsrf(session.csrf ?? "");
    return session;
  }

  if (!csrf) throw new Error("Test session window binding is unavailable");
  return api("/session");
}

export function setCsrf(value: string) {
  csrf = value;
  if (!testSessionCsrfStorageKey || typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(testSessionCsrfStorageKey, value);
  } catch {}
}

export function clearCsrf() {
  csrf = "";
  if (!testSessionCsrfStorageKey || typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(testSessionCsrfStorageKey);
  } catch {}
}

export async function api(path: string, options: RequestInit = {}) {
  const res = await sessionFetch(`/api/v1${path}`, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      "x-csrf-token": csrf,
      ...(detectedTestSessionId
        ? { "x-mail-sandbox-test-session": detectedTestSessionId }
        : {}),
      ...options.headers,
    },
  });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      message = (await res.json()).error ?? message;
    } catch {}
    throw new Error(message);
  }
  if (res.status === 204) return null;
  const body = await res.json();
  if (path === "/session" && body?.csrf) setCsrf(body.csrf);
  return body;
}

export const formatSize = (n: number) =>
  n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`;

export const addresses = (m: Message, kind: string) =>
  m.recipients
    .filter((r) => r.kind === kind)
    .map((r) => (r.name ? `${r.name} <${r.address}>` : r.address))
    .join(", ") || "—";

export const receivedSummary = (value: string) =>
  new Intl.DateTimeFormat("en-AU", {
    day: "numeric",
    month: "short",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(value));

export const senderParts = (m: Message) => {
  const value = (m.from_header || m.mail_from).trim();
  const match = value.match(/^\s*"?([^"<]+?)"?\s*<([^>]+)>\s*$/);
  return match
    ? { name: match[1].trim(), address: match[2].trim() }
    : { name: "", address: value };
};

const addressOnly = (value: string) => {
  const trimmed = value.trim();
  const match = trimmed.match(/<([^>]+)>/);
  return (match?.[1] ?? trimmed).trim().toLowerCase();
};

export const isNoReplyMessage = (m: Message) => {
  if (m.reply_policy) return !m.reply_policy.available;
  const declared = m.reply_to_header || m.from_header || m.mail_from || "";
  const local = addressOnly(declared).split("@", 1)[0] ?? "";
  return /^(?:no[-_.]?reply|do[-_.]?not[-_.]?reply)$/i.test(local);
};

export const sourceLabel = (source?: string) => {
  switch (source) {
    case "web":
      return "Web";
    case "smtp":
      return "SMTP";
    case "api:mail_sandbox":
      return "API";
    case "api:smtp2go":
      return "SMTP2GO API";
    case "legacy":
      return "Legacy capture";
    default:
      return source || "—";
  }
};
