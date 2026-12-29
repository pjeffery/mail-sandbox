import {
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import {
  faCheck,
  faCopy,
  faEye,
  faEyeSlash,
} from "@fortawesome/free-solid-svg-icons";
import { ThemePicker } from "./theme";
import { SignupDomainPicker } from "./SignupDomainPicker";
import {
  Credentials,
  type Account,
} from "./Credentials";
import { Inspector } from "./Inspector";
import { Mailbox } from "./Mailbox";
import { useNewMailNotifications } from "./useNewMailNotifications";
import { ServiceVersion } from "./ServiceVersion";
import { ProfileDialog } from "./ProfileDialog";
import {
  appPath,
  api,
  clearCsrf,
  currentTestSessionId,
  establishTestSession,
  setCsrf,
  type Message,
} from "./mailbox-client";
import { attachmentPayload } from "./browser-attachments";

export { Credentials } from "./Credentials";
export { Inspector } from "./Inspector";
export { Mailbox } from "./Mailbox";
export { api } from "./mailbox-client";
export type { Message } from "./mailbox-client";

type CurrentUser = {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
};

/** Top-level screen state and user actions; a full router is unnecessary for these few screens. */
export function App() {
  const testSessionId = currentTestSessionId();
  const preview = window.location.pathname.startsWith("/message/")
    ? window.location.pathname.split("/")[2]
    : null;
  const [screen, setScreen] = useState("loading");
  const [account, setAccount] = useState<Account | null>(null);
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [message, setMessage] = useState<Message | null>(null);
  const [mailboxFolder, setMailboxFolder] = useState<string>("inbox");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [settings, setSettings] = useState<Account["smtp"] | null>(null);
  const [signupEnabled, setSignupEnabled] = useState(false);
  const [signupDomains, setSignupDomains] = useState<string[]>([]);
  const [signupDomain, setSignupDomain] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [emailCopyStatus, setEmailCopyStatus] = useState<
    "idle" | "copied" | "error"
  >("idle");
  const showSignOut =
    !preview && (screen === "mailbox" || screen === "inspector");
  const { toast, pendingCount, dismiss, acknowledge } = useNewMailNotifications(
    currentUser?.id ?? null,
    showSignOut,
  );
  const currentUserName = currentUser
    ? [currentUser.firstName, currentUser.lastName].filter(Boolean).join(" ") ||
      currentUser.email
    : "";
  const currentUserInitials = currentUser
    ? (
        [currentUser.firstName, currentUser.lastName]
          .filter(Boolean)
          .map((part) => part.trim()[0])
          .join("") ||
        currentUser.email
          .split("@")[0]
          .split(/[._-]+/)
          .filter(Boolean)
          .slice(0, 2)
          .map((part) => part[0])
          .join("")
      )
        .slice(0, 2)
        .toUpperCase()
    : "A";

  useEffect(() => {
    if (preview) {
      api(`/preview/${encodeURIComponent(preview)}`)
        .then((loaded) => {
          setMessage(loaded);
          setScreen("inspector");
        })
        .catch((caught) => {
          setError((caught as Error).message);
          setScreen("preview-error");
        });
      return;
    }

    if (testSessionId) {
      void establishTestSession()
        .then((session) => {
          if (!session) throw new Error("Test session unavailable");
          setCsrf(session.csrf);
          setCurrentUser(session.user ?? null);
          setMailboxFolder("inbox");
          setScreen("mailbox");
        })
        .catch((caught) => {
          setError((caught as Error).message);
          setScreen("test-session-error");
        });
      return;
    }

    api("/session")
      .then((session) => {
        setCsrf(session.csrf);
        if (session.user) setCurrentUser(session.user);
        setScreen("mailbox");
        if (!session.user)
          void api("/me")
            .then((user) => setCurrentUser(user))
            .catch(() => setCurrentUser(null));
      })
      .catch(() => setScreen("landing"));
    void api("/settings")
      .then((result) => setSettings(result.smtp))
      .catch(() => {});
    void api("/signup-domains")
      .then((result) => {
        setSignupEnabled(result.enabled === true);
        setSignupDomains(Array.isArray(result.domains) ? result.domains : []);
      })
      .catch(() => {
        setSignupEnabled(false);
        setSignupDomains([]);
      });
  }, [preview, testSessionId]);

  useEffect(() => {
    const dismissAccountMenu = (event: PointerEvent) => {
      if (!(event.target instanceof Node)) return;
      document
        .querySelectorAll<HTMLDetailsElement>("details.account-menu[open]")
        .forEach((menu) => {
          if (!menu.contains(event.target as Node))
            menu.removeAttribute("open");
        });
    };

    document.addEventListener("pointerdown", dismissAccountMenu);
    return () =>
      document.removeEventListener("pointerdown", dismissAccountMenu);
  }, []);

  // Platform Dashboard is a separate page. Its "View" action returns here
  // with a mailbox-scoped message ID. Fetch through the normal authenticated
  // message endpoint; never accept a mailbox identifier from the URL.
  useEffect(() => {
    if (screen !== "mailbox" || !currentUser?.id) return;
    const url = new URL(window.location.href);
    const id = url.searchParams.get("openMessage");
    if (!id) return;
    url.searchParams.delete("openMessage");
    window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id))
      void open({ id });
  }, [screen, currentUser?.id]);

  async function create() {
    setBusy(true);
    setError("");
    try {
      const created = await api("/signup", {
        method: "POST",
        body: JSON.stringify({
          requestor: "web",
          ...(signupDomain ? { domain: signupDomain } : {}),
        }),
      });
      const session = await api("/session", {
        method: "POST",
        body: JSON.stringify({ user: created.user, pass: created.pass }),
      });
      setCsrf(session.csrf);
      setCurrentUser({
        id: created.id,
        email: created.user,
        firstName: created.firstName ?? "",
        lastName: created.lastName ?? "",
      });
      setAccount({ ...created, csrf: session.csrf });
      setScreen("credentials");
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    const form = new FormData(event.currentTarget);
    const user = String(form.get("user") ?? "");
    try {
      const session = await api("/session", {
        method: "POST",
        body: JSON.stringify({
          user,
          pass: form.get("pass"),
        }),
      });
      setCsrf(session.csrf);
      setCurrentUser({
        id: session.mailboxId,
        email: user,
        firstName: "",
        lastName: "",
      });
      void api("/me")
        .then((signedIn) => setCurrentUser(signedIn))
        .catch(() => {});
      setMailboxFolder("inbox");
      setScreen("mailbox");
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function open(summary: Pick<Message, "id">) {
    setBusy(true);
    setError("");
    try {
      setMessage(await api(`/messages/${summary.id}`));
      acknowledge(summary.id);
      setScreen("inspector");
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    try {
      // Never fetch a replacement CSRF value and retry: that could end another
      // identity's session.
      await api("/session", { method: "DELETE" });
      clearCsrf();
      setAccount(null);
      setCurrentUser(null);
      setMessage(null);
      setMailboxFolder("inbox");
      setScreen(testSessionId ? "test-session-ended" : "landing");
    } catch (caught) {
      setError((caught as Error).message);
    }
  }

  async function remove() {
    if (!message) return;
    try {
      await api(`/messages/${message.id}`, { method: "DELETE" });
      setMessage(null);
      setConfirm(false);
      setScreen("mailbox");
    } catch (caught) {
      setError((caught as Error).message);
    }
  }

  async function changeRead(read: boolean) {
    if (!message) return;
    const result = await api(`/messages/${message.id}/read`, {
      method: "PATCH",
      body: JSON.stringify({ read }),
    });
    setMessage((current) =>
      current ? { ...current, is_read: result.is_read } : current,
    );
  }

  async function sendReply(body: string, files: File[]) {
    if (!message) return;
    const attachments = await Promise.all(files.map(attachmentPayload));
    await api(`/messages/${message.id}/reply`, {
      method: "POST",
      body: JSON.stringify({ body, attachments }),
    });
  }

  async function copyCurrentUserEmail() {
    if (!currentUser) return;
    try {
      await navigator.clipboard.writeText(currentUser.email);
      setEmailCopyStatus("copied");
    } catch {
      setEmailCopyStatus("error");
    }
    window.setTimeout(() => setEmailCopyStatus("idle"), 1600);
  }

  return (
    <>
      <header>
        <a className="brand" href={testSessionId ? window.location.pathname : appPath("/")}>
          ▣ <span>Mail Sandbox</span>
        </a>
        <div className="header-actions">
          <span className="safety" role="status">
            {testSessionId
              ? `● TEST SESSION${currentUser ? ` · ${currentUser.email}` : ""}`
              : "● Sandbox · external delivery disabled"}
          </span>
          {showSignOut && (
            <details className="account-menu mailbox-account-menu">
              <summary
                onClick={() => acknowledge()}
                aria-label={
                  (currentUser
                    ? `Account menu for ${currentUserName}`
                    : "Account menu") +
                  (pendingCount ? `, ${pendingCount} new emails` : "")
                }
              >
                <span className="avatar-notification-anchor">
                  <span className="viewer-avatar" aria-hidden="true">
                    {currentUserInitials}
                  </span>
                  {pendingCount > 0 && (
                    <span className="avatar-new-mail-count" aria-hidden="true">
                      {pendingCount > 9 ? "9+" : pendingCount}
                    </span>
                  )}
                </span>
                <span className="account-menu-label">Account</span>
                <span className="account-chevron" aria-hidden="true" />
              </summary>
              <div className="account-menu-popover">
                <span
                  className="account-identity"
                  aria-label={
                    currentUser
                      ? `Signed in as ${currentUserName}`
                      : "Signed in"
                  }
                  title={currentUser?.email}
                >
                  {currentUser && currentUserName !== currentUser.email
                    ? `Signed in as ${currentUserName}`
                    : "Signed in"}
                  {currentUser && (
                    <small className="account-email-row">
                      <span
                        className="account-email-text"
                        data-email={currentUser.email}
                        aria-hidden="true"
                      />
                      <span className="sr-only">{currentUser.email}</span>
                      <button
                        type="button"
                        className="account-email-copy subtle"
                        aria-label={
                          emailCopyStatus === "copied"
                            ? "Email address copied"
                            : `Copy email address ${currentUser.email}`
                        }
                        title={
                          emailCopyStatus === "copied"
                            ? "Copied"
                            : emailCopyStatus === "error"
                              ? "Copy failed"
                              : "Copy email address"
                        }
                        onClick={() => void copyCurrentUserEmail()}
                      >
                        <FontAwesomeIcon
                          icon={emailCopyStatus === "copied" ? faCheck : faCopy}
                          aria-hidden="true"
                        />
                      </button>
                    </small>
                  )}
                </span>
                <div
                  className="account-menu-actions"
                  aria-label="Account actions"
                >
                  {currentUser && !testSessionId && (
                    <button
                      type="button"
                      className="menu-action"
                      onClick={(event) => {
                        event.currentTarget
                          .closest("details")
                          ?.removeAttribute("open");
                        setProfileOpen(true);
                      }}
                    >
                      Profile
                    </button>
                  )}
                  {!testSessionId && <div id="account-api-access-action-slot" />}
                  {!testSessionId && <div id="account-provider-simulation-slot" />}
                  <a href={appPath("/release-notes.html")}>Release notes</a>
                  {!testSessionId && <div id="tenant-admin-action-slot" />}
                  {!testSessionId && <div id="platform-admin-action-slot" />}
                </div>
                <button
                  type="button"
                  className="menu-action account-signout"
                  onClick={() => void logout()}
                >
                  {testSessionId ? "End test session" : "Sign out"}
                </button>
              </div>
            </details>
          )}
        </div>
      </header>
      {showSignOut && toast && (
        <div className="new-mail-toast" role="status" aria-live="polite" aria-atomic="true">
          <span className="new-mail-toast-icon" aria-hidden="true">✉</span>
          <div className="new-mail-toast-copy">
            <strong>{toast.count === 1 ? "New email received" : `${toast.count} new emails received`}</strong>
            <span>{toast.latest.from_header || toast.latest.mail_from || "Unknown sender"} — {toast.latest.subject || "(No subject)"}</span>
          </div>
          <div className="new-mail-toast-actions">
            <button className="new-mail-toast-view" onClick={() => void open(toast.latest)}>View</button>
            <button className="new-mail-toast-dismiss" aria-label="Dismiss new mail notification" onClick={dismiss}>×</button>
          </div>
        </div>
      )}

      <main aria-busy={busy}>
        {testSessionId &&
          !["test-session-error", "test-session-ended"].includes(screen) && (
          <div className="notice test-session-banner" role="status">
            <strong>Test session</strong>
            {currentUser
              ? ` · Testing as ${currentUser.email}`
              : " · Opening isolated mailbox"}
            {" · "}This window has mailbox-only test authority.
          </div>
        )}
        {error && (
          <div className="error" role="alert">
            {error}
          </div>
        )}
        {screen === "loading" && <p>Loading…</p>}

        {screen === "test-session-error" && (
          <section className="panel login">
            <span className="eyebrow">TEST SESSION</span>
            <h1>Test mailbox unavailable</h1>
            <p>
              This isolated test session has expired, been revoked, or its launch
              link is no longer valid.
            </p>
            <button type="button" onClick={() => window.close()}>
              Close test window
            </button>
          </section>
        )}

        {screen === "test-session-ended" && (
          <section className="panel login">
            <span className="eyebrow">TEST SESSION</span>
            <h1>Test session ended</h1>
            <p>This isolated mailbox session is no longer active.</p>
            <button type="button" onClick={() => window.close()}>
              Close test window
            </button>
          </section>
        )}

        {screen === "landing" && (
          <section className="hero">
            <span className="eyebrow">EMAIL TESTING, CONTAINED</span>
            <h1>
              Send freely.
              <br />
              Inspect everything.
            </h1>
            <p>
              A disposable SMTP inbox for your development environment. Every
              message stays in this sandbox—even when addressed to a real email
              address.
            </p>
            {signupEnabled ? (
              <>
                <SignupDomainPicker
                  domains={signupDomains}
                  value={signupDomain}
                  disabled={busy}
                  onChange={setSignupDomain}
                />
                <div className="toolbar">
                  <button disabled={busy} onClick={() => void create()}>
                    Create test account
                  </button>
                  <button className="subtle" onClick={() => setScreen("login")}>
                    Sign in
                  </button>
                </div>
              </>
            ) : (
              <div>
                <p>
                  Account provisioning is restricted on this shared service.
                </p>
                <button onClick={() => setScreen("login")}>Sign in</button>
              </div>
            )}
            <div className="steps">
              <div>
                <b>01</b>
                <h2>
                  {signupEnabled
                    ? "Create an account"
                    : "Use a provisioned account"}
                </h2>
                <p>
                  {signupEnabled
                    ? "Get a generated username and a password shown once."
                    : "Ask the service administrator for a sandbox mailbox when you need one."}
                </p>
              </div>
              <div>
                <b>02</b>
                <h2>Connect your app</h2>
                <p>Use any ordinary SMTP client with SMTP AUTH.</p>
              </div>
              <div>
                <b>03</b>
                <h2>Inspect the result</h2>
                <p>
                  Browse Inbox and Sent, message source, headers and
                  attachments.
                </p>
              </div>
            </div>
            {settings && (
              <p className="server-settings">
                <code>
                  {settings.host}:{settings.port}
                </code>{" "}
                · SMTP AUTH ·{" "}
                {settings.starttls
                  ? "STARTTLS"
                  : "Plaintext, local development"}
              </p>
            )}
          </section>
        )}

        {screen === "login" && (
          <section className="panel login">
            <h1>Sign in to your mailbox</h1>
            <p>Use your generated SMTP credentials.</p>
            <form onSubmit={(event) => void login(event)}>
              <label>
                Username
                <input
                  name="user"
                  autoComplete="username"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  required
                  maxLength={254}
                />
              </label>
              <label>
                Password
                <div className="password-field">
                  <input
                    name="pass"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    required
                    maxLength={512}
                  />
                  <button
                    type="button"
                    className="password-reveal"
                    aria-pressed={showPassword}
                    aria-label={
                      showPassword ? "Hide password" : "Show password"
                    }
                    onClick={() => setShowPassword((visible) => !visible)}
                  >
                    <FontAwesomeIcon
                      icon={showPassword ? faEyeSlash : faEye}
                      aria-hidden="true"
                    />
                  </button>
                </div>
              </label>
              <button disabled={busy}>Sign in</button>{" "}
              <button
                type="button"
                className="subtle"
                onClick={() => setScreen("landing")}
              >
                Cancel
              </button>
            </form>
          </section>
        )}

        {screen === "credentials" && account && (
          <Credentials
            account={account}
            onOpen={() => {
              setAccount(null);
              setMailboxFolder("inbox");
              setScreen("mailbox");
            }}
          />
        )}

        {screen === "mailbox" && (
          <Mailbox
            onOpen={(summary) => void open(summary)}
            initialFolder={mailboxFolder}
            onFolderChange={setMailboxFolder}
          />
        )}

        {screen === "inspector" && message && (
          <>
            {confirm && (
              <div
                className="notice"
                role="alertdialog"
                aria-label="Delete message"
              >
                <p>
                  Delete this message and its attachments? Its preview link will
                  stop working.
                </p>
                <button className="danger" onClick={() => void remove()}>
                  Confirm delete
                </button>{" "}
                <button className="subtle" onClick={() => setConfirm(false)}>
                  Cancel
                </button>
              </div>
            )}
            <Inspector
              message={message}
              base={preview ? `/preview/${preview}` : `/messages/${message.id}`}
              onBack={
                preview
                  ? undefined
                  : () => {
                      setConfirm(false);
                      setScreen("mailbox");
                    }
              }
              onDelete={preview || message.authority === "native_imap" ? undefined : () => setConfirm(true)}
              onReadChange={preview || message.authority === "native_imap" ? undefined : changeRead}
              onReply={
                preview || message.authority === "native_imap" || (message.folder ?? "inbox") !== "inbox"
                  ? undefined
                  : sendReply
              }
            />
          </>
        )}
      </main>
      <footer>
        Mail Sandbox · <ServiceVersion /> · Captured locally. Never forwarded.
      </footer>
      {currentUser && !testSessionId && (
        <ProfileDialog
          open={profileOpen}
          user={currentUser}
          onClose={() => setProfileOpen(false)}
          onUpdated={setCurrentUser}
        />
      )}
      <ThemePicker />
    </>
  );
}
