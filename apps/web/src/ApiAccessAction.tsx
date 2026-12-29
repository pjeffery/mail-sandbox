import { sessionFetch } from "./mailbox-client";
import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from "react";
import { createPortal } from "react-dom";
import { AccountDrawerClose } from "./AccountDrawerClose";
import { useAccountDrawer } from "./useAccountDrawer";

type ApiKey = {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
};

type SubmissionProfile = {
  id: string;
  label: string;
  endpoint: string;
  payload: string;
  authentication: string[];
};

async function errorMessage(response: Response) {
  try {
    const body = await response.json();
    if (typeof body?.error === "string") return body.error;
    if (typeof body?.error?.message === "string") return body.error.message;
    return `Request failed (${response.status})`;
  } catch {
    return `Request failed (${response.status})`;
  }
}

function examplePayload(profile: string) {
  if (profile === "smtp2go")
    return {
      sender: "Sample-App <no-reply@sample-app.internal>",
      to: ["recipient@freemail.example"],
      subject: "Sandbox API check",
      text_body: "This stays in Mail Sandbox.",
    };
  return {
    from: "Sample-App <no-reply@sample-app.internal>",
    to: ["recipient@freemail.example"],
    subject: "Sandbox API check",
    text: "This stays in Mail Sandbox.",
  };
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="subtle"
      onClick={() => {
        void navigator.clipboard.writeText(value).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1600);
        });
      }}
    >
      {copied ? "Copied" : label}
    </button>
  );
}

/** Mailbox-only management/configuration for API-key submission. */
export function ApiAccessAction() {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [open, setOpen] = useState(false);
  const [csrf, setCsrf] = useState("");
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [profiles, setProfiles] = useState<SubmissionProfile[]>([]);
  const [profileId, setProfileId] = useState("mail_sandbox");
  const [name, setName] = useState("");
  const [secret, setSecret] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const drawerRef = useAccountDrawer(open, () => setOpen(false), busy);

  useEffect(() => {
    let observer: MutationObserver | undefined;
    const locate = () => {
      const slot = document.querySelector<HTMLElement>(
        "#account-api-access-action-slot",
      );
      setTarget(slot);
      if (!slot) setOpen(false);
    };
    locate();
    const header = document.querySelector("header");
    if (header) {
      observer = new MutationObserver(locate);
      observer.observe(header, { childList: true, subtree: true });
    }
    return () => observer?.disconnect();
  }, []);

  const selectedProfile = useMemo(
    () => profiles.find((profile) => profile.id === profileId) ?? profiles[0],
    [profiles, profileId],
  );
  const endpoint = selectedProfile
    ? `${window.location.origin}${selectedProfile.endpoint}`
    : "";
  const authHeader = selectedProfile
    ? selectedProfile.id === "smtp2go"
      ? `X-Smtp2go-Api-Key: ${secret || "<api-key>"}`
      : `Authorization: Bearer ${secret || "<api-key>"}`
    : "";
  const payload = selectedProfile
    ? JSON.stringify(examplePayload(selectedProfile.id), null, 2)
    : "";

  async function load() {
    setLoading(true);
    setError("");
    try {
      const [sessionResponse, keysResponse, profilesResponse] =
        await Promise.all([
          sessionFetch("/api/v1/session", { cache: "no-store" }),
          sessionFetch("/api/v1/api-keys", { cache: "no-store" }),
          sessionFetch("/api/v1/submission-profiles", { cache: "no-store" }),
        ]);
      if (!sessionResponse.ok)
        throw new Error(await errorMessage(sessionResponse));
      if (!keysResponse.ok) throw new Error(await errorMessage(keysResponse));
      if (!profilesResponse.ok)
        throw new Error(await errorMessage(profilesResponse));
      const session = await sessionResponse.json();
      const keyBody = await keysResponse.json();
      const profileBody = await profilesResponse.json();
      setCsrf(session.csrf ?? "");
      setKeys(Array.isArray(keyBody.keys) ? keyBody.keys : []);
      const available = Array.isArray(profileBody.profiles)
        ? profileBody.profiles
        : [];
      setProfiles(available);
      setProfileId((current) =>
        available.some((profile: SubmissionProfile) => profile.id === current)
          ? current
          : (available[0]?.id ?? "mail_sandbox"),
      );
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function begin() {
    target?.closest("details")?.removeAttribute("open");
    setOpen(true);
    setSecret("");
    await load();
  }

  async function createKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError("");
    try {
      const response = await sessionFetch("/api/v1/api-keys", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrf,
        },
        body: JSON.stringify({ name: name.trim() }),
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      const created = await response.json();
      setSecret(created.api_key ?? "");
      setName("");
      await load();
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: string) {
    setBusy(true);
    setError("");
    try {
      const response = await sessionFetch(`/api/v1/api-keys/${id}`, {
        method: "DELETE",
        headers: { "x-csrf-token": csrf },
      });
      if (!response.ok) throw new Error(await errorMessage(response));
      await load();
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!target) return null;

  return (
    <>
      {createPortal(
        <button
          type="button"
          className="menu-action api-access-action"
          onClick={() => void begin()}
        >
          API access
        </button>,
        target,
      )}
      {open &&
        createPortal(
          <div
            className="api-access-backdrop account-drawer-backdrop"
            onMouseDown={(event) => {
              if (event.target === event.currentTarget && !busy) setOpen(false);
            }}
          >
            <section
              className="api-access-dialog panel account-drawer-panel"
              ref={drawerRef}
              tabIndex={-1}
              role="dialog"
              aria-modal="true"
              aria-labelledby="api-access-title"
            >
              <div className="toolbar account-drawer-header">
                <div>
                  <span className="eyebrow">APPLICATION DELIVERY</span>
                  <h1 id="api-access-title">API access</h1>
                </div>
                <div className="spacer" />
                <AccountDrawerClose
                  label="API access"
                  onClick={() => setOpen(false)}
                  disabled={busy}
                />
              </div>

              <p className="muted">
                First generate an API key for this mailbox, then choose the
                payload profile your application will use. The same key works
                with every advertised payload profile. SMTP username/password
                remains available separately.
              </p>

              {loading ? (
                <p className="muted">Loading API configuration…</p>
              ) : (
                <>
                  <section className="api-access-section">
                    <div className="api-section-heading">
                      <span className="api-step-number" aria-hidden="true">
                        1
                      </span>
                      <div>
                        <h2>Generate an API key</h2>
                        <p className="muted">
                          Create a key for this application or environment. Give
                          it a recognisable name so you can identify and revoke
                          it later.
                        </p>
                      </div>
                    </div>

                    <form
                      className="api-key-form"
                      onSubmit={(event) => void createKey(event)}
                    >
                      <label className="api-key-name-field">
                        <span>Key name</span>
                        <span className="api-field-hint">
                          For example <code>sample-app/dev</code>
                        </span>
                        <input
                          aria-label="Key name"
                          value={name}
                          maxLength={100}
                          placeholder="sample-app/dev"
                          onChange={(event) => setName(event.target.value)}
                          disabled={busy}
                        />
                      </label>
                      <button
                        type="submit"
                        className="api-key-generate"
                        disabled={busy || !name.trim()}
                      >
                        {busy ? "Generating…" : "Generate API key"}
                      </button>
                    </form>

                    {secret && (
                      <div className="notice api-key-secret" role="status">
                        <strong>API key generated — copy it now.</strong>
                        <span>This secret is shown only once.</span>
                        <code>{secret}</code>
                        <CopyButton value={secret} label="Copy API key" />
                      </div>
                    )}

                    <div className="api-existing-heading">
                      <h3>Existing keys</h3>
                      <p className="muted">Revoke keys you no longer need.</p>
                    </div>
                    {keys.length ? (
                      <ul className="api-key-list">
                        {keys.map((key) => (
                          <li key={key.id}>
                            <div>
                              <strong>{key.name}</strong>
                              <small>
                                Created{" "}
                                {new Date(key.created_at).toLocaleString(
                                  "en-AU",
                                )}
                                {key.last_used_at
                                  ? ` · last used ${new Date(key.last_used_at).toLocaleString("en-AU")}`
                                  : " · never used"}
                                {key.revoked_at ? " · revoked" : ""}
                              </small>
                            </div>
                            {!key.revoked_at && (
                              <button
                                type="button"
                                className="danger"
                                onClick={() => void revoke(key.id)}
                                disabled={busy}
                              >
                                Revoke
                              </button>
                            )}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="muted">No API keys for this mailbox yet.</p>
                    )}
                  </section>

                  <section className="api-access-section">
                    <div className="api-section-heading">
                      <span className="api-step-number" aria-hidden="true">
                        2
                      </span>
                      <div>
                        <h2>Choose a payload profile</h2>
                        <p className="muted">
                          This changes the endpoint and request shape, not the
                          API key. Use Mail Sandbox native for new integrations
                          or SMTP2GO compatible when you want to exercise an
                          SMTP2GO-shaped client.
                        </p>
                      </div>
                    </div>
                    <label className="api-profile-field">
                      <span>Payload shape</span>
                      <span className="api-profile-select">
                        <select
                          className="api-profile-control"
                          value={profileId}
                          onChange={(event) => setProfileId(event.target.value)}
                        >
                          {profiles.map((profile) => (
                            <option key={profile.id} value={profile.id}>
                              {profile.label}
                            </option>
                          ))}
                        </select>
                        <span
                          className="api-profile-chevron"
                          aria-hidden="true"
                        >
                          <svg viewBox="0 0 20 20">
                            <path d="m5.5 7.5 4.5 4.5 4.5-4.5" />
                          </svg>
                        </span>
                      </span>
                    </label>
                    {selectedProfile && (
                      <dl className="api-access-facts">
                        <div>
                          <dt>Endpoint</dt>
                          <dd>
                            <code>{endpoint}</code>{" "}
                            <CopyButton value={endpoint} label="Copy" />
                          </dd>
                        </div>
                        <div>
                          <dt>Authentication</dt>
                          <dd>
                            <code>{authHeader}</code>{" "}
                            <CopyButton value={authHeader} label="Copy" />
                          </dd>
                        </div>
                        <div>
                          <dt>Payload contract</dt>
                          <dd>
                            <code>{selectedProfile.payload}</code>
                          </dd>
                        </div>
                      </dl>
                    )}
                    <pre>{payload}</pre>
                    <CopyButton value={payload} label="Copy payload" />
                  </section>
                </>
              )}

              {error && <p role="alert">{error}</p>}
            </section>
          </div>,
          document.body,
        )}
    </>
  );
}
