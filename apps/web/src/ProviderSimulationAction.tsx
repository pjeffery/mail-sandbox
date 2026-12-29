import { sessionFetch } from "./mailbox-client";
import {
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { createPortal } from "react-dom";
import { AccountDrawerClose } from "./AccountDrawerClose";
import { useAccountDrawer } from "./useAccountDrawer";
import "./provider-simulation.css";

type SimulatorCredential = {
  id: string;
  name: string;
  mode: string;
  transport: "api" | "smtp";
  created_at: string;
  revoked_at: string | null;
  attempt_count: string | null;
  fail_attempts: number | null;
  manually_recovered: boolean | null;
};
type SimulatorEvent = {
  id: string;
  created_at: string;
  credential_name: string | null;
  transport: string;
  mode: string;
  outcome: string;
  captured_message_id: string | null;
};
type SimulatorState = {
  settings: { api_enabled: boolean; smtp_enabled: boolean };
  credentials: SimulatorCredential[];
  modes: { api: string[]; smtp: string[] };
};

async function jsonResponse(response: Response) {
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(
      typeof body.error === "string"
        ? body.error
        : (body.error?.message ?? `Request failed (${response.status})`),
    );
  }
  return response.status === 204 ? null : response.json();
}

/** A dedicated, opt-in UI. Never conflates normal API/SMTP credentials. */
export function ProviderSimulationAction() {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [csrf, setCsrf] = useState("");
  const [state, setState] = useState<SimulatorState | null>(null);
  const [events, setEvents] = useState<SimulatorEvent[]>([]);
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [transport, setTransport] = useState<"api" | "smtp">("api");
  const [mode, setMode] = useState("accepted");
  const [name, setName] = useState("");
  const [failAttempts, setFailAttempts] = useState("");
  const [secret, setSecret] = useState("");
  const [reveal, setReveal] = useState(false);

  useEffect(() => {
    const locate = () =>
      setTarget(document.getElementById("account-provider-simulation-slot"));
    locate();
    const observer = new MutationObserver(locate);
    const header = document.querySelector("header");
    if (header) observer.observe(header, { subtree: true, childList: true });
    return () => observer.disconnect();
  }, []);

  async function refresh(resetEvents = true) {
    setLoading(true);
    try {
      const [session, current, activity] = await Promise.all([
        sessionFetch("/api/v1/session", { cache: "no-store" }).then(jsonResponse),
        sessionFetch("/api/v1/provider-simulator", { cache: "no-store" }).then(
          jsonResponse,
        ),
        resetEvents
          ? sessionFetch("/api/v1/provider-simulator/events?limit=25", {
              cache: "no-store",
            }).then(jsonResponse)
          : Promise.resolve(null),
      ]);
      setCsrf(session.csrf);
      setState(current);
      if (activity) {
        setEvents(activity.events);
        setNextBefore(activity.nextBefore);
      }
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function begin() {
    target?.closest("details")?.removeAttribute("open");
    setError("");
    setSecret("");
    setReveal(false);
    setOpen(true);
    await refresh();
  }
  function close() {
    if (busy) return;
    setOpen(false);
    setSecret("");
    setReveal(false);
    setState(null);
    setEvents([]);
  }
  async function mutate(path: string, options: RequestInit) {
    setBusy(true);
    setError("");
    try {
      const result = await sessionFetch(path, {
        ...options,
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrf,
          ...options.headers,
        },
      }).then(jsonResponse);
      await refresh();
      return result;
    } catch (caught) {
      setError((caught as Error).message);
      return null;
    } finally {
      setBusy(false);
    }
  }
  async function issue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSecret("");
    const issued = await mutate("/api/v1/provider-simulator/credentials", {
      method: "POST",
      body: JSON.stringify({
        name: name.trim(),
        transport,
        mode,
        ...(failAttempts ? { failAttempts: Number(failAttempts) } : {}),
      }),
    });
    if (issued?.credential) {
      setSecret(issued.credential);
      setName("");
      setReveal(false);
    }
  }
  async function more() {
    if (!nextBefore) return;
    setLoading(true);
    try {
      const page = await sessionFetch(
        `/api/v1/provider-simulator/events?limit=25&before=${encodeURIComponent(nextBefore)}`,
        { cache: "no-store" },
      ).then(jsonResponse);
      setEvents((current) => [...current, ...page.events]);
      setNextBefore(page.nextBefore);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setLoading(false);
    }
  }
  const drawerRef = useAccountDrawer(open, close, busy);
  if (!target) return null;
  const allowed = Boolean(state?.settings?.[`${transport}_enabled`]);
  const modes = state?.modes?.[transport] ?? ["accepted", "unavailable"];
  const usableMode = modes.includes(mode) ? mode : modes[0];
  const sequenceEligible =
    transport === "api"
      ? ["unavailable", "rate_limited", "ambiguous_after_accept"].includes(
          usableMode,
        )
      : [
          "unavailable",
          "smtp_temp_unavailable",
          "smtp_throttled",
          "smtp_auth_rejected",
          "smtp_recipient_rejected",
          "smtp_message_rejected",
          "smtp_delayed_timeout",
          "smtp_disconnect_before",
          "smtp_disconnect_after",
        ].includes(usableMode);
  return (
    <>
      {createPortal(
        <button
          type="button"
          className="menu-action"
          onClick={() => void begin()}
        >
          Provider simulation
        </button>,
        target,
      )}
      {open &&
        createPortal(
          <div
            className="api-access-backdrop account-drawer-backdrop"
            onMouseDown={(e) => {
              if (e.target === e.currentTarget) close();
            }}
          >
            <section
              className="api-access-dialog panel provider-simulator-dialog account-drawer-panel"
              ref={drawerRef}
              tabIndex={-1}
              role="dialog"
              aria-modal="true"
              aria-labelledby="provider-simulator-title"
            >
              <header className="toolbar account-drawer-header">
                <div>
                  <span className="eyebrow">TEST DELIVERY ONLY</span>
                  <h1 id="provider-simulator-title">Provider simulation</h1>
                </div>
                <div className="spacer" />
                <AccountDrawerClose
                  label="provider simulation"
                  onClick={close}
                  disabled={busy}
                />
              </header>
              <p className="muted">
                Dedicated failure-testing credentials, separate from normal API
                keys and SMTP passwords. No external messages are sent. A
                Platform Admin must enable each transport first.
              </p>
              {error && (
                <p role="alert" className="notice">
                  {error}
                </p>
              )}
              {loading && <p role="status">Refreshing simulation state…</p>}
              {state && (
                <>
                  <section className="api-access-section">
                    <h2>Mailbox simulation access</h2>
                    <p role="status">
                      API:{" "}
                      <strong>
                        {state.settings.api_enabled ? "Enabled" : "Disabled"}
                      </strong>
                      {" · "}SMTP:{" "}
                      <strong>
                        {state.settings.smtp_enabled ? "Enabled" : "Disabled"}
                      </strong>
                    </p>
                    <p className="muted">
                      Disabled transports cannot use previously issued
                      simulation credentials.
                    </p>
                  </section>
                  <section className="api-access-section">
                    <h2>Create a simulation credential</h2>
                    <form
                      onSubmit={(e) => void issue(e)}
                      className="simulator-create-form"
                    >
                      <label>
                        Name
                        <input
                          aria-label="Simulation credential name"
                          value={name}
                          maxLength={100}
                          onChange={(e) => setName(e.target.value)}
                          required
                        />
                      </label>
                      <label>
                        Transport
                        <select
                          aria-label="Simulation transport"
                          value={transport}
                          onChange={(e) => {
                            const t = e.target.value as "api" | "smtp";
                            setTransport(t);
                            setMode(state.modes[t][0]);
                            setFailAttempts("");
                          }}
                        >
                          <option value="api">API simulation</option>
                          <option value="smtp">SMTP simulation</option>
                        </select>
                      </label>
                      <label>
                        Scenario
                        <select
                          aria-label="Simulation scenario"
                          value={usableMode}
                          onChange={(e) => {
                            setMode(e.target.value);
                            setFailAttempts("");
                          }}
                        >
                          {modes.map((item) => (
                            <option key={item} value={item}>
                              {item.replaceAll("_", " ")}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Fail first N attempts (optional)
                        <input
                          aria-label="Simulation failure attempts"
                          type="number"
                          min="1"
                          max="20"
                          value={failAttempts}
                          onChange={(e) => setFailAttempts(e.target.value)}
                          disabled={!sequenceEligible}
                        />
                      </label>
                      <button
                        disabled={
                          busy ||
                          !allowed ||
                          !name.trim() ||
                          (Boolean(failAttempts) &&
                            (!sequenceEligible ||
                              !Number.isInteger(Number(failAttempts)) ||
                              Number(failAttempts) < 1 ||
                              Number(failAttempts) > 20))
                        }
                      >
                        Issue simulation credential
                      </button>
                    </form>
                    {!allowed && (
                      <p className="muted">
                        Ask a Platform Admin to enable this transport for your
                        mailbox.
                      </p>
                    )}
                    {secret && (
                      <div
                        className="notice provider-simulator-secret"
                        role="status"
                      >
                        <strong>
                          Copy this simulation credential now — it will not be
                          shown again.
                        </strong>
                        <div className="provider-secret-row">
                          <input
                            aria-label="New simulation credential"
                            readOnly
                            type={reveal ? "text" : "password"}
                            value={secret}
                            autoComplete="off"
                          />
                          <button
                            type="button"
                            onClick={() => setReveal((v) => !v)}
                          >
                            {reveal ? "Hide" : "Reveal"}
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              void navigator.clipboard.writeText(secret)
                            }
                          >
                            Copy
                          </button>
                        </div>
                      </div>
                    )}
                    <h3>Existing simulation credentials</h3>
                    {state.credentials.length === 0 ? (
                      <p className="muted">No simulation credentials.</p>
                    ) : (
                      <ul className="simulator-credential-list">
                        {state.credentials.map((credential) => (
                          <li key={credential.id}>
                            <div>
                              <strong>{credential.name}</strong> ·{" "}
                              {credential.transport} · {credential.mode}
                              <small>
                                {credential.revoked_at ? "Revoked" : "Active"}
                                {credential.fail_attempts != null &&
                                  ` · Attempt ${credential.attempt_count} / ${credential.fail_attempts}`}
                                {credential.manually_recovered &&
                                  " · Recovered"}
                              </small>
                            </div>
                            <div className="simulator-actions">
                              {!credential.revoked_at && (
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={() => {
                                    if (
                                      window.confirm(
                                        `Revoke simulation credential ${credential.name}?`,
                                      )
                                    )
                                      void mutate(
                                        `/api/v1/provider-simulator/credentials/${credential.id}`,
                                        { method: "DELETE" },
                                      );
                                  }}
                                >
                                  Revoke
                                </button>
                              )}
                              {!credential.revoked_at &&
                                credential.fail_attempts != null && (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => {
                                      if (
                                        window.confirm(
                                          `Restart the simulation for ${credential.name}?`,
                                        )
                                      )
                                        void mutate(
                                          `/api/v1/provider-simulator/credentials/${credential.id}/sequence/reset`,
                                          {
                                            method: "POST",
                                            body: JSON.stringify({
                                              action: "restart",
                                            }),
                                          },
                                        );
                                    }}
                                  >
                                    Restart
                                  </button>
                                )}
                              {!credential.revoked_at &&
                                credential.fail_attempts != null && (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => {
                                      if (
                                        window.confirm(
                                          `Recover the simulation for ${credential.name}?`,
                                        )
                                      )
                                        void mutate(
                                          `/api/v1/provider-simulator/credentials/${credential.id}/sequence/reset`,
                                          {
                                            method: "POST",
                                            body: JSON.stringify({
                                              action: "recover",
                                            }),
                                          },
                                        );
                                    }}
                                  >
                                    Recover
                                  </button>
                                )}
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>
                  <section className="api-access-section">
                    <div className="toolbar">
                      <h2>Simulated activity</h2>
                      <div className="spacer" />
                      <button
                        type="button"
                        onClick={() => void refresh()}
                        disabled={busy || loading}
                      >
                        Refresh
                      </button>
                    </div>
                    <p className="muted">
                      Synthetic events only. No message bodies or reusable
                      credentials are recorded here. Captured outcomes may
                      include a message ID; rejected outcomes are not Sent mail.
                    </p>
                    <div
                      className="provider-simulator-events"
                      role="region"
                      aria-label="Simulation events"
                    >
                      {events.length === 0 ? (
                        <p>No simulated events yet.</p>
                      ) : (
                        <table>
                          <thead>
                            <tr>
                              <th>When</th>
                              <th>Transport</th>
                              <th>Scenario</th>
                              <th>Outcome</th>
                              <th>Capture</th>
                            </tr>
                          </thead>
                          <tbody>
                            {events.map((entry) => (
                              <tr key={entry.id}>
                                <td>
                                  {new Date(entry.created_at).toLocaleString(
                                    "en-AU",
                                  )}
                                </td>
                                <td>{entry.transport}</td>
                                <td>{entry.mode}</td>
                                <td>
                                  <strong>Simulated: </strong>
                                  {entry.outcome}
                                </td>
                                <td>{entry.captured_message_id ?? "—"}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                    {nextBefore && (
                      <button
                        type="button"
                        disabled={loading}
                        onClick={() => void more()}
                      >
                        Older simulation events
                      </button>
                    )}
                  </section>
                </>
              )}
            </section>
          </div>,
          document.body,
        )}
    </>
  );
}
