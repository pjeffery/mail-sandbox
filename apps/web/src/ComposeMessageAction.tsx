import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from "react";
import { createPortal } from "react-dom";
import { attachmentPayload } from "./browser-attachments";
import {
  api,
  formatSize,
  setCsrf,
} from "./mailbox-client";

type DirectoryUser = {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
};

async function errorMessage(response: Response) {
  try {
    const body = await response.json();
    return body.error ?? `Request failed (${response.status})`;
  } catch {
    return `Request failed (${response.status})`;
  }
}

/**
 * Mailbox-only compose action. The server supplies sender/recipient addresses from
 * authenticated account IDs, so this UI never accepts an arbitrary external address.
 */
export function ComposeMessageAction() {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [open, setOpen] = useState(false);
  const [users, setUsers] = useState<DirectoryUser[]>([]);
  const [recipientId, setRecipientId] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [loading, setLoading] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  useEffect(() => {
    let observer: MutationObserver | undefined;
    const locate = () => {
      const slot = document.getElementById("compose-action-slot");
      const legacyToolbar = Array.from(
        document.querySelectorAll<HTMLElement>("section.panel h1"),
      )
        .find((element) => element.textContent?.trim().startsWith("Mailbox"))
        ?.closest<HTMLElement>("section.panel")
        ?.querySelector<HTMLElement>(".toolbar");
      const nextTarget = slot ?? legacyToolbar ?? null;
      setTarget(nextTarget);
      if (!nextTarget) setOpen(false);
    };
    locate();
    const main = document.querySelector("main");
    if (main) {
      observer = new MutationObserver(locate);
      observer.observe(main, { childList: true, subtree: true });
    }
    return () => observer?.disconnect();
  }, []);

  useEffect(() => {
    if (!feedback) return;
    const timer = window.setTimeout(() => setFeedback(""), 4000);
    return () => window.clearTimeout(timer);
  }, [feedback]);

  const selected = useMemo(
    () => users.find((user) => user.id === recipientId),
    [users, recipientId],
  );

  async function begin() {
    setOpen(true);
    setLoading(true);
    setError("");
    try {
      const [, directory] = await Promise.all([
        api("/session"),
        api("/directory"),
      ]);
      const available = Array.isArray(directory.users) ? directory.users : [];
      setUsers(available);
      setRecipientId((current) =>
        available.some((user: DirectoryUser) => user.id === current)
          ? current
          : (available[0]?.id ?? ""),
      );
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setLoading(false);
    }
  }

  function close() {
    if (sending) return;
    setOpen(false);
    setError("");
  }

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!recipientId || !body.trim()) return;
    setSending(true);
    setError("");
    try {
      const attachments = await Promise.all(files.map(attachmentPayload));
      await api("/messages/send", {
        method: "POST",
        body: JSON.stringify({ recipientId, subject, body, attachments }),
      });
      setFeedback(`Sent to ${selected?.email ?? "sandbox user"}`);
      setSubject("");
      setBody("");
      setFiles([]);
      setOpen(false);
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setSending(false);
    }
  }

  if (!target) return null;

  return (
    <>
      {createPortal(
        <>
          <button
            type="button"
            className="compose-action"
            onClick={() => void begin()}
          >
            New message
          </button>
          {feedback && (
            <span className="compose-feedback" role="status">
              {feedback}
            </span>
          )}
        </>,
        target,
      )}
      {open &&
        createPortal(
          <div
            className="compose-backdrop"
            onMouseDown={(event) => {
              if (event.target === event.currentTarget) close();
            }}
          >
            <section
              className="compose-dialog panel"
              role="dialog"
              aria-modal="true"
              aria-labelledby="compose-title"
            >
              <div className="toolbar">
                <div>
                  <span className="eyebrow">SANDBOX MAIL</span>
                  <h1 id="compose-title">New message</h1>
                </div>
              </div>
              {loading ? (
                <p className="muted">Loading sandbox users…</p>
              ) : (
                <form
                  className="compose-form"
                  onSubmit={(event) => void send(event)}
                >
                  <label className="compose-recipient-field">
                    <span>To</span>
                    <span className="compose-recipient-select">
                      <span
                        className="compose-recipient-icon"
                        aria-hidden="true"
                      >
                        <svg viewBox="0 0 24 24">
                          <path d="M4 5.5h16v13H4z" />
                          <path d="m5 7 7 5.5L19 7" />
                        </svg>
                      </span>
                      <select
                        className="compose-recipient-control"
                        aria-label="Recipient"
                        value={recipientId}
                        onChange={(event) => setRecipientId(event.target.value)}
                        disabled={!users.length || sending}
                      >
                        {!users.length && (
                          <option value="">No other active users</option>
                        )}
                        {users.map((user) => {
                          const name = [user.firstName, user.lastName]
                            .filter(Boolean)
                            .join(" ");
                          return (
                            <option key={user.id} value={user.id}>
                              {name ? `${name} — ${user.email}` : user.email}
                            </option>
                          );
                        })}
                      </select>
                      <span
                        className="compose-recipient-chevron"
                        aria-hidden="true"
                      >
                        <svg viewBox="0 0 20 20">
                          <path d="m5.5 7.5 4.5 4.5 4.5-4.5" />
                        </svg>
                      </span>
                    </span>
                  </label>
                  <label>
                    Subject
                    <input
                      value={subject}
                      maxLength={1000}
                      onChange={(event) => setSubject(event.target.value)}
                      disabled={sending}
                    />
                  </label>
                  <label>
                    Message
                    <textarea
                      aria-label="Message"
                      value={body}
                      rows={10}
                      required
                      onChange={(event) => setBody(event.target.value)}
                      disabled={sending}
                    />
                  </label>
                  <div className="compose-attachments">
                    <div className="compose-attachment-picker">
                      <label className="button subtle compose-attachment-button">
                        <input
                          className="sr-only"
                          type="file"
                          multiple
                          aria-label="Message attachments"
                          disabled={sending}
                          onChange={(event) =>
                            setFiles(Array.from(event.target.files ?? []))
                          }
                        />
                        Attach files
                      </label>
                      <span className="muted">
                        Attachments stay inside Mail Sandbox.
                      </span>
                    </div>
                    {files.length > 0 && (
                      <ul
                        className="compose-attachment-list"
                        aria-label="Selected attachments"
                      >
                        {files.map((file, index) => (
                          <li key={`${file.name}-${file.size}-${index}`}>
                            <span>
                              <strong>{file.name || "attachment"}</strong>
                              <small>{formatSize(file.size)}</small>
                            </span>
                            <button
                              type="button"
                              className="subtle compose-attachment-remove"
                              disabled={sending}
                              aria-label={`Remove ${file.name || "attachment"}`}
                              onClick={() =>
                                setFiles((current) =>
                                  current.filter(
                                    (_, fileIndex) => fileIndex !== index,
                                  ),
                                )
                              }
                            >
                              Remove
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  {error && <p role="alert">{error}</p>}
                  {!users.length && (
                    <p className="muted">
                      Create another sandbox account before sending an internal
                      message.
                    </p>
                  )}
                  <div className="toolbar compose-actions">
                    <div className="spacer" />
                    <button
                      type="button"
                      className="subtle"
                      onClick={close}
                      disabled={sending}
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={!recipientId || !body.trim() || sending}
                    >
                      {sending ? "Sending…" : "Send message"}
                    </button>
                  </div>
                </form>
              )}
              {loading && error && <p role="alert">{error}</p>}
            </section>
          </div>,
          document.body,
        )}
    </>
  );
}
