import {
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { CopyButton } from "./CopyButton";
import {
  sessionFetch,
  addresses,
  apiAssetUrl,
  formatSize,
  isNoReplyMessage,
  isTestSession,
  sourceLabel,
  type Message,
} from "./mailbox-client";

const previewableImage = (contentType: string) =>
  /^image\/(png|jpeg|gif|webp)$/.test(contentType);

function isolatedPreviewBase(previewUrl: string) {
  try {
    const path = new URL(previewUrl, window.location.origin).pathname;
    const token = path.match(/^\/message\/([A-Za-z0-9_-]{43})\/?$/)?.[1];
    return token ? `/preview/${encodeURIComponent(token)}` : "/preview/unavailable";
  } catch {
    return "/preview/unavailable";
  }
}

export function Inspector({
  message: m,
  base,
  onBack,
  onDelete,
  onReadChange,
  onReply,
}: {
  message: Message;
  base: string;
  onBack?: () => void;
  onDelete?: () => void;
  onReadChange?: (read: boolean) => Promise<void>;
  onReply?: (body: string, attachments: File[]) => Promise<void>;
}) {
  const [tab, setTab] = useState("HTML");
  const [raw, setRaw] = useState("");
  const [error, setError] = useState("");
  const [replyOpen, setReplyOpen] = useState(false);
  const [replyBody, setReplyBody] = useState("");
  const [replyFiles, setReplyFiles] = useState<File[]>([]);
  const [replyBusy, setReplyBusy] = useState(false);
  const [replyFeedback, setReplyFeedback] = useState("");
  const folder = m.folder ?? "inbox";
  const nativeRead = m.authority === "native_imap";
  const noReply = isNoReplyMessage(m);
  // Test-session asset navigations cannot carry the per-window binding header.
  // Reuse the message's existing read-only preview bearer instead of another
  // same-origin test-session cookie.
  const assetBase = isTestSession() ? isolatedPreviewBase(m.previewUrl) : base;

  useEffect(() => {
    setRaw("");
    setError("");
    setTab("HTML");
    setReplyOpen(false);
    setReplyBody("");
    setReplyFiles([]);
    setReplyFeedback("");
  }, [m.id]);

  useEffect(() => {
    if (tab !== "Source") return;
    let active = true;
    sessionFetch(apiAssetUrl(`${assetBase}/raw`))
      .then(async (r) => {
        if (!r.ok) throw new Error("Source unavailable");
        return r.text();
      })
      .then((text) => {
        if (active) setRaw(text);
      })
      .catch((caught) => {
        if (active) setError((caught as Error).message);
      });
    return () => {
      active = false;
    };
  }, [tab, assetBase]);

  async function sendReply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!onReply || !replyBody.trim()) return;
    setReplyBusy(true);
    setError("");
    try {
      await onReply(replyBody.trim(), replyFiles);
      setReplyBody("");
      setReplyFiles([]);
      setReplyOpen(false);
      setReplyFeedback("Reply sent");
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setReplyBusy(false);
    }
  }

  return (
    <section className="panel inspector">
      <div className="toolbar">
        {onBack && (
          <button className="subtle" onClick={onBack}>
            ← Mailbox
          </button>
        )}
        <span className="badge">CAPTURED LOCALLY</span>
        <div className="spacer" />
        {onReply && !nativeRead && folder === "inbox" && !noReply && (
          <button type="button" onClick={() => setReplyOpen((open) => !open)}>
            Reply
          </button>
        )}
        {folder === "inbox" && noReply && (
          <span
            className="badge"
            title={m.reply_policy?.reason || "This message is explicitly marked as no-reply"}
          >
            {m.reply_policy && m.reply_policy.replyMode !== "not_accepted" ? "REPLY UNAVAILABLE" : "NO REPLY"}
          </span>
        )}
        {onReadChange && !nativeRead && (
          <button
            type="button"
            className="subtle"
            onClick={() => void onReadChange(!Boolean(m.is_read))}
          >
            {m.is_read ? "Mark unread" : "Mark read"}
          </button>
        )}
        <CopyButton value={m.previewUrl} label="Copy preview URL" />
        {onDelete && !nativeRead && (
          <button className="danger" onClick={onDelete}>
            Delete message
          </button>
        )}
      </div>

      {replyFeedback && (
        <p className="notice" role="status">
          {replyFeedback}
        </p>
      )}
      {nativeRead && <p className="notice" role="status">Native IMAP owns this message’s folder and flags. Make changes in your IMAP client.</p>}
      <h1>{m.subject || "(No subject)"}</h1>
      {m.reply_policy && <p className="notice" role="status">
        {m.reply_policy.source === "legacy" ? "Legacy reply behaviour" : `Email policy · revision ${m.reply_policy.revision}`}:
        {m.reply_policy.available ? ` Reply to ${m.reply_policy.actualDestination}${m.reply_policy.resolution === "submission-origin" ? " (submission-origin fallback)" : ""}.` : ` ${m.reply_policy.reason}.`}
        {m.reply_policy.alternativeContact && ` ${m.reply_policy.alternativeContact}`}
        {" Captured locally; no external delivery."}
      </p>}

      {replyOpen && onReply && !noReply && (
        <form
          className="reply-form"
          onSubmit={(event) => void sendReply(event)}
        >
          <p className="muted">
            Replying to {m.reply_policy?.actualDestination || m.reply_to_header || m.from_header || m.mail_from}. The
            reply stays inside Mail Sandbox.
          </p>
          <label>
            Reply
            <textarea
              aria-label="Reply message"
              rows={7}
              required
              value={replyBody}
              disabled={replyBusy}
              onChange={(event) => setReplyBody(event.target.value)}
            />
          </label>
          <div className="reply-attachments">
            <div className="reply-attachment-picker">
              <label className="button subtle reply-attachment-button">
                <input
                  className="sr-only"
                  type="file"
                  multiple
                  aria-label="Reply attachments"
                  disabled={replyBusy}
                  onChange={(event) =>
                    setReplyFiles(Array.from(event.target.files ?? []))
                  }
                />
                Attach files
              </label>
              <span className="muted">
                Attachments stay inside Mail Sandbox.
              </span>
            </div>
            {replyFiles.length > 0 && (
              <ul
                className="reply-attachment-list"
                aria-label="Selected attachments"
              >
                {replyFiles.map((file, index) => (
                  <li key={`${file.name}-${file.size}-${index}`}>
                    <span>
                      <strong>{file.name || "attachment"}</strong>
                      <small>{formatSize(file.size)}</small>
                    </span>
                    <button
                      type="button"
                      className="subtle reply-attachment-remove"
                      disabled={replyBusy}
                      aria-label={`Remove ${file.name || "attachment"}`}
                      onClick={() =>
                        setReplyFiles((files) =>
                          files.filter((_, fileIndex) => fileIndex !== index),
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
          <div className="toolbar">
            <button
              type="button"
              className="subtle"
              disabled={replyBusy}
              onClick={() => setReplyOpen(false)}
            >
              Cancel
            </button>
            <button type="submit" disabled={replyBusy || !replyBody.trim()}>
              {replyBusy ? "Sending…" : "Send reply"}
            </button>
          </div>
        </form>
      )}

      <dl className="metadata">
        {[
          ["From", m.from_header || m.mail_from],
          ["Reply-To", m.reply_to_header ?? "—"],
          ["To", addresses(m, "to")],
          ["Cc", addresses(m, "cc")],
          ["Bcc", addresses(m, "bcc")],
          ["Folder", folder === "sent" ? "Sent" : "Inbox"],
          ["Submitted via", sourceLabel(m.submission_source)],
          ["Date", m.date_header ?? "—"],
          ["Received", new Date(m.received_at).toLocaleString("en-AU")],
          ["Message-ID", m.message_id_header ?? "—"],
          ["In-Reply-To", m.in_reply_to_header ?? "—"],
          ["Size", formatSize(m.size_bytes)],
        ].map(([key, value]) => (
          <div key={key}>
            <dt>{key}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>

      <p className="muted">
        Preview links grant access to this message and its attachments until
        deletion or expiration.
      </p>
      <div className="tabs" role="tablist" aria-label="Message views">
        {[
          "HTML",
          "Plain text",
          "Source",
          "Headers",
          "Envelope",
          "Attachments",
        ].map((view) => (
          <button
            key={view}
            id={`tab-${view.replace(" ", "-")}`}
            role="tab"
            aria-selected={tab === view}
            aria-controls="message-view"
            onClick={() => setTab(view)}
          >
            {view}
            {view === "Attachments" ? ` (${m.attachments.length})` : ""}
          </button>
        ))}
      </div>
      <div
        role="tabpanel"
        id="message-view"
        aria-labelledby={`tab-${tab.replace(" ", "-")}`}
        className="message-view"
      >
        {error && <p role="alert">{error}</p>}
        {tab === "HTML" &&
          (m.html_body ? (
            <>
              <p className="muted">
                Scripts, links and remote resources are blocked. Captured CID
                images are shown.
              </p>
              <iframe
                title="Email HTML preview"
                sandbox=""
                referrerPolicy="no-referrer"
                src={apiAssetUrl(`${assetBase}/html`)}
              />
            </>
          ) : (
            <p className="empty">This message has no HTML body.</p>
          ))}
        {tab === "Plain text" && (
          <pre>{m.text_body || "This message has no plain text body."}</pre>
        )}
        {tab === "Source" && (
          <>
            <a href={apiAssetUrl(`${assetBase}/raw`)}>Download original .eml</a>
            <pre>{raw || "Loading source…"}</pre>
          </>
        )}
        {tab === "Headers" && (
          <dl className="headers">
            {m.headers.map((header, index) => (
              <div key={index}>
                <dt>{header.key}</dt>
                <dd>
                  <pre>{header.line}</pre>
                </dd>
              </div>
            ))}
          </dl>
        )}
        {tab === "Envelope" && (
          <dl>
            <div>
              <dt>SMTP MAIL FROM</dt>
              <dd>{m.mail_from || "<> (null sender)"}</dd>
            </div>
            <div>
              <dt>SMTP RCPT TO</dt>
              <dd>{addresses(m, "envelope-recipient")}</dd>
            </div>
          </dl>
        )}
        {tab === "Attachments" &&
          (m.attachments.length ? (
            <ul className="attachments">
              {m.attachments.map((attachment) => {
                const previewUrl = apiAssetUrl(
                  `${assetBase}/attachments/${attachment.id}/preview`,
                );
                return (
                  <li key={attachment.id}>
                    <div className="attachment-summary">
                      <div>
                        <strong>{attachment.filename}</strong>
                        <small>
                          {attachment.content_type} ·{" "}
                          {formatSize(attachment.size_bytes)}
                          {attachment.content_id &&
                            ` · CID: ${attachment.content_id}`}
                        </small>
                      </div>
                      <a href={apiAssetUrl(`${assetBase}/attachments/${attachment.id}`)}>
                        Download
                      </a>
                    </div>
                    {previewableImage(attachment.content_type) && (
                      <a
                        className="attachment-preview"
                        href={previewUrl}
                        target="_blank"
                        rel="noreferrer"
                        aria-label={`Open preview of ${attachment.filename}`}
                      >
                        <img
                          src={previewUrl}
                          alt={`Preview of ${attachment.filename}`}
                          loading="lazy"
                        />
                      </a>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="empty">No attachments.</p>
          ))}
      </div>
    </section>
  );
}
