import {
  useEffect,
  useRef,
  useState,
  type MouseEvent,
} from "react";
import {
  api,
  addresses,
  formatSize,
  receivedSummary,
  senderParts,
  sourceLabel,
  type Message,
} from "./mailbox-client";

type MailboxPageSize = 10 | 25 | 50 | 100 | "all";

function messageIds(value?: string | null) {
  // RFC message identifiers are enclosed in angle brackets. Handle a bare ID
  // only for providers that omit brackets; never split an ID at its @ sign.
  if (!value) return [];
  const bracketed = [...value.matchAll(/<([^<>\s]+)>/g)]
    .map((match) => match[1].toLowerCase());
  return bracketed.length ? bracketed :
    value.trim().split(/\s+/).filter((id) => id.includes("@"))
      .map((id) => id.replace(/^<|>$/g, "").toLowerCase());
}

function groupConversations(messages: Message[]) {
  const parents = messages.map((_, index) => index);
  const find = (index: number): number => {
    while (parents[index] !== index) {
      parents[index] = parents[parents[index]];
      index = parents[index];
    }
    return index;
  };
  const join = (a: number, b: number) => {
    parents[find(b)] = find(a);
  };
  const knownIds = new Map<string, number>();

  messages.forEach((message, index) => {
    const ids = [
      ...messageIds(message.message_id_header),
      ...messageIds(message.in_reply_to_header),
      ...messageIds(message.references_header),
    ];
    if (ids.length) {
      // Shared IDs (including an ancestor not held in this mailbox) link
      // conversations even when messages arrive out of order.
      for (const id of new Set(ids)) {
        const existing = knownIds.get(id);
        if (existing !== undefined) join(index, existing);
        else knownIds.set(id, index);
      }

    }
  });

  const groups = new Map<number, Message[]>();
  messages.forEach((message, index) => {
    const root = find(index);
    const items = groups.get(root) ?? [];
    items.push(message);
    groups.set(root, items);
  });
  return [...groups.values()]
    .map((items) => {
      const ordered = [...items].sort((a, b) => {
        const aId = messageIds(a.message_id_header)[0];
        const bId = messageIds(b.message_id_header)[0];
        if (aId && [...messageIds(b.in_reply_to_header), ...messageIds(b.references_header)].includes(aId)) return -1;
        if (bId && [...messageIds(a.in_reply_to_header), ...messageIds(a.references_header)].includes(bId)) return 1;
        return Date.parse(a.received_at) - Date.parse(b.received_at);
      });
      return {
        key: ordered.map((item) => item.id).sort()[0],
        items: ordered,
        unread: ordered.filter((item) => item.is_read === false).length,
      };
    })
    .sort((a, b) => Date.parse(b.items[b.items.length - 1].received_at) - Date.parse(a.items[a.items.length - 1].received_at));
}

function mailboxPages(current: number, pageCount: number) {
  if (pageCount <= 7)
    return Array.from({ length: pageCount }, (_, index) => index + 1);

  const pages: Array<number | "gap"> = [1];
  const from = Math.max(2, current - 1);
  const to = Math.min(pageCount - 1, current + 1);
  if (from > 2) pages.push("gap");
  for (let page = from; page <= to; page += 1) pages.push(page);
  if (to < pageCount - 1) pages.push("gap");
  pages.push(pageCount);
  return pages;
}

export function Mailbox({
  onOpen,
  initialFolder = "inbox",
  onFolderChange,
}: {
  onOpen: (m: Message) => void;
  onLogout?: () => void;
  initialFolder?: string;
  onFolderChange?: (folder: string) => void;
}) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<MailboxPageSize>(10);
  const [groupReplies, setGroupReplies] = useState(false);
  const [expanded, setExpanded] = useState<string[]>([]);
  const tableWrapRef = useRef<HTMLDivElement>(null);
  const [folder, setFolder] = useState(initialFolder);
  const [nativeFolders, setNativeFolders] = useState<string[]>([]);
  const [query, setQuery] = useState({ q: "", subject: "", from: "", to: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [nativeRead, setNativeRead] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const hasFilters = Object.values(query).some((value) => value.trim());
  const unified = folder === "conversations";
  const threaded = unified || groupReplies;

  const requestPath = (requestPage: number, limit: number, requestedFolder = folder) =>
    `/messages?${new URLSearchParams({
      ...query,
      page: String(requestPage),
      limit: String(limit),
      folder: requestedFolder,
    })}`;

  async function loadAll(folderName: string) {
    const first = await api(requestPath(1, 100, folderName));
    const combined = [...first.messages];
    const pageCount = Math.ceil(first.total / 100);
    for (let requestPage = 2; requestPage <= pageCount; requestPage += 1) {
      const next = await api(requestPath(requestPage, 100, folderName));
      combined.push(...next.messages);
    }
    return { ...first, messages: combined, page: 1, limit: first.total };
  }

  async function loadMailbox() {
    if (unified) {
      // Do not include unrelated user-created IMAP folders in conversations.
      const [inbox, sent] = await Promise.all([loadAll("inbox"), loadAll("sent")]);
      if (inbox.source !== sent.source) throw new Error("Mailbox read authority changed");
      return {
        ...inbox,
        messages: [...inbox.messages, ...sent.messages],
        total: inbox.total + sent.total,
        limit: inbox.total + sent.total,
      };
    }
    if (pageSize !== "all" && !threaded) return api(requestPath(page, pageSize));
    return loadAll(folder);
  }

  async function refresh() {
    try {
      const data = await loadMailbox();
      setMessages(data.messages);
      setTotal(data.total);
      setNativeRead(data.source === "native_imap");
      if(data.source === "native_imap")setConfirm(false);
      setError("");
    } catch (caught) {
      setError((caught as Error).message);
    }
  }

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const data = await loadMailbox();
        if (alive) {
          setMessages(data.messages);
          setTotal(data.total);
          setNativeRead(data.source === "native_imap");
          if(data.source === "native_imap")setConfirm(false);
          setError("");
        }
      } catch (caught) {
        if (alive) setError((caught as Error).message);
      }
    };
    void load();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [page, pageSize, query, folder, threaded]);

  useEffect(() => {
    if (tableWrapRef.current) tableWrapRef.current.scrollTop = 0;
  }, [page, pageSize, query, folder]);
  useEffect(() => {
    if (!nativeRead) {setNativeFolders([]);return;}
    let alive = true;
    void api("/native-imap/folders").then((result) => {
      if (!alive || result.source !== "native_imap" ||
          !Array.isArray(result.folders)) return;
      const names = result.folders.filter((name: unknown): name is string =>
        typeof name === "string" && name.length > 0);
      setNativeFolders(names);
    }).catch((caught) => {
      if (alive) setError((caught as Error).message);
    });
    return () => {alive = false;};
  }, [nativeRead]);

  async function reset() {
    if(nativeRead){setError("Native IMAP owns deletion; use your IMAP client");return;}
    setBusy(true);
    try {
      await api("/messages", { method: "DELETE" });
      setConfirm(false);
      setPage(1);
      await refresh();
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function openFromSubject(
    event: MouseEvent<HTMLButtonElement>,
    message: Message,
  ) {
    event.stopPropagation();
    onOpen(message);
  }

  function clearFilters() {
    setPage(1);
    setQuery({ q: "", subject: "", from: "", to: "" });
  }

  function chooseFolder(next: string) {
    if (next === folder) return;
    setPage(1);
    setExpanded([]);
    setFolder(next);
    onFolderChange?.(next);
  }

  useEffect(() => {
    if (pageSize === "all") {
      if (page !== 1) setPage(1);
      return;
    }
    const pageCount = Math.max(1, Math.ceil(total / pageSize));
    if (page > pageCount) setPage(pageCount);
  }, [page, pageSize, total]);

  const pageCount =
    pageSize === "all" || threaded ? 1 : Math.max(1, Math.ceil(total / pageSize));
  const conversations = threaded ? groupConversations(messages) : [];
  const pageItems = mailboxPages(page, pageCount);
  const firstShown =
    total === 0 ? 0 : pageSize === "all" || threaded ? 1 : (page - 1) * pageSize + 1;
  const lastShown =
    pageSize === "all" || threaded ? total : Math.min(page * pageSize, total);

  return (
    <section className="panel mailbox-panel">
      <div className="mailbox-heading-row">
        <div>
          <span className="eyebrow">YOUR SANDBOX</span>
          <h1>
            Mailbox · {unified ? "Conversations" : folder === "inbox" ? "Inbox" : folder === "sent" ? "Sent" : folder}{" "}
            <span className="count">{total}</span>
          </h1>
        </div>
        <div className="mailbox-primary-actions">
          <div id="compose-action-slot" />
          <button
            type="button"
            className="subtle mailbox-refresh"
            aria-label="Refresh mailbox"
            onClick={() => void refresh()}
          >
            ↻ Refresh
          </button>
        </div>
      </div>

      <div
        className="mailbox-folder-tabs"
        role="tablist"
        aria-label="Mailbox folders"
      >
        {[...new Set([...(nativeRead && nativeFolders.length ? nativeFolders : ["inbox", "sent"]), "conversations"])].map((name) => (
          <button
            key={name}
            type="button"
            role="tab"
            aria-selected={folder === name}
            className={folder === name ? "active" : "subtle"}
            onClick={() => chooseFolder(name)}
          >
            {name === "inbox" ? "Inbox" : name === "sent" ? "Sent" : name === "conversations" ? "Conversations" : name}
          </button>
        ))}
      </div>

      <div className="mailbox-meta-row">
        <p className="muted">
          {unified
            ? "Related Inbox and Sent messages in one timeline"
            : folder === "inbox"
            ? "Internal deliveries arrive here unread"
            : folder === "sent" ? "Successful Web, SMTP and API submissions are retained here"
            : "Committed native folder projection"}
          {nativeRead ? " · Native IMAP is authoritative; changes are read-only here" : ""}
          {" · Auto-refreshes every 3 seconds"}
        </p>
      </div>

      <form
        className={`filters mailbox-filters${hasFilters ? " has-active-filters" : ""}`}
        onSubmit={(event) => event.preventDefault()}
      >
        {(
          [
            ["q", "Search all messages", unified ? "Search conversations…" : "Search this folder…"],
            ["subject", "Subject", "Subject…"],
            ["from", "From", "From…"],
            ["to", "Recipient", "Recipient…"],
          ] as const
        ).map(([key, label, placeholder]) => (
          <input
            key={key}
            aria-label={label}
            value={query[key]}
            placeholder={placeholder}
            onChange={(event) => {
              setPage(1);
              setQuery({ ...query, [key]: event.target.value });
            }}
          />
        ))}
        {hasFilters && (
          <button
            type="button"
            className="subtle filter-clear"
            onClick={clearFilters}
          >
            Clear filters
          </button>
        )}
      </form>

      <div className="mailbox-group-controls">
        {!unified && (
          <>
            <span className="mailbox-group-label" id="mailbox-group-label">Group replies</span>
            <button
              type="button"
              role="switch"
              aria-labelledby="mailbox-group-label"
              aria-checked={groupReplies}
              className={`mailbox-group-switch${groupReplies ? " is-on" : ""}`}
              onClick={() => {
                setGroupReplies(!groupReplies);
                setExpanded([]);
                setPage(1);
              }}
            >
              <span className="mailbox-group-switch-thumb" />
            </button>
          </>
        )}
        {threaded && (
          <span className="muted mailbox-group-count">
            {conversations.filter((conversation) => conversation.items.length > 1).length} threads
          </span>
        )}
      </div>

      {error && <p role="alert">{error}</p>}

      <div ref={tableWrapRef} className="table-wrap mailbox-table-wrap">
        <table>
          <thead>
            <tr>
              <th>{unified ? "From / To" : folder === "inbox" ? "From" : "To"}</th>
              <th>Via</th>
              <th>Subject</th>
              <th>{unified ? "Date" : folder === "inbox" ? "Received" : "Sent"}</th>
              <th>Size</th>
            </tr>
          </thead>
          <tbody>
            {(threaded
              ? conversations.flatMap((conversation) => [
                  { message: conversation.items[0], thread: conversation.items.length > 1 ? conversation : null, child: false },
                  ...(conversation.items.length > 1 && expanded.includes(conversation.key)
                    ? conversation.items.slice(1).map((message) => ({ message, thread: conversation, child: true }))
                    : []),
                ])
              : messages.map((message) => ({ message, thread: null, child: false }))
            ).map((row) => {
              const message = row.message;
              const sender = senderParts(message);
              const outgoing = message.folder === "sent" || (!message.folder && folder === "sent");
              const unread = !outgoing && message.is_read === false;
              return (
                <tr
                  key={message.id}
                  className={`message-row${unread ? " unread" : ""}${row.child ? " conversation-child" : ""}`}
                  onClick={() => onOpen(message)}
                >
                  <td>
                    {unified && <small className="muted">{outgoing ? "Sent · " : "Inbox · "}</small>}
                    {!outgoing ? (
                      <span className="sender-cell">
                        {sender.name && <strong>{sender.name}</strong>}
                        <small>{sender.address}</small>
                      </span>
                    ) : (
                      addresses(message, "to")
                    )}
                  </td>
                  <td>{sourceLabel(message.submission_source)}</td>
                  <td>
                    <span className="thread-subject-cell">
                      {row.thread && !row.child && (
                        <button
                          type="button"
                          className="thread-disclosure"
                          aria-label={`${expanded.includes(row.thread.key) ? "Collapse" : "Expand"} replies to ${message.subject}`}
                          aria-expanded={expanded.includes(row.thread.key)}
                          onClick={(event) => {
                            event.stopPropagation();
                            const key = row.thread!.key;
                            setExpanded((current) => current.includes(key)
                              ? current.filter((value) => value !== key)
                              : [...current, key]);
                          }}
                        >{expanded.includes(row.thread.key) ? "▾" : "▸"}</button>
                      )}
                      {row.child && <span className="thread-branch" aria-hidden="true">└</span>}
                      <button
                        type="button"
                        className="message-link"
                        onClick={(event) => openFromSubject(event, message)}
                      >{message.subject || "(No subject)"}</button>
                      {row.thread && !row.child && <span className="conversation-count">{row.thread.items.length - 1} {row.thread.items.length === 2 ? "reply" : "replies"}</span>}
                    </span>
                    {unread && <span className="sr-only"> Unread</span>}
                  </td>
                  <td>
                    <time dateTime={message.received_at}>
                      {receivedSummary(message.received_at)}
                      <span className="sr-only">
                        {new Date(message.received_at).toLocaleString("en-AU")}
                      </span>
                    </time>
                  </td>
                  <td>{formatSize(message.size_bytes)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {!messages.length && (
        <div className="empty">
          <h2>
            {total
              ? "No messages on this page"
              : unified
                ? "No conversations yet"
                : folder === "inbox"
                ? "No Inbox messages yet"
                : "No Sent messages yet"}
          </h2>
          <p>
            {unified
              ? "Received messages and sent replies will appear together here."
              : folder === "inbox"
              ? "Messages delivered to this sandbox account will appear here."
              : "Successful Web, SMTP and API submissions from this account will appear here."}
          </p>
        </div>
      )}

      {total > 0 && !threaded && (
        <div className="mailbox-pagination" aria-label="Message pagination">
          <div className="mailbox-pagination-summary">
            <span>
              Showing {firstShown}–{lastShown} of {total}{" "}
              {total === 1 ? "message" : "messages"}
            </span>
            <label className="mailbox-page-size">
              <span>Rows per page</span>
              <select
                aria-label="Rows per page"
                value={String(pageSize)}
                onChange={(event) => {
                  const value = event.target.value;
                  setPage(1);
                  setPageSize(
                    value === "all"
                      ? "all"
                      : (Number(value) as Exclude<MailboxPageSize, "all">),
                  );
                }}
              >
                <option value="10">10</option>
                <option value="25">25</option>
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="all">All</option>
              </select>
            </label>
          </div>

          {pageCount > 1 && (
            <nav className="mailbox-page-buttons" aria-label="Message pages">
              <button
                type="button"
                className="subtle mailbox-page-button"
                aria-label="Previous message page"
                disabled={page === 1}
                onClick={() => setPage((current) => Math.max(1, current - 1))}
              >
                ‹
              </button>
              {pageItems.map((item, index) =>
                item === "gap" ? (
                  <span key={`gap-${index}`} className="mailbox-page-gap">
                    …
                  </span>
                ) : (
                  <button
                    key={item}
                    type="button"
                    className="subtle mailbox-page-button"
                    aria-label={`Message page ${item}`}
                    aria-current={item === page ? "page" : undefined}
                    onClick={() => setPage(item)}
                  >
                    {item}
                  </button>
                ),
              )}
              <button
                type="button"
                className="subtle mailbox-page-button"
                aria-label="Next message page"
                disabled={page === pageCount}
                onClick={() =>
                  setPage((current) => Math.min(pageCount, current + 1))
                }
              >
                ›
              </button>
            </nav>
          )}
        </div>
      )}

      {confirm && !nativeRead && (
        <div
          className="notice mailbox-delete-confirm"
          role="alertdialog"
          aria-label="Delete all messages"
        >
          <p>
            Delete every message and attachment in this mailbox, including Inbox
            and Sent? Preview links will stop working.
          </p>
          <button
            disabled={busy}
            className="danger"
            onClick={() => void reset()}
          >
            Confirm delete all messages
          </button>{" "}
          <button className="subtle" onClick={() => setConfirm(false)}>
            Cancel
          </button>
        </div>
      )}

      {!nativeRead && <div
        className="mailbox-destructive-actions"
        aria-label="Mailbox maintenance"
      >
        <p className="muted">
          Removes every Inbox and Sent message from this sandbox.
        </p>
        <button
          type="button"
          className="danger"
          disabled={busy}
          onClick={() => setConfirm(true)}
        >
          Delete all mailbox messages…
        </button>
      </div>}
    </section>
  );
}
