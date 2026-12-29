// @vitest-environment jsdom
import React from "react";
import {
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { ApiAccessAction } from "./ApiAccessAction";
import {
  App,
  Mailbox,
  type Message,
} from "./App";
import { ComposeMessageAction } from "./ComposeMessageAction";

const message: Message = {
  id: "message-1",
  subject: "Verify your ShortLink email",
  from_header: '"ShortLink" <no-reply@shortlink.internal>',
  mail_from: "no-reply@shortlink.internal",
  received_at: "2026-09-13T12:18:50.000Z",
  size_bytes: 896,
  recipients: [{ kind: "to", address: "recipient@freemail.example", name: "" }],
  previewUrl: "http://localhost/message/preview",
  text_body: "Verify your email",
  html_body: "<p>Verify your email</p>",
  headers: [],
  date_header: null,
  message_id_header: null,
  attachments: [],
  submission_source: "smtp",
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("conversation grouping", () => {
  it("leaves unrelated matching subjects as rows and expands only linked replies", async () => {
    const messages: Message[] = [
      { ...message, id: "reply", subject: "Re: Question", message_id_header: "<reply@example.test>", in_reply_to_header: "<original@example.test>" },
      { ...message, id: "other", subject: "Question", message_id_header: "<other@example.test>" },
      { ...message, id: "original", subject: "Question", message_id_header: "<original@example.test>" },
    ];
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true, status: 200, json: async () => ({messages, total: messages.length}),
    }));
    render(<Mailbox onOpen={vi.fn()} />);
    const toggle = screen.getByRole("switch", {name: "Group replies"});
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-checked")).toBe("true");
    const thread = await screen.findByRole("button", {name: /Expand replies to Question/});
    expect(thread.getAttribute("aria-expanded")).toBe("false");
    expect(document.querySelectorAll(".message-row")).toHaveLength(2);
    fireEvent.click(thread);
    expect(document.querySelectorAll(".message-row")).toHaveLength(3);
    expect(document.querySelectorAll(".conversation-child")).toHaveLength(1);
  });
});

describe("mailbox UX", () => {
  it("prioritises compose, separates utilities and improves message scanning", async () => {
    const fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ messages: [message], total: 1 }),
    });
    vi.stubGlobal("fetch", fetch);
    const open = vi.fn();

    render(
      <>
        <header>
          <details className="account-menu" open>
            <summary>Account</summary>
            <div className="account-menu-popover">
              <div id="account-api-access-action-slot" />
            </div>
          </details>
        </header>
        <Mailbox onOpen={open} />
        <ComposeMessageAction />
        <ApiAccessAction />
      </>,
    );

    const newMessage = await screen.findByRole("button", {
      name: "New message",
    });
    expect(newMessage.closest("#compose-action-slot")).toBeTruthy();

    const apiAccess = await screen.findByRole("button", { name: "API access" });
    expect(apiAccess.closest(".account-menu-popover")).toBeTruthy();
    expect(screen.queryByLabelText("Mailbox actions")).toBeNull();

    expect(screen.getByText("ShortLink")).toBeTruthy();
    expect(screen.getByText("no-reply@shortlink.internal")).toBeTruthy();
    expect(
      screen.getAllByRole("columnheader").map((header) => header.textContent),
    ).toEqual(["From", "Via", "Subject", "Received", "Size"]);
    expect(screen.getByText("SMTP")).toBeTruthy();
    const rowsPerPage = screen.getByRole("combobox", {
      name: "Rows per page",
    }) as HTMLSelectElement;
    expect(rowsPerPage.value).toBe("10");
    expect(
      Array.from(rowsPerPage.options).map((option) => option.textContent),
    ).toEqual(["10", "25", "50", "100", "All"]);
    expect(document.querySelector(".mailbox-table-wrap")).toBeTruthy();

    await waitFor(() =>
      expect(
        fetch.mock.calls.some(([input]) => {
          const url = String(input);
          return url.includes("/api/v1/messages?") && url.includes("limit=10");
        }),
      ).toBe(true),
    );

    fireEvent.change(rowsPerPage, { target: { value: "all" } });
    await waitFor(() =>
      expect(
        fetch.mock.calls.some(([input]) => {
          const url = String(input);
          return (
            url.includes("/api/v1/messages?") &&
            url.includes("limit=100") &&
            url.includes("page=1")
          );
        }),
      ).toBe(true),
    );
    expect(rowsPerPage.value).toBe("all");

    const conciseReceived = new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      hour: "numeric",
      minute: "2-digit",
    }).format(new Date(message.received_at));
    expect(screen.getByText(conciseReceived)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Previous" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Next" })).toBeNull();

    fireEvent.click(screen.getByText("ShortLink"));
    expect(open).toHaveBeenCalledWith(message);

    const search = screen.getByLabelText(
      "Search all messages",
    ) as HTMLInputElement;
    fireEvent.change(search, { target: { value: "verify" } });
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(search.value).toBe("");
  });

  it("keeps sign out in the authenticated header and never retries it with another CSRF value", async () => {
    let sessionGets = 0;
    let signoutDeletes = 0;
    const fetch = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes("/api/v1/messages?"))
          return {
            ok: true,
            status: 200,
            json: async () => ({ messages: [], total: 0 }),
          } as Response;
        if (url.endsWith("/api/v1/session") && init?.method === "DELETE") {
          signoutDeletes += 1;
          const denied = {
            ok: false,
            status: 403,
            json: async () => ({ error: "CSRF token required" }),
          } as Response;
          denied.clone = () => denied;
          return denied;
        }
        if (url.endsWith("/api/v1/session")) {
          sessionGets += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              csrf: sessionGets === 1 ? "stale-csrf" : "fresh-csrf",
              mailboxId: "mailbox-id",
            }),
          } as Response;
        }
        if (url.endsWith("/api/v1/settings"))
          return {
            ok: true,
            status: 200,
            json: async () => ({
              smtp: {
                host: "127.0.0.1",
                port: 2525,
                starttls: false,
                requireTLS: false,
              },
            }),
          } as Response;
        if (url.endsWith("/api/v1/signup-domains"))
          return {
            ok: true,
            status: 200,
            json: async () => ({ enabled: true, domains: [] }),
          } as Response;
        throw new Error(`Unexpected fetch ${url}`);
      },
    );
    vi.stubGlobal("fetch", fetch);

    render(<App />);
    const signOut = await screen.findByRole("button", { name: "Sign out" });
    expect(signOut.closest("header")).toBeTruthy();
    expect(screen.getByText(/external delivery disabled/i)).toBeTruthy();

    fireEvent.click(signOut);
    await waitFor(() => expect(signoutDeletes).toBe(1));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(sessionGets).toBe(1);
    expect(signoutDeletes).toBe(1);
    const deletes = fetch.mock.calls.filter(
      ([url, init]) =>
        String(url).endsWith("/api/v1/session") && init?.method === "DELETE",
    );
    expect(
      (deletes[0][1]?.headers as Record<string, string>)["x-csrf-token"],
    ).toBe("stale-csrf");
  });
});
