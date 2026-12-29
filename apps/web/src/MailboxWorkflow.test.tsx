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
import {
  Inspector,
  Mailbox,
  type Message,
} from "./App";

const base: Message = {
  id: "message-1",
  subject: "Sandbox workflow",
  from_header: "Sender <sender@sender.internal>",
  mail_from: "sender@sender.internal",
  received_at: "2026-09-14T00:00:00.000Z",
  size_bytes: 512,
  recipients: [
    { kind: "to", address: "recipient@recipient.internal", name: "" },
  ],
  previewUrl: "http://localhost/message/example",
  text_body: "Original body",
  html_body: "",
  headers: [],
  date_header: null,
  message_id_header: "<message-1@sender.internal>",
  attachments: [],
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Inbox, Sent, read state and reply", () => {
  it("switches folders and shows durable submission provenance", async () => {
    const fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const sent = url.includes("folder=sent");
      return {
        ok: true,
        status: 200,
        json: async () => ({
          messages: [
            {
              ...base,
              folder: sent ? "sent" : "inbox",
              is_read: sent,
              submission_source: sent ? "api:mail_sandbox" : "smtp",
            },
          ],
          total: 1,
        }),
      } as Response;
    });
    vi.stubGlobal("fetch", fetch);

    render(<Mailbox onOpen={() => {}} />);
    expect(
      await screen.findByRole("heading", { name: /Inbox 1/ }),
    ).toBeTruthy();
    expect(screen.getByText("Sender").closest("tr")?.className).toContain(
      "unread",
    );

    fireEvent.click(screen.getByRole("tab", { name: "Sent" }));
    expect(await screen.findByRole("heading", { name: /Sent 1/ })).toBeTruthy();
    expect(await screen.findByText("API")).toBeTruthy();
    expect(
      fetch.mock.calls.some(([url]) => {
        const value = String(url);
        return value.includes("folder=sent") && value.includes("limit=10");
      }),
    ).toBe(true);
    expect(
      (
        screen.getByRole("combobox", {
          name: "Rows per page",
        }) as HTMLSelectElement
      ).value,
    ).toBe("10");
  });

  it("offers authenticated read and reply controls", async () => {
    const read = vi.fn(async () => {});
    const reply = vi.fn(async () => {});
    render(
      <Inspector
        message={{
          ...base,
          folder: "inbox",
          is_read: true,
          submission_source: "web",
        }}
        base="/messages/message-1"
        onReadChange={read}
        onReply={reply}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Mark unread" }));
    expect(read).toHaveBeenCalledWith(false);

    fireEvent.click(screen.getByRole("button", { name: "Reply" }));
    fireEvent.change(screen.getByLabelText("Reply message"), {
      target: { value: "Reply body" },
    });
    const attachment = new File(["attachment body"], "notes.txt", {
      type: "text/plain",
    });
    fireEvent.change(screen.getByLabelText("Reply attachments"), {
      target: { files: [attachment] },
    });
    expect(screen.getByText("notes.txt")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Send reply" }));
    await waitFor(() =>
      expect(reply).toHaveBeenCalledWith("Reply body", [attachment]),
    );
    expect(await screen.findByText("Reply sent")).toBeTruthy();
  });

  it("marks explicit no-reply messages as non-replyable", () => {
    const reply = vi.fn(async () => {});
    render(
      <Inspector
        message={{
          ...base,
          folder: "inbox",
          reply_to_header: "ShortLink <no-reply@shortlink.internal>",
        }}
        base="/messages/message-1"
        onReply={reply}
      />,
    );

    expect(screen.queryByRole("button", { name: "Reply" })).toBeNull();
    expect(screen.getByText("NO REPLY")).toBeTruthy();
    expect(
      screen.getByText("ShortLink <no-reply@shortlink.internal>"),
    ).toBeTruthy();
  });

  it("keeps public preview controls read-only", () => {
    render(
      <Inspector
        message={{
          ...base,
          folder: "inbox",
          is_read: false,
          submission_source: "smtp",
        }}
        base="/preview/token"
      />,
    );
    expect(screen.queryByRole("button", { name: "Reply" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: /Mark (read|unread)/ }),
    ).toBeNull();
  });
});


it("uses explicit policy instead of no-reply spelling and shows the resolved destination", () => {
  render(<Inspector message={{...base, from_header:"no-reply@example.test", folder:"inbox", reply_policy:{source:"explicit",replyMode:"monitored",destination:"support@example.test",actualDestination:"support@example.test",resolution:"policy",available:true,reason:"",alternativeContact:"",revision:2}}} base="/messages/message-1" onReply={async()=>{}} />);
  expect(screen.getByRole("button",{name:"Reply"})).toBeTruthy();
  expect(screen.getByText(/Reply to support@example.test/)).toBeTruthy();
});

it("blocks Reply for an explicit policy regardless of an ordinary sender name", () => {
  render(<Inspector message={{...base,folder:"inbox",reply_policy:{source:"explicit",replyMode:"not_accepted",destination:"",actualDestination:"",resolution:"",available:false,reason:"Replies are not accepted by this email policy",alternativeContact:"Use the help form",revision:1}}} base="/messages/message-1" onReply={async()=>{}} />);
  expect(screen.queryByRole("button",{name:"Reply"})).toBeNull();
  expect(screen.getByText(/Use the help form/)).toBeTruthy();
});
