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
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { App } from "./App";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("Platform Dashboard new-mail View handoff", () => {
  it("opens the exact authenticated mailbox message and removes the one-shot query", async () => {
    const id = "11111111-1111-4111-8111-111111111111";
    window.history.replaceState(null, "", `/?openMessage=${id}`);
    const fetch = vi.fn(async (url: RequestInfo | URL) => {
      const path = String(url);
      let data: unknown = { messages: [], total: 0 };
      if (path.endsWith("/api/v1/session")) data = {
        csrf: "csrf",
        user: { id: "mailbox-a", email: "admin@example.test", firstName: "Admin", lastName: "Viewer" },
      };
      if (path.endsWith("/api/v1/settings")) data = { smtp: null };
      if (path.endsWith("/api/v1/signup-domains")) data = { domains: [] };
      if (path.endsWith(`/api/v1/messages/${id}`)) data = {
        id, subject: "From platform", from_header: "Sender <sender@example.test>",
        mail_from: "sender@example.test", received_at: "2026-10-18T01:00:00Z",
        size_bytes: 100, recipients: [], previewUrl: "", text_body: "Platform to Inbox",
        html_body: "", headers: [], date_header: null, message_id_header: null,
        attachments: [], folder: "inbox", is_read: true,
      };
      return { ok: true, status: 200, json: async () => data } as Response;
    });
    vi.stubGlobal("fetch", fetch);
    render(<App />);
    await waitFor(() => expect(fetch.mock.calls.some(([url]) =>
      String(url).endsWith(`/api/v1/messages/${id}`))).toBe(true));
    expect(window.location.search).toBe("");
    expect(await screen.findByText("From platform")).toBeTruthy();
  });
});
