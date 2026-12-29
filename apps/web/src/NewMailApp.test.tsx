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

const callbacks = vi.hoisted(() => ({
  acknowledge: vi.fn(),
  dismiss: vi.fn(),
}));

vi.mock("./useNewMailNotifications", () => ({
  useNewMailNotifications: () => ({
    toast: {
      nonce: 1,
      count: 2,
      latest: {
        id: "fresh",
        subject: "Re: cert",
        from_header: "Ana <ana@shortlink.internal>",
        mail_from: "ana@shortlink.internal",
        received_at: "2026-10-18T01:00:00Z",
        size_bytes: 100,
        recipients: [],
        previewUrl: "",
        text_body: "Certificate update",
        html_body: "",
        headers: [],
        date_header: null,
        message_id_header: null,
        attachments: [],
      },
    },
    pendingCount: 2,
    acknowledge: callbacks.acknowledge,
    dismiss: callbacks.dismiss,
  }),
}));

import { App } from "./App";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  callbacks.acknowledge.mockClear();
  callbacks.dismiss.mockClear();
});

describe("new mail notification UI", () => {
  it("shows a non-system toast and avatar count, with keyboard-accessible actions", async () => {
    const fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      let payload: unknown = { messages: [], total: 0 };
      if (url.endsWith("/api/v1/session"))
        payload = {
          csrf: "csrf",
          user: {
            id: "account-A",
            email: "alice@freemail.example",
            firstName: "Alice",
            lastName: "Example",
          },
        };
      if (url.endsWith("/api/v1/settings")) payload = { smtp: null };
      if (url.endsWith("/api/v1/signup-domains")) payload = { domains: [] };
      if (url.endsWith("/api/v1/messages/fresh")) payload = {
        id: "fresh", subject: "Re: cert", from_header: "Ana <ana@shortlink.internal>",
        mail_from: "ana@shortlink.internal", received_at: "2026-10-18T01:00:00Z",
        size_bytes: 100, recipients: [], previewUrl: "", text_body: "Certificate update",
        html_body: "", headers: [], date_header: null, message_id_header: null,
        attachments: [], folder: "inbox", is_read: true,
      };
      return { ok: true, status: 200, json: async () => payload } as Response;
    });
    vi.stubGlobal("fetch", fetch);

    render(<App />);
    const menu = await screen.findByLabelText(
      "Account menu for Alice Example, 2 new emails",
    );
    expect(menu.querySelector(".avatar-new-mail-count")?.textContent).toBe("2");
    const toast = document.querySelector<HTMLElement>(".new-mail-toast");
    expect(toast).not.toBeNull();
    expect(toast?.getAttribute("aria-live")).toBe("polite");
    expect(toast?.textContent).toContain("2 new emails received");
    expect(toast?.textContent).toContain("Re: cert");
    expect(toast?.textContent).toContain("Ana");

    fireEvent.click(screen.getByRole("button", { name: "Dismiss new mail notification" }));
    expect(callbacks.dismiss).toHaveBeenCalledOnce();
    fireEvent.click(menu);
    expect(callbacks.acknowledge).toHaveBeenCalledWith();

    fireEvent.click(screen.getByRole("button", { name: "View" }));
    await waitFor(() => expect(fetch.mock.calls.some(([url]) =>
      String(url).endsWith("/api/v1/messages/fresh"))).toBe(true));
    expect(callbacks.acknowledge).toHaveBeenCalledWith("fresh");
  });
});
