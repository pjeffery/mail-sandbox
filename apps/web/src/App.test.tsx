// @vitest-environment jsdom
import React from "react";
import {
  describe,
  it,
  expect,
  vi,
  afterEach,
} from "vitest";
import {
  render,
  screen,
  fireEvent,
  cleanup,
  waitFor,
} from "@testing-library/react";
import {
  App,
  Credentials,
  Inspector,
  Mailbox,
  type Message,
} from "./App";
const message: Message = {
  id: "id",
  subject: "Welcome to testing",
  from_header: "Sender <a@test.local>",
  mail_from: "envelope@test.local",
  received_at: "2026-09-11T05:43:44.000Z",
  size_bytes: 1024,
  recipients: [
    { kind: "to", address: "b@gmail.com", name: "" },
    { kind: "envelope-recipient", address: "hidden@test.local", name: "" },
  ],
  previewUrl: "http://localhost/message/token",
  text_body: "Text version",
  html_body: "<h1>HTML version</h1>",
  headers: [{ key: "subject", line: "Subject: Welcome to testing" }],
  date_header: "2026-09-11T05:43:44.000Z",
  message_id_header: "<test@local>",
  attachments: [
    {
      id: "a",
      filename: "report.txt",
      content_type: "text/plain",
      content_id: null,
      size_bytes: 12,
    },
    {
      id: "image",
      filename: "image.png",
      content_type: "image/png",
      content_id: null,
      size_bytes: 26000,
    },
  ],
};
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});
describe("developer workflows", () => {
  it("displays one-time credentials and opens mailbox", () => {
    const open = vi.fn();
    render(
      <Credentials
        account={{
          firstName: "Alex",
          lastName: "Morgan",
          user: "u@test.local",
          pass: "secret-once",
          smtp: {
            host: "127.0.0.1",
            port: 2525,
            starttls: false,
            requireTLS: false,
          },
          web: "/mailbox",
          csrf: "csrf",
        }}
        onOpen={open}
      />,
    );
    expect(screen.getByText(/displayed only now/)).toBeTruthy();
    expect(screen.getByText("secret-once")).toBeTruthy();
    expect(screen.getByText("Alex")).toBeTruthy();
    expect(screen.getByText("Morgan")).toBeTruthy();
    fireEvent.click(screen.getByText("Open mailbox"));
    expect(open).toHaveBeenCalledOnce();
  });
  it("renders message metadata, sandboxed HTML, text, source and attachments", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        text: async () => "Original RFC source",
      }),
    );
    render(<Inspector message={message} base="/messages/id" />);
    expect(
      screen.getByRole("heading", { name: "Welcome to testing" }),
    ).toBeTruthy();
    expect(
      screen.getByTitle("Email HTML preview").getAttribute("sandbox"),
    ).toBe("");
    expect(
      screen.getByText(new Date(message.received_at).toLocaleString("en-AU")),
    ).toBeTruthy();
    // The message's own Date header is source data and must remain verbatim.
    expect(screen.getByText("2026-09-11T05:43:44.000Z")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Plain text" }));
    expect(screen.getByText("Text version")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Source" }));
    expect(await screen.findByText("Original RFC source")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Headers" }));
    expect(screen.getByText("Subject: Welcome to testing")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Envelope" }));
    expect(screen.getByText("hidden@test.local")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Attachments (2)" }));
    expect(screen.getByText("report.txt")).toBeTruthy();
    expect(screen.getAllByText("Download")[0].getAttribute("href")).toBe(
      "/api/v1/messages/id/attachments/a",
    );
    expect(screen.getByAltText("Preview of image.png").getAttribute("src")).toBe(
      "/api/v1/messages/id/attachments/image/preview",
    );
  });
  it("renders mailbox and requires confirmation before delete all", async () => {
    const fetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ messages: [message], total: 1 }),
    });
    vi.stubGlobal("fetch", fetch);
    const open = vi.fn();
    render(<Mailbox onOpen={open} onLogout={() => {}} />);
    expect(
      await screen.findByText(new Date(message.received_at).toLocaleString("en-AU")),
    ).toBeTruthy();
    fireEvent.click(
      await screen.findByRole("button", { name: "Welcome to testing" }),
    );
    expect(open).toHaveBeenCalledWith(message);
    const deleteAll = screen.getByRole("button", {
      name: "Delete all mailbox messages…",
    });
    expect(deleteAll.closest(".mailbox-destructive-actions")).toBeTruthy();
    expect(deleteAll.closest(".mailbox-menu-panel")).toBeNull();
    fireEvent.click(deleteAll);
    expect(screen.getByRole("alertdialog")).toBeTruthy();
    expect(fetch.mock.calls.some((c) => c[1]?.method === "DELETE")).toBe(false);
    fireEvent.click(screen.getByText("Confirm delete all messages"));
    await waitFor(() =>
      expect(fetch.mock.calls.some((c) => c[1]?.method === "DELETE")).toBe(
        true,
      ),
    );
  });
  it("creates a web account in the selected configured domain", async () => {
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/session") && !init?.method)
        return {
          ok: false,
          status: 401,
          json: async () => ({ error: "Sign in required" }),
        } as Response;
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
          json: async () => ({
            enabled: true,
            domains: [
              "sample-app.internal",
              "sample-school.internal",
              "sample-travel.internal",
              "freemail.example",
              "cloudmail.internal",
            ],
          }),
        } as Response;
      if (url.endsWith("/api/v1/signup"))
        return {
          ok: true,
          status: 201,
          json: async () => ({
            id: "account-id",
            firstName: "Jamie",
            lastName: "Taylor",
            user: "jamie.taylor@freemail.example",
            pass: "one-time-secret",
            domain: "freemail.example",
            smtp: {
              host: "127.0.0.1",
              port: 2525,
              starttls: false,
              requireTLS: false,
            },
            web: "/mailbox",
          }),
        } as Response;
      if (url.endsWith("/api/v1/session") && init?.method === "POST")
        return {
          ok: true,
          status: 200,
          json: async () => ({ csrf: "csrf", mailboxId: "account-id" }),
        } as Response;
      throw new Error(`Unexpected fetch ${url}`);
    });
    vi.stubGlobal("fetch", fetch);

    render(<App />);
    const select = (await screen.findByLabelText("Email domain")) as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "freemail.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Create test account" }));

    expect(await screen.findByText("jamie.taylor@freemail.example")).toBeTruthy();
    const signup = fetch.mock.calls.find(([url]) =>
      String(url).endsWith("/api/v1/signup"),
    );
    expect(signup).toBeTruthy();
    expect(JSON.parse(String(signup?.[1]?.body))).toEqual({
      requestor: "web",
      domain: "freemail.example",
    });
  });
  it("preserves entered login credentials while switching themes and toggling visibility", async () => {
    const fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/session"))
        return {
          ok: false,
          status: 401,
          json: async () => ({ error: "Sign in required" }),
        } as Response;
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
          json: async () => ({ enabled: false, domains: [] }),
        } as Response;
      return {
        ok: false,
        status: 404,
        json: async () => ({ error: "Not found" }),
      } as Response;
    });
    vi.stubGlobal("fetch", fetch);

    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Sign in" }));

    const password = screen.getByLabelText("Password") as HTMLInputElement;
    const username = screen.getByLabelText("Username") as HTMLInputElement;
    fireEvent.change(username, { target: { value: "person@example.test" } });
    fireEvent.change(password, { target: { value: "long-test-secret-123!" } });
    fireEvent.click(screen.getByRole("button", { name: "Studio" }));
    fireEvent.click(screen.getByRole("button", { name: "Midnight" }));
    fireEvent.click(screen.getByRole("button", { name: "Control" }));
    expect(screen.getByLabelText("Password")).toBe(password);
    expect(username.value).toBe("person@example.test");
    expect(password.value).toBe("long-test-secret-123!");
    expect(new FormData(password.closest("form")!).get("pass")).toBe("long-test-secret-123!");
    const reveal = screen.getByRole("button", { name: "Show password" });
    expect(password.type).toBe("password");
    expect(reveal.querySelector('svg[data-icon="eye"]')).not.toBeNull();

    fireEvent.click(reveal);
    expect(password.type).toBe("text");
    expect(
      screen
        .getByRole("button", { name: "Hide password" })
        .querySelector('svg[data-icon="eye-slash"]'),
    ).not.toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Hide password" }));
    expect(password.type).toBe("password");
  });
  it("hides account creation when public signup is disabled", async () => {
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/session") && !init?.method)
        return {
          ok: false,
          status: 401,
          json: async () => ({ error: "Sign in required" }),
        } as Response;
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
          json: async () => ({ enabled: false, domains: [] }),
        } as Response;
      throw new Error(`Unexpected fetch ${url}`);
    });
    vi.stubGlobal("fetch", fetch);

    render(<App />);
    expect(
      await screen.findByText(
        "Account provisioning is restricted on this shared service.",
      ),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: "Create test account" }),
    ).toBeNull();
    expect(screen.queryByLabelText("Email domain")).toBeNull();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeTruthy();
  });

});
