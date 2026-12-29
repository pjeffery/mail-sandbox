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
import { ComposeMessageAction } from "./ComposeMessageAction";

afterEach(() => {
  cleanup();
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

describe("sandbox compose action", () => {
  it("sends a new message to a selected sandbox user", async () => {
    document.body.innerHTML = `
      <main>
        <section class="panel">
          <div class="toolbar"><h1>Mailbox 0</h1></div>
        </section>
      </main>
      <div id="test-root"></div>
    `;

    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/session"))
        return {
          ok: true,
          status: 200,
          json: async () => ({ csrf: "compose-csrf", mailboxId: "sender-id" }),
        } as Response;
      if (url.endsWith("/api/v1/directory"))
        return {
          ok: true,
          status: 200,
          json: async () => ({
            users: [
              {
                id: "11111111-1111-4111-8111-111111111111",
                email: "bob@freemail.example",
                firstName: "Bob",
                lastName: "Example",
              },
            ],
          }),
        } as Response;
      if (url.endsWith("/api/v1/messages/send") && init?.method === "POST")
        return {
          ok: true,
          status: 201,
          json: async () => ({
            id: "message-id",
            recipient: {
              id: "11111111-1111-4111-8111-111111111111",
              email: "bob@freemail.example",
            },
          }),
        } as Response;
      throw new Error(`Unexpected fetch ${url}`);
    });
    vi.stubGlobal("fetch", fetch);

    render(<ComposeMessageAction />, {
      container: document.getElementById("test-root")!,
    });

    fireEvent.click(await screen.findByRole("button", { name: "New message" }));
    expect(await screen.findByRole("dialog", { name: "New message" })).toBeTruthy();
    expect(await screen.findByRole("option", { name: /Bob Example/ })).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Cancel" })).toHaveLength(1);

    fireEvent.change(screen.getByLabelText("Subject"), {
      target: { value: "Hello Bob" },
    });
    fireEvent.change(screen.getByLabelText("Message"), {
      target: { value: "This is an internal sandbox message." },
    });
    const attachment = new File(["compose attachment"], "compose-notes.txt", {
      type: "text/plain",
    });
    fireEvent.change(screen.getByLabelText("Message attachments"), {
      target: { files: [attachment] },
    });
    expect(screen.getByText("compose-notes.txt")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));

    await waitFor(() =>
      expect(
        fetch.mock.calls.some(
          ([url, init]) =>
            String(url).endsWith("/api/v1/messages/send") &&
            init?.method === "POST",
        ),
      ).toBe(true),
    );
    const call = fetch.mock.calls.find(
      ([url, init]) =>
        String(url).endsWith("/api/v1/messages/send") && init?.method === "POST",
    );
    expect(call?.[1]?.headers).toMatchObject({
      "Content-Type": "application/json",
      "x-csrf-token": "compose-csrf",
    });
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      recipientId: "11111111-1111-4111-8111-111111111111",
      subject: "Hello Bob",
      body: "This is an internal sandbox message.",
      attachments: [
        {
          filename: "compose-notes.txt",
          content_base64: btoa("compose attachment"),
          content_type: "text/plain",
        },
      ],
    });
    expect((await screen.findByRole("status")).textContent).toBe(
      "Sent to bob@freemail.example",
    );
    expect(screen.queryByRole("dialog", { name: "New message" })).toBeNull();
  });

  it("does not offer New message outside the mailbox screen", () => {
    document.body.innerHTML = `
      <main><section class="panel"><h1>Mail Sandbox</h1></section></main>
      <div id="test-root"></div>
    `;
    vi.stubGlobal("fetch", vi.fn());
    render(<ComposeMessageAction />, {
      container: document.getElementById("test-root")!,
    });
    expect(screen.queryByRole("button", { name: "New message" })).toBeNull();
  });
});
