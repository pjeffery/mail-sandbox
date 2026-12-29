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

afterEach(() => {
  cleanup();
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

describe("sandbox API access action", () => {
  it("makes API key generation explicit and shows payload profiles", async () => {
    document.body.innerHTML = `
      <header>
        <details class="account-menu" open>
          <summary>Account</summary>
          <div class="account-menu-popover">
            <div id="account-api-access-action-slot"></div>
          </div>
        </details>
      </header>
      <main><section class="panel"><h1>Mailbox 0</h1></section></main>
      <div id="test-root"></div>
    `;

    let keys: Array<Record<string, unknown>> = [];
    const fetch = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/api/v1/session"))
          return {
            ok: true,
            status: 200,
            json: async () => ({ csrf: "api-csrf", mailboxId: "sender-id" }),
          } as Response;
        if (url.endsWith("/api/v1/submission-profiles"))
          return {
            ok: true,
            status: 200,
            json: async () => ({
              profiles: [
                {
                  id: "mail_sandbox",
                  label: "Mail Sandbox native",
                  endpoint: "/api/v1/send",
                  payload: "mail-sandbox-v1",
                  authentication: ["Authorization: Bearer <api-key>"],
                },
                {
                  id: "smtp2go",
                  label: "SMTP2GO compatible",
                  endpoint: "/v3/email/send",
                  payload: "smtp2go-core",
                  authentication: ["X-Smtp2go-Api-Key: <api-key>"],
                },
              ],
            }),
          } as Response;
        if (url.endsWith("/api/v1/api-keys") && init?.method === "POST") {
          keys = [
            {
              id: "11111111-1111-4111-8111-111111111111",
              name: "sample-app/dev",
              created_at: "2026-09-11T07:00:00Z",
              last_used_at: null,
              revoked_at: null,
            },
          ];
          return {
            ok: true,
            status: 201,
            json: async () => ({
              ...keys[0],
              api_key: "sandbox_one-time-secret",
            }),
          } as Response;
        }
        if (url.endsWith("/api/v1/api-keys"))
          return {
            ok: true,
            status: 200,
            json: async () => ({ keys }),
          } as Response;
        throw new Error(`Unexpected fetch ${url}`);
      },
    );
    vi.stubGlobal("fetch", fetch);

    render(<ApiAccessAction />, {
      container: document.getElementById("test-root")!,
    });

    const menu = document.querySelector("details")!;
    fireEvent.click(await screen.findByRole("button", { name: "API access" }));
    expect(menu.hasAttribute("open")).toBe(false);
    expect(
      await screen.findByRole("dialog", { name: "API access" }),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("dialog", { name: "API access" })
        .classList.contains("account-drawer-panel"),
    ).toBe(true);
    expect(document.querySelector(".account-drawer-backdrop")).toBeTruthy();
    expect(screen.getByText("Generate an API key")).toBeTruthy();
    expect(screen.getByText("Choose a payload profile")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Close API access" }),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Close" })).toBeNull();
    expect(
      screen
        .getByLabelText("Payload shape")
        .classList.contains("api-profile-control"),
    ).toBe(true);
    expect(
      await screen.findByRole("option", { name: "Mail Sandbox native" }),
    ).toBeTruthy();
    expect(
      await screen.findByRole("option", { name: "SMTP2GO compatible" }),
    ).toBeTruthy();
    expect(screen.getByText(/\/api\/v1\/send/)).toBeTruthy();
    expect(screen.getByText("Authorization: Bearer <api-key>")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Key name"), {
      target: { value: "sample-app/dev" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Generate API key" }));

    await waitFor(() =>
      expect(
        fetch.mock.calls.some(
          ([url, init]) =>
            String(url).endsWith("/api/v1/api-keys") && init?.method === "POST",
        ),
      ).toBe(true),
    );
    const createCall = fetch.mock.calls.find(
      ([url, init]) =>
        String(url).endsWith("/api/v1/api-keys") && init?.method === "POST",
    );
    expect(createCall?.[1]?.headers).toMatchObject({
      "Content-Type": "application/json",
      "x-csrf-token": "api-csrf",
    });
    expect(JSON.parse(String(createCall?.[1]?.body))).toEqual({
      name: "sample-app/dev",
    });
    expect(
      await screen.findByText("API key generated — copy it now."),
    ).toBeTruthy();
    expect(await screen.findByText("sandbox_one-time-secret")).toBeTruthy();
    const existingKeys = await screen.findByRole("list");
    expect(existingKeys.textContent).toContain("sample-app/dev");
  });

  it("is not visible outside the mailbox screen", () => {
    document.body.innerHTML = `
      <header></header>
      <main><section class="panel"><h1>Mail Sandbox</h1></section></main>
      <div id="test-root"></div>
    `;
    vi.stubGlobal("fetch", vi.fn());
    render(<ApiAccessAction />, {
      container: document.getElementById("test-root")!,
    });
    expect(screen.queryByRole("button", { name: "API access" })).toBeNull();
  });
});
