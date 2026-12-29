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
} from "@testing-library/react";
import { App } from "./App";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  localStorage.clear();
  delete document.documentElement.dataset.theme;
});

describe("signed-in user header", () => {
  it("shows the current user's name and keeps it visible in every theme", async () => {
    const fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/session"))
        return {
          ok: true,
          status: 200,
          json: async () => ({ csrf: "csrf", mailboxId: "account-id" }),
        } as Response;
      if (url.endsWith("/api/v1/me"))
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: "account-id",
            email: "kay.lemke-damore@freemail.example",
            firstName: "Kay",
            lastName: "Lemke-D'Amore",
          }),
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
          json: async () => ({ domains: ["freemail.example"] }),
        } as Response;
      if (url.includes("/api/v1/messages"))
        return {
          ok: true,
          status: 200,
          json: async () => ({ messages: [], total: 0 }),
        } as Response;
      throw new Error(`Unexpected fetch ${url}`);
    });
    vi.stubGlobal("fetch", fetch);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    render(<App />);

    const identity = await screen.findByLabelText(
      "Signed in as Kay Lemke-D'Amore",
    );
    expect(identity.textContent).toContain("Kay Lemke-D'Amore");
    expect(identity.getAttribute("title")).toBe(
      "kay.lemke-damore@freemail.example",
    );

    const accountMenu = screen.getByLabelText(
      "Account menu for Kay Lemke-D'Amore",
    );
    expect(accountMenu.querySelector(".viewer-avatar")?.textContent).toBe("KL");
    fireEvent.click(accountMenu);
    const accountDetails = accountMenu.closest("details");
    expect(accountDetails?.hasAttribute("open")).toBe(true);
    fireEvent.pointerDown(document.body);
    expect(accountDetails?.hasAttribute("open")).toBe(false);
    fireEvent.click(accountMenu);
    expect(accountDetails?.hasAttribute("open")).toBe(true);
    const emailCopy = screen.getByRole("button", {
      name: "Copy email address kay.lemke-damore@freemail.example",
    });
    expect(accountDetails?.textContent).toContain(
      "kay.lemke-damore@freemail.example",
    );
    const visibleEmail = accountDetails?.querySelector(".account-email-text");
    expect(visibleEmail?.textContent).toBe("");
    expect(visibleEmail?.getAttribute("data-email")).toBe(
      "kay.lemke-damore@freemail.example",
    );
    expect(accountDetails?.querySelector(".account-email-row a")).toBeNull();
    fireEvent.click(emailCopy);
    expect(writeText).toHaveBeenCalledWith("kay.lemke-damore@freemail.example");
    expect(
      await screen.findByRole("button", { name: "Email address copied" }),
    ).toBeTruthy();
    expect(
      accountDetails?.querySelector('a[href="/release-notes.html"]'),
    ).toBeTruthy();
    expect(
      Array.from(accountDetails?.querySelectorAll("button") ?? []).some(
        (button) => button.textContent?.trim() === "Sign out",
      ),
    ).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Profile" }));
    expect(await screen.findByRole("dialog", { name: "Profile" })).toBeTruthy();
    expect(
      (screen.getByLabelText("Email address") as HTMLInputElement).value,
    ).toBe("kay.lemke-damore@freemail.example");
    fireEvent.click(screen.getByRole("button", { name: "Close profile" }));

    expect(screen.getByLabelText("Theme selector")).toBeTruthy();
    for (const [name, value] of [
      ["Forest", "forest"],
      ["Midnight", "midnight"],
      ["Parchment", "parchment"],
      ["Studio", "studio"],
      ["Control", "control"],
    ]) {
      const button = screen.getByRole("button", { name });
      fireEvent.click(button);
      expect(document.documentElement.dataset.theme).toBe(value);
      expect(button.getAttribute("aria-pressed")).toBe("true");
      expect(
        screen.getByLabelText("Signed in as Kay Lemke-D'Amore"),
      ).toBeTruthy();
    }
  });
});
