// @vitest-environment jsdom
import React, { useState } from "react";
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
import { ProfileDialog } from "./ProfileDialog";
import {
  clearCsrf,
  setCsrf,
} from "./mailbox-client";

afterEach(() => {
  cleanup();
  clearCsrf();
  vi.restoreAllMocks();
});

describe("profile dialog", () => {
  it("updates profile details and changes the shared web/SMTP credential", async () => {
    setCsrf("profile-csrf");
    const fetch = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/api/v1/me") && init?.method === "PATCH")
          return {
            ok: true,
            status: 200,
            json: async () => ({
              id: "account-id",
              email: "sonya_windler@shortlink.internal",
              firstName: "Sonya",
              lastName: "Windsor",
            }),
          } as Response;
        if (url.endsWith("/api/v1/me/password") && init?.method === "POST")
          return {
            ok: true,
            status: 200,
            json: async () => ({ changed: true }),
          } as Response;
        throw new Error(`Unexpected fetch ${url}`);
      },
    );
    vi.stubGlobal("fetch", fetch);
    const updated = vi.fn();

    render(
      <ProfileDialog
        open
        user={{
          id: "account-id",
          email: "sonya_windler@shortlink.internal",
          firstName: "Sonya",
          lastName: "Windler",
        }}
        onClose={() => {}}
        onUpdated={updated}
      />,
    );

    expect(screen.getByRole("dialog", { name: "Profile" })).toBeTruthy();
    const email = screen.getByLabelText("Email address") as HTMLInputElement;
    expect(email.readOnly).toBe(true);
    expect(email.closest(".profile-readonly-input")).toBeTruthy();
    expect(screen.getByText("Fixed")).toBeTruthy();
    expect(
      screen.getByText(
        "This address is fixed for this mailbox and can't be changed here.",
      ),
    ).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Last name"), {
      target: { value: "Windsor" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(updated).toHaveBeenCalledOnce());
    expect(
      fetch.mock.calls.some(
        ([url, init]) =>
          String(url).endsWith("/api/v1/me") &&
          init?.method === "PATCH" &&
          (init.headers as Record<string, string>)["x-csrf-token"] ===
            "profile-csrf",
      ),
    ).toBe(true);

    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "current-value-example" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "a-new-value-with-12-plus" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "a-new-value-with-12-plus" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect(
      await screen.findByText(/web and SMTP password are now updated/i),
    ).toBeTruthy();
    const credentialCall = fetch.mock.calls.find(
      ([url, init]) =>
        String(url).endsWith("/api/v1/me/password") && init?.method === "POST",
    );
    expect(credentialCall).toBeTruthy();
    expect(JSON.parse(String(credentialCall?.[1]?.body))).toEqual({
      currentPassword: "current-value-example",
      newPassword: "a-new-value-with-12-plus",
    });
  });

  it("rejects a mismatched confirmation before making a request", async () => {
    setCsrf("profile-csrf");
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);

    render(
      <ProfileDialog
        open
        user={{
          id: "account-id",
          email: "sonya_windler@shortlink.internal",
          firstName: "Sonya",
          lastName: "Windler",
        }}
        onClose={() => {}}
        onUpdated={() => {}}
      />,
    );

    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "current-value-example" },
    });
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "a-new-value-with-12-plus" },
    });
    fireEvent.change(screen.getByLabelText("Confirm new password"), {
      target: { value: "something-else-entirely" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect((await screen.findByRole("alert")).textContent).toContain(
      "New password and confirmation do not match.",
    );
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("compact password visibility toggles", () => {
  it("shows and hides each password independently with an announced pressed state", () => {
    render(
      <ProfileDialog
        open
        user={{
          id: "test-id",
          email: "person@example.test",
          firstName: "Alex",
          lastName: "Smith",
        }}
        onClose={() => {}}
        onUpdated={() => {}}
      />,
    );
    for (const name of [
      "Current password",
      "New password",
      "Confirm new password",
    ]) {
      const input = screen.getByLabelText(name) as HTMLInputElement;
      fireEvent.change(input, {
        target: { value: `example-value-for-${name}` },
      });
      const show = screen.getByRole("button", {
        name: `Show ${name.toLowerCase()}`,
      });
      expect(show.getAttribute("aria-pressed")).toBe("false");
      fireEvent.click(show);
      expect(input.type).toBe("text");
      expect(input.value).toBe(`example-value-for-${name}`);
      const hide = screen.getByRole("button", {
        name: `Hide ${name.toLowerCase()}`,
      });
      expect(hide.getAttribute("aria-pressed")).toBe("true");
      fireEvent.click(hide);
      expect(input.type).toBe("password");
      expect(input.value).toBe(`example-value-for-${name}`);
      expect(
        screen
          .getByRole("button", { name: `Show ${name.toLowerCase()}` })
          .getAttribute("aria-pressed"),
      ).toBe("false");
    }
  });
});

describe("profile right-side drawer interactions", () => {
  const user = {
    id: "account-id",
    email: "account@example.test",
    firstName: "Alex",
    lastName: "Smith",
  };
  function Harness() {
    const [open, setOpen] = useState(false);
    return (
      <>
        <button onClick={() => setOpen(true)}>Open account profile</button>
        <ProfileDialog
          open={open}
          user={user}
          onClose={() => setOpen(false)}
          onUpdated={() => {}}
        />
      </>
    );
  }

  it("uses the shared drawer, focus-traps Tab, Escape dismisses, and returns focus", async () => {
    render(<Harness />);
    const trigger = screen.getByRole("button", {
      name: "Open account profile",
    });
    trigger.focus();
    fireEvent.click(trigger);
    const panel = screen.getByRole("dialog", { name: "Profile" });
    expect(panel.classList.contains("account-drawer-panel")).toBe(true);
    expect(document.querySelector(".account-drawer-backdrop")).toBeTruthy();
    expect(document.body.classList.contains("account-drawer-open")).toBe(true);
    const close = screen.getByRole("button", { name: "Close profile" });
    expect(document.activeElement).toBe(close);
    const focusables = Array.from(
      panel.querySelectorAll<HTMLElement>(
        "button:not([disabled]), input:not([disabled])",
      ),
    );
    const last = focusables[focusables.length - 1];
    last.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(last);
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: "Profile" })).toBeNull(),
    );
    expect(document.body.classList.contains("account-drawer-open")).toBe(false);
    expect(document.activeElement).toBe(trigger);
  });

  it("dismisses via backdrop and uses one X close control", async () => {
    render(<Harness />);
    fireEvent.click(
      screen.getByRole("button", { name: "Open account profile" }),
    );
    expect(
      screen
        .getByRole("button", { name: "Close profile" })
        .querySelector("svg"),
    ).toBeTruthy();
    fireEvent.mouseDown(document.querySelector(".account-drawer-backdrop")!);
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: "Profile" })).toBeNull(),
    );
  });
});
