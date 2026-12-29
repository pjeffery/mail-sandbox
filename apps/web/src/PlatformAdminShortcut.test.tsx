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
import { PlatformAdminShortcut } from "./PlatformAdminShortcut";

afterEach(() => {
  cleanup();
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

describe("PlatformAdminShortcut", () => {
  it("shows the dashboard button for an authorized platform administrator", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true }));
    document.body.innerHTML =
      '<div id="root"><header><details class="account-menu"><div class="account-menu-popover"><div id="platform-admin-action-slot"></div></div></details></header><main></main></div>';
    const host = document.createElement("div");
    document.body.append(host);

    render(<PlatformAdminShortcut />, { container: host });

    expect(
      await screen.findByRole("button", { name: "Platform dashboard" }),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("button", { name: "Platform dashboard" })
        .closest(".account-menu-popover"),
    ).toBeTruthy();
  });

  it("stays hidden for an ordinary mailbox and rechecks after the main screen changes", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce({ ok: false })
      .mockResolvedValue({ ok: true });
    vi.stubGlobal("fetch", fetch);
    document.body.innerHTML =
      '<div id="root"><header><details class="account-menu"><div class="account-menu-popover"><div id="platform-admin-action-slot"></div></div></details></header><main></main></div>';
    const host = document.createElement("div");
    document.body.append(host);

    render(<PlatformAdminShortcut />, { container: host });
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
    expect(
      screen.queryByRole("button", { name: "Platform dashboard" }),
    ).toBeNull();

    document.querySelector("main")!.append(document.createElement("section"));

    expect(
      await screen.findByRole("button", { name: "Platform dashboard" }),
    ).toBeTruthy();
  });
});
