// @vitest-environment jsdom
import React from "react";
import {
  afterEach,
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
import { ProviderSimulationAction } from "./ProviderSimulationAction";

afterEach(() => {
  cleanup();
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

it("separates simulation access, shows a credential once, and never places it in activity", async () => {
  document.body.innerHTML = `<header><details class="account-menu" open>
    <summary>Account</summary><div id="account-provider-simulation-slot"></div></details></header>
    <div id="testing-root"></div>`;
  let issued = false;
  const calls: Array<{ url: string; method: string }> = [];
  const answer = (body: unknown, status = 200) =>
    ({
      status,
      ok: status >= 200 && status < 300,
      json: async () => body,
    }) as Response;
  const fetch = vi.fn(
    async (urlValue: RequestInfo | URL, init?: RequestInit) => {
      const url = String(urlValue);
      calls.push({ url, method: init?.method || "GET" });
      if (url.endsWith("/api/v1/session"))
        return answer({ csrf: "simulation-csrf" });
      if (url.endsWith("/api/v1/provider-simulator") && !init?.method)
        return answer({
          settings: { api_enabled: true, smtp_enabled: false },
          credentials: issued
            ? [
                {
                  id: "11111111-1111-4111-8111-111111111111",
                  name: "outage",
                  transport: "api",
                  mode: "unavailable",
                  created_at: "2026-10-10T02:00:00Z",
                  revoked_at: null,
                },
              ]
            : [],
          modes: {
            api: ["accepted", "unavailable", "rate_limited"],
            smtp: ["accepted", "unavailable"],
          },
        });
      if (url.includes("/api/v1/provider-simulator/events"))
        return answer({
          events: [
            {
              id: "19",
              credential_id: "11111111-1111-4111-8111-111111111111",
              credential_name: "outage",
              transport: "api",
              mode: "unavailable",
              outcome: "simulated_unavailable",
              created_at: "2026-10-10T02:30:00Z",
              captured_message_id: null,
            },
          ],
          nextBefore: null,
        });
      if (
        url.endsWith("/api/v1/provider-simulator/credentials") &&
        init?.method === "POST"
      ) {
        expect(init.headers).toMatchObject({
          "x-csrf-token": "simulation-csrf",
        });
        expect(JSON.parse(String(init.body))).toMatchObject({
          name: "outage",
          transport: "api",
          mode: "unavailable",
        });
        issued = true;
        return answer(
          {
            id: "11111111-1111-4111-8111-111111111111",
            credential: "sandbox_sim_api_one_time_secret",
          },
          201,
        );
      }
      throw new Error(`Unexpected request ${url} ${init?.method}`);
    },
  );
  vi.stubGlobal("fetch", fetch);
  render(<ProviderSimulationAction />, {
    container: document.getElementById("testing-root")!,
  });
  fireEvent.click(
    await screen.findByRole("button", { name: "Provider simulation" }),
  );
  expect(await screen.findByText(/API:/)).toBeTruthy();
  expect(
    screen
      .getByRole("dialog", { name: "Provider simulation" })
      .classList.contains("account-drawer-panel"),
  ).toBe(true);
  expect(screen.getByText(/Simulated:/)).toBeTruthy();
  expect(screen.queryByText("sandbox_sim_api_one_time_secret")).toBeNull();
  expect(
    screen
      .getByRole("button", { name: "Issue simulation credential" })
      .hasAttribute("disabled"),
  ).toBe(true);
  fireEvent.change(screen.getByLabelText("Simulation credential name"), {
    target: { value: "outage" },
  });
  fireEvent.change(screen.getByLabelText("Simulation scenario"), {
    target: { value: "unavailable" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Issue simulation credential" }),
  );
  await waitFor(() =>
    expect(
      (screen.getByLabelText("New simulation credential") as HTMLInputElement)
        .value,
    ).toBe("sandbox_sim_api_one_time_secret"),
  );
  expect(
    (screen.getByLabelText("New simulation credential") as HTMLInputElement)
      .type,
  ).toBe("password");
  fireEvent.click(
    screen.getByRole("button", { name: "Close provider simulation" }),
  );
  expect(screen.queryByLabelText("New simulation credential")).toBeNull();
  fireEvent.click(
    await screen.findByRole("button", { name: "Provider simulation" }),
  );
  await screen.findByText("Existing simulation credentials");
  expect(screen.queryByLabelText("New simulation credential")).toBeNull();
  expect(
    calls.filter((call) => call.url.endsWith("/api/v1/api-keys")),
  ).toHaveLength(0);
  vi.unstubAllGlobals();
});
