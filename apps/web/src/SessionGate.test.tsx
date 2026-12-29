// @vitest-environment jsdom
import {
  act,
  cleanup,
  render,
  screen,
} from "@testing-library/react";
import {
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  api,
  resetSessionBinding,
  setCsrf,
} from "./mailbox-client";
import { SessionGate } from "./SessionGate";

const reply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status });

afterEach(() => {
  cleanup();
  resetSessionBinding();
  vi.unstubAllGlobals();
});

describe("SessionGate", () => {
  it("removes account content when another session takes over, and stays closed", async () => {
    const fetch = vi.fn().mockResolvedValue(reply(403, { error: "Session changed" }));
    vi.stubGlobal("fetch", fetch);
    setCsrf("page-a");
    render(<SessionGate><p>Account A mail</p></SessionGate>);
    await act(async () => {
      await api("/messages").catch(() => {});
    });
    expect(screen.queryByText("Account A mail")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("changed in another window");
    await expect(api("/messages", { method: "DELETE" })).rejects.toThrow("changed");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("discards a delayed response that arrives after the session ended", async () => {
    let release!: (value: Response) => void;
    vi.stubGlobal("fetch", vi.fn()
      .mockImplementationOnce(() => new Promise<Response>((resolve) => { release = resolve; }))
      .mockResolvedValueOnce(reply(401, { error: "Session expired" })));
    setCsrf("page-a");
    render(<SessionGate><p>Account A mail</p></SessionGate>);
    const delayed = api("/messages");
    const rejected = expect(delayed).rejects.toThrow("ended");
    await act(async () => {
      await api("/me").catch(() => {});
      release(reply(200, { messages: [] }));
    });
    await rejected;
    expect(screen.getByRole("alert").textContent).toContain("has ended");
  });

  it("leaves a signed-out page alone", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(reply(401, { error: "Sign in required" })));
    render(<SessionGate><p>Landing</p></SessionGate>);
    await act(async () => {
      await api("/session").catch(() => {});
    });
    expect(screen.getByText("Landing")).toBeTruthy();
  });
});
