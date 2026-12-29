// @vitest-environment jsdom
import {
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  act,
  cleanup,
  renderHook,
} from "@testing-library/react";
import {
  api,
  type Message,
} from "./mailbox-client";
import { useNewMailNotifications } from "./useNewMailNotifications";

vi.mock("./mailbox-client", () => ({ api: vi.fn() }));

const mail = (id: string): Message => ({
  id,
  subject: "Subject " + id,
  from_header: "Sender <sender@shortlink.internal>",
  mail_from: "sender@shortlink.internal",
}) as Message;

async function flush() {
  await act(async () => {
    await Promise.resolve();
  });
}

async function advance(ms = 3000) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.resetAllMocks();
});

describe("authenticated in-app new mail", () => {
  it("baselines existing Inbox on sign-in, then deduplicates polling and batches arrivals", async () => {
    vi.useFakeTimers();
    let inbox = [mail("existing")];
    vi.mocked(api).mockImplementation(async () => ({
      messages: inbox,
      total: inbox.length,
    }));
    const { result } = renderHook(() => useNewMailNotifications("account-A", true));
    await flush();
    expect(result.current.toast).toBeNull();
    expect(result.current.pendingCount).toBe(0);

    inbox = [mail("incoming"), mail("existing")];
    await advance();
    expect(result.current.toast?.count).toBe(1);
    expect(result.current.toast?.latest.id).toBe("incoming");
    expect(result.current.pendingCount).toBe(1);
    await advance();
    expect(result.current.pendingCount).toBe(1);

    inbox = [mail("another"), mail("third"), ...inbox];
    await advance();
    expect(result.current.toast?.count).toBe(2);
    expect(result.current.toast?.latest.id).toBe("another");
    expect(result.current.pendingCount).toBe(3);

    await advance(5000);
    expect(result.current.toast).toBeNull();
    expect(result.current.pendingCount).toBe(3);
    act(() => result.current.acknowledge("another"));
    expect(result.current.pendingCount).toBe(2);
    act(() => result.current.acknowledge());
    expect(result.current.pendingCount).toBe(0);
  });

  it("dismisses only toast, and acknowledges the opened latest item", async () => {
    vi.useFakeTimers();
    let inbox = [mail("old")];
    vi.mocked(api).mockImplementation(async () => ({ messages: inbox }));
    const { result } = renderHook(() => useNewMailNotifications("account-A", true));
    await flush();
    inbox = [mail("new"), ...inbox];
    await advance();
    act(() => result.current.dismiss());
    expect(result.current.toast).toBeNull();
    expect(result.current.pendingCount).toBe(1);
    act(() => result.current.acknowledge("new"));
    expect(result.current.pendingCount).toBe(0);
  });

  it("does not poll before sign-in or when document is hidden", async () => {
    vi.useFakeTimers();
    vi.mocked(api).mockResolvedValue({ messages: [] });
    const { rerender, result } = renderHook(
      ({ id, enabled }) => useNewMailNotifications(id, enabled),
      { initialProps: { id: "account-A", enabled: false } },
    );
    await flush();
    expect(api).not.toHaveBeenCalled();
    rerender({ id: "account-A", enabled: true });
    await flush();
    expect(api).toHaveBeenCalledTimes(1);
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    await advance();
    expect(api).toHaveBeenCalledTimes(1);
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    await advance();
    expect(api).toHaveBeenCalledTimes(2);
    expect(result.current.pendingCount).toBe(0);
  });

  it("isolates accounts and ignores an in-flight response after logout", async () => {
    vi.useFakeTimers();
    let inbox = [mail("baseline")];
    vi.mocked(api).mockImplementation(async () => ({ messages: inbox }));
    const { result, rerender } = renderHook(
      ({ id, enabled }) => useNewMailNotifications(id, enabled),
      { initialProps: { id: "account-A", enabled: true } },
    );
    await flush();
    inbox = [mail("new"), ...inbox];
    await advance();
    expect(result.current.pendingCount).toBe(1);

    rerender({ id: "account-B", enabled: true });
    await flush();
    expect(result.current.pendingCount).toBe(0);
    expect(result.current.toast).toBeNull();
    rerender({ id: "account-B", enabled: false });
    await flush();
    expect(result.current.pendingCount).toBe(0);
    expect(result.current.toast).toBeNull();

    let release!: (value: unknown) => void;
    vi.mocked(api).mockImplementationOnce(
      () => new Promise((resolve) => { release = resolve; }) as ReturnType<typeof api>,
    );
    rerender({ id: "account-C", enabled: true });
    await flush();
    rerender({ id: "account-C", enabled: false });
    await flush();
    await act(async () => release({ messages: [mail("leaked")] }));
    expect(result.current.pendingCount).toBe(0);
    expect(result.current.toast).toBeNull();
  });

  it("does not establish a baseline on a failed request", async () => {
    vi.useFakeTimers();
    vi.mocked(api)
      .mockRejectedValueOnce(new Error("Temporary outage"))
      .mockResolvedValueOnce({ messages: [mail("already-there")] })
      .mockResolvedValue({ messages: [mail("fresh"), mail("already-there")] });
    const { result } = renderHook(() => useNewMailNotifications("account-A", true));
    await flush();
    await advance();
    expect(result.current.pendingCount).toBe(0);
    await advance();
    expect(result.current.pendingCount).toBe(1);
    expect(result.current.toast?.latest.id).toBe("fresh");
  });
});
