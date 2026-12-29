// @vitest-environment jsdom
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

// Load the same public ESM file shipped to /platform without importing from
// Vite's reserved public directory (which is deliberately blocked by Vite).
const source = await readFile(resolve(process.cwd(), "public/platform-new-mail.js"), "utf8");
const { startPlatformNewMail } = await import(/* @vite-ignore */ 
  "data:text/javascript;base64," + Buffer.from(source).toString("base64"));

function mail(id) {
  return { id, subject: "Subject " + id, from_header: "Sender <sender@example.test>" };
}

function mount() {
  document.body.innerHTML = `
    <header class="app-header">
      <details class="account-menu">
        <summary aria-label="Platform administrator account menu">
          <span id="platform-new-mail-count" hidden></span>
        </summary>
      </details>
    </header>
    <aside id="platform-new-mail-toast" hidden role="status" aria-live="polite">
      <strong id="platform-new-mail-heading"></strong>
      <span id="platform-new-mail-details"></span>
      <button id="platform-new-mail-view">View</button>
      <button id="platform-new-mail-dismiss" aria-label="Dismiss new mail notification">Dismiss</button>
    </aside>`;
}

async function tick(time = 3000) {
  await vi.advanceTimersByTimeAsync(time);
}

beforeEach(() => {
  vi.useFakeTimers();
  Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
  mount();
});

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

describe("Platform Dashboard in-page new mail", () => {
  it("does not notify on initial Inbox load and alerts only on new own-mailbox IDs", async () => {
    let messages = [mail("old")];
    const request = vi.fn(async () => ({ messages }));
    const navigate = vi.fn();
    const stop = startPlatformNewMail({
      mailboxId: "admin-A", request, document, window, navigate,
    });
    await tick(0);
    expect(document.getElementById("platform-new-mail-toast").hidden).toBe(true);
    expect(document.getElementById("platform-new-mail-count").hidden).toBe(true);
    expect(request).toHaveBeenCalledWith("/messages?folder=inbox&page=1&limit=100");

    messages = [mail("new-1"), mail("old")];
    await tick();
    expect(document.getElementById("platform-new-mail-heading").textContent).toBe("New email received");
    expect(document.getElementById("platform-new-mail-details").textContent).toContain("Subject new-1");
    expect(document.getElementById("platform-new-mail-count").textContent).toBe("1");
    await tick();
    expect(document.getElementById("platform-new-mail-count").textContent).toBe("1");
    messages = [mail("new-3"), mail("new-2"), ...messages];
    await tick();
    expect(document.getElementById("platform-new-mail-heading").textContent).toBe("2 new emails received");
    expect(document.getElementById("platform-new-mail-count").textContent).toBe("3");

    await tick(5000);
    expect(document.getElementById("platform-new-mail-toast").hidden).toBe(true);
    expect(document.getElementById("platform-new-mail-count").hidden).toBe(false);
    document.getElementById("platform-new-mail-view").click();
    expect(navigate).toHaveBeenCalledWith("/?openMessage=new-3");
    stop();
  });

  it("keeps the indicator on dismiss, clears on avatar opening, and stops cleanly", async () => {
    let messages = [];
    const request = vi.fn(async () => ({ messages }));
    const stop = startPlatformNewMail({ mailboxId: "admin-A", request, document, window });
    await tick(0);
    messages = [mail("one")];
    await tick();
    document.getElementById("platform-new-mail-dismiss").click();
    expect(document.getElementById("platform-new-mail-toast").hidden).toBe(true);
    expect(document.getElementById("platform-new-mail-count").hidden).toBe(false);
    document.querySelector("details.account-menu > summary").click();
    expect(document.getElementById("platform-new-mail-count").hidden).toBe(true);
    stop();
    expect(document.getElementById("platform-new-mail-toast").hidden).toBe(true);
    await tick(9000);
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("never runs before verified identity and ignores a late response after stop", async () => {
    const request = vi.fn();
    const noSession = startPlatformNewMail({ mailboxId: "", request, document, window });
    await tick();
    noSession();
    expect(request).not.toHaveBeenCalled();

    let resolve;
    request.mockImplementationOnce(() => new Promise((r) => { resolve = r; }));
    const stop = startPlatformNewMail({ mailboxId: "admin-A", request, document, window });
    await tick(0);
    stop();
    resolve({ messages: [mail("stale")] });
    await tick(0);
    expect(document.getElementById("platform-new-mail-count").hidden).toBe(true);
  });

  it("does not baseline a failed poll, and pauses while tab is hidden", async () => {
    const request = vi.fn()
      .mockRejectedValueOnce(new Error("503"))
      .mockResolvedValueOnce({ messages: [mail("existing")] })
      .mockResolvedValue({ messages: [mail("fresh"), mail("existing")] });
    const stop = startPlatformNewMail({ mailboxId: "admin-A", request, document, window });
    await tick(0);
    await tick();
    expect(document.getElementById("platform-new-mail-count").hidden).toBe(true);
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    await tick();
    expect(request).toHaveBeenCalledTimes(2);
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "visible" });
    document.dispatchEvent(new Event("visibilitychange"));
    await tick(0);
    expect(document.getElementById("platform-new-mail-count").textContent).toBe("1");
    stop();
  });
});
