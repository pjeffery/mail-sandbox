// @vitest-environment jsdom
import {
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { installClipboardFallback } from "./clipboard";

describe("clipboard fallback", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("copies text with document.execCommand outside a secure context", async () => {
    Object.defineProperty(window, "isSecureContext", {
      configurable: true,
      value: false,
    });
    const execCommand = vi.fn(() => true);
    Object.defineProperty(document, "execCommand", {
      configurable: true,
      value: execCommand,
    });

    installClipboardFallback();
    await navigator.clipboard.writeText("smtp configuration");

    expect(execCommand).toHaveBeenCalledWith("copy");
    expect(document.querySelector("textarea[aria-hidden='true']")).toBeNull();
  });

  it("keeps the native Clipboard API in a secure context", async () => {
    Object.defineProperty(window, "isSecureContext", {
      configurable: true,
      value: true,
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    installClipboardFallback();
    await navigator.clipboard.writeText("native");

    expect(writeText).toHaveBeenCalledWith("native");
  });
});
