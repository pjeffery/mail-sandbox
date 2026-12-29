function legacyWriteText(text: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const active = document.activeElement as HTMLElement | null;
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.setAttribute("aria-hidden", "true");
    textarea.style.position = "fixed";
    textarea.style.left = "-9999px";
    textarea.style.top = "0";
    textarea.style.opacity = "0";

    try {
      document.body.appendChild(textarea);
      textarea.focus({ preventScroll: true });
      textarea.select();
      textarea.setSelectionRange(0, textarea.value.length);
      if (!document.execCommand("copy"))
        throw new Error("Browser declined clipboard copy");
      resolve();
    } catch (error) {
      reject(error);
    } finally {
      textarea.remove();
      active?.focus?.({ preventScroll: true });
    }
  });
}

/**
 * Clipboard.writeText requires a secure context in normal browsers. Development-Host's
 * development UI is intentionally served over LAN HTTP, so install the old
 * selection/copy path only when the secure Clipboard API cannot be used.
 *
 * The fallback still runs synchronously from the user's click handler, which is
 * required by browsers that gate copy operations on user activation.
 */
export function installClipboardFallback() {
  if (window.isSecureContext && "clipboard" in navigator) return;

  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      writeText: legacyWriteText,
    },
  });
}
