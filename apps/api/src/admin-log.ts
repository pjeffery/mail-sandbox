import { open } from "node:fs/promises";
import {
  basename,
  resolve,
} from "node:path";
import { config } from "../../../packages/config/src/index.js";

// Deliberately mirrors ShortLink's accepted Platform Admin log-view limits and
// server-owned-path model rather than creating a Mail Sandbox-specific design.
const MAX_LOG_LINES = 500;
const MAX_LOG_BYTES = 256 * 1024;

export type AdminLogView = {
  configured: boolean;
  available: boolean;
  fileName: string | null;
  lines: string[];
  truncated: boolean;
  message: string | null;
  readAt: string;
};

/**
 * Defence-in-depth redaction for the administrator log viewer. Application logging
 * should already avoid secrets; this protects common assignment/bearer forms if a
 * dependency or future diagnostic accidentally writes one.
 */
export function redactLogLine(line: string) {
  let redacted = line.replace(
    /(\bauthorization\s*["']?\s*[:=]\s*)Bearer\s+[A-Za-z0-9._~+/=-]+/gi,
    "$1Bearer <redacted>",
  );
  redacted = redacted.replace(
    /(\bauthorization\s*["']?\s*[:=]\s*)(?!Bearer <redacted>)[^\r\n,}]+/gi,
    "$1<redacted>",
  );
  redacted = redacted.replace(
    /(["']?)(password|token|secret|cookie)\1(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)/gi,
    (_match, quote: string, key: string, separator: string) =>
      `${quote}${key}${quote}${separator}<redacted>`,
  );
  return redacted.replace(
    /(\bBearer\s+)[A-Za-z0-9._~+/=-]+/gi,
    "$1<redacted>",
  );
}

/** Read a bounded tail from the one server-selected log path. */
export async function readAdminLog(requested?: number): Promise<AdminLogView> {
  const lines = Math.min(MAX_LOG_LINES, Math.max(20, requested ?? 200));
  const readAt = new Date().toISOString();
  if (!config.ADMIN_LOG_FILE)
    return {
      configured: false,
      available: false,
      fileName: null,
      lines: [],
      truncated: false,
      message: "No administrator log file is configured.",
      readAt,
    };

  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    const path = resolve(config.ADMIN_LOG_FILE);
    handle = await open(path, "r");
    const stat = await handle.stat();
    const start = Math.max(0, stat.size - MAX_LOG_BYTES);
    const length = stat.size - start;
    const buffer = Buffer.alloc(length);
    let offset = 0;
    while (offset < length) {
      const result = await handle.read(buffer, offset, length - offset, start + offset);
      if (!result.bytesRead) break;
      offset += result.bytesRead;
    }

    let allLines = buffer
      .subarray(0, offset)
      .toString("utf8")
      .replace(/\r\n/g, "\n")
      .split("\n");
    if (start > 0 && allLines.length) allLines = allLines.slice(1);
    const populated = allLines.filter((line) => line.length > 0);
    const tail = populated.slice(-lines).map(redactLogLine);
    return {
      configured: true,
      available: true,
      fileName: basename(path),
      lines: tail,
      truncated: start > 0 || populated.length > lines,
      message: null,
      readAt,
    };
  } catch (error) {
    const path = resolve(config.ADMIN_LOG_FILE);
    const missing =
      error instanceof Error &&
      "code" in error &&
      (error as NodeJS.ErrnoException).code === "ENOENT";
    return {
      configured: true,
      available: false,
      fileName: basename(path),
      lines: [],
      truncated: false,
      message: missing
        ? "The configured log file is not available."
        : "The configured log file could not be read.",
      readAt,
    };
  } finally {
    await handle?.close().catch(() => {});
  }
}
