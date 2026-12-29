import { open } from "node:fs/promises";
import {
  basename,
  resolve,
} from "node:path";
import { config } from "../../../packages/config/src/index.js";

const MAX_LINES = 500;
// Each request reads a bounded section of the existing server-selected file.
// Older offsets let operators search a large log without loading it into memory.
const SCAN_BYTES = 8 * 1024 * 1024;
const CHUNK_BYTES = 64 * 1024;
const MAX_EVENT_BYTES = 64 * 1024;
const allowedEvents = new Set([
  "smtp_connection", "smtp_connection_rate_limited", "smtp_tls_active",
  "smtp_tls_required", "smtp_auth_success", "smtp_auth_failure",
  "smtp_auth_rate_limited", "smtp_auth_unavailable", "smtp_ip_ban_created",
  "smtp_ip_banned", "smtp_message_accepted", "smtp_message_rejected",
]);

export type SmtpSecurityFilters = {
  sourceIp?: string;
  day?: string; // UTC date, matching the persistent daily history.
  before?: number; // Server file byte offset, read backwards (exclusive).
};

type SecurityEvent = {
  event: string;
  timestamp?: string;
  sourceIp?: string;
  sessionId?: string;
  code?: number;
  tls?: boolean;
  mailboxId?: string;
  captureId?: string;
  internalDeliveries?: number;
  reason?: string;
};

function parseEvent(line: Buffer, filters: SmtpSecurityFilters): SecurityEvent | null {
  if (!line.length || line.length > MAX_EVENT_BYTES) return null;
  try {
    const parsed = JSON.parse(line.toString("utf8")) as Record<string, unknown>;
    if (typeof parsed.event !== "string" || !allowedEvents.has(parsed.event))
      return null;
    if (filters.sourceIp && parsed.sourceIp !== filters.sourceIp) return null;
    if (filters.day && (
      typeof parsed.timestamp !== "string" ||
      parsed.timestamp.slice(0, 10) !== filters.day
    )) return null;
    const item: SecurityEvent = { event: parsed.event };
    for (const key of [
      "timestamp", "sourceIp", "sessionId", "mailboxId", "captureId", "reason",
    ] as const)
      if (typeof parsed[key] === "string")
        (item as Record<string, unknown>)[key] = parsed[key];
    if (typeof parsed.code === "number") item.code = parsed.code;
    if (typeof parsed.tls === "boolean") item.tls = parsed.tls;
    if (typeof parsed.internalDeliveries === "number")
      item.internalDeliveries = parsed.internalDeliveries;
    return item;
  } catch {
    return null;
  }
}

function countersFor(events: SecurityEvent[]) {
  const counters = {
    connections: 0, auth_success: 0, auth_failure: 0, rate_limited: 0,
    blocked: 0, accepted: 0, rejected: 0, tls_active: 0,
  };
  for (const event of events) {
    if (event.event === "smtp_connection") counters.connections++;
    if (event.event === "smtp_auth_success") counters.auth_success++;
    if (event.event === "smtp_auth_failure") counters.auth_failure++;
    if (event.event.endsWith("_rate_limited")) counters.rate_limited++;
    if (event.event === "smtp_ip_banned") counters.blocked++;
    if (event.event === "smtp_message_accepted") counters.accepted++;
    if (event.event === "smtp_message_rejected") counters.rejected++;
    if (event.event === "smtp_tls_active") counters.tls_active++;
  }
  return counters;
}

export async function readSmtpSecurity(
  requested?: number,
  filters: SmtpSecurityFilters = {},
  // Internal override supports isolated file tests; never sourced from HTTP query.
  configuredFile = config.SMTP_SECURITY_LOG_FILE,
) {
  const lines = Math.min(MAX_LINES, Math.max(20, requested ?? 200));
  const readAt = new Date().toISOString();
  const unavailable = (configured: boolean, message: string) => ({
    configured, available: false, fileName: configuredFile ? basename(resolve(configuredFile)) : null,
    events: [] as SecurityEvent[], counters: countersFor([]),
    hostBanVisibility: "operator-only", message, nextBefore: null as number | null,
    truncated: false, readAt,
  });
  if (!configuredFile) return unavailable(false, "No SMTP security log file is configured.");

  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(resolve(configuredFile), "r");
    const stat = await handle.stat();
    let position = Math.min(filters.before ?? stat.size, stat.size);
    let scanned = 0;
    let remainder = Buffer.alloc(0);
    const events: SecurityEvent[] = []; // Newest first while scanning.
    while (position > 0 && scanned < SCAN_BYTES && events.length < lines) {
      const length = Math.min(position, CHUNK_BYTES, SCAN_BYTES - scanned);
      position -= length;
      const chunk = Buffer.alloc(length);
      let offset = 0;
      while (offset < length) {
        const { bytesRead } = await handle.read(chunk, offset, length - offset, position + offset);
        if (!bytesRead) throw new Error("Unexpected end of SMTP security log");
        offset += bytesRead;
      }
      scanned += length;
      const joined = Buffer.concat([chunk, remainder]);
      let end = joined.length;
      for (let i = joined.length - 1; i >= 0; i--) {
        if (joined[i] !== 10) continue;
        const event = parseEvent(joined.subarray(i + 1, end), filters);
        if (event) events.push(event);
        end = i;
        if (events.length >= lines) {
          // Cursor is immediately before the line just consumed.
          position += i + 1;
          break;
        }
      }
      if (events.length < lines) remainder = Buffer.from(joined.subarray(0, end));
    }
    if (position === 0 && events.length < lines) {
      const event = parseEvent(remainder, filters);
      if (event) events.push(event);
    }
    // Callers retain previous events and request the next older byte range.
    // Appending to the file does not change an existing byte offset.
    const nextBefore = position > 0 ? position : null;
    events.reverse();
    return {
      configured: true, available: true, fileName: basename(resolve(configuredFile)),
      events, counters: countersFor(events), hostBanVisibility: "operator-only",
      message: null, truncated: nextBefore !== null, nextBefore, readAt,
    };
  } catch {
    return unavailable(true, "The configured SMTP security log is not available.");
  } finally {
    await handle?.close().catch(() => {});
  }
}
