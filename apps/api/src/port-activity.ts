import { open } from "node:fs/promises";
import { isIP } from "node:net";
import {
  dirname,
  join,
} from "node:path";
import { config } from "../../../packages/config/src/index.js";

export const monitoredPorts = [2525, 993, 18080] as const;
export type MonitoredPort = typeof monitoredPorts[number];
export type PortActivityFilter = {
  port?: MonitoredPort;
  sourceIp?: string;
  day?: string;
  event?: string;
  limit?: number;
  offset?: number;
};

const SOURCES = [
  { port: 2525, service: "smtp", file: "smtp-2525.jsonl" },
  { port: 993, service: "imaps", file: "imaps-993.jsonl" },
  { port: 18080, service: "api", file: "api-18080.jsonl" },
] as const;
const MAX_BYTES_PER_PORT = 2 * 1024 * 1024;
const MAX_EVENT_LINE = 8 * 1024;
const EVENT_NAME = /^[a-z][a-z0-9_]{0,63}$/;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$/;
const SESSION_ID = /^[a-zA-Z0-9+/_=-]{1,100}$/;

type PortEvent = {
  timestamp: string;
  service: "smtp" | "imaps" | "api";
  port: MonitoredPort;
  event: string;
  sourceIp?: string;
  status?: number;
  tls?: boolean;
  sessionId?: string;
};

function safeEvent(line: string, service: PortEvent["service"], port: MonitoredPort): PortEvent | null {
  if (Buffer.byteLength(line) > MAX_EVENT_LINE) return null;
  try {
    const src = JSON.parse(line) as Record<string, unknown>;
    if (!src || typeof src !== "object" || Array.isArray(src)) return null;
    if (typeof src.timestamp !== "string" || !ISO_TIME.test(src.timestamp)) return null;
    if (src.service !== service || src.port !== port) return null;
    if (typeof src.event !== "string" || !EVENT_NAME.test(src.event)) return null;
    const event: PortEvent = {
      timestamp: src.timestamp, service, port, event: src.event,
    };
    if (typeof src.source_ip === "string" && isIP(src.source_ip))
      event.sourceIp = src.source_ip;
    if (typeof src.status === "number" && Number.isInteger(src.status) &&
        src.status >= 100 && src.status <= 599) event.status = src.status;
    if (typeof src.tls === "boolean") event.tls = src.tls;
    if (typeof src.session_id === "string" && SESSION_ID.test(src.session_id))
      event.sessionId = src.session_id;
    return event;
  } catch {
    return null;
  }
}

async function collectPort(
  source: typeof SOURCES[number],
  baseDir: string,
): Promise<{ events: PortEvent[]; available: boolean; truncated: boolean }> {
  const events: PortEvent[] = [];
  let budget = MAX_BYTES_PER_PORT;
  let available = false;
  let truncated = false;
  // Current file, then newest to oldest rotations. Paths are server-selected.
  for (const suffix of ["", ".1", ".2", ".3", ".4"]) {
    if (budget <= 0) {
      truncated = true;
      break;
    }
    let file: Awaited<ReturnType<typeof open>> | undefined;
    try {
      file = await open(join(baseDir, source.file + suffix), "r");
      const stat = await file.stat();
      if (!stat.isFile()) continue;
      available = true;
      const length = Math.min(stat.size, budget);
      const start = stat.size - length;
      const buffer = Buffer.alloc(length);
      let read = 0;
      while (read < length) {
        const result = await file.read(buffer, read, length - read, start + read);
        if (!result.bytesRead) break;
        read += result.bytesRead;
      }
      budget -= read;
      let lines = buffer.subarray(0, read).toString("utf8").split("\n");
      if (start > 0) {
        lines = lines.slice(1); // Discard incomplete leading record.
        truncated = true;
      }
      for (const line of lines) {
        const event = safeEvent(line, source.service, source.port);
        if (event) events.push(event);
      }
    } catch (error) {
      if (!(error instanceof Error && "code" in error &&
            (error as NodeJS.ErrnoException).code === "ENOENT")) throw error;
    } finally {
      await file?.close().catch(() => {});
    }
  }
  return { events, available, truncated };
}

/**
 * Read an explicitly allowlisted, bounded sample of the sanitised collector's files.
 * Never accepts a browser-selected file path. No credentials, payloads or request URLs.
 */
export async function readPortActivity(
  filters: PortActivityFilter = {},
  baseDir = join(dirname(config.SMTP_SECURITY_LOG_FILE || "/security-logs/smtp-security.log"), "port-observer"),
) {
  const sources = SOURCES.filter((source) => !filters.port || source.port === filters.port);
  const results = await Promise.all(sources.map((source) => collectPort(source, baseDir)));
  const all = results.flatMap((result) => result.events);
  all.sort((a, b) => b.timestamp.localeCompare(a.timestamp) ||
    b.port - a.port || a.event.localeCompare(b.event));
  const filtered = all.filter((item) =>
    (!filters.sourceIp || item.sourceIp === filters.sourceIp) &&
    (!filters.day || item.timestamp.slice(0, 10) === filters.day) &&
    (!filters.event || item.event.includes(filters.event.toLowerCase())));
  const offset = Math.min(5000, Math.max(0, filters.offset ?? 0));
  const limit = Math.min(200, Math.max(10, filters.limit ?? 100));
  const summary = sources.map((source, index) => {
    const events = results[index].events;
    return {
      port: source.port,
      service: source.service,
      available: results[index].available,
      sampledEvents: events.length,
      latest: events.reduce<string | null>((latest, item) =>
        !latest || item.timestamp > latest ? item.timestamp : latest, null),
      truncated: results[index].truncated,
    };
  });
  return {
    available: summary.some((item) => item.available),
    events: filtered.slice(offset, offset + limit),
    hasMore: filtered.length > offset + limit,
    nextOffset: filtered.length > offset + limit ? offset + limit : null,
    totalMatching: filtered.length,
    summary,
    sampleLimited: results.some((item) => item.truncated),
    message: summary.every((item) => !item.available)
      ? "No port observer logs are available on this server." : null,
    readAt: new Date().toISOString(),
  };
}
