import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  writeFile,
  rm,
} from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { readSmtpSecurity } from "../apps/api/src/smtp-security.js";

test("SMTP security reads older events by IP and UTC day, without losing earlier events", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sandbox-smtp-history-"));
  const file = join(dir, "events.jsonl");
  try {
    const rows = [];
    for (let i = 0; i < 90; i++) {
      rows.push(JSON.stringify({
        event: i % 7 === 0 ? "smtp_auth_failure" : "smtp_connection",
        timestamp: i < 75 ? "2026-10-15T10:48:01.700Z" : "2026-10-16T10:48:01.700Z",
        sourceIp: i % 2 === 0 ? "203.0.113.9" : "192.168.0.18",
        sessionId: String(i),
      }));
    }
    await writeFile(file, rows.join("\n") + "\n");
    const filters = { sourceIp: "203.0.113.9", day: "2026-10-15" };
    const first = await readSmtpSecurity(20, filters, file);
    assert.equal(first.available, true);
    assert.equal(first.events.length, 20);
    assert.ok(first.nextBefore);
    assert.ok(first.events.every((event) => event.sourceIp === filters.sourceIp));
    assert.ok(first.events.every((event) => event.timestamp?.startsWith(filters.day)));
    const older = await readSmtpSecurity(20, { ...filters, before: first.nextBefore! }, file);
    const ids = [...first.events, ...older.events].map((item) => item.sessionId);
    assert.ok(ids.includes("0"));
    assert.equal(new Set(ids).size, ids.length, "pagination must not duplicate events");
    assert.equal(older.nextBefore, null);
    assert.equal(first.counters.auth_failure + first.counters.connections, first.events.length);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SMTP security rejects unrelated, oversized and malformed events during backward search", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sandbox-smtp-history-"));
  const file = join(dir, "events.jsonl");
  try {
    await writeFile(file, [
      "not-json",
      JSON.stringify({event:"smtp_simulator_outcome",sourceIp:"203.0.113.9"}),
      JSON.stringify({event:"smtp_connection",sourceIp:"62.133.46.20",timestamp:"2026-10-15T00:00:00Z"}),
      JSON.stringify({event:"smtp_connection",sourceIp:"203.0.113.9",timestamp:"2026-10-15T00:00:00Z",extra:"x".repeat(65536)}),
      JSON.stringify({event:"smtp_connection",sourceIp:"203.0.113.9",timestamp:"2026-10-15T00:00:00Z"}),
    ].join("\n") + "\n");
    const data = await readSmtpSecurity(20, { sourceIp: "203.0.113.9" }, file);
    assert.deepEqual(data.events.map((item)=>item.event), ["smtp_connection"]);
    assert.equal(data.nextBefore, null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
