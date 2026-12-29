import assert from "node:assert/strict";
import { test } from "node:test";
import {
  mkdtemp,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.DATABASE_URL ||= "postgres://unused:unused@127.0.0.1:5432/unused";
const { readPortActivity } = await import("../dist/apps/api/src/port-activity.js");

test("reader shows sanitized recent events for every published port, supports filters and rotations", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mail-sandbox-port-activity-"));
  const base = {
    timestamp: "2026-11-04T01:03:04.123456789Z",
    service: "smtp", port: 2525, event: "smtp_connection",
    source_ip: "203.0.113.5", session_id: "sess42",
    password: "NEVER_SHOW_THIS", body: "NOT_AN_EMAIL",
  };
  try {
    await writeFile(join(dir, "smtp-2525.jsonl.1"), JSON.stringify({
      ...base, timestamp: "2026-11-03T01:03:04.123456789Z", event: "smtp_auth_failure",
    }) + "\n");
    await writeFile(join(dir, "smtp-2525.jsonl"), JSON.stringify(base) + "\n" +
      JSON.stringify({ ...base, event: "smtp_connection", source_ip: "bad\nip", session_id: "unsafe?key" }) + "\n");
    await writeFile(join(dir, "imaps-993.jsonl"), JSON.stringify({
      ...base, service: "imaps", port: 993, event: "imap_login_success",
      source_ip: "2001:db8::1", tls: true,
    }) + "\n");
    await writeFile(join(dir, "api-18080.jsonl"), JSON.stringify({
      ...base, service: "api", port: 18080, event: "http_error", status: 401,
      request_url: "/preview?token=NEVER_SHOW_THIS",
    }) + "\n");
    const data = await readPortActivity({}, dir);
    assert.equal(data.available, true);
    assert.deepEqual(data.summary.map(({ port, available }) => [port, available]), [
      [2525, true], [993, true], [18080, true],
    ]);
    assert.equal(data.events.length, 5);
    assert.equal(JSON.stringify(data).includes("NEVER_SHOW_THIS"), false);
    assert.equal(JSON.stringify(data).includes("NOT_AN_EMAIL"), false);
    assert.ok(data.events.some((item) => item.port === 993 && item.tls === true));
    assert.ok(data.events.some((item) => item.port === 18080 && item.status === 401));
    assert.ok(data.events.some((item) => item.event === "smtp_auth_failure"));
    assert.ok(data.events.some((item) => item.sourceIp === "203.0.113.5"));
    assert.ok(data.events.some((item) => item.sourceIp === undefined));
    const filtered = await readPortActivity({
      port: 2525, day: "2026-11-03", event: "auth_failure", sourceIp: "203.0.113.5",
    }, dir);
    assert.equal(filtered.totalMatching, 1);
    assert.equal(filtered.events[0].event, "smtp_auth_failure");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("reader reports unavailable source without exposing paths", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mail-sandbox-port-empty-"));
  try {
    const result = await readPortActivity({}, dir);
    assert.equal(result.available, false);
    assert.equal(result.events.length, 0);
    assert.ok(result.message);
    assert.equal(JSON.stringify(result).includes(dir), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
