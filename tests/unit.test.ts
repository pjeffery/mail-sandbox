import "dotenv/config";
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  readFile,
  rm,
  symlink,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-unit-"));
process.env.DATABASE_URL ??= "postgresql://localhost/unused";
const { token, hashPassword, verifyPassword, retentionCutoff, Limiter } =
  await import("../packages/shared/src/security.js");
const { blobPath, writeBlob, readBlob, removeBlob } =
  await import("../packages/mail/src/storage.js");
const { safeHtml } = await import("../packages/mail/src/preview.js");
const { parseMime } = await import("../packages/mail/src/capture.js");
const { configSchema } = await import("../packages/config/src/index.js");
test("credentials and preview tokens are random with 256 bits of entropy", () => {
  const values = new Set(Array.from({ length: 1000 }, token));
  assert.equal(values.size, 1000);
  for (const value of values) assert.match(value, /^[\w-]{43}$/);
});
test("scrypt is salted and verifies only the correct password", async () => {
  const a = await hashPassword("test-secret"),
    b = await hashPassword("test-secret");
  assert.notEqual(a, b);
  assert.ok(await verifyPassword("test-secret", a));
  assert.equal(await verifyPassword("wrong", a), false);
  assert.equal(await verifyPassword("x", "invalid"), false);
});
test("retention zero disables expiry and dates use elapsed days", () => {
  const now = new Date("2026-01-16T00:00:00Z");
  assert.equal(retentionCutoff(0, now), null);
  assert.equal(
    retentionCutoff(15, now)?.toISOString(),
    "2026-01-01T00:00:00.000Z",
  );
  assert.throws(() => retentionCutoff(-1));
});
test("rate limiter enforces limits", () => {
  const l = new Limiter(2);
  assert.ok(l.allow("a"));
  assert.ok(l.allow("a"));
  assert.equal(l.allow("a"), false);
  assert.ok(l.allow("b"));
});
test("filesystem storage preserves bytes and rejects traversal/symlinks", async () => {
  const data = Buffer.from([0, 1, 2, 255]),
    key = await writeBlob(data);
  assert.deepEqual(await readFile(blobPath(key)), data);
  assert.throws(() => blobPath("../secret"));
  assert.throws(() => blobPath("/etc/passwd"));
  await removeBlob(key);
  await symlink("/etc/passwd", blobPath(key));
  await assert.rejects(async () => {
    for await (const _ of readBlob(key)) {
    }
  });
  await removeBlob(key);
});
test("MIME parsing preserves headers, alternatives, recipients and binary content", async () => {
  const raw = Buffer.from(
    'From: Sender <from@test.local>\r\nTo: to@test.local\r\nCc: cc@test.local\r\nBcc: hidden@test.local\r\nSubject: Test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhello\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="../payload.bin"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC/w==\r\n--x--\r\n',
  );
  const m = await parseMime(raw);
  assert.equal(m.subject, "Test");
  assert.match(m.text!, /hello/);
  assert.equal(m.attachments.length, 1);
  assert.deepEqual(m.attachments[0].content, Buffer.from([0, 1, 2, 255]));
  assert.ok(m.bcc);
});
test("hostile preview has no executable markup or remote image source", () => {
  const html = safeHtml(
    '<script>alert(1)</script><iframe src="https://evil.test"></iframe><form><input></form><a href="javascript:alert(1)">link</a><img src="https://evil.test/x" onerror="alert(1)"><img src="cid:logo"><style>p{background:url(https://evil.test/a)}</style>',
    new Map([["logo", "data:image/png;base64,AA=="]]),
  );
  assert.ok(!html.includes("<script"));
  assert.ok(!html.includes("<iframe"));
  assert.ok(!html.includes("onerror"));
  assert.ok(!html.includes("href="));
  assert.ok(!html.includes('src="https'));
  assert.match(html, /img-src data:/);
  assert.match(html, /data:image\/png;base64,AA==/);
});
test("network SMTP cannot silently disable TLS", () => {
  assert.equal(
    configSchema.safeParse({
      DATABASE_URL: "postgresql://test",
      SMTP_HOST: "0.0.0.0",
    }).success,
    false,
  );
  assert.equal(
    configSchema.safeParse({
      DATABASE_URL: "postgresql://test",
      SMTP_REQUIRE_TLS: "true",
    }).success,
    false,
  );
  assert.equal(
    configSchema.safeParse({
      DATABASE_URL: "postgresql://test",
      SMTP_TLS_CERT: "/cert",
    }).success,
    false,
  );
});
test.after(async () => {
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
  const { pool } = await import("../packages/database/src/index.js");
  await pool.end();
});

test("development origin aliases are restricted to loopback, scheme and port", async () => {
  const { isTrustedOrigin } = await import("../packages/shared/src/origin.js");
  const settings = {
    PUBLIC_BASE_URL: "http://localhost:8080",
    HTTP_HOST: "127.0.0.1",
    NODE_ENV: "development",
  };
  for (const origin of [
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://[::1]:8080",
  ]) {
    assert.ok(isTrustedOrigin(origin, settings));
  }
  for (const origin of [
    "null",
    "http://evil.test:8080",
    "http://localhost.evil.test:8080",
    "http://127.0.0.1:8081",
    "https://127.0.0.1:8080",
    "http://user@127.0.0.1:8080",
    "http://127.0.0.1:8080/path",
  ]) {
    assert.equal(isTrustedOrigin(origin, settings), false);
  }
  assert.equal(
    isTrustedOrigin("http://127.0.0.1:8080", {
      ...settings,
      NODE_ENV: "production",
    }),
    false,
  );
  assert.ok(
    isTrustedOrigin("http://localhost:8080", {
      ...settings,
      NODE_ENV: "production",
    }),
  );
  assert.equal(
    isTrustedOrigin("http://127.0.0.1:8080", {
      ...settings,
      HTTP_HOST: "0.0.0.0",
    }),
    false,
  );
  assert.equal(
    isTrustedOrigin("http://127.0.0.1:8080", {
      ...settings,
      PUBLIC_BASE_URL: "http://mailtest.internal:8080",
    }),
    false,
  );
});
