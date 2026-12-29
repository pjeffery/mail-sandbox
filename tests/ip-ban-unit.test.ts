import assert from "node:assert/strict";
import test from "node:test";
import { BanLimiter } from "../packages/shared/src/security.js";

test("BanLimiter blocks after threshold, expires and clears successful sources", () => {
  const limiter = new BanLimiter(3, 1_000, 5_000);
  const ip = "198.51.100.42";
  const start = 10_000;

  assert.equal(limiter.isBanned(ip, start), false);
  assert.deepEqual(limiter.recordFailure(ip, start), {
    banned: false,
    newlyBanned: false,
  });
  assert.deepEqual(limiter.recordFailure(ip, start + 100), {
    banned: false,
    newlyBanned: false,
  });
  assert.deepEqual(limiter.recordFailure(ip, start + 200), {
    banned: true,
    newlyBanned: true,
  });
  assert.equal(limiter.isBanned(ip, start + 201), true);
  assert.deepEqual(limiter.recordFailure(ip, start + 300), {
    banned: true,
    newlyBanned: false,
  });
  assert.equal(limiter.isBanned(ip, start + 5_201), false);

  limiter.recordFailure(ip, start + 6_000);
  limiter.clear(ip);
  assert.equal(limiter.isBanned(ip, start + 6_001), false);
});

test("BanLimiter resets failures after the counting window", () => {
  const limiter = new BanLimiter(2, 1_000, 5_000);
  const ip = "203.0.113.8";

  assert.equal(limiter.recordFailure(ip, 1_000).banned, false);
  assert.equal(limiter.recordFailure(ip, 2_001).banned, false);
});
