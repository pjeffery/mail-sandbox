import "dotenv/config";
import { test } from "node:test";
import assert from "node:assert/strict";

process.env.DATABASE_URL ??= "postgresql://localhost/unused";

const { configSchema } = await import("../packages/config/src/index.js");
const { isTrustedOrigin } = await import("../packages/shared/src/origin.js");

test("explicit trusted origins permit configured LAN and loopback origins only", () => {
  const settings = {
    PUBLIC_BASE_URL: "http://development-host.example.test:8080",
    HTTP_TRUSTED_ORIGINS: [
      "http://development-host.example.test:8080",
      "http://localhost:8080",
      "http://127.0.0.1:8080",
    ],
    HTTP_HOST: "0.0.0.0",
    NODE_ENV: "development",
  };

  for (const origin of [
    "http://development-host.example.test:8080",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
  ]) {
    assert.ok(isTrustedOrigin(origin, settings), origin);
  }

  for (const origin of [
    "http://evil.test:8080",
    "http://development-host.example.test:8081",
    "https://development-host.example.test:8080",
    "http://localhost:8081",
    "http://127.0.0.1:8080/path",
  ]) {
    assert.equal(isTrustedOrigin(origin, settings), false, origin);
  }
});

test("HTTP_TRUSTED_ORIGINS validates exact HTTP origins", () => {
  const valid = configSchema.safeParse({
    DATABASE_URL: "postgresql://test",
    HTTP_TRUSTED_ORIGINS:
      "http://development-host.example.test:8080,http://localhost:8080",
  });

  assert.equal(valid.success, true);

  for (const invalid of [
    "http://localhost:8080/path",
    "ftp://localhost:8080",
    "not-a-url",
  ]) {
    assert.equal(
      configSchema.safeParse({
        DATABASE_URL: "postgresql://test",
        HTTP_TRUSTED_ORIGINS: invalid,
      }).success,
      false,
      invalid,
    );
  }
});
