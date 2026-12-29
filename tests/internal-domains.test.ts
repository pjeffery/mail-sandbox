import test from "node:test";
import assert from "node:assert/strict";
import { selectInternalMailDomain } from "../packages/shared/src/domains.js";

process.env.DATABASE_URL ??= "postgresql://localhost/unused";
const { configSchema } = await import("../packages/config/src/index.js");

test("INTERNAL_MAIL_DOMAINS normalizes and deduplicates configured domains", () => {
  const parsed = configSchema.parse({
    DATABASE_URL: "postgresql://example.invalid/mail_sandbox",
    INTERNAL_MAIL_DOMAINS:
      "Sample-App.INTERNAL, freemail.example,sampleApp.internal",
  });
  assert.deepEqual(parsed.INTERNAL_MAIL_DOMAINS, [
    "sampleApp.internal",
    "freemail.example",
  ]);
});

test("invalid internal mail domains fail configuration", () => {
  assert.throws(() =>
    configSchema.parse({
      DATABASE_URL: "postgresql://example.invalid/mail_sandbox",
      INTERNAL_MAIL_DOMAINS: "sampleApp.internal,not a domain",
    }),
  );
});

test("explicit account domain must belong to configured pool", () => {
  const domains = ["sampleApp.internal", "freemail.example"];
  assert.equal(
    selectInternalMailDomain(domains, "SAMPLE-APP.INTERNAL"),
    "sampleApp.internal",
  );
  assert.throws(
    () => selectInternalMailDomain(domains, "gmail.com"),
    /not configured/,
  );
});

test("omitted or random account domain is always selected from configured pool", () => {
  const domains = [
    "sampleApp.internal",
    "sampleSchool.internal",
    "sampleTravel.internal",
    "freemail.example",
    "cloudmail.internal",
  ];
  for (let i = 0; i < 50; i++) {
    assert.ok(domains.includes(selectInternalMailDomain(domains)));
    assert.ok(domains.includes(selectInternalMailDomain(domains, "random")));
  }
});
