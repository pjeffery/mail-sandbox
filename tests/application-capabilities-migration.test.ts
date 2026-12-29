import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(
  "migrations/012_application_capabilities.sql",
  "utf8",
);

test("migration 012 stores capabilities independently of Tenant Access", () => {
  assert.match(migration, /CREATE TABLE consumer_capabilities/);
  assert.match(
    migration,
    /consumer_id uuid NOT NULL REFERENCES consumers\(id\) ON DELETE CASCADE/,
  );
  assert.match(migration, /PRIMARY KEY \(consumer_id, capability\)/);
  assert.doesNotMatch(migration, /namespace_id|consumer_namespace_bindings/);
});

test("migration 012 does not invent capabilities for existing Applications", () => {
  assert.doesNotMatch(migration, /INSERT INTO consumer_capabilities/i);
  assert.match(
    migration,
    /metadata only, never Tenant Access authority/,
  );
});

test("migration 012 keeps capability keys extensible without a fixed database enum", () => {
  assert.match(migration, /capability text NOT NULL CHECK/);
  assert.doesNotMatch(migration, /CREATE TYPE|ENUM|smtp_submission.*api_submission/i);
});
