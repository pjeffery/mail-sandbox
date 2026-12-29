import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(
  "migrations/013_tenant_access_permissions.sql",
  "utf8",
);

test("migration 013 scopes permissions to one existing Application-Tenant binding", () => {
  assert.match(migration, /CREATE TABLE consumer_namespace_permissions/);
  assert.match(
    migration,
    /PRIMARY KEY \(consumer_id, namespace_id, permission\)/,
  );
  assert.match(
    migration,
    /FOREIGN KEY \(consumer_id, namespace_id\)[\s\S]*REFERENCES consumer_namespace_bindings\(consumer_id, namespace_id\)/,
  );
});

test("migration 013 preserves existing read-key authority without widening it", () => {
  assert.match(
    migration,
    /SELECT DISTINCT k\.consumer_id,'tenant_status_read',NULL[\s\S]*FROM consumer_read_keys k[\s\S]*WHERE k\.revoked_at IS NULL/,
  );
  assert.match(
    migration,
    /SELECT b\.consumer_id,b\.namespace_id,'tenant_status_read',NULL[\s\S]*FROM consumer_namespace_bindings b[\s\S]*k\.consumer_id=b\.consumer_id[\s\S]*k\.revoked_at IS NULL/,
  );
  assert.doesNotMatch(
    migration,
    /INSERT INTO consumer_namespace_permissions[\s\S]*CROSS JOIN/i,
  );
});

test("migration 013 does not invent SMTP or API Tenant permissions", () => {
  assert.doesNotMatch(
    migration,
    /'smtp_submission'|'api_submission'/,
  );
});
