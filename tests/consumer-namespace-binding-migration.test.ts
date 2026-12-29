import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(
  "migrations/010_consumer_namespace_bindings.sql",
  "utf8",
);

test("migration 010 preserves legacy consumer relationships as bindings", () => {
  assert.match(
    migration,
    /CREATE TABLE consumer_namespace_bindings[\s\S]*PRIMARY KEY \(consumer_id, namespace_id\)/,
  );
  assert.match(
    migration,
    /INSERT INTO consumer_namespace_bindings\([\s\S]*consumer_id,namespace_id,external_ref,created_at,disabled_at[\s\S]*SELECT consumer_id,id,external_ref,created_at,NULL[\s\S]*FROM tenant_namespaces/,
  );
  assert.match(
    migration,
    /WHERE consumer_id IS NOT NULL[\s\S]*ON CONFLICT \(consumer_id,namespace_id\) DO NOTHING/,
  );
});

test("migration 010 keeps rollback-compatible legacy columns while removing their authority", () => {
  assert.match(
    migration,
    /ALTER TABLE tenant_namespaces[\s\S]*ALTER COLUMN consumer_id DROP NOT NULL/,
  );
  assert.doesNotMatch(
    migration,
    /DROP COLUMN\s+(?:IF EXISTS\s+)?(?:consumer_id|external_ref)/i,
  );
  assert.match(
    migration,
    /Legacy pre-HLP-139 owner reference; non-authoritative after migration 010/,
  );
  assert.match(migration, /use consumer_namespace_bindings\.external_ref/);
});

test("migration 010 keeps mailbox enforcement namespace-based", () => {
  const trigger = migration.slice(
    migration.indexOf("CREATE OR REPLACE FUNCTION enforce_account_namespace"),
  );
  assert.match(
    trigger,
    /FROM tenant_namespaces n[\s\S]*WHERE n\.id=NEW\.namespace_id/,
  );
  assert.doesNotMatch(trigger, /JOIN consumers/);
  assert.match(trigger, /NEW\.namespace_id IS DISTINCT FROM owner_namespace/);
});
