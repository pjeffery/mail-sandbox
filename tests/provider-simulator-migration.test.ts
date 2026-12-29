import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const migration = await readFile(
  "migrations/022_provider_simulator.sql",
  "utf8",
);

test("simulator defaults off for existing and new mailboxes", () => {
  assert.match(
    migration,
    /mailbox_id uuid PRIMARY KEY REFERENCES accounts\(id\) ON DELETE CASCADE/,
  );
  assert.match(migration, /api_enabled boolean NOT NULL DEFAULT false/);
  assert.match(migration, /smtp_enabled boolean NOT NULL DEFAULT false/);
  assert.doesNotMatch(
    migration,
    /INSERT\s+INTO\s+provider_simulator_settings/i,
  );
});

test("simulator secrets are stored separately and revocable", () => {
  assert.match(migration, /CREATE TABLE provider_simulator_credentials/);
  assert.match(migration, /token_hash text NOT NULL UNIQUE/);
  assert.match(migration, /revoked_at timestamptz/);
  assert.match(
    migration,
    /mailbox_id uuid NOT NULL REFERENCES accounts\(id\) ON DELETE CASCADE/,
  );
});

test("credentials are mailbox-scoped and transport-specific", () => {
  assert.match(
    migration,
    /transport text NOT NULL CHECK \(transport IN \('api','smtp'\)\)/,
  );
  assert.match(
    migration,
    /CREATE INDEX provider_simulator_credentials_mailbox\s+ON provider_simulator_credentials\(mailbox_id, created_at DESC\)/,
  );
});

test("HLP-125 has no general plugin loader or active simulation defaults", () => {
  assert.match(migration, /CREATE TABLE provider_simulator_events/);
  assert.match(migration, /mode text NOT NULL DEFAULT 'accepted'/);
  assert.doesNotMatch(
    migration,
    /INSERT\s+INTO\s+provider_simulator_credentials/i,
  );
});
