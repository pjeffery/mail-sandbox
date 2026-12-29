-- HLP-251: PENDING / NOT IN AUTOMATIC MIGRATIONS. Durable native-IMAP outbox draft.
-- Intentionally held out of top-level migrations until HLP-243 schema review and
-- HLP-251/HLP-252 writable activation approval; do not auto-apply to any database.
-- Not activated by this migration. No Dovecot writes, no backfill, no
-- triggers on existing capture paths and no change to the read-only mirror.
-- Each original Mail Sandbox message UUID is the idempotency identity;
-- do not use untrusted RFC 5322 Message-ID headers as delivery keys.
CREATE TABLE imap_delivery_outbox (
  message_id uuid PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL DEFAULT 'INBOX'
    CHECK (folder_name = 'INBOX'),
  state text NOT NULL DEFAULT 'pending'
    CHECK (state IN ('pending', 'leased', 'acknowledged', 'dead')),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  lease_id uuid,
  lease_expires_at timestamptz,
  native_uidvalidity bigint CHECK (native_uidvalidity > 0),
  native_uid bigint CHECK (native_uid > 0),
  acknowledged_at timestamptz,
  last_error_code text CHECK (last_error_code IS NULL OR
    last_error_code ~ '^[A-Z][A-Z0-9_]{0,63}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (
    (state = 'leased' AND lease_id IS NOT NULL AND lease_expires_at IS NOT NULL)
    OR
    (state <> 'leased' AND lease_id IS NULL AND lease_expires_at IS NULL)
  ),
  CHECK (
    (state = 'acknowledged' AND acknowledged_at IS NOT NULL
     AND native_uidvalidity IS NOT NULL AND native_uid IS NOT NULL)
    OR
    (state <> 'acknowledged' AND acknowledged_at IS NULL
     AND native_uidvalidity IS NULL AND native_uid IS NULL)
  )
);
CREATE INDEX imap_delivery_due
  ON imap_delivery_outbox(next_attempt_at, created_at)
  WHERE state IN ('pending','leased');
-- Dovecot UID is scoped to a mailbox and folder/UIDVALIDITY, not globally.
CREATE UNIQUE INDEX imap_delivery_acknowledged_uid
  ON imap_delivery_outbox(mailbox_id, folder_name, native_uidvalidity, native_uid)
  WHERE state = 'acknowledged';
COMMENT ON TABLE imap_delivery_outbox IS
  'HLP-251 disabled-by-default native IMAP delivery journal: SQL capture remains authoritative; Dovecot write-back is not authorised by this table';
