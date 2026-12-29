-- HLP-172: narrow Application-driven Tenant reconciliation credentials.
--
-- Reconciliation credentials are deliberately distinct from submission keys,
-- consumer read keys and Platform Admin sessions.
CREATE TABLE application_reconciliation_keys (
  id uuid PRIMARY KEY,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_hash text NOT NULL UNIQUE,
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX application_reconciliation_keys_consumer
  ON application_reconciliation_keys(consumer_id, created_at DESC);

COMMENT ON TABLE application_reconciliation_keys IS
  'Application-scoped Tenant reconciliation credentials; no submission, mailbox, message or Platform Admin authority';
