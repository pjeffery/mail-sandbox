-- HLP-251 next tranche: PENDING, NEVER auto-applied outside disposable CI.
-- A durable monotonic fencing epoch prevents a late observer from committing
-- after another owner has acquired the same mailbox generation.
-- Does NOT itself authenticate a real Dovecot observation or activate a worker.
CREATE TABLE native_imap_observer_leases (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name = 'INBOX'),
  fencing_epoch bigint NOT NULL CHECK (fencing_epoch > 0),
  holder_id uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  acquired_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (mailbox_id, folder_name)
);
COMMENT ON TABLE native_imap_observer_leases IS
  'PENDING test-only mailbox observer lease; no runtime writer or migration activation';
