-- HLP-251: PENDING. Disposable acceptance only; never auto-migrated.
-- QRESYNC continuity belongs to the same committed witnessed generation as
-- native_imap_observation_cursors/events/tombstones, not an in-memory cursor.
CREATE TABLE native_imap_qresync_checkpoints (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name='INBOX'),
  uidvalidity bigint NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
  highest_modseq numeric(20,0) NOT NULL CHECK (highest_modseq > 0),
  observed_sequence bigint NOT NULL CHECK (observed_sequence > 0),
  observer_id uuid NOT NULL,
  receipt_nonce text NOT NULL CHECK (receipt_nonce ~ '^[a-f0-9]{48}$'),
  receipt_sha256 text NOT NULL CHECK (receipt_sha256 ~ '^[a-f0-9]{64}$'),
  fencing_epoch bigint NOT NULL CHECK (fencing_epoch>0),
  observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (mailbox_id,folder_name),
  FOREIGN KEY (mailbox_id,folder_name,observer_id,receipt_nonce)
    REFERENCES native_imap_witness_receipts
    (mailbox_id,folder_name,observer_id,nonce)
);
COMMENT ON TABLE native_imap_qresync_checkpoints IS
  'PENDING: witnessed read-only QRESYNC checkpoint, never a native write approval';
