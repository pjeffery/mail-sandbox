-- HLP-40: retain the authenticated sandbox submitter for every mailbox copy.
-- This is internal routing provenance for sandbox-only Reply, not an email header.
-- Historical messages are deliberately not backfilled because their authenticated
-- origin cannot always be reconstructed authoritatively.
CREATE TABLE message_submission_origins (
  message_id uuid PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
  mailbox_id uuid REFERENCES accounts(id) ON DELETE SET NULL
);

CREATE INDEX message_submission_origins_mailbox
  ON message_submission_origins(mailbox_id);
