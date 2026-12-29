-- HLP-35/HLP-36/HLP-37: make sender/recipient mailbox semantics explicit.
-- Historical rows pre-date sender/recipient role metadata and cannot always be
-- reconstructed safely, so they remain visible as inbox rows after migration.
ALTER TABLE messages
  ADD COLUMN folder text NOT NULL DEFAULT 'inbox' CHECK (folder IN ('inbox','sent')),
  ADD COLUMN is_read boolean NOT NULL DEFAULT false,
  ADD COLUMN submission_source text NOT NULL DEFAULT 'legacy',
  ADD COLUMN reply_to_header text,
  ADD COLUMN in_reply_to_header text,
  ADD COLUMN references_header text;

CREATE INDEX messages_mailbox_folder_received
  ON messages(mailbox_id, folder, received_at DESC, id);
