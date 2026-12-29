CREATE TABLE mailbox_retention_events (
 mailbox_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 cleared_at timestamptz NOT NULL DEFAULT now(),
 message_count integer NOT NULL CHECK (message_count > 0)
);
