-- Initial storage model. SMTP AUTH selects accounts.id; recipient addresses do
-- not select accounts. All child records belong to a captured message.
-- Apply with scripts/migrate.ts. Evolve an installed database with a new migration.
CREATE TABLE accounts (
 id uuid PRIMARY KEY, email_address text NOT NULL, username text UNIQUE NOT NULL,
 password_hash text NOT NULL, requestor text, version text,
 created_at timestamptz NOT NULL DEFAULT now(), last_used_at timestamptz,
 expires_at timestamptz, disabled_at timestamptz
);
-- A cookie carries the original secret; only its SHA-256 hash is stored here.
CREATE TABLE sessions (
 token_hash text PRIMARY KEY, mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 csrf text NOT NULL, expires_at timestamptz NOT NULL
);
-- raw_message is a generated filesystem blob key, despite the historical name.
-- preview_token is a bearer credential; message_id_header is client-supplied metadata.
CREATE TABLE messages (
 id uuid PRIMARY KEY, mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 preview_token text UNIQUE NOT NULL, message_id_header text, smtp_session_id text,
 mail_from text NOT NULL, from_header text NOT NULL, subject text NOT NULL,
 text_body text NOT NULL, html_body text NOT NULL, headers jsonb NOT NULL,
 date_header text, raw_message text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(), size_bytes integer NOT NULL
);
CREATE INDEX messages_mailbox_received ON messages(mailbox_id, received_at DESC, id);
CREATE INDEX messages_message_id ON messages(mailbox_id, message_id_header);
CREATE INDEX messages_retention ON messages(received_at);
-- Keep header To/Cc/Bcc distinct from the actual SMTP envelope recipient list.
CREATE TABLE message_recipients (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 message_id uuid NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN ('to','cc','bcc','envelope-recipient')), address text NOT NULL, name text NOT NULL DEFAULT ''
);
CREATE INDEX recipients_message ON message_recipients(message_id);
CREATE TABLE attachments (
 id uuid PRIMARY KEY, message_id uuid NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
 filename text NOT NULL, content_type text NOT NULL, content_disposition text NOT NULL,
 content_id text, size_bytes integer NOT NULL, storage_key text NOT NULL UNIQUE
);
CREATE INDEX attachments_message ON attachments(message_id);
-- Transactional deletion outbox: files are removed after commit and retried by cleanup.
CREATE TABLE blob_garbage (storage_key text PRIMARY KEY);
-- BEFORE DELETE can still see attachment rows before ON DELETE CASCADE removes them.
-- Queuing keys in this transaction makes filesystem deletion recoverable after a crash.
CREATE FUNCTION queue_message_blobs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO blob_garbage VALUES (OLD.raw_message) ON CONFLICT DO NOTHING;
 INSERT INTO blob_garbage SELECT storage_key FROM attachments WHERE message_id=OLD.id ON CONFLICT DO NOTHING;
 RETURN OLD;
END $$;
CREATE TRIGGER message_blobs BEFORE DELETE ON messages FOR EACH ROW EXECUTE FUNCTION queue_message_blobs();
