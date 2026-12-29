-- Durable mailbox-file ownership for the native IMAP runtime.
-- A tombstone MUST remain after native EXPUNGE or SQL deletion; it is
-- intentionally not FK-bound to messages, so restarts never reimport mail.
-- No Dovecot access or native listener activation occurs in this migration.
-- Dovecot supports ordinary user-created folders beyond Inbox and Sent.
-- Keep the old names backward-compatible and reject unsafe path components.
ALTER TABLE messages DROP CONSTRAINT messages_folder_check;
ALTER TABLE messages ADD CONSTRAINT messages_folder_check CHECK(
  folder IN ('inbox','sent') OR (
    folder ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder NOT LIKE '%..%' AND folder NOT LIKE '%//%'
    AND right(folder,1) <> '/' AND lower(folder) NOT IN ('inbox','sent')
  )
);
CREATE TABLE imap_native_maildir_catalog (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  message_id uuid NOT NULL,
  relative_path text,
  mime_sha256 text NOT NULL CHECK(mime_sha256 ~ '^[a-f0-9]{64}$'),
  folder_name text NOT NULL,
  seen boolean NOT NULL DEFAULT false,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  missing_since timestamptz,
  state text NOT NULL DEFAULT 'active'
    CHECK(state IN ('active','deleted_by_native','deleted_by_sql')),
  PRIMARY KEY (mailbox_id,message_id),
  CHECK(relative_path IS NULL OR length(relative_path) BETWEEN 1 AND 250),
  CHECK((state='active' AND relative_path IS NOT NULL)
     OR (state<>'active' AND relative_path IS NULL))
);
CREATE UNIQUE INDEX imap_native_catalog_live_file
 ON imap_native_maildir_catalog(mailbox_id,relative_path) WHERE state='active';
-- Explicitly allow runtime's narrow mutable state while preserving the
-- native witness/mutation journals' independent restricted-role grants.
-- Some existing isolated CI databases intentionally have no production
-- LOGIN/NOLOGIN roles. Migration must remain schema-only in those systems;
-- the production bootstrap grants runtime DML and then revokes deletion.
DO $hlp274_catalog_runtime$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='mail_sandbox_runtime') THEN
  GRANT SELECT,INSERT,UPDATE ON imap_native_maildir_catalog TO mail_sandbox_runtime;
  REVOKE DELETE,TRUNCATE ON imap_native_maildir_catalog FROM mail_sandbox_runtime;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='mail_sandbox_cleanup') THEN
  REVOKE DELETE,TRUNCATE ON imap_native_maildir_catalog FROM mail_sandbox_cleanup;
 END IF;
END $hlp274_catalog_runtime$;
-- The owner inserts one durable activation marker AFTER the old mirror has
-- stopped and the original Maildir/Sent copies were verified. No running
-- listener can create or clear this recovery fence.
CREATE TABLE imap_native_activation (
  sole_row boolean PRIMARY KEY DEFAULT true CHECK(sole_row),
  source_sha text NOT NULL CHECK(source_sha ~ '^[a-f0-9]{40}$'),
  activated_at timestamptz NOT NULL DEFAULT now()
);
DO $hlp274_marker_runtime$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='mail_sandbox_runtime') THEN
  GRANT SELECT ON imap_native_activation TO mail_sandbox_runtime;
  REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON imap_native_activation FROM mail_sandbox_runtime;
 END IF;
END $hlp274_marker_runtime$;
