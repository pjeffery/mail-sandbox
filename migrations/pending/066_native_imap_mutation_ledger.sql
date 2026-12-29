-- HLP-251: PENDING; only disposable test-runner may apply this explicitly.
-- Not in migrations/; HLP-243 table census and tenant deletion review required.
-- A caller-provided Dovecot observation is not verified by this schema.
CREATE TABLE native_imap_observation_cursors (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name = 'INBOX'),
  uidvalidity bigint NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
  observed_sequence bigint NOT NULL CHECK (observed_sequence > 0),
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (mailbox_id, folder_name)
);

CREATE TABLE native_imap_projection_copies (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name = 'INBOX'),
  source_message_id uuid NOT NULL,
  uid bigint NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
  mime_sha256 text NOT NULL CHECK (length(mime_sha256)=64 AND mime_sha256 ~ '^[a-f0-9]+$'),
  flags text[] NOT NULL DEFAULT ARRAY[]::text[],
  PRIMARY KEY (mailbox_id, folder_name, source_message_id),
  UNIQUE (mailbox_id, folder_name, uid),
  FOREIGN KEY (mailbox_id, folder_name)
    REFERENCES native_imap_observation_cursors(mailbox_id, folder_name)
    ON DELETE CASCADE
);

CREATE TABLE native_imap_mutation_ledger (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name = 'INBOX'),
  uidvalidity bigint NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
  uid bigint NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
  observed_sequence bigint NOT NULL CHECK (observed_sequence > 0),
  source_message_id uuid NOT NULL,
  mutation_kind text NOT NULL CHECK (mutation_kind IN ('FLAGS_CHANGED','EXPUNGED')),
  before_flags text[] NOT NULL DEFAULT ARRAY[]::text[],
  after_flags text[] NOT NULL DEFAULT ARRAY[]::text[],
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (mailbox_id,folder_name,observed_sequence,uid),
  FOREIGN KEY (mailbox_id, folder_name)
    REFERENCES native_imap_observation_cursors(mailbox_id, folder_name)
    ON DELETE CASCADE
);

CREATE TABLE native_imap_expunge_tombstones (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name = 'INBOX'),
  uidvalidity bigint NOT NULL CHECK (uidvalidity BETWEEN 1 AND 4294967295),
  uid bigint NOT NULL CHECK (uid BETWEEN 1 AND 4294967295),
  source_message_id uuid NOT NULL,
  observed_sequence bigint NOT NULL CHECK (observed_sequence > 0),
  confirmed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (mailbox_id,folder_name,uidvalidity,uid),
  UNIQUE (mailbox_id, folder_name, source_message_id),
  FOREIGN KEY (mailbox_id, folder_name)
    REFERENCES native_imap_observation_cursors(mailbox_id, folder_name)
    ON DELETE CASCADE
);

COMMENT ON TABLE native_imap_mutation_ledger IS
  'PENDING HLP-251 test-only mutation evidence schema; no automatic migration or runtime consumer.';
COMMENT ON TABLE native_imap_expunge_tombstones IS
  'PENDING anti-resurrection fencing; absence of a file alone is never proof of expunge.';
