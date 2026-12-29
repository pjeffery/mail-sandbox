-- HLP-178/HLP-180: privileged, short-lived mailbox test sessions.
-- Launch material is one-time and only digests are stored. A distinct cookie token
-- is created after exchange so several test mailboxes can coexist in one browser.
CREATE TABLE mailbox_test_sessions (
  id uuid PRIMARY KEY,
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  launch_token_hash text UNIQUE,
  token_hash text UNIQUE,
  csrf text,
  created_at timestamptz NOT NULL DEFAULT now(),
  launch_expires_at timestamptz NOT NULL,
  exchanged_at timestamptz,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  last_used_at timestamptz,
  CHECK (launch_expires_at <= expires_at),
  CHECK ((token_hash IS NULL AND csrf IS NULL AND exchanged_at IS NULL)
      OR (token_hash IS NOT NULL AND csrf IS NOT NULL AND exchanged_at IS NOT NULL))
);
CREATE INDEX mailbox_test_sessions_mailbox_active
  ON mailbox_test_sessions(mailbox_id, expires_at DESC)
  WHERE revoked_at IS NULL;
CREATE INDEX mailbox_test_sessions_creator_active
  ON mailbox_test_sessions(created_by, expires_at DESC)
  WHERE revoked_at IS NULL;

CREATE TABLE mailbox_test_session_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES mailbox_test_sessions(id) ON DELETE CASCADE,
  actor_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  event text NOT NULL,
  result text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(session_id,event,result)
);
CREATE INDEX mailbox_test_session_events_recent
  ON mailbox_test_session_events(created_at DESC,id DESC);
