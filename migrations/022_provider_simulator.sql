-- HLP-125: mailbox-scoped provider simulator foundation.
-- Existing mailboxes remain disabled because no settings rows are created.

CREATE TABLE provider_simulator_settings (
  mailbox_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  api_enabled boolean NOT NULL DEFAULT false,
  smtp_enabled boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE provider_simulator_credentials (
  id uuid PRIMARY KEY,
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  transport text NOT NULL CHECK (transport IN ('api','smtp')),
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);

CREATE INDEX provider_simulator_credentials_mailbox
  ON provider_simulator_credentials(mailbox_id, created_at DESC);

-- First-party, fixed-mode dispatch. The API and SMTP failure profiles in
-- HLP-126/HLP-127 will add richer deterministic modes; this foundation exposes
-- only accepted and unavailable outcomes, selected at credential issuance.
ALTER TABLE provider_simulator_credentials
  ADD COLUMN mode text NOT NULL DEFAULT 'accepted'
    CHECK (mode IN ('accepted','unavailable'));

CREATE TABLE provider_simulator_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  credential_id uuid REFERENCES provider_simulator_credentials(id) ON DELETE SET NULL,
  transport text NOT NULL CHECK (transport IN ('api','smtp')),
  mode text NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('captured','simulated_unavailable')),
  captured_message_id uuid REFERENCES messages(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provider_simulator_events_mailbox
  ON provider_simulator_events(mailbox_id, created_at DESC);
