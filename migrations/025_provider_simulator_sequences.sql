-- HLP-128: bounded, credential-scoped first-N-failures recovery sequence.
-- No existing credentials or mailboxes are changed or enabled.
CREATE TABLE provider_simulator_sequences (
  credential_id uuid PRIMARY KEY REFERENCES provider_simulator_credentials(id) ON DELETE CASCADE,
  fail_attempts smallint NOT NULL CHECK (fail_attempts BETWEEN 1 AND 20),
  attempt_count bigint NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);
