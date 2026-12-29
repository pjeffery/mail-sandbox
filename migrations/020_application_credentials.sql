-- HLP-186: canonical Application credentials with mutable server-side capability scope.
--
-- A credential authenticates one Application. Authority is never carried in the
-- bearer token itself: Mail Sandbox evaluates current Application capabilities,
-- optional credential restrictions and Tenant Access on every request.
CREATE TABLE application_credentials (
  id uuid PRIMARY KEY,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_hash text NOT NULL UNIQUE,
  scope_mode text NOT NULL DEFAULT 'application'
    CHECK (scope_mode IN ('application','restricted')),
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);

CREATE INDEX application_credentials_consumer
  ON application_credentials(consumer_id, created_at DESC);

CREATE TABLE application_credential_capabilities (
  credential_id uuid NOT NULL REFERENCES application_credentials(id) ON DELETE CASCADE,
  capability text NOT NULL CHECK (capability ~ '^[a-z][a-z0-9_]{2,63}$'),
  PRIMARY KEY (credential_id, capability)
);

CREATE INDEX application_credential_capabilities_capability
  ON application_credential_capabilities(capability, credential_id);

COMMENT ON TABLE application_credentials IS
  'Canonical Application credentials. Tokens establish identity; current server-side capabilities and Tenant Access establish authority.';
COMMENT ON COLUMN application_credentials.scope_mode IS
  'application follows current Application capabilities; restricted additionally intersects them with application_credential_capabilities';
COMMENT ON TABLE application_credential_capabilities IS
  'Optional least-privilege restrictions; these rows may reduce but never expand Application authority.';

-- Submission provenance keeps legacy submission-key references intact while
-- allowing the canonical credential to be recorded without pretending it is a
-- legacy submission key.
ALTER TABLE message_application_submission_origins
  ADD COLUMN application_credential_id uuid
    REFERENCES application_credentials(id) ON DELETE SET NULL;

ALTER TABLE message_application_submission_origins
  ADD CONSTRAINT message_application_submission_origin_one_credential
  CHECK (
    (credential_id IS NOT NULL)::int +
    (application_credential_id IS NOT NULL)::int <= 1
  );

COMMENT ON COLUMN message_application_submission_origins.application_credential_id IS
  'Canonical HLP-186 Application credential used for submission; null for legacy submission credentials.';
