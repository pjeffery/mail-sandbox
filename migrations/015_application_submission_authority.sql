-- HLP-169/HLP-170: Application-scoped submission authority and durable provenance.
--
-- Application submission credentials identify an Application, never a mailbox or
-- Platform Admin session. Tenant authority remains an explicit Application↔Tenant
-- permission and is rechecked when a capture commits.
CREATE TABLE application_submission_keys (
  id uuid PRIMARY KEY,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_hash text NOT NULL UNIQUE,
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX application_submission_keys_consumer
  ON application_submission_keys(consumer_id, created_at DESC);

COMMENT ON TABLE application_submission_keys IS
  'Application-scoped SMTP/API submission credentials; never mailbox or Platform Admin credentials';

-- Keep Application/Tenant provenance separate from the sender mailbox used for the
-- sender-owned Sent copy. A credential may later be revoked; retained messages keep
-- their Application/Tenant provenance while the credential reference becomes NULL.
CREATE TABLE message_application_submission_origins (
  message_id uuid PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE RESTRICT,
  namespace_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  credential_id uuid REFERENCES application_submission_keys(id) ON DELETE SET NULL,
  permission text NOT NULL CHECK (permission IN ('api_submission','smtp_submission'))
);
CREATE INDEX message_application_submission_origins_consumer_namespace
  ON message_application_submission_origins(consumer_id, namespace_id);

COMMENT ON TABLE message_application_submission_origins IS
  'Durable Application/Tenant submission provenance for captured messages';
