-- HLP-239: durable one-time invitation for an Application-attested organisation owner.
-- Pending namespaces and bindings stay disabled until a verified owner claims them.
CREATE TABLE tenant_owner_claims (
  id uuid PRIMARY KEY,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE RESTRICT,
  namespace_id uuid NOT NULL UNIQUE REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  external_ref text NOT NULL,
  owner_subject text NOT NULL,
  owner_email text NOT NULL,
  verified_at timestamptz NOT NULL,
  token_hash text UNIQUE,
  token_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  claimed_at timestamptz,
  owner_account_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  CHECK (length(owner_subject) BETWEEN 1 AND 200),
  CHECK (length(owner_email) BETWEEN 3 AND 254),
  CHECK (claimed_at IS NULL OR token_hash IS NULL),
  UNIQUE (consumer_id, external_ref)
);
COMMENT ON TABLE tenant_owner_claims IS
  'The Application attests the authenticated organisation owner; claim token is one-time and scoped to the pending namespace. Tokens never appear in audit.';
CREATE INDEX tenant_owner_claims_pending
  ON tenant_owner_claims(token_expires_at)
  WHERE claimed_at IS NULL;
