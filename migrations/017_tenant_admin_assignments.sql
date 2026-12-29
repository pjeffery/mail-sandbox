-- HLP-168: namespace-scoped Tenant Admin role and assignments.
ALTER TABLE accounts DROP CONSTRAINT IF EXISTS accounts_role_check;
ALTER TABLE accounts
  ADD CONSTRAINT accounts_role_check
  CHECK (role IN ('mailbox','tenant_admin','platform_admin'));

CREATE TABLE tenant_admin_assignments (
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  namespace_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE CASCADE,
  granted_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  granted_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (account_id,namespace_id)
);
CREATE INDEX tenant_admin_assignments_namespace
  ON tenant_admin_assignments(namespace_id,account_id)
  WHERE revoked_at IS NULL;

COMMENT ON TABLE tenant_admin_assignments IS
  'Explicit account-to-Tenant administration authority; role alone grants no Tenant scope';
