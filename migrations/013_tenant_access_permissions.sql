-- HLP-153: per-Tenant Application permissions on existing bindings.
CREATE TABLE consumer_namespace_permissions (
  consumer_id uuid NOT NULL,
  namespace_id uuid NOT NULL,
  permission text NOT NULL CHECK (
    permission ~ '^[a-z][a-z0-9_]{2,63}$'
  ),
  granted_at timestamptz NOT NULL DEFAULT now(),
  granted_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  PRIMARY KEY (consumer_id, namespace_id, permission),
  FOREIGN KEY (consumer_id, namespace_id)
    REFERENCES consumer_namespace_bindings(consumer_id, namespace_id)
    ON DELETE CASCADE
);

CREATE INDEX consumer_namespace_permissions_permission
  ON consumer_namespace_permissions(permission, consumer_id, namespace_id);

COMMENT ON TABLE consumer_namespace_permissions IS
  'Tenant Access permissions; scoped to one Application-to-Tenant binding';
COMMENT ON COLUMN consumer_namespace_permissions.permission IS
  'Extensible permission key validated against the Tenant Access permission registry';

-- Preserve pre-HLP-153 read authority without widening it. An unrevoked
-- consumer read key could previously inspect every existing binding belonging
-- to its Application, including a disabled binding's inactive state.
INSERT INTO consumer_capabilities(consumer_id,capability,declared_by)
SELECT DISTINCT k.consumer_id,'tenant_status_read',NULL::uuid
FROM consumer_read_keys k
WHERE k.revoked_at IS NULL
ON CONFLICT (consumer_id,capability) DO NOTHING;

INSERT INTO consumer_namespace_permissions(
  consumer_id,namespace_id,permission,granted_by
)
SELECT b.consumer_id,b.namespace_id,'tenant_status_read',NULL::uuid
FROM consumer_namespace_bindings b
WHERE EXISTS (
  SELECT 1
  FROM consumer_read_keys k
  WHERE k.consumer_id=b.consumer_id
    AND k.revoked_at IS NULL
)
ON CONFLICT (consumer_id,namespace_id,permission) DO NOTHING;
