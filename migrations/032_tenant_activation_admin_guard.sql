-- HLP-239: guard reactivation from API paths and direct SQL writers.
-- Existing active zero-admin rows are inventoried, not silently changed.
CREATE FUNCTION guard_tenant_admin_activation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL
     AND NOT EXISTS (
       SELECT 1 FROM tenant_admin_assignments taa
       JOIN accounts a ON a.id=taa.account_id
       WHERE taa.namespace_id=NEW.id AND taa.revoked_at IS NULL
         AND a.role='tenant_admin' AND a.disabled_at IS NULL
         AND a.expires_at IS NULL
     ) THEN
    RAISE EXCEPTION 'An active, non-expiring Tenant Admin is required before activation'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER tenant_admin_activation_guard
BEFORE UPDATE OF disabled_at ON tenant_namespaces
FOR EACH ROW EXECUTE FUNCTION guard_tenant_admin_activation();
