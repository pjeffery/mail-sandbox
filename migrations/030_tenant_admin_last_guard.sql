-- HLP-239: never allow an active Tenant's final effective administrator
-- to be revoked, demoted, disabled or removed by a SQL/API/cleanup path.
-- Existing zero-admin Tenants are deliberately not backfilled implicitly:
-- operators must assign an eligible administrator before activating enforcement
-- of the stronger create/enable invariant in the next delivery slice.

CREATE FUNCTION require_tenant_admin_successor(target_namespace uuid, removed_account uuid)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  -- Serialise competing admin removals through the canonical Tenant row.
  PERFORM 1 FROM tenant_namespaces
  WHERE id=target_namespace AND disabled_at IS NULL
  FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;

  IF NOT EXISTS (
    SELECT 1 FROM tenant_admin_assignments taa
    JOIN accounts a ON a.id=taa.account_id
    WHERE taa.namespace_id=target_namespace
      AND taa.account_id <> removed_account
      AND taa.revoked_at IS NULL
      AND a.role='tenant_admin'
      AND a.disabled_at IS NULL
      AND (a.expires_at IS NULL OR a.expires_at>now())
  ) THEN
    RAISE EXCEPTION 'Cannot remove the final active Tenant administrator'
      USING ERRCODE='23514';
  END IF;
END $$;

CREATE FUNCTION guard_tenant_admin_assignment()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL THEN
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;
  IF TG_OP='UPDATE' AND NEW.revoked_at IS NULL THEN RETURN NEW; END IF;

  -- A dormant assignment is not counted in effective Tenant coverage.
  IF EXISTS (
    SELECT 1 FROM accounts a WHERE a.id=OLD.account_id
      AND a.role='tenant_admin'
      AND a.disabled_at IS NULL
      AND (a.expires_at IS NULL OR a.expires_at>now())
  ) THEN
    PERFORM require_tenant_admin_successor(OLD.namespace_id, OLD.account_id);
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER tenant_admin_assignment_last_guard
BEFORE UPDATE OF revoked_at OR DELETE ON tenant_admin_assignments
FOR EACH ROW EXECUTE FUNCTION guard_tenant_admin_assignment();

CREATE FUNCTION guard_tenant_admin_account()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE tenant record;
BEGIN
  IF OLD.role <> 'tenant_admin' OR OLD.disabled_at IS NOT NULL OR
     (OLD.expires_at IS NOT NULL AND OLD.expires_at <= now()) THEN
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;
  IF TG_OP='UPDATE' AND NEW.role='tenant_admin'
     AND NEW.disabled_at IS NULL AND
     NEW.expires_at IS NOT DISTINCT FROM OLD.expires_at THEN
    RETURN NEW;
  END IF;

  FOR tenant IN SELECT namespace_id FROM tenant_admin_assignments
    WHERE account_id=OLD.id AND revoked_at IS NULL
    ORDER BY namespace_id LOOP
    PERFORM require_tenant_admin_successor(tenant.namespace_id, OLD.id);
  END LOOP;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER tenant_admin_account_last_guard
BEFORE UPDATE OF role,disabled_at,expires_at OR DELETE ON accounts
FOR EACH ROW EXECUTE FUNCTION guard_tenant_admin_account();

COMMENT ON FUNCTION require_tenant_admin_successor(uuid,uuid) IS
  'HLP-239: transactionally reject loss of the last active, assigned Tenant Admin';
