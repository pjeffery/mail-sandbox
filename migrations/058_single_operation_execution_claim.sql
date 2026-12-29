-- HLP-243: durable anti-replay claim for exactly one reviewed deletion operation.
-- This migration is non-activating: it does not grant DELETE permission,
-- enable a production role, relax operation states, or provide a caller.
-- Claims are insert-only and atomically roll back with their SQL transaction.
CREATE TABLE tenant_deletion_execution_claims (
  review_id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL UNIQUE,
  operation_id uuid NOT NULL UNIQUE,
  claimed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION admit_tenant_deletion_execution_claim() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
DECLARE intent record;
BEGIN
  IF current_user <> pg_get_userbyid((
    SELECT relowner FROM pg_class
    WHERE oid='public.tenant_deletion_execution_claims'::regclass
  )) THEN
    RAISE EXCEPTION 'HLP243: only schema owner may claim a prepared deletion intent'
      USING ERRCODE='42501';
  END IF;
  SELECT i.namespace_id,i.expires_at INTO intent
    FROM tenant_deletion_execution_intents i
    WHERE i.review_id=NEW.review_id AND i.namespace_id=NEW.namespace_id
    FOR SHARE;
  IF NOT FOUND OR intent.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'HLP243: missing or expired prepared deletion intent'
      USING ERRCODE='23514';
  END IF;
  -- Unique(review_id), unique(namespace_id) and unique(operation_id)
  -- are PostgreSQL-enforced and race-safe across concurrent transactions.
  -- No UPDATE/DELETE/renewal; consumed evidence survives Tenant removal.
  RETURN NEW;
END $hlp243$;
CREATE TRIGGER tenant_deletion_execution_claims_admission
  BEFORE INSERT ON tenant_deletion_execution_claims
  FOR EACH ROW EXECUTE FUNCTION admit_tenant_deletion_execution_claim();
CREATE TRIGGER tenant_deletion_execution_claims_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_execution_claims
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
CREATE TRIGGER tenant_deletion_execution_claims_no_truncate
  BEFORE TRUNCATE ON tenant_deletion_execution_claims
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
COMMENT ON TABLE tenant_deletion_execution_claims IS
  'Permanent exactly-once intent consumption evidence. No role activation, DELETE permission, or production execution capability.';
