-- HLP-243: PostgreSQL compiles NEW/OLD field access for each record
-- inside an expression, even if TG_TABLE_NAME's AND condition is false.
-- Use separate nested table branches to avoid referencing absent columns.
CREATE OR REPLACE FUNCTION deny_historical_identity_snapshot_changes() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME='namespace_admin_events' THEN
    IF NEW.namespace_id_at_event IS DISTINCT FROM OLD.namespace_id_at_event OR
       NEW.actor_id_at_event IS DISTINCT FROM OLD.actor_id_at_event OR
       NEW.consumer_id_at_event IS DISTINCT FROM OLD.consumer_id_at_event
    THEN
      RAISE EXCEPTION 'Historical audit identity snapshots are immutable'
        USING ERRCODE='23514';
    END IF;
  ELSIF TG_TABLE_NAME='domain_registration_audit' THEN
    IF NEW.namespace_id_at_event IS DISTINCT FROM OLD.namespace_id_at_event OR
       NEW.actor_id_at_event IS DISTINCT FROM OLD.actor_id_at_event
    THEN
      RAISE EXCEPTION 'Historical audit identity snapshots are immutable'
        USING ERRCODE='23514';
    END IF;
  ELSIF TG_TABLE_NAME='tenant_deletion_operations' THEN
    IF NEW.initiated_by_at_event IS DISTINCT FROM OLD.initiated_by_at_event
    THEN
      RAISE EXCEPTION 'Historical audit identity snapshots are immutable'
        USING ERRCODE='23514';
    END IF;
  ELSE
    RAISE EXCEPTION 'Unrecognised audit identity table' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
