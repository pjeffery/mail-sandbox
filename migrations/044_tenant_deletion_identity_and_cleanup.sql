-- HLP-243: audit identities must remain attributable after ON DELETE SET NULL.
-- Shadow UUIDs deliberately have no foreign keys: the historical actor and
-- namespace remain auditable when their operational records are deleted.
ALTER TABLE namespace_admin_events
  ADD COLUMN namespace_id_at_event uuid,
  ADD COLUMN actor_id_at_event uuid,
  ADD COLUMN consumer_id_at_event uuid;
UPDATE namespace_admin_events SET
  namespace_id_at_event=namespace_id,
  actor_id_at_event=actor_id,
  consumer_id_at_event=consumer_id;
ALTER TABLE domain_registration_audit
  ADD COLUMN namespace_id_at_event uuid,
  ADD COLUMN actor_id_at_event uuid;
UPDATE domain_registration_audit SET
  namespace_id_at_event=namespace_id,
  actor_id_at_event=actor_id;
ALTER TABLE tenant_deletion_operations ADD COLUMN initiated_by_at_event uuid;
UPDATE tenant_deletion_operations SET initiated_by_at_event=initiated_by;
ALTER TABLE tenant_deletion_review_revalidations ADD COLUMN actor_id_at_event uuid;
-- 038's unconditional append-only trigger prevents backfilling real review
-- history. Temporarily remove it in the same migration transaction, then
-- restore its original protection before any other migration can execute.
DROP TRIGGER tenant_deletion_review_revalidations_immutable
  ON tenant_deletion_review_revalidations;
UPDATE tenant_deletion_review_revalidations SET actor_id_at_event=actor_id;
CREATE TRIGGER tenant_deletion_review_revalidations_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_review_revalidations
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();

CREATE FUNCTION preserve_deleted_audit_references() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME='namespace_admin_events' THEN
    NEW.namespace_id_at_event:=COALESCE(NEW.namespace_id_at_event,NEW.namespace_id);
    NEW.actor_id_at_event:=COALESCE(NEW.actor_id_at_event,NEW.actor_id);
    NEW.consumer_id_at_event:=COALESCE(NEW.consumer_id_at_event,NEW.consumer_id);
  ELSIF TG_TABLE_NAME='domain_registration_audit' THEN
    NEW.namespace_id_at_event:=COALESCE(NEW.namespace_id_at_event,NEW.namespace_id);
    NEW.actor_id_at_event:=COALESCE(NEW.actor_id_at_event,NEW.actor_id);
  ELSIF TG_TABLE_NAME='tenant_deletion_operations' THEN
    NEW.initiated_by_at_event:=COALESCE(NEW.initiated_by_at_event,NEW.initiated_by);
  ELSIF TG_TABLE_NAME='tenant_deletion_review_revalidations' THEN
    NEW.actor_id_at_event:=COALESCE(NEW.actor_id_at_event,NEW.actor_id);
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER namespace_admin_events_preserve_identity
  BEFORE INSERT OR UPDATE ON namespace_admin_events
  FOR EACH ROW EXECUTE FUNCTION preserve_deleted_audit_references();
CREATE TRIGGER domain_registration_preserve_identity
  BEFORE INSERT OR UPDATE ON domain_registration_audit
  FOR EACH ROW EXECUTE FUNCTION preserve_deleted_audit_references();
CREATE TRIGGER deletion_operations_preserve_identity
  BEFORE INSERT OR UPDATE ON tenant_deletion_operations
  FOR EACH ROW EXECUTE FUNCTION preserve_deleted_audit_references();
CREATE TRIGGER deletion_revalidation_preserve_identity
  BEFORE INSERT OR UPDATE ON tenant_deletion_review_revalidations
  FOR EACH ROW EXECUTE FUNCTION preserve_deleted_audit_references();

-- Record why a missing file was reconciled; never assert who unlinked it.
ALTER TABLE tenant_deletion_resource_events
  ADD COLUMN prior_intent boolean;

-- Only dedicated disposable databases may progress through executable states.
DO $$
BEGIN
  IF right(current_database(),5)='_test' THEN
    ALTER TABLE tenant_deletion_operations
      DROP CONSTRAINT tenant_deletion_operations_state_check,
      ADD CONSTRAINT tenant_deletion_operations_state_check CHECK(state IN (
        'blocked','test_db_committed','test_cleanup_pending','test_completed',
        'test_completed_with_retained'));
  END IF;
END $$;
