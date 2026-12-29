-- HLP-243: existing append-only revalidation history must survive deletion
-- of an actor account. FK ON DELETE SET NULL is not a content mutation;
-- replacing the unconditional trigger allows ONLY that exact FK effect.
CREATE FUNCTION guard_revalidation_except_actor_fk_null() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='UPDATE' AND OLD.actor_id IS NOT NULL AND NEW.actor_id IS NULL
     AND (to_jsonb(NEW)-'actor_id')=(to_jsonb(OLD)-'actor_id') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Deletion review revalidations are append-only and immutable'
    USING ERRCODE='23514';
END $$;
DROP TRIGGER tenant_deletion_review_revalidations_immutable
  ON tenant_deletion_review_revalidations;
CREATE TRIGGER tenant_deletion_review_revalidations_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_review_revalidations
  FOR EACH ROW EXECUTE FUNCTION guard_revalidation_except_actor_fk_null();

-- These are observations for rows removed by database CASCADE, not
-- unverified claims of individually executed DELETE statements.
DO $$
BEGIN
  IF right(current_database(),5)='_test' THEN
    ALTER TABLE tenant_deletion_resource_events
      DROP CONSTRAINT tenant_deletion_resource_events_event_kind_check,
      ADD CONSTRAINT tenant_deletion_resource_events_event_kind_check
        CHECK(event_kind IN ('preflight_observed','preflight_blocked',
          'test_deleted','test_cascade_observed','test_blob_completed',
          'test_blob_failed','test_blob_unlink_intent',
          'test_blob_reconciled_missing','test_blob_retained'));
  END IF;
END $$;
