-- HLP-243: durable test-only unlink intent, outcome provenance and
-- referenced-file retention. Ordinary production review state stays blocked.
ALTER TABLE tenant_deletion_blob_cleanup
  ADD COLUMN unlink_intent_at timestamptz;
ALTER TABLE tenant_deletion_resource_events
  ADD COLUMN storage_key_sha256 text
    CHECK (storage_key_sha256 IS NULL OR storage_key_sha256 ~ '^[0-9a-f]{64}$');
DO $$
BEGIN
  IF right(current_database(),5)='_test' THEN
    ALTER TABLE tenant_deletion_blob_cleanup
      DROP CONSTRAINT tenant_deletion_blob_cleanup_status_check,
      ADD CONSTRAINT tenant_deletion_blob_cleanup_status_check
        CHECK(status IN ('pending','failed','completed','unlink_intent','retained_referenced'));
    ALTER TABLE tenant_deletion_resource_events
      DROP CONSTRAINT tenant_deletion_resource_events_event_kind_check,
      ADD CONSTRAINT tenant_deletion_resource_events_event_kind_check
        CHECK(event_kind IN ('preflight_observed','preflight_blocked','test_deleted',
         'test_blob_completed','test_blob_failed','test_blob_unlink_intent',
         'test_blob_reconciled_missing','test_blob_retained'));
  END IF;
END $$;
