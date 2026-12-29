-- HLP-241/242: executable, independently tested coordinator under a
-- TEST-DATABASE-ONLY runtime gate. No HTTP entrypoint or production worker.
-- Existing production CHECK constraints remain exactly BLOCKED-only.
-- Only *_test databases may add the test lifecycle and test audit values.
DO $$
BEGIN
  IF right(current_database(),5) = '_test' THEN
    ALTER TABLE tenant_deletion_operations
      DROP CONSTRAINT tenant_deletion_operations_state_check,
      ADD CONSTRAINT tenant_deletion_operations_state_check
        CHECK (state IN ('blocked','test_db_committed',
          'test_cleanup_pending','test_completed'));
    ALTER TABLE tenant_deletion_resource_events
      DROP CONSTRAINT tenant_deletion_resource_events_event_kind_check,
      ADD CONSTRAINT tenant_deletion_resource_events_event_kind_check
        CHECK (event_kind IN ('preflight_observed','preflight_blocked','test_deleted',
          'test_blob_completed','test_blob_failed'));
  END IF;
END $$;
CREATE TABLE tenant_deletion_execution_checkpoints (
  operation_id uuid PRIMARY KEY REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT,
  database_committed_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  resource_counts jsonb NOT NULL CHECK(jsonb_typeof(resource_counts)='object'),
  CHECK(finished_at IS NULL OR database_committed_at <= finished_at)
);
