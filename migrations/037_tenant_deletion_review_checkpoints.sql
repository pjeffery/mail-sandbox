-- HLP-241/HLP-242: durable, resumable, NON-DESTRUCTIVE review checkpoints.
-- No deletion approval, delete state, cleanup worker or executable manifest.
CREATE TABLE tenant_deletion_review_checkpoints (
  operation_id uuid NOT NULL
    REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT,
  step text NOT NULL CHECK (step IN ('inventory','blob_classification','safety_gate')),
  result text NOT NULL CHECK (
    (step IN ('inventory','blob_classification') AND result='observed')
    OR (step='safety_gate' AND result='blocked')
  ),
  evidence_sha256 text NOT NULL CHECK(evidence_sha256 ~ '^[0-9a-f]{64}$'),
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(operation_id,step)
);

-- Immutable checkpoints are evidence, not a mutable task queue.
CREATE TRIGGER tenant_deletion_review_checkpoints_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_review_checkpoints
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();

CREATE FUNCTION prevent_tenant_review_snapshot_changes() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Deletion review snapshots are immutable'
    USING ERRCODE='23514';
END $$;
CREATE TRIGGER tenant_deletion_review_snapshot_immutable
  BEFORE UPDATE OF namespace_id,tenant_name,initiated_at,preflight_snapshot
    ON tenant_deletion_operations
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_review_snapshot_changes();
