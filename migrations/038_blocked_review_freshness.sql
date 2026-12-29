-- HLP-242: immutable and idempotent observations for blocked reviews.
-- No approval, deletion, write fence, worker or cleanup mutation.
CREATE TABLE tenant_deletion_review_revalidations (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  operation_id uuid NOT NULL REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT,
  actor_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  expected_digest text CHECK(expected_digest ~ '^[a-f0-9]{64}$'),
  observed_digest text NOT NULL CHECK(observed_digest ~ '^[a-f0-9]{64}$'),
  outcome text NOT NULL CHECK(outcome IN ('fingerprint_match','fingerprint_stale','unverifiable')),
  observed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(operation_id,observed_digest,outcome)
);
CREATE INDEX tenant_deletion_review_revalidations_operation
  ON tenant_deletion_review_revalidations(operation_id,id);
CREATE TRIGGER tenant_deletion_review_revalidations_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_review_revalidations
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
