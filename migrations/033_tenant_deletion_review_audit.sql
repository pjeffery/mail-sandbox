-- HLP-242 first increment: durable, non-destructive deletion review audit.
-- No DELETE implementation, authorization token, or live cleanup job.
-- Intentionally keep namespace UUID without FK so evidence survives a future
-- separately approved Tenant deletion, including restored or renamed records.
CREATE TABLE tenant_deletion_operations (
  id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL,
  tenant_name text NOT NULL CHECK(length(tenant_name) BETWEEN 1 AND 120),
  state text NOT NULL DEFAULT 'blocked' CHECK(state='blocked'),
  initiated_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  initiated_at timestamptz NOT NULL DEFAULT now(),
  preflight_snapshot jsonb NOT NULL CHECK(jsonb_typeof(preflight_snapshot)='object')
);
CREATE INDEX tenant_deletion_operations_namespace
  ON tenant_deletion_operations(namespace_id,initiated_at DESC,id DESC);

-- Append-only resource review evidence. Preflight_observed != deleted.
CREATE TABLE tenant_deletion_resource_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  operation_id uuid NOT NULL REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT,
  event_kind text NOT NULL CHECK(event_kind IN ('preflight_observed','preflight_blocked')),
  resource_type text NOT NULL CHECK(resource_type ~ '^[a-z][a-z0-9_]{1,79}$'),
  observed_count integer NOT NULL DEFAULT 0 CHECK(observed_count >= 0),
  occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tenant_deletion_resource_events_operation
  ON tenant_deletion_resource_events(operation_id,id);

CREATE FUNCTION prevent_tenant_deletion_event_changes() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Deletion audit events are append-only' USING ERRCODE='23514';
END $$;
CREATE TRIGGER tenant_deletion_events_immutable
BEFORE UPDATE OR DELETE ON tenant_deletion_resource_events
FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();

-- Reserved durable retry infrastructure for HLP-242 follow-up. Not enqueued
-- or run by this increment. It must never be returned by public/admin APIs.
CREATE TABLE tenant_deletion_blob_cleanup (
  operation_id uuid NOT NULL REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT,
  storage_key text NOT NULL CHECK(storage_key ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
  status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','failed','completed')),
  attempt_count integer NOT NULL DEFAULT 0 CHECK(attempt_count >= 0),
  last_attempt_at timestamptz,
  completed_at timestamptz,
  last_error_code text CHECK(length(last_error_code)<=80),
  PRIMARY KEY(operation_id,storage_key)
);
CREATE INDEX tenant_deletion_blob_cleanup_pending
  ON tenant_deletion_blob_cleanup(status,operation_id)
  WHERE status <> 'completed';
