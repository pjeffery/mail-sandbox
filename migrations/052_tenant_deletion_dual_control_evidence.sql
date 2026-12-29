-- HLP-243: non-destructive, expiring dual-principal consent evidence.
-- A completed record is never permission to execute Tenant deletion.
CREATE TABLE tenant_deletion_authority_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  review_id uuid NOT NULL REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT,
  namespace_id uuid NOT NULL,
  tenant_name text NOT NULL CHECK(length(tenant_name) BETWEEN 1 AND 120),
  event_kind text NOT NULL CHECK(event_kind IN
    ('admin_requested','owner_consented','independent_admin_confirmed','revoked')),
  actor_id uuid NOT NULL,
  inventory_sha256 text NOT NULL CHECK(inventory_sha256 ~ '^[0-9a-f]{64}$'),
  ownership_sha256 text NOT NULL CHECK(ownership_sha256 ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(review_id,event_kind)
);
CREATE INDEX tenant_deletion_authority_events_review ON tenant_deletion_authority_events(review_id,id);
CREATE TRIGGER tenant_deletion_authority_events_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_authority_events
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
COMMENT ON TABLE tenant_deletion_authority_events IS
  'Immutable consent evidence only; NEVER live deletion authority.';
