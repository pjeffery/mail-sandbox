-- HLP-243: audit denied test bearer uses without writing to a fenced
-- mailbox's session event table. No Tenant/account FK: the historical
-- denial survives eventual Tenant deletion and access revocation.
CREATE TABLE tenant_deletion_credential_denials (
  session_id uuid NOT NULL,
  namespace_id uuid NOT NULL,
  kind text NOT NULL CHECK(kind IN ('bearer_rejected','expired_while_unavailable')),
  event_day date NOT NULL DEFAULT CURRENT_DATE,
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(session_id,event_day,kind)
);
CREATE INDEX tenant_deletion_credential_denials_namespace
  ON tenant_deletion_credential_denials(namespace_id,observed_at DESC);
CREATE TRIGGER tenant_deletion_credential_denials_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_credential_denials
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
