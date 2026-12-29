-- HLP-243 upgrade: 039 may already have been recorded with widened CHECKs.
-- This migration reasserts production blocked-only constraints for both old
-- and fresh deployments; invalid existing states fail closed during migration.
DO $$
BEGIN
  IF right(current_database(),5) <> '_test' THEN
    ALTER TABLE tenant_deletion_operations
      DROP CONSTRAINT tenant_deletion_operations_state_check,
      ADD CONSTRAINT tenant_deletion_operations_state_check CHECK (state='blocked');
    ALTER TABLE tenant_deletion_resource_events
      DROP CONSTRAINT tenant_deletion_resource_events_event_kind_check,
      ADD CONSTRAINT tenant_deletion_resource_events_event_kind_check
        CHECK (event_kind IN ('preflight_observed','preflight_blocked'));
  END IF;
END $$;

-- Let FOR UPDATE final-admin safeguards execute before FOR SHARE fence
-- guards: PostgreSQL invokes same-event triggers alphabetically.
ALTER TRIGGER fenced_accounts_delete ON accounts RENAME TO z_fenced_accounts_delete;
ALTER TRIGGER fenced_admin_assignments_delete ON tenant_admin_assignments
  RENAME TO z_fenced_admin_assignments_delete;

-- Credential revocation is safe even for fenced Tenants.
DROP TRIGGER fenced_sessions_delete ON sessions;

-- Missing indirect DELETE guards; resolve ownership and lock Tenant row.
CREATE FUNCTION reject_fenced_indirect_delete() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ns uuid;
DECLARE fenced_now boolean;
BEGIN
  IF TG_ARGV[0]='message' THEN
    SELECT a.namespace_id INTO ns FROM messages m JOIN accounts a ON a.id=m.mailbox_id
      WHERE m.id=OLD.message_id;
  ELSIF TG_ARGV[0]='namespace' THEN
    ns := OLD.namespace_id;
  ELSIF TG_ARGV[0]='policy' THEN
    SELECT namespace_id INTO ns FROM email_policies WHERE id=OLD.policy_id;
  ELSIF TG_ARGV[0]='credential' THEN
    SELECT a.namespace_id INTO ns FROM provider_simulator_credentials c
      JOIN accounts a ON a.id=c.mailbox_id WHERE c.id=OLD.credential_id;
  ELSE
    RAISE EXCEPTION 'Unrecognised indirect relationship' USING ERRCODE='22023';
  END IF;
  IF ns IS NOT NULL THEN
    SELECT deletion_fenced_at IS NOT NULL INTO fenced_now
      FROM tenant_namespaces WHERE id=ns FOR SHARE;
  END IF;
  IF COALESCE(fenced_now,false) AND NOT (
    right(current_database(),5)='_test' AND
    COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on'
  ) THEN
    RAISE EXCEPTION 'Fenced Tenant records cannot be deleted' USING ERRCODE='23514';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER fenced_message_origins_delete BEFORE DELETE ON message_submission_origins
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_indirect_delete('message');
CREATE TRIGGER fenced_application_origins_delete BEFORE DELETE ON message_application_submission_origins
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_indirect_delete('namespace');
CREATE TRIGGER fenced_policy_revisions_delete BEFORE DELETE ON email_policy_revisions
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_indirect_delete('policy');
CREATE TRIGGER fenced_simulator_sequences_delete BEFORE DELETE ON provider_simulator_sequences
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_indirect_delete('credential');
