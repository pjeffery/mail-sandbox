-- HLP-241: close indirect Tenant-owned insert/rebinding paths missed by
-- migration 034. The existing assert_tenant_deletion_write_allowed()
-- serialises every attempt with the canonical Tenant row.
--
-- Do NOT treat this as a complete write fence or deletion authorisation:
-- global audit events, pre-existing credential revocations and privileged
-- background cleanup still require per-protocol/retention safety review.

CREATE FUNCTION reject_indirect_tenant_deletion_write() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  relation_kind text := TG_ARGV[0];
  reference_key text := TG_ARGV[1];
  new_reference uuid;
  old_reference uuid;
  new_namespace uuid;
  old_namespace uuid;
  new_secondary_namespace uuid;
  old_secondary_namespace uuid;
BEGIN
  new_reference := (to_jsonb(NEW)->>reference_key)::uuid;
  IF TG_OP='UPDATE' THEN
    old_reference := (to_jsonb(OLD)->>reference_key)::uuid;
  END IF;

  IF relation_kind='account' THEN
    SELECT namespace_id INTO new_namespace FROM accounts WHERE id=new_reference;
    SELECT namespace_id INTO old_namespace FROM accounts WHERE id=old_reference;
  ELSIF relation_kind='message' THEN
    SELECT a.namespace_id INTO new_namespace
      FROM messages m JOIN accounts a ON a.id=m.mailbox_id
      WHERE m.id=new_reference;
    SELECT a.namespace_id INTO old_namespace
      FROM messages m JOIN accounts a ON a.id=m.mailbox_id
      WHERE m.id=old_reference;
  ELSIF relation_kind='policy' THEN
    SELECT p.namespace_id,a.namespace_id
      INTO new_namespace,new_secondary_namespace
      FROM email_policies p LEFT JOIN accounts a ON a.id=p.submission_mailbox_id
      WHERE p.id=new_reference;
    SELECT p.namespace_id,a.namespace_id
      INTO old_namespace,old_secondary_namespace
      FROM email_policies p LEFT JOIN accounts a ON a.id=p.submission_mailbox_id
      WHERE p.id=old_reference;
  ELSIF relation_kind='simulator_credential' THEN
    SELECT a.namespace_id INTO new_namespace
      FROM provider_simulator_credentials sc
      JOIN accounts a ON a.id=sc.mailbox_id WHERE sc.id=new_reference;
    SELECT a.namespace_id INTO old_namespace
      FROM provider_simulator_credentials sc
      JOIN accounts a ON a.id=sc.mailbox_id WHERE sc.id=old_reference;
  ELSIF relation_kind='test_session' THEN
    SELECT a.namespace_id INTO new_namespace
      FROM mailbox_test_sessions ms JOIN accounts a ON a.id=ms.mailbox_id
      WHERE ms.id=new_reference;
    SELECT a.namespace_id INTO old_namespace
      FROM mailbox_test_sessions ms JOIN accounts a ON a.id=ms.mailbox_id
      WHERE ms.id=old_reference;
  ELSE
    RAISE EXCEPTION 'Invalid indirect Tenant fence ownership selector'
      USING ERRCODE='22023';
  END IF;

  PERFORM assert_tenant_deletion_write_allowed(new_namespace);
  PERFORM assert_tenant_deletion_write_allowed(new_secondary_namespace);
  IF old_namespace IS DISTINCT FROM new_namespace
    THEN PERFORM assert_tenant_deletion_write_allowed(old_namespace);
  END IF;
  IF old_secondary_namespace IS DISTINCT FROM new_secondary_namespace
    THEN PERFORM assert_tenant_deletion_write_allowed(old_secondary_namespace);
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER local_rules_deletion_write_fence
  BEFORE INSERT OR UPDATE OF target_mailbox_id,pattern ON local_recipient_rules
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('account','target_mailbox_id');

CREATE TRIGGER submission_origin_message_deletion_write_fence
  BEFORE INSERT OR UPDATE OF message_id ON message_submission_origins
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('message','message_id');
CREATE TRIGGER submission_origin_mailbox_deletion_write_fence
  BEFORE INSERT OR UPDATE OF mailbox_id ON message_submission_origins
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('account','mailbox_id');

CREATE TRIGGER application_origin_message_deletion_write_fence
  BEFORE INSERT OR UPDATE OF message_id ON message_application_submission_origins
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('message','message_id');
CREATE TRIGGER application_origin_namespace_deletion_write_fence
  BEFORE INSERT OR UPDATE OF namespace_id ON message_application_submission_origins
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');

CREATE TRIGGER policy_revision_deletion_write_fence
  BEFORE INSERT OR UPDATE OF policy_id ON email_policy_revisions
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('policy','policy_id');

CREATE TRIGGER mailbox_test_sessions_deletion_write_fence
  BEFORE INSERT OR UPDATE OF mailbox_id ON mailbox_test_sessions
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('account','mailbox_id');
CREATE TRIGGER mailbox_test_events_deletion_write_fence
  BEFORE INSERT OR UPDATE OF session_id ON mailbox_test_session_events
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('test_session','session_id');

CREATE TRIGGER simulator_settings_deletion_write_fence
  BEFORE INSERT ON provider_simulator_settings
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('account','mailbox_id');
CREATE TRIGGER simulator_sequences_deletion_write_fence
  BEFORE INSERT OR UPDATE OF credential_id ON provider_simulator_sequences
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('simulator_credential','credential_id');

CREATE TRIGGER retention_event_deletion_write_fence
  BEFORE INSERT ON mailbox_retention_events
  FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write('account','mailbox_id');

CREATE TRIGGER tenant_admin_grant_deletion_write_fence
  BEFORE INSERT ON tenant_admin_assignments
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
