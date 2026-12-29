-- HLP-243: a deletion-preparation fence must reject destructive writes.
-- Production never authorises a bypass. The bypass exists only for the
-- isolated test executor in a server-verified *_test database.
CREATE FUNCTION reject_fenced_tenant_delete() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ns uuid;
DECLARE fenced_now boolean;
BEGIN
  IF TG_ARGV[0] = 'namespace' THEN
    ns := (to_jsonb(OLD)->>'namespace_id')::uuid;
  ELSIF TG_ARGV[0] = 'account' THEN
    ns := (SELECT namespace_id FROM accounts WHERE id=(to_jsonb(OLD)->>'mailbox_id')::uuid);
  ELSIF TG_ARGV[0] = 'message' THEN
    ns := (SELECT a.namespace_id FROM messages m JOIN accounts a ON a.id=m.mailbox_id
           WHERE m.id=(to_jsonb(OLD)->>'message_id')::uuid);
  ELSIF TG_ARGV[0] = 'sender' THEN
    ns := (SELECT namespace_id FROM tenant_sender_identities
           WHERE id=(to_jsonb(OLD)->>'sender_identity_id')::uuid);
  ELSIF TG_ARGV[0] = 'test_session' THEN
    ns := (SELECT a.namespace_id FROM mailbox_test_sessions ts JOIN accounts a
           ON a.id=ts.mailbox_id WHERE ts.id=(to_jsonb(OLD)->>'session_id')::uuid);
  ELSE
    RAISE EXCEPTION 'Invalid fenced delete ownership selector' USING ERRCODE='22023';
  END IF;
  -- Lock the canonical namespace row to serialize against a concurrent
  -- fence commit. A snapshot-only NOT EXISTS predicate can race retention.
  IF ns IS NOT NULL THEN
    SELECT deletion_fenced_at IS NOT NULL INTO fenced_now
      FROM tenant_namespaces WHERE id=ns FOR SHARE;
  END IF;
  IF COALESCE(fenced_now,false) AND NOT (
    right(current_database(),5)='_test'
    AND COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on'
  ) THEN
    RAISE EXCEPTION 'Fenced Tenant records cannot be deleted'
      USING ERRCODE='23514';
  END IF;
  RETURN OLD;
END $$;

CREATE FUNCTION reject_fenced_namespace_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.deletion_fenced_at IS NOT NULL AND NOT (
    right(current_database(),5)='_test'
    AND COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on'
  ) THEN
    RAISE EXCEPTION 'Fenced Tenant records cannot be deleted'
      USING ERRCODE='23514';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER fenced_namespace_delete BEFORE DELETE ON tenant_namespaces
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_namespace_delete();

CREATE TRIGGER fenced_accounts_delete BEFORE DELETE ON accounts
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_messages_delete BEFORE DELETE ON messages
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_attachments_delete BEFORE DELETE ON attachments
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('message');
CREATE TRIGGER fenced_recipients_delete BEFORE DELETE ON message_recipients
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('message');
CREATE TRIGGER fenced_api_keys_delete BEFORE DELETE ON api_keys
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_sessions_delete BEFORE DELETE ON sessions
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_policies_delete BEFORE DELETE ON email_policies
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_bindings_delete BEFORE DELETE ON consumer_namespace_bindings
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_permissions_delete BEFORE DELETE ON consumer_namespace_permissions
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_admin_assignments_delete BEFORE DELETE ON tenant_admin_assignments
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_restricted_domains_delete BEFORE DELETE ON restricted_domains
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_sender_identities_delete BEFORE DELETE ON tenant_sender_identities
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_sender_authorizations_delete BEFORE DELETE ON mailbox_sender_authorizations
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('sender');
CREATE TRIGGER fenced_owner_claims_delete BEFORE DELETE ON tenant_owner_claims
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('namespace');
CREATE TRIGGER fenced_test_sessions_delete BEFORE DELETE ON mailbox_test_sessions
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_test_session_events_delete BEFORE DELETE ON mailbox_test_session_events
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('test_session');
CREATE TRIGGER fenced_local_rules_delete BEFORE DELETE ON local_recipient_rules
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_simulator_credentials_delete BEFORE DELETE ON provider_simulator_credentials
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_simulator_settings_delete BEFORE DELETE ON provider_simulator_settings
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_simulator_events_delete BEFORE DELETE ON provider_simulator_events
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');
CREATE TRIGGER fenced_retention_events_delete BEFORE DELETE ON mailbox_retention_events
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_delete('account');

-- Fix disabled-Tenant final-admin race: unconditionally take namespace lock.
CREATE OR REPLACE FUNCTION require_tenant_admin_successor(target_namespace uuid, removed_account uuid)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE active_now boolean;
BEGIN
  SELECT disabled_at IS NULL INTO active_now
  FROM tenant_namespaces WHERE id=target_namespace FOR UPDATE;
  IF NOT COALESCE(active_now,false) THEN RETURN; END IF;
  IF NOT EXISTS (
    SELECT 1 FROM tenant_admin_assignments taa JOIN accounts a ON a.id=taa.account_id
    WHERE taa.namespace_id=target_namespace AND taa.account_id<>removed_account
      AND taa.revoked_at IS NULL AND a.role='tenant_admin'
      AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())
  ) THEN
    RAISE EXCEPTION 'Cannot remove the final active Tenant administrator'
      USING ERRCODE='23514';
  END IF;
END $$;
