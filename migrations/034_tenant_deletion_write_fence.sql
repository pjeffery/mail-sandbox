-- HLP-241: an atomic, reversible Tenant write fence. No deletion endpoint.
-- The namespace row is the serialization point for concurrent new records.
ALTER TABLE tenant_namespaces
  ADD COLUMN deletion_fenced_at timestamptz,
  ADD COLUMN deletion_fenced_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  ADD COLUMN deletion_fence_was_active boolean,
  ADD CONSTRAINT tenant_deletion_fence_fields_consistent CHECK (
    (deletion_fenced_at IS NULL AND deletion_fence_was_active IS NULL)
    OR
    (deletion_fenced_at IS NOT NULL AND deletion_fence_was_active IS NOT NULL
      AND disabled_at IS NOT NULL)
  );

-- Blocking updates in another transaction commit before the fence commits,
-- or wait on the namespace row and see its newly fenced state.
CREATE FUNCTION assert_tenant_deletion_write_allowed(target_tenant uuid)
RETURNS void LANGUAGE plpgsql VOLATILE AS $$
BEGIN
  IF target_tenant IS NULL THEN RETURN; END IF;
  PERFORM 1 FROM tenant_namespaces
   WHERE id=target_tenant AND deletion_fenced_at IS NULL
   FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Tenant is fenced for deletion preparation'
      USING ERRCODE='23514';
  END IF;
END $$;

-- Reusable route through relational ownership; never trust caller-supplied
-- tenant UUIDs for mailbox/message-derived rows.
CREATE FUNCTION reject_fenced_tenant_write() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE old_ns uuid; new_ns uuid;
DECLARE id_value uuid;
DECLARE selector text;
BEGIN
  selector := TG_ARGV[0];
  IF selector = 'namespace' THEN
    new_ns := (to_jsonb(NEW)->>'namespace_id')::uuid;
    IF TG_OP='UPDATE' THEN old_ns := (to_jsonb(OLD)->>'namespace_id')::uuid; END IF;
  ELSIF selector = 'mailbox' THEN
    id_value := (to_jsonb(NEW)->>'mailbox_id')::uuid;
    SELECT namespace_id INTO new_ns FROM accounts WHERE id=id_value;
    IF TG_OP='UPDATE' THEN
      id_value := (to_jsonb(OLD)->>'mailbox_id')::uuid;
      SELECT namespace_id INTO old_ns FROM accounts WHERE id=id_value;
    END IF;
  ELSIF selector = 'message' THEN
    id_value := (to_jsonb(NEW)->>'message_id')::uuid;
    SELECT a.namespace_id INTO new_ns FROM messages m JOIN accounts a ON a.id=m.mailbox_id
      WHERE m.id=id_value;
    IF TG_OP='UPDATE' THEN
      id_value := (to_jsonb(OLD)->>'message_id')::uuid;
      SELECT a.namespace_id INTO old_ns FROM messages m JOIN accounts a ON a.id=m.mailbox_id
        WHERE m.id=id_value;
    END IF;
  ELSIF selector = 'sender_identity' THEN
    id_value := (to_jsonb(NEW)->>'sender_identity_id')::uuid;
    SELECT namespace_id INTO new_ns FROM tenant_sender_identities WHERE id=id_value;
    IF TG_OP='UPDATE' THEN
      id_value := (to_jsonb(OLD)->>'sender_identity_id')::uuid;
      SELECT namespace_id INTO old_ns FROM tenant_sender_identities WHERE id=id_value;
    END IF;
  ELSE
    RAISE EXCEPTION 'Invalid Tenant fence ownership selector' USING ERRCODE='22023';
  END IF;
  PERFORM assert_tenant_deletion_write_allowed(new_ns);
  IF old_ns IS DISTINCT FROM new_ns THEN
    PERFORM assert_tenant_deletion_write_allowed(old_ns);
  END IF;
  RETURN NEW;
END $$;

-- New writes and rebindings are denied after the fence; existing reads,
-- explicitly authorised administrative restoration and outbound revocation
-- are not implicitly deleted or rewritten.
CREATE TRIGGER accounts_tenant_deletion_write_fence
  BEFORE INSERT OR UPDATE OF namespace_id,email_address ON accounts
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
CREATE TRIGGER messages_tenant_deletion_write_fence
  BEFORE INSERT OR UPDATE OF mailbox_id ON messages
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('mailbox');
CREATE TRIGGER recipients_tenant_deletion_write_fence
  BEFORE INSERT OR UPDATE OF message_id ON message_recipients
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('message');
CREATE TRIGGER attachments_tenant_deletion_write_fence
  BEFORE INSERT OR UPDATE OF message_id ON attachments
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('message');
CREATE TRIGGER restricted_domains_tenant_deletion_write_fence
  BEFORE INSERT OR UPDATE ON restricted_domains
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
CREATE TRIGGER tenant_bindings_deletion_write_fence
  BEFORE INSERT OR UPDATE ON consumer_namespace_bindings
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
CREATE TRIGGER tenant_permissions_deletion_write_fence
  BEFORE INSERT OR UPDATE ON consumer_namespace_permissions
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
CREATE TRIGGER email_policies_tenant_deletion_write_fence
  BEFORE INSERT OR UPDATE ON email_policies
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
-- An unscoped policy can still reference a fenced Tenant mailbox.
CREATE FUNCTION reject_fenced_policy_submission() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE new_ns uuid; old_ns uuid;
BEGIN
  SELECT namespace_id INTO new_ns FROM accounts WHERE id=NEW.submission_mailbox_id;
  IF TG_OP='UPDATE' THEN
    SELECT namespace_id INTO old_ns FROM accounts WHERE id=OLD.submission_mailbox_id;
  END IF;
  PERFORM assert_tenant_deletion_write_allowed(new_ns);
  IF old_ns IS DISTINCT FROM new_ns THEN
    PERFORM assert_tenant_deletion_write_allowed(old_ns);
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER email_policy_submission_deletion_write_fence
  BEFORE INSERT OR UPDATE ON email_policies
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_policy_submission();
CREATE TRIGGER sender_identity_deletion_write_fence
  BEFORE INSERT OR UPDATE ON tenant_sender_identities
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
CREATE TRIGGER sender_authorizations_deletion_write_fence
  BEFORE INSERT OR UPDATE ON mailbox_sender_authorizations
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('sender_identity');
CREATE TRIGGER owner_claim_deletion_write_fence
  BEFORE INSERT OR UPDATE ON tenant_owner_claims
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('namespace');
CREATE TRIGGER api_keys_tenant_deletion_write_fence
  BEFORE INSERT ON api_keys
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('mailbox');
CREATE TRIGGER sessions_tenant_deletion_write_fence
  BEFORE INSERT ON sessions
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('mailbox');
CREATE TRIGGER simulator_credentials_tenant_deletion_write_fence
  BEFORE INSERT ON provider_simulator_credentials
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('mailbox');
CREATE TRIGGER simulator_events_tenant_deletion_write_fence
  BEFORE INSERT ON provider_simulator_events
  FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write('mailbox');

-- Deliberately disallow activation while the deletion fence is held,
-- even if an effective Tenant Admin would otherwise permit reactivation.
CREATE FUNCTION prevent_fenced_tenant_activation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.deletion_fenced_at IS NOT NULL AND NEW.disabled_at IS NULL THEN
    RAISE EXCEPTION 'Fenced Tenant cannot activate'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER fenced_tenant_cannot_activate
  BEFORE UPDATE OF disabled_at,deletion_fenced_at ON tenant_namespaces
  FOR EACH ROW EXECUTE FUNCTION prevent_fenced_tenant_activation();
