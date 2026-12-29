-- HLP-243: TRUNCATE bypasses row-level DELETE triggers. Prohibit
-- bulk truncation of operational Tenant, audit and physical-cleanup tables.
-- Staging/test resets should DROP the disposable schema, never TRUNCATE.
CREATE FUNCTION deny_tenant_table_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Tenant-scoped TRUNCATE is prohibited; use authorised row operations'
    USING ERRCODE='23514';
END $$;
CREATE TRIGGER deny_accounts_truncate BEFORE TRUNCATE ON accounts
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_messages_truncate BEFORE TRUNCATE ON messages
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_recipients_truncate BEFORE TRUNCATE ON message_recipients
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_attachments_truncate BEFORE TRUNCATE ON attachments
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_namespaces_truncate BEFORE TRUNCATE ON tenant_namespaces
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_bindings_truncate BEFORE TRUNCATE ON consumer_namespace_bindings
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_admins_truncate BEFORE TRUNCATE ON tenant_admin_assignments
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_sessions_truncate BEFORE TRUNCATE ON sessions
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_test_sessions_truncate BEFORE TRUNCATE ON mailbox_test_sessions
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_blob_garbage_truncate BEFORE TRUNCATE ON blob_garbage
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_del_operations_truncate BEFORE TRUNCATE ON tenant_deletion_operations
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_del_events_truncate BEFORE TRUNCATE ON tenant_deletion_resource_events
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_del_outbox_truncate BEFORE TRUNCATE ON tenant_deletion_blob_cleanup
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_admin_events_truncate BEFORE TRUNCATE ON namespace_admin_events
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
CREATE TRIGGER deny_domain_audit_truncate BEFORE TRUNCATE ON domain_registration_audit
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
