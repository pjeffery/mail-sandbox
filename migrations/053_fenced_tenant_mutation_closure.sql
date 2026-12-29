-- HLP-243: close direct SQL UPDATE/DELETE writer paths after Tenant fencing.
-- Previous guards protected INSERT and ownership-column UPDATE, but edits to
-- message content and other existing owned rows could still race the review.
-- These guards take the same canonical Tenant row lock as fence preparation.
-- Security revocation via DELETE sessions / API-key revocation is preserved.
--
-- For UPDATE, invoke the already-reviewed ownership resolver for BOTH old
-- and new references, including same-owner content-only modifications.
DO $$
DECLARE entry record;
BEGIN
  FOR entry IN SELECT * FROM (VALUES
    ('accounts',                          'direct',  'namespace'),
    ('messages',                          'direct',  'mailbox'),
    ('attachments',                       'direct',  'message'),
    ('message_recipients',                'direct',  'message'),
    ('local_recipient_rules',             'indirect','account:target_mailbox_id'),
    ('message_submission_origins',        'indirect','message:message_id'),
    ('message_application_submission_origins','indirect','message:message_id'),
    ('email_policy_revisions',            'indirect','policy:policy_id'),
    ('provider_simulator_settings',       'indirect','account:mailbox_id'),
    ('provider_simulator_credentials',    'direct',  'mailbox'),
    ('provider_simulator_events',         'direct',  'mailbox'),
    ('provider_simulator_sequences',      'indirect','simulator_credential:credential_id'),
    ('mailbox_test_sessions',             'indirect','account:mailbox_id'),
    ('mailbox_test_session_events',       'indirect','test_session:session_id'),
    ('mailbox_retention_events',          'indirect','account:mailbox_id')
  ) AS guards(table_name,mode,selector) LOOP
    IF to_regclass('public.'||entry.table_name) IS NULL THEN
      RAISE EXCEPTION 'Missing Tenant writer table: %',entry.table_name;
    END IF;
    IF entry.mode='direct' THEN
      EXECUTE format(
        'CREATE TRIGGER freeze_hlp243_%I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION reject_fenced_tenant_write(%L)',
        entry.table_name,entry.table_name,entry.selector);
    ELSE
      EXECUTE format(
        'CREATE TRIGGER freeze_hlp243_%I BEFORE UPDATE ON %I FOR EACH ROW EXECUTE FUNCTION reject_indirect_tenant_deletion_write(%L,%L)',
        entry.table_name,entry.table_name,
        split_part(entry.selector,':',1),split_part(entry.selector,':',2));
    END IF;
  END LOOP;
END $$;

-- Preserve permanent append-only, dual-control consent records even against
-- statement-level TRUNCATE that bypasses row-level immutable event triggers.
CREATE TRIGGER deny_hlp243_truncate_tenant_deletion_authority_events
  BEFORE TRUNCATE ON tenant_deletion_authority_events
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();

-- Direct deletion of *indirect* child records is a separate SQL writer.
-- A single record may link to a Tenant by reference even with no namespace_id.
-- The only bypass is the existing *_test + LOCAL test-executor GUC contract.
CREATE FUNCTION reject_fenced_indirect_delete_v053() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE own_namespace uuid;
DECLARE secondary_namespace uuid;
DECLARE ref_id uuid;
BEGIN
  IF right(current_database(),5)='_test'
      AND COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on'
  THEN RETURN OLD; END IF;

  ref_id := (to_jsonb(OLD)->>TG_ARGV[1])::uuid;
  IF TG_ARGV[0]='message' THEN
    SELECT a.namespace_id INTO own_namespace
      FROM messages m JOIN accounts a ON a.id=m.mailbox_id WHERE m.id=ref_id;
  ELSIF TG_ARGV[0]='account' THEN
    SELECT a.namespace_id INTO own_namespace FROM accounts a WHERE a.id=ref_id;
  ELSIF TG_ARGV[0]='policy' THEN
    SELECT p.namespace_id,a.namespace_id INTO own_namespace,secondary_namespace
      FROM email_policies p LEFT JOIN accounts a ON a.id=p.submission_mailbox_id
      WHERE p.id=ref_id;
  ELSIF TG_ARGV[0]='simulator_credential' THEN
    SELECT a.namespace_id INTO own_namespace FROM provider_simulator_credentials c
      JOIN accounts a ON a.id=c.mailbox_id WHERE c.id=ref_id;
  ELSIF TG_ARGV[0]='test_session' THEN
    SELECT a.namespace_id INTO own_namespace FROM mailbox_test_sessions s
      JOIN accounts a ON a.id=s.mailbox_id WHERE s.id=ref_id;
  ELSE
    RAISE EXCEPTION 'Unknown Tenant indirect delete relation' USING ERRCODE='22023';
  END IF;
  PERFORM assert_tenant_deletion_write_allowed(own_namespace);
  PERFORM assert_tenant_deletion_write_allowed(secondary_namespace);
  RETURN OLD;
END $$;

DO $$
DECLARE entry record;
BEGIN
  FOR entry IN SELECT * FROM (VALUES
    ('message_submission_origins','message','message_id'),
    ('message_application_submission_origins','message','message_id'),
    ('email_policy_revisions','policy','policy_id'),
    ('provider_simulator_sequences','simulator_credential','credential_id'),
    ('mailbox_test_session_events','test_session','session_id'),
    ('provider_simulator_settings','account','mailbox_id'),
    ('mailbox_retention_events','account','mailbox_id')
  ) AS guards(table_name,mode,column_name) LOOP
    EXECUTE format(
      'CREATE TRIGGER freeze_delete_hlp243_%I BEFORE DELETE ON %I FOR EACH ROW EXECUTE FUNCTION reject_fenced_indirect_delete_v053(%L,%L)',
      entry.table_name,entry.table_name,entry.mode,entry.column_name);
  END LOOP;
END $$;
