-- HLP-243: the dormant deletion role must not be an executable backdoor.
-- Its 13 narrow DELETE grants merely declare the reviewed resource surface.
-- A future production release must explicitly replace this denial only after
-- independent approval and a database-enforced per-operation authority gate.
-- No session GUC, test-executor setting, or operator's application role can
-- convert a dormant role into production delete permission.
CREATE FUNCTION refuse_unreleased_production_deletion_role() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
BEGIN
  IF current_user='mail_sandbox_deletion' THEN
    RAISE EXCEPTION
      'HLP243: dormant production deletion role cannot remove rows before release approval'
      USING ERRCODE='42501';
  END IF;
  RETURN OLD;
END $hlp243$;

DO $hlp243$
DECLARE family text;
BEGIN
  FOR family IN SELECT unnest(ARRAY[
    'message_application_submission_origins',
    'tenant_owner_claims',
    'mailbox_sender_authorizations',
    'tenant_sender_identities',
    'email_policy_revisions',
    'email_policies',
    'consumer_namespace_permissions',
    'consumer_namespace_bindings',
    'restricted_domains',
    'tenant_admin_assignments',
    'messages',
    'accounts',
    'tenant_namespaces'
  ])
  LOOP
    EXECUTE format(
      'CREATE TRIGGER hlp243_unreleased_deletion_role_guard BEFORE DELETE ON public.%I '||
      'FOR EACH ROW EXECUTE FUNCTION refuse_unreleased_production_deletion_role()',
      family
    );
  END LOOP;
END $hlp243$;
