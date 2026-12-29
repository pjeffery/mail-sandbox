-- HLP-243: upgrades already applied 041/044/049 by filename. Repair
-- deployed trigger definitions without erasing immutable existing history.
CREATE OR REPLACE FUNCTION guard_blob_storage_reference() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE key text;
BEGIN
  IF TG_ARGV[0]='raw' THEN key := NEW.raw_message;
  ELSIF TG_ARGV[0]='attachment' THEN key := NEW.storage_key;
  ELSE RAISE EXCEPTION 'Unknown blob reference selector'; END IF;
  IF TG_OP='UPDATE' THEN
    IF (TG_ARGV[0]='raw' AND NEW.raw_message IS NOT DISTINCT FROM OLD.raw_message)
       OR (TG_ARGV[0]='attachment' AND NEW.storage_key IS NOT DISTINCT FROM OLD.storage_key)
    THEN RETURN NEW; END IF;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(key,921337));
  IF EXISTS (SELECT 1 FROM blob_retired_keys WHERE storage_key=key) OR
     EXISTS (SELECT 1 FROM blob_garbage WHERE storage_key=key) OR
     EXISTS (SELECT 1 FROM tenant_deletion_blob_cleanup
             WHERE storage_key=key AND status NOT IN ('completed','retained_referenced'))
  THEN
    RAISE EXCEPTION 'Storage key is retired or queued for removal'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;

-- Block TRUNCATE on EVERY omitted Tenant, history and blob-key table.
-- Unlike an UPDATE/DELETE trigger, this is a statement-level guard.
DO $$
DECLARE relation_name text;
BEGIN
  FOREACH relation_name IN ARRAY ARRAY[
    'blob_retired_keys',
    'api_keys',
    'tenant_sender_identities',
    'mailbox_sender_authorizations',
    'email_policies',
    'restricted_domains',
    'consumer_namespace_permissions',
    'tenant_owner_claims',
    'local_recipient_rules',
    'provider_simulator_credentials',
    'provider_simulator_settings',
    'provider_simulator_events',
    'provider_simulator_sequences',
    'mailbox_retention_events',
    'mailbox_test_session_events',
    'tenant_deletion_review_revalidations',
    'tenant_deletion_review_checkpoints',
    'tenant_deletion_execution_checkpoints',
    'tenant_deletion_credential_denials',
    'email_policy_revisions',
    'message_submission_origins',
    'message_application_submission_origins'
  ] LOOP
    IF to_regclass('public.'||relation_name) IS NULL THEN
      RAISE EXCEPTION 'Expected protected Tenant table missing: %',relation_name;
    END IF;
    EXECUTE format('CREATE TRIGGER deny_hlp243_truncate_%s BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate()',relation_name,relation_name);
  END LOOP;
END $$;

-- Preserve facts, not client-supplied forged historical UUID mirrors.
CREATE OR REPLACE FUNCTION preserve_deleted_audit_references() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME='namespace_admin_events' THEN
    IF TG_OP='INSERT' THEN
      NEW.namespace_id_at_event:=NEW.namespace_id;
      NEW.actor_id_at_event:=NEW.actor_id;
      NEW.consumer_id_at_event:=NEW.consumer_id;
    END IF;
  ELSIF TG_TABLE_NAME='domain_registration_audit' THEN
    IF TG_OP='INSERT' THEN
      NEW.namespace_id_at_event:=NEW.namespace_id;
      NEW.actor_id_at_event:=NEW.actor_id;
    END IF;
  ELSIF TG_TABLE_NAME='tenant_deletion_operations' THEN
    IF TG_OP='INSERT' THEN NEW.initiated_by_at_event:=NEW.initiated_by; END IF;
  ELSIF TG_TABLE_NAME='tenant_deletion_review_revalidations' THEN
    IF TG_OP='INSERT' THEN NEW.actor_id_at_event:=NEW.actor_id; END IF;
  END IF;
  RETURN NEW;
END $$;

-- Operational audit records are append-only. FK SET NULL of any subset of
-- actor, namespace or consumer references remains permissible on UPDATE,
-- but changing any other field (or reattaching a null FK) does not.
CREATE FUNCTION protect_tenant_audit_record() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE old_view jsonb;
DECLARE new_view jsonb;
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Historical audit identity snapshots are immutable; Tenant audit records are append-only'
      USING ERRCODE='23514';
  END IF;
  IF TG_TABLE_NAME='namespace_admin_events' THEN
    old_view:=to_jsonb(OLD)-'actor_id'-'namespace_id'-'consumer_id';
    new_view:=to_jsonb(NEW)-'actor_id'-'namespace_id'-'consumer_id';
    IF old_view<>new_view OR
       (NEW.actor_id IS DISTINCT FROM OLD.actor_id AND NOT (OLD.actor_id IS NOT NULL AND NEW.actor_id IS NULL)) OR
       (NEW.namespace_id IS DISTINCT FROM OLD.namespace_id AND NOT (OLD.namespace_id IS NOT NULL AND NEW.namespace_id IS NULL)) OR
       (NEW.consumer_id IS DISTINCT FROM OLD.consumer_id AND NOT (OLD.consumer_id IS NOT NULL AND NEW.consumer_id IS NULL))
    THEN RAISE EXCEPTION 'Historical audit identity snapshots are immutable; Tenant audit records are append-only' USING ERRCODE='23514'; END IF;
  ELSIF TG_TABLE_NAME='domain_registration_audit' THEN
    old_view:=to_jsonb(OLD)-'actor_id'-'namespace_id';
    new_view:=to_jsonb(NEW)-'actor_id'-'namespace_id';
    IF old_view<>new_view OR
       (NEW.actor_id IS DISTINCT FROM OLD.actor_id AND NOT (OLD.actor_id IS NOT NULL AND NEW.actor_id IS NULL)) OR
       (NEW.namespace_id IS DISTINCT FROM OLD.namespace_id AND NOT (OLD.namespace_id IS NOT NULL AND NEW.namespace_id IS NULL))
    THEN RAISE EXCEPTION 'Historical audit identity snapshots are immutable; Tenant audit records are append-only' USING ERRCODE='23514'; END IF;
  ELSE
    RAISE EXCEPTION 'Unknown Tenant audit table' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER zz_namespace_admin_audit_immutable BEFORE UPDATE OR DELETE ON namespace_admin_events
  FOR EACH ROW EXECUTE FUNCTION protect_tenant_audit_record();
CREATE TRIGGER zz_domain_registration_audit_immutable BEFORE UPDATE OR DELETE ON domain_registration_audit
  FOR EACH ROW EXECUTE FUNCTION protect_tenant_audit_record();
