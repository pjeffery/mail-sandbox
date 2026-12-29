-- HLP-243 candidate transaction/row-scope guard for a future single-operation
-- production deletion executor. NON-ACTIVATING: migration 054 continues to
-- refuse every production DELETE by the dormant NOLOGIN deletion role.
-- No password, role grant, execution state or API entrypoint is changed.
--
-- Old claims remain historical but cannot satisfy this new same-transaction
-- gate; NEVER backfill their transaction identity or change immutable audit.
ALTER TABLE tenant_deletion_execution_claims
  ADD COLUMN execution_txid bigint;
COMMENT ON COLUMN tenant_deletion_execution_claims.execution_txid IS
  'Database-minted transaction identity for the same-transaction SQL scope guard. NULL on old claims; never replayable in a later transaction.';

-- Keep the immutable one-operation claim API while forcing the actual
-- PostgreSQL transaction identity to a value a caller cannot choose.
CREATE OR REPLACE FUNCTION admit_tenant_deletion_execution_claim()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
DECLARE intent record;
BEGIN
  IF current_user <> pg_get_userbyid((
    SELECT relowner FROM pg_class
    WHERE oid='public.tenant_deletion_execution_claims'::regclass
  )) THEN
    RAISE EXCEPTION 'HLP243: only schema owner may claim a prepared deletion intent'
      USING ERRCODE='42501';
  END IF;
  -- Align with consent/release admission locks. A future privileged release
  -- caller must hold these and keep approval records locked through COMMIT.
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243052));
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243056));
  SELECT i.namespace_id,i.expires_at INTO intent
    FROM tenant_deletion_execution_intents i
    WHERE i.review_id=NEW.review_id AND i.namespace_id=NEW.namespace_id
    FOR SHARE;
  IF NOT FOUND OR intent.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'HLP243: missing or expired prepared deletion intent'
      USING ERRCODE='23514';
  END IF;
  -- Overwrite even a caller-supplied forged value. Immutable, unique claims
  -- survive the Tenant operation but are valid only in this transaction.
  NEW.execution_txid := txid_current();
  RETURN NEW;
END $hlp243$;

-- A SECOND independent denial layer that must be reviewed before ever
-- disabling migration 054. Do not accept a session GUC as authority:
-- any ordinary SQL caller may set custom app.* configuration fields.
CREATE FUNCTION hlp243_verify_transaction_scoped_delete() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
DECLARE
  owner_namespace uuid;
  permits integer;
BEGIN
  IF current_user<>'mail_sandbox_deletion' THEN RETURN OLD; END IF;
  IF TG_TABLE_SCHEMA<>'public' THEN
    RAISE EXCEPTION 'HLP243: unexpected deletion schema'
      USING ERRCODE='42501';
  END IF;

  IF TG_TABLE_NAME='tenant_namespaces' THEN
    owner_namespace := OLD.id;
  ELSIF TG_TABLE_NAME IN (
      'tenant_owner_claims','tenant_sender_identities','email_policies',
      'consumer_namespace_permissions','consumer_namespace_bindings',
      'restricted_domains','tenant_admin_assignments',
      'message_application_submission_origins','accounts'
    ) THEN
    owner_namespace := OLD.namespace_id;
  ELSIF TG_TABLE_NAME='messages' THEN
    SELECT a.namespace_id INTO owner_namespace
      FROM accounts a WHERE a.id=OLD.mailbox_id;
  ELSIF TG_TABLE_NAME='mailbox_sender_authorizations' THEN
    SELECT s.namespace_id INTO owner_namespace
      FROM tenant_sender_identities s WHERE s.id=OLD.sender_identity_id;
  ELSIF TG_TABLE_NAME='email_policy_revisions' THEN
    SELECT p.namespace_id INTO owner_namespace
      FROM email_policies p WHERE p.id=OLD.policy_id;
  ELSE
    RAISE EXCEPTION 'HLP243: unreviewed direct deletion relation'
      USING ERRCODE='42501';
  END IF;

  IF owner_namespace IS NULL THEN
    RAISE EXCEPTION 'HLP243: missing reviewed Tenant row ownership'
      USING ERRCODE='42501';
  END IF;

  -- The prepared intent is immutable; an explicit schema-owner claim is
  -- unique to the operation/namespace/review and must have been minted in
  -- THIS SAME top-level PostgreSQL transaction. A committed claim from an
  -- earlier run, a spoofed GUC or another Tenant never counts.
  SELECT count(*)::int INTO permits
    FROM tenant_deletion_execution_claims c
    JOIN tenant_deletion_execution_intents i
      ON i.review_id=c.review_id AND i.namespace_id=c.namespace_id
    JOIN tenant_deletion_operations o
      ON o.id=c.review_id AND o.namespace_id=c.namespace_id
    JOIN tenant_namespaces n
      ON n.id=c.namespace_id
    WHERE c.namespace_id=owner_namespace
      AND c.execution_txid=txid_current()
      AND i.expires_at>clock_timestamp()
      AND i.tenant_name=n.name
      AND o.state='blocked'
      AND o.tenant_name=i.tenant_name
      AND n.deletion_fenced_at IS NOT NULL;
  IF permits<>1 THEN
    RAISE EXCEPTION 'HLP243: no same-transaction reviewed Tenant execution claim'
      USING ERRCODE='42501';
  END IF;

  -- The human/FS/writer release controller must prove more than SQL can.
  -- Even a transaction-bound claim cannot release the production writers.
  IF EXISTS (
    SELECT 1 FROM pg_roles
    WHERE rolname IN ('mail_sandbox_runtime','mail_sandbox_cleanup')
      AND rolcanlogin
  ) THEN
    RAISE EXCEPTION 'HLP243: production writer roles still enabled'
      USING ERRCODE='42501';
  END IF;
  RETURN OLD;
END $hlp243$;

-- Keep the original hlp243_unreleased_deletion_role_guard in place on all
-- thirteen direct tables. The new zz_ guard executes only if a separately
-- reviewed release changes that earlier blanket denial; this deployment
-- deliberately does NOT do so.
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
  ]) LOOP
    EXECUTE format(
      'CREATE TRIGGER zz_hlp243_operation_scope_guard BEFORE DELETE ON public.%I '||
      'FOR EACH ROW EXECUTE FUNCTION hlp243_verify_transaction_scoped_delete()',
      family
    );
  END LOOP;
END $hlp243$;
