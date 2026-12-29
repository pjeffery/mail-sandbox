-- HLP-243 candidate compatibility with pre-existing independently fenced
-- DELETE guards. NON-ACTIVATING: migration 054's 13 unconditional role
-- denials remain enabled and the dedicated deletion role remains NOLOGIN.
-- Approval signatures, actual writer quiescence and FK cascade completion
-- remain distinct, independently required production release gates.
CREATE FUNCTION hlp243_scoped_fence_delete_permitted(target uuid)
RETURNS boolean LANGUAGE plpgsql AS $hlp243$
DECLARE n integer;
BEGIN
  IF target IS NULL OR current_user<>'mail_sandbox_deletion'
  THEN RETURN false; END IF;
  IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN
    ('mail_sandbox_runtime','mail_sandbox_cleanup') AND rolcanlogin)
  THEN RETURN false; END IF;
  SELECT count(*)::int INTO n FROM tenant_deletion_execution_claims c
    JOIN tenant_deletion_execution_intents i
      ON i.review_id=c.review_id AND i.namespace_id=c.namespace_id
    JOIN tenant_deletion_operations o
      ON o.id=c.review_id AND o.namespace_id=c.namespace_id
    JOIN tenant_namespaces t ON t.id=c.namespace_id
    WHERE c.namespace_id=target AND c.execution_txid=txid_current()
      AND i.expires_at>clock_timestamp()
      AND i.tenant_name=t.name AND o.tenant_name=t.name
      AND o.state='blocked' AND t.deletion_fenced_at IS NOT NULL;
  RETURN n=1;
END $hlp243$;

CREATE OR REPLACE FUNCTION reject_fenced_namespace_delete()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
BEGIN
  IF OLD.deletion_fenced_at IS NOT NULL AND NOT (
    (right(current_database(),5)='_test' AND
      COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on')
    OR hlp243_scoped_fence_delete_permitted(OLD.id)
  ) THEN
    RAISE EXCEPTION 'Fenced Tenant records cannot be deleted'
      USING ERRCODE='23514';
  END IF;
  RETURN OLD;
END $hlp243$;

CREATE OR REPLACE FUNCTION reject_fenced_tenant_delete()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
DECLARE ns uuid; fenced_now boolean;
BEGIN
  IF TG_ARGV[0]='namespace' THEN
    ns := (to_jsonb(OLD)->>'namespace_id')::uuid;
  ELSIF TG_ARGV[0]='account' THEN
    ns := (SELECT namespace_id FROM accounts WHERE
      id=(to_jsonb(OLD)->>'mailbox_id')::uuid);
  ELSIF TG_ARGV[0]='message' THEN
    ns := (SELECT a.namespace_id FROM messages m JOIN accounts a
      ON a.id=m.mailbox_id WHERE m.id=(to_jsonb(OLD)->>'message_id')::uuid);
  ELSIF TG_ARGV[0]='sender' THEN
    ns := (SELECT namespace_id FROM tenant_sender_identities WHERE
      id=(to_jsonb(OLD)->>'sender_identity_id')::uuid);
  ELSIF TG_ARGV[0]='test_session' THEN
    ns := (SELECT a.namespace_id FROM mailbox_test_sessions ts JOIN accounts a
      ON a.id=ts.mailbox_id WHERE ts.id=(to_jsonb(OLD)->>'session_id')::uuid);
  ELSE
    RAISE EXCEPTION 'Invalid fenced delete ownership selector'
      USING ERRCODE='22023';
  END IF;
  IF ns IS NOT NULL THEN
    IF current_user='mail_sandbox_deletion' THEN
      -- PostgreSQL SELECT FOR SHARE requires privileges beyond the
      -- deletion role's intentionally READ/DELETE-only grant. The
      -- schema-owner coordinator already locks this exact Tenant row
      -- FOR UPDATE before minting its same-transaction claim. Do NOT
      -- expand role privileges merely to satisfy the older writer fence.
      -- The subsequent scoped check still refuses any other Tenant.
      SELECT deletion_fenced_at IS NOT NULL INTO fenced_now
        FROM tenant_namespaces WHERE id=ns;
    ELSE
      -- Preserve original lock serialization for all ordinary callers.
      SELECT deletion_fenced_at IS NOT NULL INTO fenced_now
        FROM tenant_namespaces WHERE id=ns FOR SHARE;
    END IF;
  END IF;
  IF COALESCE(fenced_now,false) AND NOT (
    (right(current_database(),5)='_test' AND
      COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on')
    OR hlp243_scoped_fence_delete_permitted(ns)
  ) THEN
    RAISE EXCEPTION 'Fenced Tenant records cannot be deleted'
      USING ERRCODE='23514';
  END IF;
  RETURN OLD;
END $hlp243$;

-- Migration 042 adds ANOTHER independent fenced DELETE guard for indirect
-- relationships. Its SELECT ... FOR SHARE fails under the intentionally
-- read/delete-only deletion role. Preserve FOR SHARE for ordinary callers
-- but use a plain SELECT plus exact operation claim for the limited role.
-- A NULL after a reviewed parent FK cascade is only possible for cascade-
-- only relations on which the deletion principal lacks direct DELETE grants.
CREATE OR REPLACE FUNCTION reject_fenced_indirect_delete()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
DECLARE ns uuid; fenced_now boolean;
BEGIN
  IF TG_ARGV[0]='message' THEN
    SELECT a.namespace_id INTO ns
      FROM messages m JOIN accounts a ON a.id=m.mailbox_id
      WHERE m.id=OLD.message_id;
  ELSIF TG_ARGV[0]='namespace' THEN
    ns := OLD.namespace_id;
  ELSIF TG_ARGV[0]='policy' THEN
    SELECT namespace_id INTO ns FROM email_policies
      WHERE id=OLD.policy_id;
  ELSIF TG_ARGV[0]='credential' THEN
    SELECT a.namespace_id INTO ns
      FROM provider_simulator_credentials c JOIN accounts a
        ON a.id=c.mailbox_id WHERE c.id=OLD.credential_id;
  ELSE
    RAISE EXCEPTION 'Unrecognised indirect relationship'
      USING ERRCODE='22023';
  END IF;
  IF ns IS NOT NULL THEN
    IF current_user='mail_sandbox_deletion' THEN
      SELECT deletion_fenced_at IS NOT NULL INTO fenced_now
        FROM tenant_namespaces WHERE id=ns;
    ELSE
      SELECT deletion_fenced_at IS NOT NULL INTO fenced_now
        FROM tenant_namespaces WHERE id=ns FOR SHARE;
    END IF;
  END IF;
  IF current_user='mail_sandbox_deletion' THEN
    IF ns IS NOT NULL THEN
      IF NOT hlp243_scoped_fence_delete_permitted(ns) THEN
        RAISE EXCEPTION 'HLP243: indirect DELETE not covered by operation claim'
          USING ERRCODE='42501';
      END IF;
    ELSIF TG_ARGV[0] IN ('namespace','policy') THEN
      -- These are reviewed direct-delete families and must retain
      -- a resolvable Tenant; do not treat NULL as authorisation.
      RAISE EXCEPTION 'HLP243: missing indirect direct-row Tenant owner'
        USING ERRCODE='42501';
    END IF;
    -- The only remaining NULL cases are in reviewed cascade-only tables
    -- that cannot be directly DELETEd by this limited role.
    RETURN OLD;
  END IF;
  IF COALESCE(fenced_now,false) AND NOT (
    right(current_database(),5)='_test' AND
    COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on'
  ) THEN
    RAISE EXCEPTION 'Fenced Tenant records cannot be deleted'
      USING ERRCODE='23514';
  END IF;
  RETURN OLD;
END $hlp243$;

-- The separate indirect-write fence, in particular on policy revisions
-- and application submission origins, must check the SAME reviewed Tenant.
CREATE OR REPLACE FUNCTION reject_fenced_indirect_delete_v053()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
DECLARE own_namespace uuid; secondary_namespace uuid; ref_id uuid;
BEGIN
  IF right(current_database(),5)='_test' AND
    COALESCE(current_setting('app.tenant_deletion_test_executor',true),'')='on'
  THEN RETURN OLD; END IF;
  ref_id := (to_jsonb(OLD)->>TG_ARGV[1])::uuid;
  IF TG_ARGV[0]='message' THEN
    SELECT a.namespace_id INTO own_namespace FROM messages m JOIN accounts a
      ON a.id=m.mailbox_id WHERE m.id=ref_id;
  ELSIF TG_ARGV[0]='account' THEN
    SELECT namespace_id INTO own_namespace FROM accounts WHERE id=ref_id;
  ELSIF TG_ARGV[0]='policy' THEN
    SELECT p.namespace_id,a.namespace_id INTO own_namespace,secondary_namespace
      FROM email_policies p LEFT JOIN accounts a
      ON a.id=p.submission_mailbox_id WHERE p.id=ref_id;
  ELSIF TG_ARGV[0]='simulator_credential' THEN
    SELECT a.namespace_id INTO own_namespace
      FROM provider_simulator_credentials c JOIN accounts a
        ON a.id=c.mailbox_id WHERE c.id=ref_id;
  ELSIF TG_ARGV[0]='test_session' THEN
    SELECT a.namespace_id INTO own_namespace
      FROM mailbox_test_sessions s JOIN accounts a
        ON a.id=s.mailbox_id WHERE s.id=ref_id;
  ELSE
    RAISE EXCEPTION 'Unknown Tenant indirect delete relation'
      USING ERRCODE='22023';
  END IF;
  IF current_user='mail_sandbox_deletion' THEN
    IF own_namespace IS NOT NULL AND
       hlp243_scoped_fence_delete_permitted(own_namespace) AND
       (secondary_namespace IS NULL OR
        hlp243_scoped_fence_delete_permitted(secondary_namespace))
    THEN RETURN OLD; END IF;
    RAISE EXCEPTION 'HLP243: indirect deletion has no same-transaction Tenant scope'
      USING ERRCODE='42501';
  END IF;
  PERFORM assert_tenant_deletion_write_allowed(own_namespace);
  PERFORM assert_tenant_deletion_write_allowed(secondary_namespace);
  RETURN OLD;
END $hlp243$;

-- Tenant-admin last-administrator protection (migration 030/040) takes
-- SELECT FOR UPDATE even when its Tenant has already been disabled/fenced.
-- Such a row lock requires UPDATE rights that the deliberately scoped role
-- must never gain. The schema-owner release coordinator already holds this
-- exact Tenant row lock before minting the claim. Allow only that one same-
-- transaction, already-disabled Tenant to remove its own assignments.
-- Every normal user/admin operation continues to lock the Tenant FOR UPDATE
-- and preserve last-admin invariants.
CREATE OR REPLACE FUNCTION require_tenant_admin_successor(
  target_namespace uuid, removed_account uuid
) RETURNS void LANGUAGE plpgsql AS $hlp243$
DECLARE active_now boolean;
BEGIN
  IF current_user='mail_sandbox_deletion' THEN
    IF NOT hlp243_scoped_fence_delete_permitted(target_namespace) THEN
      RAISE EXCEPTION 'HLP243: admin removal lacks same-transaction Tenant claim'
        USING ERRCODE='42501';
    END IF;
    SELECT disabled_at IS NULL INTO active_now
      FROM tenant_namespaces WHERE id=target_namespace;
    IF COALESCE(active_now,true) THEN
      RAISE EXCEPTION 'HLP243: cannot remove active Tenant administrator'
        USING ERRCODE='42501';
    END IF;
    RETURN;
  END IF;
  SELECT disabled_at IS NULL INTO active_now
    FROM tenant_namespaces WHERE id=target_namespace FOR UPDATE;
  IF NOT COALESCE(active_now,false) THEN RETURN; END IF;
  IF NOT EXISTS(
    SELECT 1 FROM tenant_admin_assignments taa JOIN accounts a
      ON a.id=taa.account_id WHERE taa.namespace_id=target_namespace
      AND taa.account_id<>removed_account AND taa.revoked_at IS NULL
      AND a.role='tenant_admin' AND a.disabled_at IS NULL
      AND (a.expires_at IS NULL OR a.expires_at>now())
  ) THEN
    RAISE EXCEPTION 'Cannot remove the final active Tenant administrator'
      USING ERRCODE='23514';
  END IF;
END $hlp243$;

COMMENT ON FUNCTION hlp243_scoped_fence_delete_permitted(uuid) IS
 'NON-ACTIVATING, claim- and Tenant-scoped compatibility with older fenced DELETE triggers; original 13-table production denial remains active.';
