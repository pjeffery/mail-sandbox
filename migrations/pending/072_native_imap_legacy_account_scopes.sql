-- HLP-274 reviewed native identity scope compatibility update.
-- Not in ordinary automatic migrations. Legacy (namespace-less) accounts
-- remain isolated to their existing account UUID; no new Tenants are created.
-- Apply only by the authorised, fenced native migration procedure after
-- pending 065-071 and the restricted SQL role/lock installation.
BEGIN;
CREATE OR REPLACE FUNCTION public.native_imap_lock_active_account(p_mailbox uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  claimed_tenant uuid;
  current_tenant uuid;
BEGIN
  -- SECURITY DEFINER changes current_user. session_user is the separately
  -- authenticated native login and MUST NOT be the shared API principal.
  IF session_user NOT IN
     ('mail_sandbox_native_observer_login','mail_sandbox_native_writer_login') THEN
    RAISE EXCEPTION 'HLP274_NATIVE_LOCK_LOGIN_DENIED' USING ERRCODE='42501';
  END IF;
  IF (session_user='mail_sandbox_native_observer_login' AND
      NOT pg_has_role(session_user,'mail_sandbox_native_observer','MEMBER'))
     OR (session_user='mail_sandbox_native_writer_login' AND
      NOT pg_has_role(session_user,'mail_sandbox_native_writer','MEMBER')) THEN
    RAISE EXCEPTION 'HLP274_NATIVE_LOCK_MEMBERSHIP_DENIED'
      USING ERRCODE='42501';
  END IF;
  IF p_mailbox IS NULL THEN RETURN NULL; END IF;
  SELECT a.namespace_id INTO claimed_tenant FROM public.accounts a
    WHERE a.id=p_mailbox;
  IF NOT FOUND THEN RETURN NULL; END IF;
  -- Older Mail Sandbox accounts have no Tenant namespace. Their existing
  -- account UUID is their own isolated scope identity, never a fabricated
  -- tenant row or a grant to another account.
  IF claimed_tenant IS NOT NULL THEN
    -- Lock tenant BEFORE account to match the outbox guard order.
    PERFORM 1 FROM public.tenant_namespaces n
      WHERE n.id=claimed_tenant
        AND n.disabled_at IS NULL AND n.deletion_fenced_at IS NULL
      FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;
  SELECT a.namespace_id INTO current_tenant FROM public.accounts a
    WHERE a.id=p_mailbox
      AND a.namespace_id IS NOT DISTINCT FROM claimed_tenant
      AND a.disabled_at IS NULL
      AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())
    FOR UPDATE;
  IF NOT FOUND OR current_tenant IS DISTINCT FROM claimed_tenant THEN
    RETURN NULL;
  END IF;
  -- The row locks survive through the INVOKER's enclosing transaction.
  RETURN COALESCE(current_tenant,p_mailbox);
END $$;
REVOKE ALL ON FUNCTION public.native_imap_lock_active_account(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.native_imap_lock_active_account(uuid)
  TO mail_sandbox_native_observer, mail_sandbox_native_writer;
COMMIT;
