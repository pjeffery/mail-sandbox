-- HLP-243: durable, single-operation release intent. PREPARATION ONLY.
-- This deliberately provides no DELETE authority, trigger bypass, login,
-- endpoint or executable production state. Migration 054 remains in force.
-- A separately reviewed release must add a transaction-scoped executor gate.
-- No FKs: authorisation and identity evidence survive Tenant removal and
-- the independently reviewed transitive Tenant FK disposition is unchanged.
CREATE TABLE tenant_deletion_execution_intents (
  review_id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL UNIQUE,
  tenant_name text NOT NULL CHECK(length(tenant_name) BETWEEN 1 AND 120),
  exact_commit_sha text NOT NULL CHECK(exact_commit_sha ~ '^[0-9a-f]{40}$'),
  physical_manifest_sha256 text NOT NULL CHECK(physical_manifest_sha256 ~ '^[0-9a-f]{64}$'),
  recorded_by text NOT NULL DEFAULT current_user,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  CHECK(expires_at > recorded_at AND expires_at <= recorded_at + interval '30 minutes')
);
-- Prevent runtime insertion, even if an earlier migration/role bootstrap
-- accidentally left INSERT available. Only a privileged, audited operator
-- running as the actual schema owner can prepare release evidence.
CREATE FUNCTION admit_tenant_deletion_execution_intent() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
DECLARE
  op record;
  consent record;
  releases record;
  active_roles integer;
  valid_owner boolean;
BEGIN
  IF current_user <> pg_get_userbyid((
    SELECT relowner FROM pg_class
    WHERE oid='public.tenant_deletion_execution_intents'::regclass
  )) THEN
    RAISE EXCEPTION 'HLP243: only schema owner may prepare an execution intent'
      USING ERRCODE='42501';
  END IF;
  -- Lock consent revocation and release admission in their existing lock
  -- namespaces before reading. No stale consent from an old MVCC snapshot
  -- may be treated as a new grant by a production release controller.
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243052));
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243056));
  SELECT o.id,o.initiated_by,o.namespace_id,o.tenant_name,o.state,
    o.preflight_snapshot #>> '{inventory_fingerprint,digest}' AS inventory_sha,
    o.preflight_snapshot #>> '{row_ownership,digest}' AS ownership_sha
  INTO op FROM tenant_deletion_operations o
  JOIN tenant_namespaces t ON t.id=o.namespace_id
  WHERE o.id=NEW.review_id AND o.namespace_id=NEW.namespace_id
    AND o.tenant_name=NEW.tenant_name AND t.name=NEW.tenant_name
    AND t.deletion_fenced_at IS NOT NULL
  FOR SHARE OF o,t;
  IF NOT FOUND OR op.state<>'blocked' OR op.initiated_by IS NULL OR
     NOT COALESCE(op.inventory_sha ~ '^[0-9a-f]{64}$',false) OR
     NOT COALESCE(op.ownership_sha ~ '^[0-9a-f]{64}$',false) THEN
    RAISE EXCEPTION 'HLP243: exact blocked fenced review and digest required'
      USING ERRCODE='23514';
  END IF;
  SELECT count(*) AS n,
      count(DISTINCT event_kind) AS kinds,
      count(DISTINCT actor_id) AS actors,
      count(DISTINCT inventory_sha256) AS inventories,
      count(DISTINCT ownership_sha256) AS ownerships,
      count(DISTINCT expires_at) AS expiries,
      min(inventory_sha256) AS inventory_sha,
      min(ownership_sha256) AS ownership_sha,
      bool_and(expires_at>clock_timestamp()) AS unexpired,
      bool_or(event_kind='admin_requested' AND actor_id=op.initiated_by) AS original
  INTO consent
  FROM tenant_deletion_authority_events e
  WHERE e.review_id=NEW.review_id
    AND e.namespace_id=NEW.namespace_id AND e.tenant_name=NEW.tenant_name
    AND e.event_kind IN ('admin_requested','owner_consented','independent_admin_confirmed');
  IF consent.n<>3 OR consent.kinds<>3 OR consent.actors<>3
     OR consent.inventories<>1 OR consent.ownerships<>1 OR consent.expiries<>1
     OR NOT COALESCE(consent.unexpired,false)
     OR NOT COALESCE(consent.original,false)
     OR consent.inventory_sha<>op.inventory_sha
     OR consent.ownership_sha<>op.ownership_sha
     OR (SELECT count(*) FROM tenant_deletion_authority_events
         WHERE review_id=NEW.review_id)<>3 THEN
    RAISE EXCEPTION 'HLP243: valid unrevoked three-principal consent required'
      USING ERRCODE='23514';
  END IF;
  -- Deprovisioning an approver or the verified organisation owner must
  -- immediately make the intent inadmissible.
  SELECT count(*) INTO active_roles FROM tenant_deletion_authority_events e
    JOIN accounts a ON a.id=e.actor_id AND a.disabled_at IS NULL
      AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())
  WHERE e.review_id=NEW.review_id AND (
    (e.event_kind IN ('admin_requested','independent_admin_confirmed')
       AND a.role='platform_admin') OR
    (e.event_kind='owner_consented' AND a.role='tenant_admin'));
  IF active_roles<>3 THEN
    RAISE EXCEPTION 'HLP243: consent signer identities are no longer active'
      USING ERRCODE='23514';
  END IF;
  SELECT EXISTS(
    SELECT 1 FROM tenant_deletion_authority_events e
      JOIN tenant_owner_claims oc ON oc.namespace_id=NEW.namespace_id
        AND oc.owner_account_id=e.actor_id AND oc.claimed_at IS NOT NULL
        AND oc.verified_at<=clock_timestamp()
      JOIN tenant_admin_assignments ta ON ta.namespace_id=NEW.namespace_id
        AND ta.account_id=e.actor_id AND ta.revoked_at IS NULL
    WHERE e.review_id=NEW.review_id AND e.event_kind='owner_consented'
  ) INTO valid_owner;
  IF NOT valid_owner THEN
    RAISE EXCEPTION 'HLP243: claimed owner consent no longer valid'
      USING ERRCODE='23514';
  END IF;
  SELECT count(*) AS n, count(DISTINCT decision) AS kinds,
    count(DISTINCT lower(reviewer_identity)) AS humans,
    count(DISTINCT exact_commit_sha) AS commits,
    count(DISTINCT evidence_sha256) AS evidence,
    min(exact_commit_sha) AS commit_sha,
    min(evidence_sha256) AS manifest_sha
  INTO releases FROM tenant_deletion_release_acceptances a
  WHERE a.review_id=NEW.review_id AND a.namespace_id=NEW.namespace_id
    AND a.tenant_name=NEW.tenant_name;
  IF releases.n<>3 OR releases.kinds<>3 OR releases.humans<>3
    OR releases.commits<>1 OR releases.evidence<>1
    OR releases.commit_sha<>NEW.exact_commit_sha
    OR releases.manifest_sha<>NEW.physical_manifest_sha256 THEN
    RAISE EXCEPTION 'HLP243: three distinct exact-commit/manifest release acceptances required'
      USING ERRCODE='23514';
  END IF;
  -- On an actual production-named database, writer logins must already be
  -- disabled before preparing the operation. Disposable *_test fixtures
  -- exercise this trigger without altering production permissions.
  IF right(current_database(),5)<>'_test' AND EXISTS(
    SELECT 1 FROM pg_roles WHERE rolname IN
      ('mail_sandbox_runtime','mail_sandbox_cleanup') AND rolcanlogin
  ) THEN
    RAISE EXCEPTION 'HLP243: writer roles must be NOLOGIN during production maintenance'
      USING ERRCODE='55000';
  END IF;
  RETURN NEW;
END $hlp243$;
CREATE TRIGGER tenant_deletion_execution_intents_admission
  BEFORE INSERT ON tenant_deletion_execution_intents
  FOR EACH ROW EXECUTE FUNCTION admit_tenant_deletion_execution_intent();
CREATE TRIGGER tenant_deletion_execution_intents_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_execution_intents
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
CREATE TRIGGER tenant_deletion_execution_intents_no_truncate
  BEFORE TRUNCATE ON tenant_deletion_execution_intents
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();
COMMENT ON TABLE tenant_deletion_execution_intents IS
  'Append-only, one-per-Tenant prepared release intent. Not executable or a deletion grant; external signed human provenance and production release still required.';
