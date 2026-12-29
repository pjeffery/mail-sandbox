-- HLP-243: separate, immutable human release-acceptance ledger.
-- Recording facts about review is NOT permission to run a deletion.
-- Deliberately no FK to the operational review: historical signed identity
-- survives Tenant removal, and the 42-table Tenant-FK closure is unchanged.
CREATE TABLE tenant_deletion_release_acceptances (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  review_id uuid NOT NULL,
  namespace_id uuid NOT NULL,
  tenant_name text NOT NULL CHECK(length(tenant_name) BETWEEN 1 AND 120),
  decision text NOT NULL CHECK(decision IN
    ('independent_security_review','isolated_staging_acceptance','service_owner_authorisation')),
  reviewer_identity text NOT NULL CHECK(
    length(reviewer_identity) BETWEEN 3 AND 120 AND
    reviewer_identity ~ '^[A-Za-z0-9_.@/-]+$'),
  exact_commit_sha text NOT NULL CHECK(exact_commit_sha ~ '^[0-9a-f]{40}$'),
  evidence_sha256 text NOT NULL CHECK(evidence_sha256 ~ '^[0-9a-f]{64}$'),
  evidence_url text NOT NULL CHECK(length(evidence_url) BETWEEN 15 AND 2048
     AND evidence_url ~ '^https://'),
  recorded_by text NOT NULL DEFAULT current_user,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(review_id,decision)
);
CREATE UNIQUE INDEX tenant_deletion_release_acceptances_distinct_reviewers
  ON tenant_deletion_release_acceptances(review_id,lower(reviewer_identity));

CREATE FUNCTION verify_tenant_release_acceptance_admission() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
DECLARE original record;
BEGIN
  -- A runtime role must never forge human acceptance, even during the
  -- migration-to-bootstrap window when default INSERT grants may exist.
  IF current_user <> pg_get_userbyid(
     (SELECT relowner FROM pg_class
      WHERE oid='public.tenant_deletion_release_acceptances'::regclass)) THEN
    RAISE EXCEPTION 'HLP243: only the schema owner may record release acceptance'
      USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243056));
  SELECT namespace_id,tenant_name,state INTO original
    FROM tenant_deletion_operations WHERE id=NEW.review_id FOR SHARE;
  IF NOT FOUND OR original.state<>'blocked'
     OR original.namespace_id<>NEW.namespace_id
     OR original.tenant_name<>NEW.tenant_name THEN
    RAISE EXCEPTION 'HLP243: release acceptance does not match a blocked review'
      USING ERRCODE='23514';
  END IF;
  IF EXISTS(
    SELECT 1 FROM tenant_deletion_release_acceptances a
    WHERE a.review_id=NEW.review_id
      AND (a.exact_commit_sha<>NEW.exact_commit_sha
           OR a.evidence_sha256<>NEW.evidence_sha256)
  ) THEN
    RAISE EXCEPTION 'HLP243: inconsistent release evidence or commit'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $hlp243$;
CREATE TRIGGER tenant_deletion_release_acceptances_admission
  BEFORE INSERT ON tenant_deletion_release_acceptances
  FOR EACH ROW EXECUTE FUNCTION verify_tenant_release_acceptance_admission();
CREATE TRIGGER tenant_deletion_release_acceptances_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_release_acceptances
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
CREATE TRIGGER tenant_deletion_release_acceptances_no_truncate
  BEFORE TRUNCATE ON tenant_deletion_release_acceptances
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();

COMMENT ON TABLE tenant_deletion_release_acceptances IS
  'Independently verified signed evidence pointers; 3 distinct humans and one exact commit+manifest required. Not executable production deletion authority.';
