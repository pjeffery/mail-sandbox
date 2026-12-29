-- HLP-243: explicit, permanent safe disposition for historically unattributed
-- blob keys. No inference of Tenant ownership from file age or key name.
-- Insertions are a privileged, separately reviewed classification action.
-- A retained key is NEVER eligible for normal, orphan or deletion GC.
CREATE TABLE tenant_deletion_legacy_blob_holds (
  storage_key text PRIMARY KEY CHECK(
    storage_key ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
  ),
  disposition text NOT NULL DEFAULT 'retain_unattributed'
    CHECK(disposition='retain_unattributed'),
  observed_at timestamptz NOT NULL DEFAULT now(),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  evidence_sha256 text NOT NULL CHECK(evidence_sha256 ~ '^[0-9a-f]{64}$'),
  reason text NOT NULL CHECK(length(reason) BETWEEN 12 AND 400)
);
CREATE TRIGGER tenant_deletion_legacy_blob_holds_immutable
  BEFORE UPDATE OR DELETE ON tenant_deletion_legacy_blob_holds
  FOR EACH ROW EXECUTE FUNCTION prevent_tenant_deletion_event_changes();
CREATE TRIGGER tenant_deletion_legacy_blob_holds_no_truncate
  BEFORE TRUNCATE ON tenant_deletion_legacy_blob_holds
  FOR EACH STATEMENT EXECUTE FUNCTION deny_tenant_table_truncate();

-- Admission locks coordinate with both the orphan sweep's *session* lock
-- and normal GC's per-file *session* lock, before either can unlink. Any
-- already-retired key is refused rather than asserted as preserved.
CREATE FUNCTION admit_legacy_blob_hold() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- Must remain protected even between migrations and a delayed role
  -- bootstrap; default grants alone are never production authority.
  IF current_user <> pg_get_userbyid(
     (SELECT relowner FROM pg_class
      WHERE oid='public.tenant_deletion_legacy_blob_holds'::regclass)) THEN
    RAISE EXCEPTION 'HLP243: only the schema owner may classify legacy holds'
      USING ERRCODE='42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('hlp243-orphan-sweep',243061));
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.storage_key,921338));
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.storage_key,921337));
  IF EXISTS(SELECT 1 FROM blob_retired_keys WHERE storage_key=NEW.storage_key) THEN
    RAISE EXCEPTION 'HLP243: cannot claim preservation after blob retirement'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tenant_deletion_legacy_blob_holds_admit
  BEFORE INSERT ON tenant_deletion_legacy_blob_holds
  FOR EACH ROW EXECUTE FUNCTION admit_legacy_blob_hold();
COMMENT ON TABLE tenant_deletion_legacy_blob_holds IS
  'Indefinite preservation of physically present, historically unattributed keys. Not proof of Tenant ownership. Privileged, append-only disposition.';
