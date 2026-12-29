-- HLP-243: bind all three independent release decisions to complete
-- restored SQL+physical historical blob evidence, not only live references.
-- Non-activating: dormant role and blocked-only production states unchanged.
ALTER TABLE tenant_deletion_release_acceptances
  ADD COLUMN full_restored_inventory_sha256 text
    CHECK(full_restored_inventory_sha256 ~ '^[0-9a-f]{64}$'),
  ADD COLUMN retained_unattributed_files bigint
    CHECK(retained_unattributed_files>=0);
COMMENT ON COLUMN tenant_deletion_release_acceptances.full_restored_inventory_sha256 IS
  'Complete staging restored SQL+disk inventory v2 SHA256, separately reviewed from referenced blob manifest; not authority to delete.';

CREATE FUNCTION hlp243_reject_inconsistent_full_staging_acceptance()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
BEGIN
  -- Before reading any prior signature, serialise on the very same
  -- per-review lock as migration 056. PostgreSQL orders BEFORE INSERT
  -- triggers lexically; the full-inventory check can run first.
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243056));
  IF (NEW.full_restored_inventory_sha256 IS NULL) <>
     (NEW.retained_unattributed_files IS NULL) THEN
    RAISE EXCEPTION 'HLP243: full staging digest and permanent-hold count must be paired'
      USING ERRCODE='23514';
  END IF;
  IF EXISTS (
    SELECT 1 FROM tenant_deletion_release_acceptances a
    WHERE a.review_id=NEW.review_id AND (
      a.full_restored_inventory_sha256 IS DISTINCT FROM
        NEW.full_restored_inventory_sha256 OR
      a.retained_unattributed_files IS DISTINCT FROM
        NEW.retained_unattributed_files
    )
  ) THEN
    RAISE EXCEPTION 'HLP243: inconsistent full staging inventory acceptance'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $hlp243$;
CREATE TRIGGER tenant_deletion_full_staging_evidence_admission
  BEFORE INSERT ON tenant_deletion_release_acceptances
  FOR EACH ROW EXECUTE FUNCTION hlp243_reject_inconsistent_full_staging_acceptance();
