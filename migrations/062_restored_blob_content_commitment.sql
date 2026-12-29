-- HLP-243: immutable file-content digest supplements, not replaces,
-- the existing full key/classification/restored-hold inventory evidence.
-- This is additive and NON-ACTIVATING. Older records are retained, but the
-- upgraded inspection will not accept a missing content commitment.
ALTER TABLE tenant_deletion_release_acceptances
  ADD COLUMN restored_contents_sha256 text
    CHECK(restored_contents_sha256 ~ '^[0-9a-f]{64}$');

CREATE FUNCTION hlp243_admit_restored_content_signature()
RETURNS trigger LANGUAGE plpgsql AS $hlp243$
BEGIN
  -- Same lock as migration 056/061, before comparing prior signers.
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.review_id::text,243056));
  IF (NEW.full_restored_inventory_sha256 IS NULL) <>
     (NEW.restored_contents_sha256 IS NULL) THEN
    RAISE EXCEPTION 'HLP243: full inventory and content digests must be paired'
      USING ERRCODE='23514';
  END IF;
  IF EXISTS(
    SELECT 1 FROM tenant_deletion_release_acceptances a
    WHERE a.review_id=NEW.review_id AND
      a.restored_contents_sha256 IS DISTINCT FROM NEW.restored_contents_sha256
  ) THEN
    RAISE EXCEPTION 'HLP243: inconsistent signed restored file contents'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $hlp243$;
CREATE TRIGGER tenant_deletion_restored_contents_admission
  BEFORE INSERT ON tenant_deletion_release_acceptances FOR EACH ROW
  EXECUTE FUNCTION hlp243_admit_restored_content_signature();

COMMENT ON COLUMN tenant_deletion_release_acceptances.restored_contents_sha256 IS
  'Separate SHA256 root over sorted physical storage keys and streamed file SHA256 digests from complete v2 staging capture. Human identity and writer isolation externally verified; no deletion authority.';
