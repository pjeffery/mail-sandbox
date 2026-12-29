-- HLP-243: prevent privileged historical file holds from contradicting
-- live references or durable cleanup evidence. This is a non-activating
-- upgrade: no role/trigger release, production deletion grant, or executor.
-- Existing conflicting histories must be reconciled independently; no
-- existing held record is rewritten or silently deemed attributable.
CREATE OR REPLACE FUNCTION admit_legacy_blob_hold() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
BEGIN
  IF current_user <> pg_get_userbyid(
     (SELECT relowner FROM pg_class
      WHERE oid='public.tenant_deletion_legacy_blob_holds'::regclass)) THEN
    RAISE EXCEPTION 'HLP243: only the schema owner may classify legacy holds'
      USING ERRCODE='42501';
  END IF;
  -- Preserve existing ordering with the sweeper and GC unlink session locks.
  -- Reference writers, retirement and queue admission share 921337, so a
  -- concurrent new reference/cleanup intent cannot evade this snapshot.
  PERFORM pg_advisory_xact_lock(hashtextextended('hlp243-orphan-sweep',243061));
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.storage_key,921338));
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.storage_key,921337));
  IF EXISTS(SELECT 1 FROM blob_retired_keys
            WHERE storage_key=NEW.storage_key) THEN
    RAISE EXCEPTION 'HLP243: cannot claim preservation after blob retirement'
      USING ERRCODE='23514';
  END IF;
  IF EXISTS(SELECT 1 FROM messages WHERE raw_message=NEW.storage_key) OR
     EXISTS(SELECT 1 FROM attachments WHERE storage_key=NEW.storage_key) THEN
    RAISE EXCEPTION 'HLP243: referenced blob cannot be classified as unattributed'
      USING ERRCODE='23514';
  END IF;
  IF EXISTS(SELECT 1 FROM blob_garbage WHERE storage_key=NEW.storage_key) OR
     EXISTS(SELECT 1 FROM tenant_deletion_blob_cleanup
             WHERE storage_key=NEW.storage_key) THEN
    RAISE EXCEPTION 'HLP243: existing cleanup intent conflicts with permanent hold'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $hlp243$;

-- Existing reference writers already use this per-key transaction lock.
-- Reject new SQL blob references to a permanently held unknown-owner file.
CREATE OR REPLACE FUNCTION guard_blob_storage_reference() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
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
  IF EXISTS(SELECT 1 FROM blob_retired_keys WHERE storage_key=key) OR
     EXISTS(SELECT 1 FROM blob_garbage WHERE storage_key=key) OR
     EXISTS(SELECT 1 FROM tenant_deletion_blob_cleanup
             WHERE storage_key=key AND status NOT IN
               ('completed','retained_referenced')) OR
     EXISTS(SELECT 1 FROM tenant_deletion_legacy_blob_holds
             WHERE storage_key=key) THEN
    RAISE EXCEPTION 'Storage key is retired, held, or queued for removal'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $hlp243$;

-- Both deletion queues must acquire the same per-key lock before checking a
-- hold. This serialises each queue INSERT against privileged hold admission.
-- Never use the 921338 sweep/unlink lock here: ordinary retirement already
-- holds 921337, and reversing their order could deadlock.
CREATE FUNCTION hlp243_refuse_cleanup_of_preserved_blob() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.storage_key,921337));
  IF EXISTS(SELECT 1 FROM tenant_deletion_legacy_blob_holds
            WHERE storage_key=NEW.storage_key) THEN
    RAISE EXCEPTION 'HLP243: preserved historical file cannot enter cleanup queue'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $hlp243$;
CREATE TRIGGER hlp243_refuse_preserved_blob_garbage
  BEFORE INSERT ON blob_garbage FOR EACH ROW
  EXECUTE FUNCTION hlp243_refuse_cleanup_of_preserved_blob();
CREATE TRIGGER hlp243_refuse_preserved_blob_deletion_outbox
  BEFORE INSERT ON tenant_deletion_blob_cleanup FOR EACH ROW
  EXECUTE FUNCTION hlp243_refuse_cleanup_of_preserved_blob();
