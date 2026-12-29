-- HLP-243: Serialize reference reuse with cleanup, preserving a durable
-- tombstone BEFORE unlink. A committed retirement prohibits any later reuse.
CREATE TABLE blob_retired_keys (
  storage_key text PRIMARY KEY,
  retired_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION guard_blob_storage_reference() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER messages_guard_blob_reference
  BEFORE INSERT OR UPDATE OF raw_message ON messages
  FOR EACH ROW EXECUTE FUNCTION guard_blob_storage_reference('raw');
CREATE TRIGGER attachments_guard_blob_reference
  BEFORE INSERT OR UPDATE OF storage_key ON attachments
  FOR EACH ROW EXECUTE FUNCTION guard_blob_storage_reference('attachment');
