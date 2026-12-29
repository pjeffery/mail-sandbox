-- HLP-243: test-only terminal audit when generic GC finally reclaims a
-- blob previously retained for another Tenant. No production deletion states,
-- HTTP routes, or production event kinds are introduced.
DO $$
DECLARE
  existing_condition text;
BEGIN
  IF right(current_database(),5) <> '_test' THEN RETURN; END IF;
  SELECT pg_get_expr(conbin,conrelid)
    INTO existing_condition
    FROM pg_constraint
   WHERE conrelid='tenant_deletion_resource_events'::regclass
     AND conname='tenant_deletion_resource_events_event_kind_check'
     AND contype='c';
  IF existing_condition IS NULL THEN
    RAISE EXCEPTION 'Missing immutable event-kind constraint; fail closed';
  END IF;
  ALTER TABLE tenant_deletion_resource_events
    DROP CONSTRAINT tenant_deletion_resource_events_event_kind_check;
  EXECUTE format('ALTER TABLE tenant_deletion_resource_events ADD CONSTRAINT tenant_deletion_resource_events_event_kind_check CHECK ((%s) OR event_kind = %L)',
    existing_condition, 'test_blob_gc_finalised');
  CREATE UNIQUE INDEX tenant_deletion_gc_finalised_per_key
    ON tenant_deletion_resource_events(operation_id,storage_key_sha256)
    WHERE event_kind='test_blob_gc_finalised';
END $$;
