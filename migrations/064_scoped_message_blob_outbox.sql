-- HLP-243: complete the candidate production DELETE path without granting
-- the restricted deletion role write access to ordinary blob_garbage.
-- NON-ACTIVATING: the original 13-table unconditional SQL denial remains
-- enabled, the dedicated role remains NOLOGIN, and no execution caller exists.
--
-- A normal mailbox retention/delete still queues blob_garbage as before.
-- ONLY the future restricted deletion role requires every referenced file
-- to have already been captured in this operation's append-only, pending
-- tenant_deletion_blob_cleanup outbox *in the same SQL transaction*.
CREATE OR REPLACE FUNCTION queue_message_blobs() RETURNS trigger
LANGUAGE plpgsql AS $hlp243$
DECLARE ns uuid; op uuid;
BEGIN
  IF current_user='mail_sandbox_deletion' THEN
    SELECT namespace_id INTO ns FROM accounts WHERE id=OLD.mailbox_id;
    IF ns IS NULL OR NOT hlp243_scoped_fence_delete_permitted(ns) THEN
      RAISE EXCEPTION 'HLP243: no reviewed Tenant claim for message removal'
        USING ERRCODE='42501';
    END IF;
    SELECT c.operation_id INTO op FROM tenant_deletion_execution_claims c
      WHERE c.namespace_id=ns AND c.execution_txid=txid_current();
    IF op IS NULL OR
       NOT EXISTS(
         SELECT 1 FROM tenant_deletion_blob_cleanup b
         WHERE b.operation_id=op AND b.storage_key=OLD.raw_message
           AND b.status='pending'
       ) OR EXISTS(
         SELECT 1 FROM attachments a
         WHERE a.message_id=OLD.id AND NOT EXISTS(
           SELECT 1 FROM tenant_deletion_blob_cleanup b
             WHERE b.operation_id=op AND b.storage_key=a.storage_key
               AND b.status='pending'
         )
       )
    THEN
      RAISE EXCEPTION 'HLP243: complete pending blob outbox required before message removal'
        USING ERRCODE='23514';
    END IF;
    -- The generic garbage queue is NOT used by this operation: all exact
    -- keys are already in the dedicated immutable cleanup outbox. Preserve
    -- mail_sandbox_deletion's explicit NO INSERT grant on blob_garbage.
    RETURN OLD;
  END IF;
  INSERT INTO blob_garbage VALUES (OLD.raw_message) ON CONFLICT DO NOTHING;
  INSERT INTO blob_garbage
    SELECT storage_key FROM attachments WHERE message_id=OLD.id
    ON CONFLICT DO NOTHING;
  RETURN OLD;
END $hlp243$;

COMMENT ON FUNCTION queue_message_blobs() IS
  'Ordinary deletion queues garbage; restricted scoped Tenant deletion requires verified pending per-operation immutable cleanup outbox before any message DELETE. No change to dormant role.';
