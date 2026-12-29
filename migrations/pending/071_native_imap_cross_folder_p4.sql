-- HLP-251 P4 CANDIDATE, PENDING ONLY: never placed in automatic migrations.
-- Apply AFTER pending 065-070 ONLY to a freshly created disposable test DB.
-- This broadens folder-scoped outbox, observation, tombstone and witness rows.
-- The INBOX lease row intentionally remains the ONE MAILBOX-WIDE sentinel:
-- all folder outbox mutations must take its row lock, not independent folder
-- leases which could permit a cross-folder observer/delivery split-brain.
-- This is not native IMAP write authority, a folder discovery policy, or a
-- signed cross-folder verification: schema binds evidence to exact folders,
-- but does not provide the native observer or independently trusted verifier.
BEGIN;
ALTER TABLE imap_delivery_outbox DROP CONSTRAINT imap_delivery_outbox_folder_name_check;
ALTER TABLE imap_delivery_outbox ADD CONSTRAINT imap_delivery_outbox_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

ALTER TABLE native_imap_observation_cursors DROP CONSTRAINT native_imap_observation_cursors_folder_name_check;
ALTER TABLE native_imap_observation_cursors ADD CONSTRAINT native_imap_observation_cursors_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

ALTER TABLE native_imap_projection_copies DROP CONSTRAINT native_imap_projection_copies_folder_name_check;
ALTER TABLE native_imap_projection_copies ADD CONSTRAINT native_imap_projection_copies_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

ALTER TABLE native_imap_mutation_ledger DROP CONSTRAINT native_imap_mutation_ledger_folder_name_check;
ALTER TABLE native_imap_mutation_ledger ADD CONSTRAINT native_imap_mutation_ledger_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

ALTER TABLE native_imap_expunge_tombstones DROP CONSTRAINT native_imap_expunge_tombstones_folder_name_check;
ALTER TABLE native_imap_expunge_tombstones ADD CONSTRAINT native_imap_expunge_tombstones_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

ALTER TABLE native_imap_witness_receipts DROP CONSTRAINT native_imap_witness_receipts_folder_name_check;
ALTER TABLE native_imap_witness_receipts ADD CONSTRAINT native_imap_witness_receipts_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

ALTER TABLE native_imap_qresync_checkpoints DROP CONSTRAINT native_imap_qresync_checkpoints_folder_name_check;
ALTER TABLE native_imap_qresync_checkpoints ADD CONSTRAINT native_imap_qresync_checkpoints_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));

-- SQL evidence/manifest must reference the identical folder, not just
-- the same mailbox/epoch; the original 070 FKs omitted folder_name.
ALTER TABLE native_imap_reconciliation_evidence DROP CONSTRAINT native_imap_reconciliation_evidence_folder_name_check;
ALTER TABLE native_imap_reconciliation_evidence ADD CONSTRAINT native_imap_reconciliation_evidence_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));
ALTER TABLE native_imap_reconciliation_manifests DROP CONSTRAINT native_imap_reconciliation_manifests_folder_name_check;
ALTER TABLE native_imap_reconciliation_manifests ADD CONSTRAINT native_imap_reconciliation_manifests_folder_name_check CHECK (folder_name ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$'
    AND folder_name NOT LIKE '%..%'
    AND folder_name NOT LIKE '%//%'
    AND right(folder_name,1) <> '/'
    AND (upper(split_part(folder_name,'/',1)) <> 'INBOX'
         OR split_part(folder_name,'/',1) = 'INBOX'));
ALTER TABLE native_imap_reconciliation_evidence
  ADD CONSTRAINT p4_recon_evidence_exact_folder_key
  UNIQUE (id,tenant_id,mailbox_id,folder_name,fencing_epoch,evidence_kind);
ALTER TABLE native_imap_reconciliation_manifests
  ADD CONSTRAINT p4_recon_native_same_folder_fk
  FOREIGN KEY (native_evidence_id,tenant_id,mailbox_id,folder_name,
               fencing_epoch,native_kind)
  REFERENCES native_imap_reconciliation_evidence
    (id,tenant_id,mailbox_id,folder_name,fencing_epoch,evidence_kind);
ALTER TABLE native_imap_reconciliation_manifests
  ADD CONSTRAINT p4_recon_sql_same_folder_fk
  FOREIGN KEY (sql_evidence_id,tenant_id,mailbox_id,folder_name,
               fencing_epoch,sql_kind)
  REFERENCES native_imap_reconciliation_evidence
    (id,tenant_id,mailbox_id,folder_name,fencing_epoch,evidence_kind);

-- Keep existing BEFORE INSERT/UPDATE protection and extend to DELETE.
-- Folder and source-message identity are immutable once journalled; an UPDATE
-- must never transfer a pending row to another mailbox/folder past its fence.
CREATE OR REPLACE FUNCTION native_imap_outbox_lease_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE observed_role text;
DECLARE observed_expiry timestamptz;
DECLARE target_mailbox uuid;
DECLARE source_mailbox uuid;
DECLARE expected_tenant uuid;
BEGIN
  IF TG_OP = 'UPDATE' AND
     (NEW.message_id IS DISTINCT FROM OLD.message_id OR
      NEW.mailbox_id IS DISTINCT FROM OLD.mailbox_id OR
      NEW.folder_name IS DISTINCT FROM OLD.folder_name) THEN
    RAISE EXCEPTION 'HLP251_OUTBOX_IDENTITY_IMMUTABLE'
      USING ERRCODE='23514';
  END IF;
  target_mailbox := CASE WHEN TG_OP = 'DELETE' THEN OLD.mailbox_id
                         ELSE NEW.mailbox_id END;
  -- Match the quiescence lock order: tenant, account, shared lease.
  -- The initial membership read is untrusted until rechecked with row locks.
  SELECT a.namespace_id INTO expected_tenant FROM accounts a
    WHERE a.id=target_mailbox;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'HLP251_OUTBOX_ACCOUNT_MISSING'
      USING ERRCODE='23514';
  END IF;
  IF expected_tenant IS NOT NULL THEN
    PERFORM 1 FROM tenant_namespaces ns WHERE ns.id=expected_tenant
      AND ns.disabled_at IS NULL AND ns.deletion_fenced_at IS NULL
      FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'HLP251_OUTBOX_TENANT_INACTIVE'
        USING ERRCODE='23514';
    END IF;
  END IF;
  PERFORM 1 FROM accounts a WHERE a.id=target_mailbox
    AND a.namespace_id IS NOT DISTINCT FROM expected_tenant
    AND a.disabled_at IS NULL
    AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())
    FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'HLP251_OUTBOX_ACCOUNT_INACTIVE_OR_MOVED'
      USING ERRCODE='23514';
  END IF;
  -- A message UUID cannot be routed into another account/tenant's folder.
  -- The source row is locked across journal insertion or update.
  IF TG_OP <> 'DELETE' THEN
    SELECT m.mailbox_id INTO source_mailbox
      FROM messages m WHERE m.id=NEW.message_id FOR SHARE;
    IF NOT FOUND OR source_mailbox IS DISTINCT FROM NEW.mailbox_id THEN
      RAISE EXCEPTION 'HLP251_OUTBOX_MESSAGE_MAILBOX_MISMATCH'
        USING ERRCODE='23514';
    END IF;
  END IF;
  -- A single sentinel serialises operations in INBOX, Projects/2026, etc.
  SELECT l.lease_role,l.expires_at INTO observed_role,observed_expiry
    FROM native_imap_observer_leases l
   WHERE l.mailbox_id=target_mailbox AND l.folder_name='INBOX'
   FOR SHARE;
  IF FOUND AND (observed_role <> 'delivery' OR
                observed_expiry <= clock_timestamp()) THEN
    RAISE EXCEPTION 'HLP251_OUTBOX_MAILBOX_NOT_DELIVERY'
      USING ERRCODE='23514';
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER native_imap_outbox_lease_guard ON imap_delivery_outbox;
CREATE TRIGGER native_imap_outbox_lease_guard
  BEFORE INSERT OR UPDATE OR DELETE ON imap_delivery_outbox
  FOR EACH ROW EXECUTE FUNCTION native_imap_outbox_lease_guard();
COMMENT ON FUNCTION native_imap_outbox_lease_guard() IS
  'PENDING test-only: mailbox-wide INBOX sentinel fences all folder outbox changes, including delete; no deployment approval';
COMMIT;
