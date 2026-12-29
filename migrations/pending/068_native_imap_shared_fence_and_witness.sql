-- HLP-251: PENDING ONLY. A shared mailbox epoch for ingress observation and
-- outbound native delivery. Do NOT apply to Development-Host/staging/production.
-- Existing 30s SQL->Maildir mirror is NOT yet wired to this contract.
ALTER TABLE native_imap_observer_leases
  ADD COLUMN lease_role text NOT NULL DEFAULT 'observer'
    CHECK (lease_role IN ('observer','delivery','quiesced'));

CREATE TABLE native_imap_witness_receipts (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  folder_name text NOT NULL CHECK (folder_name = 'INBOX'),
  observer_id uuid NOT NULL,
  nonce text NOT NULL CHECK (nonce ~ '^[a-f0-9]{48}$'),
  fencing_epoch bigint NOT NULL CHECK (fencing_epoch>0),
  payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[a-f0-9]{64}$'),
  witnessed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (mailbox_id,folder_name,observer_id,nonce)
);
COMMENT ON TABLE native_imap_witness_receipts IS
  'PENDING replay fence for signed disposable witness evidence; no live service integration';

-- PENDING disposable handover gate: directly inserted/claimed outbox work
-- must serialise with an exact-epoch delivery -> quiesced transition.
-- A foreign-key row lock on messages does NOT serialise with the lease row.
-- The trigger shares the lease row through the transaction's COMMIT and
-- rejects any new mutation once the mailbox is quiesced or observer-owned.
-- Production activation is separately prohibited pending owner review.
CREATE FUNCTION native_imap_outbox_lease_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE observed_role text;
BEGIN
  SELECT l.lease_role INTO observed_role
    FROM native_imap_observer_leases l
   WHERE l.mailbox_id=NEW.mailbox_id AND l.folder_name='INBOX'
   FOR SHARE;
  IF FOUND AND observed_role <> 'delivery' THEN
    RAISE EXCEPTION 'HLP251_OUTBOX_MAILBOX_NOT_DELIVERY'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER native_imap_outbox_lease_guard
  BEFORE INSERT OR UPDATE ON imap_delivery_outbox
  FOR EACH ROW EXECUTE FUNCTION native_imap_outbox_lease_guard();
