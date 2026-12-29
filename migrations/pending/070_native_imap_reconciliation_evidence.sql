-- HLP-251 PENDING ONLY: read-only reconciliation evidence, NEVER native authority.
-- Deliberately excluded from automatic application migrations.
-- An independently authenticated verifier inserts an atomic, append-only
-- record, with the database enforcing nonce uniqueness across restarts.
-- Pending only: composite keys bind every audit row to the true account tenant.
CREATE UNIQUE INDEX IF NOT EXISTS hlp251_accounts_id_namespace_idx
  ON accounts(id,namespace_id);
CREATE TABLE native_imap_reconciliation_keys (
  key_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  principal_kind text NOT NULL CHECK(principal_kind IN ('native','sql','verifier')),
  public_key_pem text NOT NULL CHECK(length(public_key_pem) BETWEEN 80 AND 2048),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE(key_id,tenant_id,principal_kind)
);
CREATE TABLE native_imap_reconciliation_key_revocations (
  key_id uuid PRIMARY KEY REFERENCES native_imap_reconciliation_keys(key_id) ON DELETE RESTRICT,
  reason_code text NOT NULL CHECK(reason_code ~ '^[A-Z_]{3,64}$'),
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE native_imap_reconciliation_evidence (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  folder_name text NOT NULL CHECK(folder_name='INBOX'),
  fencing_epoch bigint NOT NULL CHECK(fencing_epoch>0),
  evidence_kind text NOT NULL CHECK(evidence_kind IN ('native','sql')),
  key_id uuid NOT NULL REFERENCES native_imap_reconciliation_keys(key_id),
  nonce text NOT NULL CHECK(nonce ~ '^[a-f0-9]{48}$'),
  payload_sha256 text NOT NULL CHECK(payload_sha256 ~ '^[a-f0-9]{64}$'),
  envelope jsonb NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE(evidence_kind,nonce),
  UNIQUE(tenant_id,mailbox_id,fencing_epoch,evidence_kind,payload_sha256),
  UNIQUE(id,tenant_id,mailbox_id,fencing_epoch,evidence_kind),
  FOREIGN KEY(mailbox_id,tenant_id) REFERENCES accounts(id,namespace_id)
    ON DELETE RESTRICT,
  FOREIGN KEY(key_id,tenant_id,evidence_kind)
    REFERENCES native_imap_reconciliation_keys(key_id,tenant_id,principal_kind)
);
CREATE TABLE native_imap_reconciliation_manifests (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  folder_name text NOT NULL CHECK(folder_name='INBOX'),
  fencing_epoch bigint NOT NULL CHECK(fencing_epoch>0),
  verifier_key_id uuid NOT NULL REFERENCES native_imap_reconciliation_keys(key_id),
  verifier_kind text GENERATED ALWAYS AS ('verifier'::text) STORED,
  manifest_nonce text NOT NULL UNIQUE CHECK(manifest_nonce ~ '^[a-f0-9]{48}$'),
  native_evidence_id bigint NOT NULL UNIQUE REFERENCES native_imap_reconciliation_evidence(id),
  sql_evidence_id bigint NOT NULL UNIQUE REFERENCES native_imap_reconciliation_evidence(id),
  native_kind text GENERATED ALWAYS AS ('native'::text) STORED,
  sql_kind text GENERATED ALWAYS AS ('sql'::text) STORED,
  disposition text NOT NULL CHECK(disposition='HOLD'),
  manifest_sha256 text NOT NULL CHECK(manifest_sha256 ~ '^[a-f0-9]{64}$'),
  envelope jsonb NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY(mailbox_id,tenant_id) REFERENCES accounts(id,namespace_id)
    ON DELETE RESTRICT,
  FOREIGN KEY(verifier_key_id,tenant_id,verifier_kind)
    REFERENCES native_imap_reconciliation_keys(key_id,tenant_id,principal_kind),
  FOREIGN KEY(native_evidence_id,tenant_id,mailbox_id,fencing_epoch,native_kind)
    REFERENCES native_imap_reconciliation_evidence
      (id,tenant_id,mailbox_id,fencing_epoch,evidence_kind),
  FOREIGN KEY(sql_evidence_id,tenant_id,mailbox_id,fencing_epoch,sql_kind)
    REFERENCES native_imap_reconciliation_evidence
      (id,tenant_id,mailbox_id,fencing_epoch,evidence_kind)
);
CREATE FUNCTION native_imap_reconciliation_refuse_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'HLP251 reconciliation evidence is append-only'
    USING ERRCODE='23514';
END $$;
CREATE TRIGGER native_imap_recon_keys_immutable
  BEFORE UPDATE OR DELETE ON native_imap_reconciliation_keys
  FOR EACH ROW EXECUTE FUNCTION native_imap_reconciliation_refuse_mutation();
CREATE TRIGGER native_imap_recon_revocations_immutable
  BEFORE UPDATE OR DELETE ON native_imap_reconciliation_key_revocations
  FOR EACH ROW EXECUTE FUNCTION native_imap_reconciliation_refuse_mutation();
CREATE TRIGGER native_imap_recon_evidence_immutable
  BEFORE UPDATE OR DELETE ON native_imap_reconciliation_evidence
  FOR EACH ROW EXECUTE FUNCTION native_imap_reconciliation_refuse_mutation();
CREATE TRIGGER native_imap_recon_manifests_immutable
  BEFORE UPDATE OR DELETE ON native_imap_reconciliation_manifests
  FOR EACH ROW EXECUTE FUNCTION native_imap_reconciliation_refuse_mutation();
COMMENT ON TABLE native_imap_reconciliation_manifests IS
  'PENDING, read-only HOLD evidence only; no release, CAS or native mutation rights';
