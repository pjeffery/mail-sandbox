-- HLP-120: explicit local identities and recipient rules.
ALTER TABLE accounts
  ADD COLUMN managed_external_identity boolean NOT NULL DEFAULT false;

CREATE TABLE local_recipient_rules (
  id uuid PRIMARY KEY,
  pattern text NOT NULL UNIQUE,
  target_mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);

CREATE INDEX local_recipient_rules_target
  ON local_recipient_rules(target_mailbox_id)
  WHERE disabled_at IS NULL;
