-- Platform administration is an explicit account capability. Ordinary provisioned
-- accounts remain mailbox-only; no public signup path can assign this role.
ALTER TABLE accounts
  ADD COLUMN role text NOT NULL DEFAULT 'mailbox'
  CHECK (role IN ('mailbox', 'platform_admin'));

CREATE INDEX accounts_role ON accounts(role);
