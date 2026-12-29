-- HLP-138: explicit Tenant sender identities/aliases and mailbox send-as grants.
--
-- A sender identity is deliberately separate from an account login. Each alias has
-- one same-Tenant capture mailbox for retained Sent copies, while ordinary mailbox
-- submission retains the authenticated mailbox as its provenance/capture owner.
CREATE TABLE tenant_sender_identities (
  id uuid PRIMARY KEY,
  namespace_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE CASCADE,
  address text NOT NULL UNIQUE CHECK(address=lower(address)),
  label text NOT NULL DEFAULT '' CHECK(length(label) <= 120),
  submission_mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE INDEX tenant_sender_identities_namespace
  ON tenant_sender_identities(namespace_id,address);

CREATE TABLE mailbox_sender_authorizations (
  mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  sender_identity_id uuid NOT NULL REFERENCES tenant_sender_identities(id) ON DELETE CASCADE,
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  PRIMARY KEY (mailbox_id,sender_identity_id)
);
CREATE INDEX mailbox_sender_authorizations_identity
  ON mailbox_sender_authorizations(sender_identity_id)
  WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION enforce_tenant_sender_identity()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  mailbox_namespace uuid;
  owner_namespace uuid;
BEGIN
  SELECT namespace_id INTO mailbox_namespace
  FROM accounts
  WHERE id=NEW.submission_mailbox_id;

  IF mailbox_namespace IS DISTINCT FROM NEW.namespace_id THEN
    RAISE EXCEPTION 'sender identity capture mailbox must belong to the same Tenant'
      USING ERRCODE='23514';
  END IF;

  SELECT namespace_id INTO owner_namespace
  FROM restricted_domains
  WHERE domain=lower(split_part(NEW.address,'@',2));

  IF owner_namespace IS DISTINCT FROM NEW.namespace_id THEN
    RAISE EXCEPTION 'sender identity domain must belong to the same Tenant'
      USING ERRCODE='23514';
  END IF;

  IF EXISTS (
    SELECT 1 FROM accounts
    WHERE lower(email_address)=lower(NEW.address)
  ) THEN
    RAISE EXCEPTION 'sender identity address already belongs to a mailbox'
      USING ERRCODE='23505';
  END IF;

  RETURN NEW;
END $$;

CREATE TRIGGER tenant_sender_identity_guard
BEFORE INSERT OR UPDATE OF namespace_id,address,submission_mailbox_id
ON tenant_sender_identities
FOR EACH ROW EXECUTE FUNCTION enforce_tenant_sender_identity();

CREATE OR REPLACE FUNCTION prevent_mailbox_sender_identity_collision()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM tenant_sender_identities
    WHERE address=lower(NEW.email_address)
  ) THEN
    RAISE EXCEPTION 'mailbox address already belongs to a sender identity'
      USING ERRCODE='23505';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER mailbox_sender_identity_collision_guard
BEFORE INSERT OR UPDATE OF email_address
ON accounts
FOR EACH ROW EXECUTE FUNCTION prevent_mailbox_sender_identity_collision();

CREATE OR REPLACE FUNCTION enforce_mailbox_sender_authorization()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  mailbox_namespace uuid;
  identity_namespace uuid;
BEGIN
  SELECT namespace_id INTO mailbox_namespace
  FROM accounts
  WHERE id=NEW.mailbox_id;

  SELECT namespace_id INTO identity_namespace
  FROM tenant_sender_identities
  WHERE id=NEW.sender_identity_id;

  IF mailbox_namespace IS NULL OR mailbox_namespace IS DISTINCT FROM identity_namespace THEN
    RAISE EXCEPTION 'sender authorization must stay inside one Tenant'
      USING ERRCODE='23514';
  END IF;

  RETURN NEW;
END $$;

CREATE TRIGGER mailbox_sender_authorization_guard
BEFORE INSERT OR UPDATE OF mailbox_id,sender_identity_id
ON mailbox_sender_authorizations
FOR EACH ROW EXECUTE FUNCTION enforce_mailbox_sender_authorization();

COMMENT ON TABLE tenant_sender_identities IS
  'Tenant-owned sender aliases separate from mailbox login identities';
COMMENT ON TABLE mailbox_sender_authorizations IS
  'Explicit same-Tenant send-as grants from mailbox credentials to sender aliases';
