-- HLP-132..136: generic consumer/tenant namespace ownership and restricted domains.
CREATE TABLE consumers (
  id uuid PRIMARY KEY,
  slug text NOT NULL,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE UNIQUE INDEX consumers_slug_unique ON consumers(lower(slug));

CREATE TABLE tenant_namespaces (
  id uuid PRIMARY KEY,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE RESTRICT,
  name text NOT NULL,
  external_ref text,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE UNIQUE INDEX tenant_namespaces_name_unique
  ON tenant_namespaces(consumer_id, lower(name));
CREATE UNIQUE INDEX tenant_namespaces_external_ref_unique
  ON tenant_namespaces(consumer_id, external_ref)
  WHERE external_ref IS NOT NULL;

CREATE TABLE restricted_domains (
  domain text PRIMARY KEY CHECK (domain = lower(domain)),
  namespace_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);
CREATE INDEX restricted_domains_namespace ON restricted_domains(namespace_id);

ALTER TABLE accounts
  ADD COLUMN namespace_id uuid REFERENCES tenant_namespaces(id) ON DELETE RESTRICT;
CREATE INDEX accounts_namespace ON accounts(namespace_id);

CREATE TABLE namespace_admin_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  consumer_id uuid REFERENCES consumers(id) ON DELETE SET NULL,
  namespace_id uuid REFERENCES tenant_namespaces(id) ON DELETE SET NULL,
  action text NOT NULL,
  object_type text NOT NULL,
  object_ref text,
  result text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX namespace_admin_events_recent
  ON namespace_admin_events(created_at DESC, id DESC);

-- Enforce ownership at the database boundary so concurrent provisioning cannot
-- create an unscoped/cross-namespace account inside a restricted domain.
CREATE FUNCTION enforce_account_namespace() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  owner_namespace uuid;
  restricted_disabled timestamptz;
  namespace_disabled timestamptz;
  consumer_disabled timestamptz;
BEGIN
  IF NEW.namespace_id IS NOT NULL THEN
    SELECT n.disabled_at,c.disabled_at
      INTO namespace_disabled,consumer_disabled
      FROM tenant_namespaces n
      JOIN consumers c ON c.id=n.consumer_id
      WHERE n.id=NEW.namespace_id;
    IF NOT FOUND OR namespace_disabled IS NOT NULL OR consumer_disabled IS NOT NULL THEN
      RAISE EXCEPTION 'mail namespace is not active' USING ERRCODE='23514';
    END IF;
  END IF;

  SELECT namespace_id,disabled_at
    INTO owner_namespace,restricted_disabled
    FROM restricted_domains
    WHERE domain=lower(split_part(NEW.email_address,'@',2));
  IF FOUND AND (
    restricted_disabled IS NOT NULL OR
    NEW.namespace_id IS DISTINCT FROM owner_namespace
  ) THEN
    RAISE EXCEPTION 'restricted domain requires its owning namespace'
      USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER accounts_namespace_boundary
  BEFORE INSERT OR UPDATE OF email_address,namespace_id
  ON accounts
  FOR EACH ROW EXECUTE FUNCTION enforce_account_namespace();
