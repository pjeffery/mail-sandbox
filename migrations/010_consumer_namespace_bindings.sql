-- HLP-139: make tenant namespaces consumer-independent and move
-- consumer-specific references into explicit bindings.
CREATE TABLE consumer_namespace_bindings (
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE RESTRICT,
  namespace_id uuid NOT NULL REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  external_ref text,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz,
  PRIMARY KEY (consumer_id, namespace_id)
);

CREATE UNIQUE INDEX consumer_namespace_bindings_external_ref_unique
  ON consumer_namespace_bindings(consumer_id, external_ref)
  WHERE external_ref IS NOT NULL;
CREATE INDEX consumer_namespace_bindings_namespace
  ON consumer_namespace_bindings(namespace_id);

-- Preserve every pre-HLP-139 relationship exactly as an explicit binding.
INSERT INTO consumer_namespace_bindings(
  consumer_id,namespace_id,external_ref,created_at,disabled_at
)
SELECT consumer_id,id,external_ref,created_at,NULL
FROM tenant_namespaces
WHERE consumer_id IS NOT NULL
ON CONFLICT (consumer_id,namespace_id) DO NOTHING;

-- Keep the legacy columns temporarily for rollback/forensics, but they are no
-- longer authoritative after this migration. HLP-140 may clear them after the
-- live shared-namespace reconciliation has been verified.
ALTER TABLE tenant_namespaces
  ALTER COLUMN consumer_id DROP NOT NULL;
DROP INDEX IF EXISTS tenant_namespaces_name_unique;
DROP INDEX IF EXISTS tenant_namespaces_external_ref_unique;

COMMENT ON COLUMN tenant_namespaces.consumer_id IS
  'Legacy pre-HLP-139 owner reference; non-authoritative after migration 010';
COMMENT ON COLUMN tenant_namespaces.external_ref IS
  'Legacy pre-HLP-139 consumer reference; use consumer_namespace_bindings.external_ref';

-- Namespace activity, not any one consumer, controls restricted-domain mailbox
-- membership. Consumer eligibility is enforced at the binding/integration edge.
CREATE OR REPLACE FUNCTION enforce_account_namespace()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  owner_namespace uuid;
  restricted_disabled timestamptz;
  namespace_disabled timestamptz;
BEGIN
  IF NEW.namespace_id IS NOT NULL THEN
    SELECT n.disabled_at
      INTO namespace_disabled
      FROM tenant_namespaces n
      WHERE n.id=NEW.namespace_id;
    IF NOT FOUND OR namespace_disabled IS NOT NULL THEN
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
