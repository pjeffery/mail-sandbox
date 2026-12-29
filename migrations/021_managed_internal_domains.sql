-- HLP-220: administrator-owned internal identity domains; no tenant implied.
CREATE TABLE managed_internal_domains (
  domain text PRIMARY KEY CHECK (domain = lower(domain)),
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  risk_class text NOT NULL CHECK (risk_class IN ('reserved','delegated','unreserved')),
  risk_acknowledged boolean NOT NULL,
  tld_snapshot text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (risk_class <> 'reserved' OR NOT risk_acknowledged),
  CHECK (risk_class = 'reserved' OR risk_acknowledged)
);

CREATE TABLE domain_registration_audit (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  domain text NOT NULL,
  domain_category text NOT NULL CHECK (domain_category IN ('internal','restricted')),
  namespace_id uuid REFERENCES tenant_namespaces(id) ON DELETE SET NULL,
  risk_class text NOT NULL,
  risk_acknowledged boolean NOT NULL,
  tld_snapshot text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Transactional cross-table domain uniqueness applies to ALL writers, including
-- future reconciliation jobs that write directly to restricted_domains.
CREATE FUNCTION prevent_cross_category_domain_collision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext(NEW.domain));
  IF TG_TABLE_NAME = 'managed_internal_domains' THEN
    IF EXISTS (SELECT 1 FROM restricted_domains WHERE domain=NEW.domain) THEN
      RAISE EXCEPTION 'domain already belongs to a Tenant'
        USING ERRCODE='23505';
    END IF;
  ELSE
    IF EXISTS (SELECT 1 FROM managed_internal_domains WHERE domain=NEW.domain) THEN
      RAISE EXCEPTION 'domain already belongs to managed internal identities'
        USING ERRCODE='23505';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER managed_internal_domain_collision
  BEFORE INSERT OR UPDATE OF domain ON managed_internal_domains
  FOR EACH ROW EXECUTE FUNCTION prevent_cross_category_domain_collision();
CREATE TRIGGER restricted_internal_domain_collision
  BEFORE INSERT OR UPDATE OF domain ON restricted_domains
  FOR EACH ROW EXECUTE FUNCTION prevent_cross_category_domain_collision();
