-- HLP-152: durable Application capability metadata independent of Tenant Access.
CREATE TABLE consumer_capabilities (
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  capability text NOT NULL CHECK (
    capability ~ '^[a-z][a-z0-9_]{2,63}$'
  ),
  declared_at timestamptz NOT NULL DEFAULT now(),
  declared_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  PRIMARY KEY (consumer_id, capability)
);

CREATE INDEX consumer_capabilities_capability
  ON consumer_capabilities(capability, consumer_id);

COMMENT ON TABLE consumer_capabilities IS
  'Application capability declarations; metadata only, never Tenant Access authority';
COMMENT ON COLUMN consumer_capabilities.capability IS
  'Extensible capability key validated against the application capability registry';
