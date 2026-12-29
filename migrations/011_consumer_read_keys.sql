-- HLP-146: least-privilege read credentials let one consumer verify only its
-- own namespace binding state without acquiring Platform Admin authority.
CREATE TABLE consumer_read_keys (
  id uuid PRIMARY KEY,
  consumer_id uuid NOT NULL REFERENCES consumers(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX consumer_read_keys_consumer
  ON consumer_read_keys(consumer_id, created_at DESC);
