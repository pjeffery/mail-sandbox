-- Durable SMTP source history is independent of short-lived message and log retention.
-- Store per-IP/day/outcome aggregates, rather than a row for every routine connection.
CREATE TABLE security_known_ips (
  network cidr PRIMARY KEY,
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
  created_by uuid REFERENCES accounts(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE security_smtp_connections_daily (
  day date NOT NULL,
  source_ip inet NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('allowed', 'rate_limited', 'banned')),
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  connections bigint NOT NULL DEFAULT 1 CHECK (connections > 0),
  PRIMARY KEY(day, source_ip, outcome)
);
CREATE INDEX security_smtp_connections_recent
  ON security_smtp_connections_daily(day DESC, last_seen DESC);
