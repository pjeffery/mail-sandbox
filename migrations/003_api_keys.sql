-- API credentials grant capture access to exactly one mailbox. Secrets are shown once.
CREATE TABLE api_keys (
 id uuid PRIMARY KEY,
 mailbox_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
 token_hash text NOT NULL UNIQUE,
 created_at timestamptz NOT NULL DEFAULT now(),
 last_used_at timestamptz,
 revoked_at timestamptz
);
CREATE INDEX api_keys_mailbox ON api_keys(mailbox_id, created_at);
