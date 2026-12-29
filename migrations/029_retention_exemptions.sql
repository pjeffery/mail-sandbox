-- Role-based exemption is evaluated dynamically; this flag is for additional accounts.
ALTER TABLE accounts ADD COLUMN retention_exempt boolean NOT NULL DEFAULT false;
