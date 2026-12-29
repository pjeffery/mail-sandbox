-- Existing accounts keep their usernames and credentials. Names apply to new accounts.
ALTER TABLE accounts ADD COLUMN first_name text;
ALTER TABLE accounts ADD COLUMN last_name text;
