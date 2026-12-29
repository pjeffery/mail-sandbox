-- HLP-160: additive, explicit sender policies. Existing captures remain legacy.
CREATE TABLE email_policies (
  id uuid PRIMARY KEY,
  address text NOT NULL UNIQUE CHECK(address=lower(address)),
  namespace_id uuid REFERENCES tenant_namespaces(id) ON DELETE RESTRICT,
  submission_mailbox_id uuid REFERENCES accounts(id) ON DELETE RESTRICT,
  revision integer NOT NULL DEFAULT 1,
  lifecycle text NOT NULL CHECK(lifecycle IN ('active','retired')),
  reply_mode text NOT NULL CHECK(reply_mode IN ('monitored','redirected','not_accepted')),
  reply_destination text,
  inbound_action text NOT NULL DEFAULT 'capture' CHECK(inbound_action='capture'),
  submission_origin_fallback boolean NOT NULL DEFAULT false,
  owner_ref text NOT NULL,
  alternative_contact text NOT NULL DEFAULT '',
  bounce_mode text NOT NULL DEFAULT 'preserve_legacy_unverified',
  migration_origin text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK(reply_mode<>'not_accepted' OR NOT submission_origin_fallback)
);
CREATE TABLE email_policy_revisions (
  policy_id uuid NOT NULL REFERENCES email_policies(id),
  revision integer NOT NULL,
  actor_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
  configuration jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(policy_id,revision)
);
ALTER TABLE messages ADD COLUMN email_policy_snapshot jsonb;
-- Reviewed HLP-159 identities: preserve no-reply + capture, without provisioning
-- mailboxes, inferring an Application or inventing owner/contact/bounce settings.
INSERT INTO email_policies(id,address,namespace_id,submission_mailbox_id,lifecycle,reply_mode,owner_ref,migration_origin)
SELECT gen_random_uuid(),v.address,d.namespace_id,a.id,'active','not_accepted','',
       'HLP-159: preserve existing no-reply behaviour; adoption details pending'
FROM (VALUES ('no-reply@shortlink.internal'),('no-reply@sample-travel.internal'),
             ('no-reply@school.example'),('no-reply@example.test')) AS v(address)
LEFT JOIN restricted_domains d ON d.domain=split_part(v.address,'@',2)
JOIN accounts a ON lower(a.email_address)='sonya_windler@shortlink.internal'
WHERE a.disabled_at IS NULL;
INSERT INTO email_policy_revisions(policy_id,revision,configuration)
SELECT id,revision,to_jsonb(p) FROM email_policies p;
