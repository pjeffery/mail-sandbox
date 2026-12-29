import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import { pageTenantResourceRows } from "./tenant-deletion-paged-rows.js";

// An explicit, bounded identity inventory: no storage keys, secrets, email
// content or executable DELETE lists. All rows are review candidates only.
const families = [
  ["mailboxes","SELECT id::text AS resource_id FROM accounts WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
  ["messages","SELECT m.id::text AS resource_id FROM messages m JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1 ORDER BY m.id LIMIT 10001"],
  ["attachments","SELECT x.id::text AS resource_id FROM attachments x JOIN messages m ON m.id=x.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1 ORDER BY x.id LIMIT 10001"],
  ["message_recipients","SELECT r.id::text AS resource_id FROM message_recipients r JOIN messages m ON m.id=r.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1 ORDER BY r.id LIMIT 10001"],
  ["admin_memberships","SELECT account_id::text AS resource_id FROM tenant_admin_assignments WHERE namespace_id=$1 ORDER BY account_id LIMIT 10001"],
  ["application_bindings","SELECT consumer_id::text AS resource_id FROM consumer_namespace_bindings WHERE namespace_id=$1 ORDER BY consumer_id LIMIT 10001"],
  ["application_permissions","SELECT consumer_id::text || ':' || permission AS resource_id FROM consumer_namespace_permissions WHERE namespace_id=$1 ORDER BY consumer_id,permission LIMIT 10001"],
  ["email_policies","SELECT id::text AS resource_id FROM email_policies WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
  ["sender_identities","SELECT id::text AS resource_id FROM tenant_sender_identities WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
  ["restricted_domains","SELECT domain AS resource_id FROM restricted_domains WHERE namespace_id=$1 ORDER BY domain LIMIT 10001"],
  ["owner_claims","SELECT id::text AS resource_id FROM tenant_owner_claims WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
  ["api_keys","SELECT k.id::text AS resource_id FROM api_keys k JOIN accounts a ON a.id=k.mailbox_id WHERE a.namespace_id=$1 ORDER BY k.id LIMIT 10001"],
  ["mailbox_test_sessions","SELECT t.id::text AS resource_id FROM mailbox_test_sessions t JOIN accounts a ON a.id=t.mailbox_id WHERE a.namespace_id=$1 ORDER BY t.id LIMIT 10001"],
  ["local_recipient_rules","SELECT r.id::text AS resource_id FROM local_recipient_rules r JOIN accounts a ON a.id=r.target_mailbox_id WHERE a.namespace_id=$1 ORDER BY r.id LIMIT 10001"],
  ["simulator_credentials","SELECT c.id::text AS resource_id FROM provider_simulator_credentials c JOIN accounts a ON a.id=c.mailbox_id WHERE a.namespace_id=$1 ORDER BY c.id LIMIT 10001"],
  ["namespace_admin_audit","SELECT id::text AS resource_id FROM namespace_admin_events WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
  ["domain_registration_audit","SELECT id::text AS resource_id FROM domain_registration_audit WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
] as const;

const externalQueries = [
  ["foreign_admin_memberships","SELECT count(*)::int AS total FROM tenant_admin_assignments t JOIN accounts a ON a.id=t.account_id WHERE a.namespace_id=$1 AND t.namespace_id<>$1"],
  ["external_email_policy_mailbox_links","SELECT count(*)::int AS total FROM email_policies p JOIN accounts a ON a.id=p.submission_mailbox_id WHERE a.namespace_id=$1 AND p.namespace_id IS DISTINCT FROM $1::uuid"],
  ["external_sender_identity_mailbox_links","SELECT count(*)::int AS total FROM tenant_sender_identities s JOIN accounts a ON a.id=s.submission_mailbox_id WHERE a.namespace_id=$1 AND s.namespace_id IS DISTINCT FROM $1::uuid"],
  ["external_test_session_creator_links","SELECT count(*)::int AS total FROM mailbox_test_sessions t JOIN accounts creator ON creator.id=t.created_by JOIN accounts owner ON owner.id=t.mailbox_id WHERE creator.namespace_id=$1 AND owner.namespace_id IS DISTINCT FROM $1::uuid"],
  ["foreign_policy_mailbox_dependencies","SELECT count(*)::int AS total FROM email_policies p JOIN accounts a ON a.id=p.submission_mailbox_id WHERE p.namespace_id=$1 AND a.namespace_id IS DISTINCT FROM $1::uuid"],
  ["foreign_sender_mailbox_dependencies","SELECT count(*)::int AS total FROM tenant_sender_identities s JOIN accounts a ON a.id=s.submission_mailbox_id WHERE s.namespace_id=$1 AND a.namespace_id IS DISTINCT FROM $1::uuid"],
  ["foreign_message_provenance","SELECT count(*)::int AS total FROM message_application_submission_origins o JOIN messages m ON m.id=o.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1 AND o.namespace_id IS DISTINCT FROM $1::uuid"],
] as const;

/** Use the caller's repeatable-read read-only transaction. */
export async function previewTenantRowOwnership(db: PoolClient, namespaceId:string) {
  const recorded=[];
  const hash=createHash("sha256").update("tenant-row-ownership-ledger-v2-no-retained-audit");
  for(const [name,sql] of families) {
    const digest=createHash("sha256");
    digest.update("["+JSON.stringify(name)+",[");
    let observed=0;
    for await(const rows of pageTenantResourceRows(db,sql,namespaceId)) {
      for(const row of rows) {
        if(observed>0)digest.update(",");
        digest.update(JSON.stringify(row.resource_id));
        observed++;
        if(!Number.isSafeInteger(observed))
          throw new Error("HLP243: ownership count exceeded safe integer range");
      }
    }
    digest.update("]]");
    const retainedAudit=name.endsWith("_audit");
    const fullDigest=digest.digest("hex");
    // Historical audits are retained; growth must not invalidate deletion
    // candidate consent, though each audit family is still fully inventoried.
    hash.update(JSON.stringify([name,
      retainedAudit?"retained_not_deleted":fullDigest,true]));
    recorded.push({family:name,
      disposition:retainedAudit?"retain_audit":"scoped_candidate_only",
      observed_rows:observed,bounded_complete:true,identity_digest:fullDigest});
  }
  const externalDependencies:Record<string,number>={};
  for(const [name,sql] of externalQueries){
    externalDependencies[name]=Number((await db.query(sql,[namespaceId])).rows[0].total);
  }
  hash.update(JSON.stringify(externalDependencies));
  return {version:2,identity_algorithm:"sha256" as const,digest:hash.digest("hex"),
    sampled_families:recorded,external_dependencies:externalDependencies,
    bounded_complete:true,complete_keyset_scan:true,retained_audit_families:["namespace_admin_audit","domain_registration_audit"],
    shared_platform_records_preserved:true,complete_manifest:false,deletion_authorised:false};
}
