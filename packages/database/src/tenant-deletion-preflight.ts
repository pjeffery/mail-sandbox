import { createHash } from "node:crypto";
import { pool } from "./index.js";
import type { PoolClient } from "pg";
import { classifyTenantForeignKeys } from "./tenant-deletion-schema-graph.js";
import { previewTenantRowOwnership } from "./tenant-deletion-ownership-ledger.js";
import { pageTenantResourceRows } from "./tenant-deletion-paged-rows.js";

// Explicit ownership-scoped counters. Any new foreign key table must
// be independently classified in the schema-dependency inventory.
type CountKind = string;

const relatedCounts: ReadonlyArray<[CountKind, string]> = [
  ["tenant_accounts", "SELECT count(*)::int AS total FROM accounts WHERE namespace_id=$1"],
  ["tenant_admin_assignments", "SELECT count(*)::int AS total FROM tenant_admin_assignments WHERE namespace_id=$1"],
  ["sessions", "SELECT count(*)::int AS total FROM sessions s JOIN accounts a ON a.id=s.mailbox_id WHERE a.namespace_id=$1"],
  ["api_keys", "SELECT count(*)::int AS total FROM api_keys k JOIN accounts a ON a.id=k.mailbox_id WHERE a.namespace_id=$1"],
  ["messages", "SELECT count(*)::int AS total FROM messages m JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["message_recipients", "SELECT count(*)::int AS total FROM message_recipients r JOIN messages m ON m.id=r.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["attachments", "SELECT count(*)::int AS total FROM attachments x JOIN messages m ON m.id=x.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["mailbox_test_sessions", "SELECT count(*)::int AS total FROM mailbox_test_sessions s JOIN accounts a ON a.id=s.mailbox_id WHERE a.namespace_id=$1"],
  ["restricted_domains", "SELECT count(*)::int AS total FROM restricted_domains WHERE namespace_id=$1"],
  ["tenant_access_bindings", "SELECT count(*)::int AS total FROM consumer_namespace_bindings WHERE namespace_id=$1"],
  ["tenant_access_permissions", "SELECT count(*)::int AS total FROM consumer_namespace_permissions WHERE namespace_id=$1"],
  ["sender_identities", "SELECT count(*)::int AS total FROM tenant_sender_identities WHERE namespace_id=$1"],
  ["sender_authorizations", "SELECT count(*)::int AS total FROM mailbox_sender_authorizations sa JOIN tenant_sender_identities si ON si.id=sa.sender_identity_id WHERE si.namespace_id=$1"],
  ["email_policies", "SELECT count(*)::int AS total FROM email_policies WHERE namespace_id=$1"],
  ["email_policy_revisions", "SELECT count(*)::int AS total FROM email_policy_revisions pr JOIN email_policies p ON p.id=pr.policy_id WHERE p.namespace_id=$1"],
  ["local_recipient_rules", "SELECT count(*)::int AS total FROM local_recipient_rules r JOIN accounts a ON a.id=r.target_mailbox_id WHERE a.namespace_id=$1"],
  ["owner_claims", "SELECT count(*)::int AS total FROM tenant_owner_claims WHERE namespace_id=$1"],
  ["submission_origins", "SELECT count(*)::int AS total FROM message_submission_origins s JOIN messages m ON m.id=s.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["application_submission_origins", "SELECT count(*)::int AS total FROM message_application_submission_origins WHERE namespace_id=$1"],
  ["simulator_settings", "SELECT count(*)::int AS total FROM provider_simulator_settings t JOIN accounts a ON a.id=t.mailbox_id WHERE a.namespace_id=$1"],
  ["simulator_credentials", "SELECT count(*)::int AS total FROM provider_simulator_credentials t JOIN accounts a ON a.id=t.mailbox_id WHERE a.namespace_id=$1"],
  ["simulator_events", "SELECT count(*)::int AS total FROM provider_simulator_events t JOIN accounts a ON a.id=t.mailbox_id WHERE a.namespace_id=$1"],
  ["simulator_sequences", "SELECT count(*)::int AS total FROM provider_simulator_sequences t JOIN provider_simulator_credentials c ON c.id=t.credential_id JOIN accounts a ON a.id=c.mailbox_id WHERE a.namespace_id=$1"],
  ["retention_events", "SELECT count(*)::int AS total FROM mailbox_retention_events t JOIN accounts a ON a.id=t.mailbox_id WHERE a.namespace_id=$1"],
  ["test_session_events", "SELECT count(*)::int AS total FROM mailbox_test_session_events e JOIN mailbox_test_sessions s ON s.id=e.session_id JOIN accounts a ON a.id=s.mailbox_id WHERE a.namespace_id=$1"],
  ["recipient_origins", "SELECT count(*)::int AS total FROM local_recipient_rules t JOIN accounts a ON a.id=t.target_mailbox_id WHERE a.namespace_id=$1"],
  ["namespace_admin_events", "SELECT count(*)::int AS total FROM namespace_admin_events WHERE namespace_id=$1"],
  ["domain_registration_audit", "SELECT count(*)::int AS total FROM domain_registration_audit WHERE namespace_id=$1"],
  ["raw_blob_references", "SELECT count(DISTINCT m.raw_message)::int AS total FROM messages m JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["attachment_blob_references", "SELECT count(DISTINCT x.storage_key)::int AS total FROM attachments x JOIN messages m ON m.id=x.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
];

/**
 * Read-only snapshot. NOT an exhaustive deletion manifest, approval,
 * confirmation token or executable deletion plan. HLP-241/HLP-242 must
 * classify all retention/copy/blob dependencies first.
 */
export async function previewTenantDeletion(
  namespaceId: string, existingTransaction?: PoolClient,
) {
  const db = existingTransaction ?? await pool.connect();
  const ownsTransaction = !existingTransaction;
  try {
    if (ownsTransaction)
      await db.query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const tenant = (await db.query(
      "SELECT id,name,disabled_at,deletion_fenced_at FROM tenant_namespaces WHERE id=$1",
      [namespaceId],
    )).rows[0] as {id:string;name:string;disabled_at:Date|null;deletion_fenced_at:Date|null}|undefined;
    if (!tenant) {
      if (ownsTransaction) await db.query("COMMIT");
      return null;
    }
    const counts = {} as Record<CountKind,number>;
    for (const [key,sql] of relatedCounts) {
      const result = await db.query(sql,[namespaceId]);
      counts[key] = Number(result.rows[0]?.total ?? 0);
    }
    const bindings = (await db.query(
      "SELECT b.consumer_id,c.name AS application_name,b.external_ref," +
      " b.disabled_at IS NULL AND c.disabled_at IS NULL AS active" +
      " FROM consumer_namespace_bindings b JOIN consumers c ON c.id=b.consumer_id" +
      " WHERE b.namespace_id=$1 ORDER BY c.name,b.consumer_id",
      [namespaceId],
    )).rows as Array<{
      consumer_id:string;application_name:string;external_ref:string|null;active:boolean;
    }>;
    const pendingOwnerClaim = (await db.query(
      "SELECT EXISTS(SELECT 1 FROM tenant_owner_claims WHERE namespace_id=$1 AND claimed_at IS NULL) AS pending",
      [namespaceId],
    )).rows[0].pending as boolean;
    // pg_catalog is queried in the same consistent snapshot as the resources.
    // Classify all direct FK dependencies, including new migrations unknown
    // to this version of the app, instead of silently overlooking them.
    const foreignKeys = (await db.query(
      "SELECT conrelid::regclass::text AS child_table," +
      " confrelid::regclass::text AS parent_table," +
      " conname AS constraint_name," +
      " CASE confdeltype WHEN 'c' THEN 'cascade'" +
      " WHEN 'n' THEN 'set_null' WHEN 'r' THEN 'restrict'" +
      " WHEN 'a' THEN 'no_action' WHEN 'd' THEN 'set_default' END AS on_delete" +
      " FROM pg_constraint WHERE contype='f' AND confrelid IN" +
      " ('tenant_namespaces'::regclass,'accounts'::regclass,'messages'::regclass)" +
      " ORDER BY parent_table,child_table,constraint_name",
    )).rows as Array<{
      child_table: string; parent_table: string;
      constraint_name: string; on_delete: string;
    }>;
    // Count independently retained copies that share a transmission ID.
    // Never present them as deletion candidates. Null session IDs cannot be
    // correlated reliably and keep complete_manifest=false.
    const sharedCopies = (await db.query(
      "SELECT count(*)::int AS copies FROM messages m" +
      " JOIN accounts a ON a.id=m.mailbox_id" +
      " WHERE a.namespace_id=$1 AND m.smtp_session_id IS NOT NULL" +
      " AND EXISTS (SELECT 1 FROM messages other JOIN accounts other_a" +
      " ON other_a.id=other.mailbox_id" +
      " WHERE other.smtp_session_id=m.smtp_session_id" +
      " AND other_a.namespace_id IS DISTINCT FROM $1)",
      [namespaceId],
    )).rows[0].copies as number;
    // Classify keys, not files. Legacy keys may have cross-Tenant references.
    const blobOwnership = (await db.query(
      `WITH all_refs AS (
         SELECT m.raw_message AS blob_key, a.namespace_id AS owner_id
         FROM messages m JOIN accounts a ON a.id=m.mailbox_id
         UNION ALL
         SELECT t.storage_key AS blob_key, a.namespace_id AS owner_id
         FROM attachments t JOIN messages m ON m.id=t.message_id
         JOIN accounts a ON a.id=m.mailbox_id
       ), grouped AS (
         SELECT blob_key,
           bool_or(owner_id IS NOT DISTINCT FROM $1::uuid) AS target_owned,
           bool_or(owner_id IS DISTINCT FROM $1::uuid) AS externally_referenced
         FROM all_refs GROUP BY blob_key
       ), target AS (
         SELECT g.externally_referenced, q.storage_key IS NOT NULL AS queued
         FROM grouped g LEFT JOIN blob_garbage q ON q.storage_key=g.blob_key
         WHERE g.target_owned
       )
       SELECT count(*)::int AS distinct_keys,
         count(*) FILTER (WHERE NOT externally_referenced)::int AS exclusively_referenced,
         count(*) FILTER (WHERE externally_referenced)::int AS shared_with_other_tenants,
         count(*) FILTER (WHERE queued)::int AS queued_but_still_referenced,
         count(*) FILTER (WHERE queued AND externally_referenced)::int AS queued_shared_keys
       FROM target`,
      [namespaceId],
    )).rows[0] as {
      distinct_keys: number;
      exclusively_referenced: number;
      shared_with_other_tenants: number;
      queued_but_still_referenced: number;
      queued_shared_keys: number;
    };
    const queuedGlobal = Number((await db.query(
      "SELECT count(*)::int AS total FROM blob_garbage",
    )).rows[0].total);
    // Versioned, bounded optimistic concurrency evidence. This is an
    // inventory fingerprint, NOT an exhaustive deletion manifest or token.
    // A large Tenant is marked incomplete instead of truncating silently.
    const fingerprint = createHash("sha256");
    fingerprint.update("hlp-241-inventory-v2-no-retained-audit");
    const inventoryQueries: ReadonlyArray<[string,string]> = [
      ["accounts", "SELECT id::text AS resource_id,role,disabled_at::text AS state FROM accounts WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
      ["messages", "SELECT m.id::text AS resource_id,m.raw_message AS blob_key FROM messages m JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1 ORDER BY m.id LIMIT 10001"],
      ["attachments", "SELECT t.id::text AS resource_id,t.storage_key AS blob_key FROM attachments t JOIN messages m ON m.id=t.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1 ORDER BY t.id LIMIT 10001"],
      ["admin_assignments", "SELECT account_id::text AS resource_id,revoked_at::text AS state FROM tenant_admin_assignments WHERE namespace_id=$1 ORDER BY account_id LIMIT 10001"],
      ["bindings", "SELECT consumer_id::text AS resource_id,external_ref,disabled_at::text AS state FROM consumer_namespace_bindings WHERE namespace_id=$1 ORDER BY consumer_id LIMIT 10001"],
      ["policies", "SELECT id::text AS resource_id,revision,lifecycle FROM email_policies WHERE namespace_id=$1 ORDER BY id LIMIT 10001"],
    ];
    // Each family is scanned to exhaustion under the same transaction.
    // Preserve the v2 canonical JSON hash format for compatibility with
    // existing small-Tenant review digests and immutable consent events.
    for (const [resource,sql] of inventoryQueries) {
      fingerprint.update("["+JSON.stringify(resource)+",[");
      let seen=0;
      for await(const rows of pageTenantResourceRows(db,sql,namespaceId)) {
        for(const row of rows) {
          if(seen>0)fingerprint.update(",");
          fingerprint.update(JSON.stringify(row));
          seen++;
          if(!Number.isSafeInteger(seen))
            throw new Error("HLP243: inventory count exceeded safe integer range");
        }
      }
      fingerprint.update("]]");
    }
    // Include category counts and FK shape. Some mutable metadata is not yet
    // covered, so do not confuse this with a complete authority to delete.
    // Retained append-only audit is not deleted by Tenant removal. A
    // legitimate fence/release must not invalidate otherwise unchanged
    // owner consent merely because it writes a historical audit event.
    // We still DISPLAY both counts and record their individual digests.
    const protectedCounts=Object.fromEntries(Object.entries(counts).filter(
      ([kind])=>kind!=="namespace_admin_events" && kind!=="domain_registration_audit",
    ));
    fingerprint.update(JSON.stringify(protectedCounts));
    fingerprint.update(JSON.stringify(foreignKeys));
    const inventoryFingerprint = fingerprint.digest("hex");
    const schemaCount = (await db.query(
      "SELECT count(*)::int AS total FROM pg_constraint WHERE contype='f'"
    )).rows[0].total as number;
    // Discover the transitive FK closure from tenant_namespaces. Unlike the
    // initial 3-table lookup this finds indirect and actor-reference edges.
    // pg_catalog is read in the same REPEATABLE READ snapshot.
    const fullForeignKeys = (await db.query(
      "SELECT c.conrelid::regclass::text AS child," +
      " c.confrelid::regclass::text AS parent," +
      " c.conname AS \"constraint\"," +
      " c.confdeltype AS \"deleteAction\"," +
      " pg_get_constraintdef(c.oid) AS columns" +
      " FROM pg_constraint c WHERE c.contype='f'" +
      " ORDER BY 2,1,3",
    )).rows;
    const schemaDependencies = classifyTenantForeignKeys(fullForeignKeys);
    const rowOwnership = await previewTenantRowOwnership(db,namespaceId);
    if (ownsTransaction) await db.query("COMMIT");
    return {
      foreign_key_dependencies: foreignKeys,
      schema_dependencies: schemaDependencies,
      row_ownership: rowOwnership,
      total_schema_foreign_keys: schemaCount,
      inventory_fingerprint: {
        algorithm: "sha256",
        version: 2,
        digest: inventoryFingerprint,
        bounded_resource_sets_complete: true,
        complete_keyset_scan:true,
        complete_manifest: false,
      },
      independent_external_transmission_copies: sharedCopies,
      blob_ownership: {
        ...blobOwnership,
        global_garbage_queue_entries: queuedGlobal,
        physical_files_verified: false,
      },
      tenant: { id: tenant.id, name: tenant.name,
        active: tenant.disabled_at === null, write_fenced: tenant.deletion_fenced_at !== null },
      counts,
      application_dependencies: bindings,
      blockers: [
        ...(bindings.length ? ["Application/Tenant Access relationships require explicit review"] : []),
        ...(pendingOwnerClaim ? ["Verified owner claim remains pending"] : []),
        ...(tenant.deletion_fenced_at ? ["Tenant writes have been explicitly fenced; no destructive operation is authorised"] : []),
        ...(sharedCopies ? ["Other Tenants hold independent copies of shared transmissions; preserve those copies"] : []),
        ...(blobOwnership.shared_with_other_tenants
          ? ["Shared blob keys are still referenced outside this Tenant; those files must be preserved"]
          : []),
        ...(blobOwnership.queued_but_still_referenced
          ? ["The global blob deletion queue contains keys still referenced by live messages"]
          : []),
        ...(!schemaDependencies.schema_contract_matched ?
          ["Schema dependency contract drift: unrecognised or removed foreign keys require review"] : []),
        ...(Object.values(rowOwnership.external_dependencies).some(n=>n>0) ?
          ["External account and resource references require preservation/reconciliation"] : []),
        "Inventory fingerprint covers selected ownership records only, not a complete deletion manifest",
        "Incoming foreign-key graph and live schema must be reconciled with the deletion plan",
        "Blob garbage queue is global and has no per-Tenant correlation for historical entries",
        "Deletion, per-resource audit, independent copies and durable blob cleanup are not yet verified",
      ],
      deletion_authorised: false,
      complete_manifest: false,
      preview_only: true,
    };
  } catch (error) {
    if (ownsTransaction) await db.query("ROLLBACK");
    throw error;
  } finally {
    if (ownsTransaction) db.release();
  }
}
