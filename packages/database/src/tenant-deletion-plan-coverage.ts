/**
 * HLP-243: explicit relational deletion-plan coverage contract.
 *
 * Every table transitively reachable through Tenant FKs must have one and
 * only one reviewed disposition. Schema/FK drift, an unreviewed table,
 * a missing direct SQL step or an unsupported cascade MUST fail closed.
 *
 * This is necessary for safe execution, not sufficient for production
 * release: external links, historical filesystem orphans, writer topology,
 * consent and independent approval require separate evidence.
 */
import { createHash } from "node:crypto";
import { knownTenantForeignKeys } from "./tenant-deletion-schema-contract.js";

export const deletionTableDisposition = {
  // SQL actions must be explicitly present in the coordinator's plan.
  tenant_namespaces: "direct",
  accounts: "direct",
  messages: "direct",
  message_application_submission_origins: "direct",
  tenant_owner_claims: "direct",
  mailbox_sender_authorizations: "direct",
  tenant_sender_identities: "direct",
  email_policy_revisions: "direct",
  email_policies: "direct",
  consumer_namespace_permissions: "direct",
  consumer_namespace_bindings: "direct",
  restricted_domains: "direct",
  tenant_admin_assignments: "direct",

  // Only cascading FKs from other direct/cascade tables may own deletion.
  api_keys: "cascade",
  attachments: "cascade",
  imap_native_maildir_catalog: "cascade",
  local_recipient_rules: "cascade",
  mailbox_retention_events: "cascade",
  mailbox_test_session_events: "cascade",
  mailbox_test_sessions: "cascade",
  message_recipients: "cascade",
  message_submission_origins: "cascade",
  provider_simulator_credentials: "cascade",
  provider_simulator_events: "cascade",
  provider_simulator_sequences: "cascade",
  provider_simulator_settings: "cascade",
  sessions: "cascade",

  // Immutable audit/history must survive removal of the Tenant root.
  namespace_admin_events: "retain_audit",
  domain_registration_audit: "retain_audit",
  tenant_deletion_authority_events: "retain_audit",
  tenant_deletion_blob_cleanup: "retain_audit",
  tenant_deletion_execution_checkpoints: "retain_audit",
  tenant_deletion_operations: "retain_audit",
  tenant_deletion_resource_events: "retain_audit",
  tenant_deletion_review_checkpoints: "retain_audit",
  tenant_deletion_review_revalidations: "retain_audit",

  // Global records are not owned by one Tenant, even if an account FK
  // identifies its creator. The FK NULL action retains these records.
  application_credential_capabilities: "retain_shared",
  application_credentials: "retain_shared",
  application_reconciliation_keys: "retain_shared",
  application_submission_keys: "retain_shared",
  consumer_capabilities: "retain_shared",
  managed_internal_domains: "retain_shared",
  security_known_ips: "retain_shared",
} as const;

export type DeletionTableDisposition = typeof deletionTableDisposition;

function refuse(reason: string): never {
  throw Object.assign(new Error("Tenant deletion plan incomplete: " + reason), {
    statusCode: 409,
  });
}
export type SchemaClosure = {
  reachable_tables: string[];
  schema_contract_matched: boolean;
  unknown_constraints: readonly unknown[];
  missing_expected_constraints: readonly unknown[];
};

/** No SQL executes; this validates the static reviewed SQL against live FK catalog classification. */
export function assertTenantDeletionPlanCoverage(
  graph: SchemaClosure,
  deleteSql: readonly string[],
) {
  if (!graph.schema_contract_matched ||
    graph.unknown_constraints.length || graph.missing_expected_constraints.length)
    refuse("schema dependency graph drift");

  const expected = Object.keys(deletionTableDisposition).sort();
  const actual = [...new Set(graph.reachable_tables)].sort();
  if (actual.length !== graph.reachable_tables.length)
    refuse("duplicate reachable table");
  const missing = expected.filter(table => !actual.includes(table));
  const extra = actual.filter(table => !expected.includes(table));
  if (missing.length || extra.length)
    refuse("unreviewed or missing Tenant-related tables: " +
      [...missing,...extra].join(","));

  const direct = expected.filter(
    table => deletionTableDisposition[table as keyof DeletionTableDisposition] === "direct",
  );
  const statements = deleteSql.map(sql => /^\s*DELETE\s+FROM\s+([a-z_]+)\s+WHERE\b/i.exec(sql)?.[1]);
  if (statements.some(table => !table))
    refuse("unrecognised direct SQL statement");
  if (new Set(statements).size !== statements.length ||
      statements.length !== direct.length ||
      direct.some(table => !statements.includes(table)) ||
      statements.some(table => !direct.includes(table!)))
    refuse("direct SQL actions differ from reviewed tables");

  // An advertised cascade needs a reviewed ON DELETE CASCADE relationship
  // leading to a table that is actually removed. SET NULL or a link to a
  // retained shared platform object never counts as cascade coverage.
  const cascades = expected.filter(
    table => deletionTableDisposition[table as keyof DeletionTableDisposition] === "cascade",
  );
  for (const child of cascades) {
    const eligible = knownTenantForeignKeys.some(fk =>
      fk.child === child && fk.deleteAction === "c" &&
      (direct.includes(fk.parent) || cascades.includes(fk.parent)));
    if (!eligible) refuse("cascade has no reviewed deleted owner: " + child);
  }

  const hash = createHash("sha256").update("hlp243-relational-deletion-plan-v1");
  hash.update(JSON.stringify(expected.map(table => [
    table,
    deletionTableDisposition[table as keyof DeletionTableDisposition],
  ])));
  hash.update(JSON.stringify(knownTenantForeignKeys.map(fk => [
    fk.parent,fk.child,fk.constraint,fk.deleteAction,fk.definition,
  ]).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))));
  const result = {
    version: 1,
    relation_count: expected.length,
    direct_tables: direct.length,
    cascading_tables: cascades.length,
    retained_audit_tables: expected.filter(table =>
      deletionTableDisposition[table as keyof DeletionTableDisposition] === "retain_audit",
    ).length,
    retained_shared_tables: expected.filter(table =>
      deletionTableDisposition[table as keyof DeletionTableDisposition] === "retain_shared",
    ).length,
    relational_policy_sha256: hash.digest("hex"),
    relational_disposition_complete: true,
    historical_blob_ownership_proven: false,
    production_deletion_authorised: false,
  };
  return result;
}
