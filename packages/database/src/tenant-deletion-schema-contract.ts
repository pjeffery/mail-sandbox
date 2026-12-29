/**
 * Schema-dependent FK contract for HLP-241 read-only Tenant preflight.
 * Initially reviewed against migrations 001-036, with optional HLP-242
 * review/audit FK additions from migrations 033, 037 and 038.
 *
 * This is a DRIFT DETECTOR, not a deletion order or ownership assertion.
 * Never infer it is safe to delete from FK ON DELETE CASCADE alone.
 */
export type KnownForeignKey = {
  child: string;
  parent: string;
  constraint: string;
  deleteAction: "c" | "r" | "n" | "a" | "d";
  definition: string;
  optionalReviewAudit?: boolean;
};

export const knownTenantForeignKeys: ReadonlyArray<KnownForeignKey> = [
  { child: "api_keys", parent: "accounts", constraint: "api_keys_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "application_credentials", parent: "accounts", constraint: "application_credentials_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "application_reconciliation_keys", parent: "accounts", constraint: "application_reconciliation_keys_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "application_submission_keys", parent: "accounts", constraint: "application_submission_keys_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "consumer_capabilities", parent: "accounts", constraint: "consumer_capabilities_declared_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (declared_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "consumer_namespace_permissions", parent: "accounts", constraint: "consumer_namespace_permissions_granted_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (granted_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "domain_registration_audit", parent: "accounts", constraint: "domain_registration_audit_actor_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (actor_id) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "email_policies", parent: "accounts", constraint: "email_policies_submission_mailbox_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (submission_mailbox_id) REFERENCES accounts(id) ON DELETE RESTRICT" },
  { child: "email_policy_revisions", parent: "accounts", constraint: "email_policy_revisions_actor_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (actor_id) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "local_recipient_rules", parent: "accounts", constraint: "local_recipient_rules_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "local_recipient_rules", parent: "accounts", constraint: "local_recipient_rules_target_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (target_mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "imap_native_maildir_catalog", parent: "accounts", constraint: "imap_native_maildir_catalog_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "mailbox_retention_events", parent: "accounts", constraint: "mailbox_retention_events_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "mailbox_sender_authorizations", parent: "accounts", constraint: "mailbox_sender_authorizations_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "mailbox_sender_authorizations", parent: "accounts", constraint: "mailbox_sender_authorizations_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "mailbox_test_session_events", parent: "accounts", constraint: "mailbox_test_session_events_actor_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (actor_id) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "mailbox_test_sessions", parent: "accounts", constraint: "mailbox_test_sessions_revoked_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (revoked_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "mailbox_test_sessions", parent: "accounts", constraint: "mailbox_test_sessions_created_by_fkey", deleteAction: "r", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE RESTRICT" },
  { child: "mailbox_test_sessions", parent: "accounts", constraint: "mailbox_test_sessions_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "managed_internal_domains", parent: "accounts", constraint: "managed_internal_domains_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "messages", parent: "accounts", constraint: "messages_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "message_submission_origins", parent: "accounts", constraint: "message_submission_origins_mailbox_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "namespace_admin_events", parent: "accounts", constraint: "namespace_admin_events_actor_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (actor_id) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "provider_simulator_credentials", parent: "accounts", constraint: "provider_simulator_credentials_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "provider_simulator_events", parent: "accounts", constraint: "provider_simulator_events_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "provider_simulator_settings", parent: "accounts", constraint: "provider_simulator_settings_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "restricted_domains", parent: "accounts", constraint: "restricted_domains_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "security_known_ips", parent: "accounts", constraint: "security_known_ips_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "sessions", parent: "accounts", constraint: "sessions_mailbox_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (mailbox_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "tenant_admin_assignments", parent: "accounts", constraint: "tenant_admin_assignments_account_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE" },
  { child: "tenant_admin_assignments", parent: "accounts", constraint: "tenant_admin_assignments_granted_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (granted_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "tenant_namespaces", parent: "accounts", constraint: "tenant_namespaces_deletion_fenced_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (deletion_fenced_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "tenant_owner_claims", parent: "accounts", constraint: "tenant_owner_claims_owner_account_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (owner_account_id) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "tenant_sender_identities", parent: "accounts", constraint: "tenant_sender_identities_submission_mailbox_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (submission_mailbox_id) REFERENCES accounts(id) ON DELETE RESTRICT" },
  { child: "tenant_sender_identities", parent: "accounts", constraint: "tenant_sender_identities_created_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (created_by) REFERENCES accounts(id) ON DELETE SET NULL" },
  { child: "application_credential_capabilities", parent: "application_credentials", constraint: "application_credential_capabilities_credential_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (credential_id) REFERENCES application_credentials(id) ON DELETE CASCADE" },
  { child: "message_application_submission_origins", parent: "application_credentials", constraint: "message_application_submission_o_application_credential_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (application_credential_id) REFERENCES application_credentials(id) ON DELETE SET NULL" },
  { child: "message_application_submission_origins", parent: "application_submission_keys", constraint: "message_application_submission_origins_credential_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (credential_id) REFERENCES application_submission_keys(id) ON DELETE SET NULL" },
  { child: "consumer_namespace_permissions", parent: "consumer_namespace_bindings", constraint: "consumer_namespace_permissions_consumer_id_namespace_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (consumer_id, namespace_id) REFERENCES consumer_namespace_bindings(consumer_id, namespace_id) ON DELETE CASCADE" },
  { child: "email_policy_revisions", parent: "email_policies", constraint: "email_policy_revisions_policy_id_fkey", deleteAction: "a", definition: "FOREIGN KEY (policy_id) REFERENCES email_policies(id)" },
  { child: "mailbox_test_session_events", parent: "mailbox_test_sessions", constraint: "mailbox_test_session_events_session_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (session_id) REFERENCES mailbox_test_sessions(id) ON DELETE CASCADE" },
  { child: "attachments", parent: "messages", constraint: "attachments_message_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE" },
  { child: "message_application_submission_origins", parent: "messages", constraint: "message_application_submission_origins_message_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE" },
  { child: "message_recipients", parent: "messages", constraint: "message_recipients_message_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE" },
  { child: "message_submission_origins", parent: "messages", constraint: "message_submission_origins_message_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE" },
  { child: "provider_simulator_events", parent: "messages", constraint: "provider_simulator_events_captured_message_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (captured_message_id) REFERENCES messages(id) ON DELETE SET NULL" },
  { child: "provider_simulator_events", parent: "provider_simulator_credentials", constraint: "provider_simulator_events_credential_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (credential_id) REFERENCES provider_simulator_credentials(id) ON DELETE SET NULL" },
  { child: "provider_simulator_sequences", parent: "provider_simulator_credentials", constraint: "provider_simulator_sequences_credential_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (credential_id) REFERENCES provider_simulator_credentials(id) ON DELETE CASCADE" },
  { child: "accounts", parent: "tenant_namespaces", constraint: "accounts_namespace_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE RESTRICT" },
  { child: "consumer_namespace_bindings", parent: "tenant_namespaces", constraint: "consumer_namespace_bindings_namespace_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE RESTRICT" },
  { child: "domain_registration_audit", parent: "tenant_namespaces", constraint: "domain_registration_audit_namespace_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE SET NULL" },
  { child: "email_policies", parent: "tenant_namespaces", constraint: "email_policies_namespace_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE RESTRICT" },
  { child: "message_application_submission_origins", parent: "tenant_namespaces", constraint: "message_application_submission_origins_namespace_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE RESTRICT" },
  { child: "namespace_admin_events", parent: "tenant_namespaces", constraint: "namespace_admin_events_namespace_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE SET NULL" },
  { child: "restricted_domains", parent: "tenant_namespaces", constraint: "restricted_domains_namespace_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE RESTRICT" },
  { child: "tenant_admin_assignments", parent: "tenant_namespaces", constraint: "tenant_admin_assignments_namespace_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE CASCADE" },
  { child: "tenant_owner_claims", parent: "tenant_namespaces", constraint: "tenant_owner_claims_namespace_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE RESTRICT" },
  { child: "tenant_sender_identities", parent: "tenant_namespaces", constraint: "tenant_sender_identities_namespace_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (namespace_id) REFERENCES tenant_namespaces(id) ON DELETE CASCADE" },
  { child: "mailbox_sender_authorizations", parent: "tenant_sender_identities", constraint: "mailbox_sender_authorizations_sender_identity_id_fkey", deleteAction: "c", definition: "FOREIGN KEY (sender_identity_id) REFERENCES tenant_sender_identities(id) ON DELETE CASCADE" },
  { child: "tenant_deletion_operations", parent: "accounts", constraint: "tenant_deletion_operations_initiated_by_fkey", deleteAction: "n", definition: "FOREIGN KEY (initiated_by) REFERENCES accounts(id) ON DELETE SET NULL", optionalReviewAudit: true },
  { child: "tenant_deletion_resource_events", parent: "tenant_deletion_operations", constraint: "tenant_deletion_resource_events_operation_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (operation_id) REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT", optionalReviewAudit: true },
  { child: "tenant_deletion_blob_cleanup", parent: "tenant_deletion_operations", constraint: "tenant_deletion_blob_cleanup_operation_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (operation_id) REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT", optionalReviewAudit: true },
  { child: "tenant_deletion_review_checkpoints", parent: "tenant_deletion_operations", constraint: "tenant_deletion_review_checkpoints_operation_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (operation_id) REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT", optionalReviewAudit: true },
  { child: "tenant_deletion_review_revalidations", parent: "tenant_deletion_operations", constraint: "tenant_deletion_review_revalidations_operation_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (operation_id) REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT", optionalReviewAudit: true },
  { child: "tenant_deletion_review_revalidations", parent: "accounts", constraint: "tenant_deletion_review_revalidations_actor_id_fkey", deleteAction: "n", definition: "FOREIGN KEY (actor_id) REFERENCES accounts(id) ON DELETE SET NULL", optionalReviewAudit: true },
  { child: "tenant_deletion_execution_checkpoints", parent: "tenant_deletion_operations", constraint: "tenant_deletion_execution_checkpoints_operation_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (operation_id) REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT", optionalReviewAudit: true },
  { child: "tenant_deletion_authority_events", parent: "tenant_deletion_operations", constraint: "tenant_deletion_authority_events_review_id_fkey", deleteAction: "r", definition: "FOREIGN KEY (review_id) REFERENCES tenant_deletion_operations(id) ON DELETE RESTRICT", optionalReviewAudit: true },
];
