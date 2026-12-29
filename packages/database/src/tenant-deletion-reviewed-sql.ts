/**
 * HLP-243: one immutable, version-reviewed mapping of the 13 direct DELETE
 * statements. Shared by the disposable executor and the non-executable
 * release inspection. Never accept caller-supplied SQL or table identifiers.
 *
 * This file has NO execution path, credentials, UI or production activation.
 */
export const deleteStatements = [
  ["application_submission_origins",
    "DELETE FROM message_application_submission_origins WHERE namespace_id=$1"],
  ["owner_claims","DELETE FROM tenant_owner_claims WHERE namespace_id=$1"],
  ["sender_authorizations",
    "DELETE FROM mailbox_sender_authorizations WHERE sender_identity_id IN (SELECT id FROM tenant_sender_identities WHERE namespace_id=$1)"],
  ["sender_identities","DELETE FROM tenant_sender_identities WHERE namespace_id=$1"],
  ["email_policy_revisions",
    "DELETE FROM email_policy_revisions WHERE policy_id IN (SELECT id FROM email_policies WHERE namespace_id=$1)"],
  ["email_policies","DELETE FROM email_policies WHERE namespace_id=$1"],
  ["application_permissions","DELETE FROM consumer_namespace_permissions WHERE namespace_id=$1"],
  ["application_bindings","DELETE FROM consumer_namespace_bindings WHERE namespace_id=$1"],
  ["restricted_domains","DELETE FROM restricted_domains WHERE namespace_id=$1"],
  ["admin_assignments","DELETE FROM tenant_admin_assignments WHERE namespace_id=$1"],
  ["messages",
    "DELETE FROM messages WHERE mailbox_id IN (SELECT id FROM accounts WHERE namespace_id=$1)"],
  ["accounts","DELETE FROM accounts WHERE namespace_id=$1"],
  ["tenant","DELETE FROM tenant_namespaces WHERE id=$1"],
] as const;
