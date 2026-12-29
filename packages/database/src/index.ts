/**
 * Shared PostgreSQL pool and transaction boundary. Each Node process owns its own pool.
 * All SQL values should use placeholders ($1, $2, ...) instead of string interpolation.
 */
import pg from "pg";
import { config } from "../../config/src/index.js";
// Bound connection count and wait/query times so a database problem cannot hang forever.
export const pool = new pg.Pool({
  connectionString: config.DATABASE_URL,
  // Observable process identity, not an access-control credential. The
  // offline quiescence check rejects all sessions regardless of this label.
  application_name: process.env.MAIL_SANDBOX_DB_CLIENT || "mail-sandbox-unidentified",
  max: 10,
  connectionTimeoutMillis: 5000,
  statement_timeout: 30000,
});
pool.on("error", () =>
  console.error(JSON.stringify({ event: "database_pool_error" })),
);
/**
 * COMMIT was attempted but its success was not confirmed. The server might have
 * committed before the connection failed. Capture must retain potentially referenced
 * files and let later orphan cleanup determine whether they are unused.
 */
export class CommitUncertainError extends Error {
  constructor(cause: unknown) {
    super("Database commit acknowledgement unavailable", { cause });
  }
}
/** Run all callback queries on one connection and commit them together. Throw on failure. */
export async function transaction<T>(
  fn: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  let committing = false,
    broken = false;
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    // Set this before awaiting COMMIT: a rejected promise does not prove rollback.
    committing = true;
    await client.query("COMMIT");
    return result;
  } catch (error) {
    broken = true;
    if (committing) throw new CommitUncertainError(error);
    try {
      await client.query("ROLLBACK");
    } catch {}
    throw error;
  } finally {
    // Passing true discards a failed connection instead of returning it to the pool.
    client.release(broken);
  }
}

/** Runtime must never possess privileges capable of disabling Tenant fences.
 * The separate migration process intentionally does not use this function.
 */
async function assertRestrictedProductionDbPrivileges(cleanup: boolean) {
  if (process.env.NODE_ENV !== "production") return;
  if (process.env.POSTGRES_PASSWORD || process.env.DATABASE_MIGRATION_URL ||
      process.env.POSTGRES_RUNTIME_PASSWORD || process.env.POSTGRES_CLEANUP_PASSWORD)
    throw new Error("Privileged database secrets detected in runtime process");
  const row=(await pool.query(
    "SELECT r.rolsuper,r.rolcreaterole,r.rolcreatedb,r.rolreplication,"+
    " has_schema_privilege(current_user,'public','CREATE') AS can_ddl,"+
    " has_table_privilege(current_user,'public.accounts','TRUNCATE') AS can_truncate,"+
    " has_table_privilege(current_user,'public.blob_retired_keys','TRUNCATE') AS can_truncate_tombstones,"+
    " has_table_privilege(current_user,'public.blob_retired_keys','DELETE') AS can_delete_tombstones,"+
     " has_table_privilege(current_user,'public.tenant_deletion_legacy_blob_holds','INSERT') AS can_insert_legacy_hold,"+
     " has_table_privilege(current_user,'public.tenant_deletion_release_acceptances','INSERT') AS can_insert_release_acceptance,"+
     " has_table_privilege(current_user,'public.blob_garbage','DELETE') AS can_delete_gc_queue,"+
     " (has_table_privilege(current_user,'public.blob_garbage','UPDATE') OR has_any_column_privilege(current_user,'public.blob_garbage','UPDATE')) AS can_update_gc_queue,"+
    " (SELECT COALESCE(bool_or("+
    " has_table_privilege(current_user,c.oid,'UPDATE') OR"+
    " has_any_column_privilege(current_user,c.oid,'UPDATE') OR"+
    " has_table_privilege(current_user,c.oid,'DELETE')),false)"+
    " FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"+
    " WHERE n.nspname='public' AND c.relkind IN ('r','p')"+
    " AND (c.relname ~ '^tenant_deletion_' OR c.relname IN"+
    " ('blob_retired_keys','namespace_admin_events','domain_registration_audit',"+
    " 'imap_native_activation')))"+
    " AS can_mutate_safety_journals,"+
    " has_parameter_privilege(current_user,'session_replication_role','SET') AS can_disable_triggers,"+
    " pg_has_role(current_user,'pg_read_server_files','MEMBER') AS can_read_server_files,"+
    " pg_has_role(current_user,'pg_write_server_files','MEMBER') AS can_write_server_files,"+
    " pg_has_role(current_user,'pg_execute_server_program','MEMBER') AS can_execute_server_program,"+
    " (SELECT pg_has_role(current_user::regrole,c.relowner,'MEMBER')"+
    " FROM pg_class c WHERE c.oid='public.accounts'::regclass) AS member_of_owner"+
    " FROM pg_roles r WHERE r.rolname=current_user",
  )).rows[0] as {
    rolsuper:boolean;rolcreaterole:boolean;rolcreatedb:boolean;rolreplication:boolean;
    can_ddl:boolean;can_truncate:boolean;can_truncate_tombstones:boolean;
    can_delete_tombstones:boolean;can_insert_legacy_hold:boolean;
    can_insert_release_acceptance:boolean;
    can_mutate_safety_journals:boolean;
    can_delete_gc_queue:boolean;can_update_gc_queue:boolean;
    can_disable_triggers:boolean;
    can_read_server_files:boolean;can_write_server_files:boolean;
    can_execute_server_program:boolean;member_of_owner:boolean;
  }|undefined;
  // The cleanup identity is the only runtime principal allowed to acknowledge
  // blob_garbage entries. A normal listener must fail closed if it regains DELETE.
  const unsafe = !row || Object.entries(row).some(([key, value]) =>
    key !== "can_delete_gc_queue" && value,
  );
  if(unsafe || row?.can_delete_gc_queue !== cleanup)
    throw new Error("Refusing production startup: database role can bypass Tenant safety guards");
  const { rows: principals } = await pool.query("SELECT current_user AS principal");
  if(principals[0]?.principal !== (cleanup ? "mail_sandbox_cleanup" : "mail_sandbox_runtime"))
    throw new Error("Refusing production startup: unexpected database runtime principal");
}

/** HTTP, SMTP and IMAP must not be able to remove durable GC queue evidence. */
export async function assertProductionRuntimeDbPrivileges() {
  await assertRestrictedProductionDbPrivileges(false);
}

/** Retention/GC alone uses the dedicated, narrowly-extended cleanup identity. */
export async function assertProductionCleanupDbPrivileges() {
  await assertRestrictedProductionDbPrivileges(true);
}
