/**
 * HLP-274: durable fail-closed barrier against a SQL-to-Maildir projector
 * resurrecting messages after any native mailbox ownership or mutation.
 *
 * PostgreSQL advisory ownership prevents concurrent processes, but is not
 * durable across their crashes. Once a native lease row exists, including a
 * still-'delivery' or expired lease, the legacy projector must never resume.
 * Only a separately reviewed exact-epoch reconciliation can retire that HOLD.
 */
import type { Pool } from "pg";

type Sql = Pick<Pool, "query">;

export async function assertLegacySqlProjectionNotSuperseded(
  db: Sql,
  requireNativeSchema: boolean,
): Promise<void> {
  const tables = await db.query<{
    leases: string | null;
    mutations: string | null;
  }>(
    "SELECT to_regclass('public.native_imap_observer_leases')::text AS leases," +
      " to_regclass('public.native_imap_mutation_ledger')::text AS mutations",
  );
  if (tables.rowCount !== 1) {
    throw Error("HLP274_LEGACY_PROJECTION_SCHEMA_UNKNOWN_HOLD");
  }
  const available = tables.rows[0];
  if (requireNativeSchema && (!available.leases || !available.mutations)) {
    throw Error("HLP274_LEGACY_PROJECTION_REQUIRED_FENCE_MISSING_HOLD");
  }
  // A durable all-mailbox native-MAILDIR owner marker supersedes the old
  // SQL mirror even before its first QRESYNC or mutation. Restarting an
  // outdated projection must never recreate deleted or moved messages.
  const newOwner = await db.query<{marker:string|null}>(
    "SELECT to_regclass('public.imap_native_activation')::text AS marker");
  if(newOwner.rows[0]?.marker){
    const active=await db.query(
      "SELECT 1 FROM public.imap_native_activation LIMIT 1");
    if(active.rowCount)throw Error("HLP274_NATIVE_MAILDIR_OWNER_EXISTS_HOLD");
  }
  if (available.leases) {
    // Deliberately includes 'delivery' and expired rows. A native writer
    // can have taken over and crashed BEFORE its first mutation; otherwise
    // reacquiring a free advisory lock would replay old SQL into Maildir.
    const lease = await db.query(
      "SELECT 1 FROM public.native_imap_observer_leases LIMIT 1",
    );
    if (lease.rowCount !== 0) {
      throw Error("HLP274_LEGACY_PROJECTION_NATIVE_EPOCH_EXISTS_HOLD");
    }
  }
  if (available.mutations) {
    const mutation = await db.query(
      "SELECT 1 FROM public.native_imap_mutation_ledger LIMIT 1",
    );
    if (mutation.rowCount !== 0) {
      throw Error("HLP274_LEGACY_PROJECTION_NATIVE_MUTATION_EXISTS_HOLD");
    }
  }
}
