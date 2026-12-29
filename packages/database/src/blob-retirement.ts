import type { PoolClient } from "pg";
import { transaction } from "./index.js";

/**
 * The per-key writer lock is shared with INSERT/UPDATE triggers. The caller
 * can reuse its existing transaction, avoiding nested pool connections.
 */
export async function retireBlobWithinTransaction(
  db: PoolClient,
  key: string,
  options: {allowIsolatedOutbox?:boolean;queueForCleanup?:boolean}={},
) {
  await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1::text,921337))",[key]);
  const row=(await db.query(
    "SELECT "+
    " EXISTS(SELECT 1 FROM messages WHERE raw_message=$1)"+
    " OR EXISTS(SELECT 1 FROM attachments WHERE storage_key=$1) AS referenced,"+
    " EXISTS(SELECT 1 FROM tenant_deletion_blob_cleanup"+
    " WHERE storage_key=$1 AND status NOT IN ('completed','retained_referenced')) AS isolated_outbox,"+
    " EXISTS(SELECT 1 FROM tenant_deletion_legacy_blob_holds WHERE storage_key=$1) AS preservation_hold",
    [key],
  )).rows[0] as {referenced:boolean;isolated_outbox:boolean;preservation_hold:boolean};
  if(row.preservation_hold)return "preserved" as const;
  if(row.referenced)return "referenced" as const;
  if(row.isolated_outbox && !options.allowIsolatedOutbox)return "isolated_outbox" as const;
  await db.query(
    "INSERT INTO blob_retired_keys(storage_key) VALUES($1) ON CONFLICT DO NOTHING",[key],
  );
  // The old-file sweep has no pre-existing outbox row. Commit its durable
  // retry intent together with the tombstone BEFORE touching the filesystem.
  // If the worker crashes after unlink, ordinary queued GC reconciles ENOENT
  // and appends any test-only retained-blob terminal audit on the next run.
  if(options.queueForCleanup)await db.query(
    "INSERT INTO blob_garbage(storage_key) VALUES($1) ON CONFLICT DO NOTHING",[key],
  );
  return "retired" as const;
}

/** Normal garbage collection keeps the same transaction and guard. */
export async function retireBlobIfUnreferenced(
  key: string,
  options: {allowIsolatedOutbox?:boolean;queueForCleanup?:boolean}={},
) {
  return transaction(db=>retireBlobWithinTransaction(db,key,options));
}
