import { pool } from "./index.js";

function conflict(message: string) {
  return Object.assign(new Error(message), { statusCode: 409 });
}

/**
 * Internal preparation primitive. No HTTP route or deletion worker invokes it
 * yet. Atomically disables the Tenant before publishing the write fence.
 * The row lock serialises with database triggers on new owned records.
 */
export async function prepareTenantDeletionFence(
  namespaceId: string,
  actorId: string,
  typedTenantName: string,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    // Serialise fence commitment with the cleanup process's historical
    // unreferenced-file sweep. File unlink occurs outside a PostgreSQL
    // transaction, so checking a boolean flag without sharing this lock
    // would leave a race between the last SQL check and filesystem unlink.
    await db.query(
      "SELECT pg_advisory_xact_lock(hashtextextended('hlp243-orphan-sweep',243061))",
    );
    const tenant = (await db.query(
      "SELECT id,name,disabled_at,deletion_fenced_at FROM tenant_namespaces WHERE id=$1 FOR UPDATE",
      [namespaceId],
    )).rows[0] as
      | { id: string; name: string; disabled_at: Date|null; deletion_fenced_at: Date|null }
      | undefined;
    if (!tenant) throw conflict("Tenant does not exist");
    const actor = (await db.query(
      "SELECT role FROM accounts WHERE id=$1 AND disabled_at IS NULL" +
      " AND (expires_at IS NULL OR expires_at>now()) FOR SHARE",
      [actorId],
    )).rows[0] as {role:string}|undefined;
    if (actor?.role !== "platform_admin")
      throw conflict("Only an active Platform Admin can prepare a Tenant deletion fence");
    if (tenant.name !== typedTenantName)
      throw conflict("Typed Tenant confirmation does not match exactly");
    if (tenant.deletion_fenced_at)
      throw conflict("Tenant is already fenced for deletion preparation");
    const wasActive = tenant.disabled_at === null;
    await db.query(
      "UPDATE tenant_namespaces SET disabled_at=COALESCE(disabled_at,now())," +
      " deletion_fenced_at=now(),deletion_fenced_by=$2,deletion_fence_was_active=$3" +
      " WHERE id=$1",
      [namespaceId,actorId,wasActive],
    );
    await db.query(
      "INSERT INTO namespace_admin_events" +
      "(actor_id,namespace_id,action,object_type,object_ref,result,metadata)" +
      " VALUES($1,$2,'tenant.deletion_fence.prepare','tenant',$4,'fenced',$3::jsonb)",
      [actorId,namespaceId,JSON.stringify({ wasActive, deletionAuthorised:false }),namespaceId],
    );
    await db.query("COMMIT");
    return { namespace_id:namespaceId, fenced:true, deletion_authorised:false };
  } catch(error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {db.release();}
}

/**
 * Explicit rollback of preparation. Does not relax the existing HLP-239
 * effective-admin activation guard or overwrite original disabled state.
 * Caller must independently authenticate/authorise a Platform Admin.
 */
export async function releaseTenantDeletionFence(
  namespaceId: string,
  actorId: string,
  typedTenantName: string,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const tenant = (await db.query(
      "SELECT id,name,disabled_at,deletion_fenced_at,deletion_fence_was_active" +
      " FROM tenant_namespaces WHERE id=$1 FOR UPDATE",
      [namespaceId],
    )).rows[0] as
      | {id:string;name:string;disabled_at:Date|null;deletion_fenced_at:Date|null;deletion_fence_was_active:boolean|null}
      | undefined;
    if (!tenant?.deletion_fenced_at)
      throw conflict("No active Tenant deletion preparation fence");
    const actor = (await db.query(
      "SELECT role FROM accounts WHERE id=$1 AND disabled_at IS NULL" +
      " AND (expires_at IS NULL OR expires_at>now()) FOR SHARE",
      [actorId],
    )).rows[0] as {role:string}|undefined;
    if (actor?.role !== "platform_admin")
      throw conflict("Only an active Platform Admin can release a Tenant deletion fence");
    if (tenant.name !== typedTenantName)
      throw conflict("Typed Tenant confirmation does not match exactly");
    const nextDisabled = tenant.deletion_fence_was_active ? null : tenant.disabled_at;
    await db.query(
      "UPDATE tenant_namespaces SET disabled_at=$2, deletion_fenced_at=NULL," +
      " deletion_fenced_by=NULL,deletion_fence_was_active=NULL WHERE id=$1",
      [namespaceId,nextDisabled],
    );
    await db.query(
      "INSERT INTO namespace_admin_events" +
      "(actor_id,namespace_id,action,object_type,object_ref,result,metadata)" +
      " VALUES($1,$2,'tenant.deletion_fence.release','tenant',$4,'released',$3::jsonb)",
      [actorId,namespaceId,JSON.stringify({
        restoredActive:tenant.deletion_fence_was_active, deletionAuthorised:false,
      }),namespaceId],
    );
    await db.query("COMMIT");
    return { namespace_id:namespaceId, fenced:false,
      active:tenant.deletion_fence_was_active, deletion_authorised:false };
  } catch(error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {db.release();}
}
