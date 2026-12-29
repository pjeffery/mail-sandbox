/**
 * HLP-243: transaction-bound two-principal deletion authority gate.
 *
 * Non-destructive, reusable validation. It cannot grant runtime permission
 * or enable an executor; callers must independently enforce deployment,
 * storage ownership, quiescence and release conditions.
 *
 * Caller acquires the SAME review advisory lock as consent/revoke before
 * opening its REPEATABLE READ transaction, so no revoked event can be
 * invisible behind an older MVCC snapshot. Tenant row is then FOR UPDATE.
 */
import type { PoolClient } from "pg";
import type { previewTenantDeletion } from "./tenant-deletion-preflight.js";

type Preview = NonNullable<Awaited<ReturnType<typeof previewTenantDeletion>>>;

function deny(reason:string):never {
  throw Object.assign(new Error("Tenant deletion approval refused: " + reason),{
    statusCode:409,
  });
}
type AuthorityRow = {
  event_kind:string;
  actor_id:string;
  inventory_sha256:string;
  ownership_sha256:string;
  expires_at:Date;
  recorded_at:Date;
};

/**
 * Must be called on the SAME fenced DB transaction performing deletion,
 * after locking the Tenant. The operation review advisory lock must already
 * be held on this session, acquired BEFORE the transaction begins.
 */
export async function assertTransactionBoundDeletionAuthority(
  db: PoolClient, namespaceId:string, reviewId:string,
  executingAdminId:string, typedName:string, current:Preview,
) {
  if(current.tenant.id!==namespaceId || current.tenant.name!==typedName ||
     !current.tenant.write_fenced ||
     current.inventory_fingerprint.version!==2 ||
     current.row_ownership.version!==2 ||
     !current.inventory_fingerprint.bounded_resource_sets_complete ||
     !current.row_ownership.bounded_complete ||
     !current.schema_dependencies.schema_contract_matched ||
     Object.values(current.row_ownership.external_dependencies).some(n=>n>0))
    deny("fenced, complete and unchanged Tenant inventory required");

  const review=(await db.query(
    "SELECT initiated_by,tenant_name,preflight_snapshot" +
    " FROM tenant_deletion_operations" +
    " WHERE id=$1 AND namespace_id=$2 AND state='blocked'",
    [reviewId,namespaceId],
  )).rows[0] as {
    initiated_by:string|null;tenant_name:string;
    preflight_snapshot:{
      inventory_fingerprint?:{version:number;digest:string;bounded_resource_sets_complete:boolean};
      row_ownership?:{version:number;digest:string;bounded_complete:boolean};
      schema_contract?:{version:number;matched:boolean};
    };
  }|undefined;
  if(!review || review.tenant_name!==typedName ||
     review.initiated_by!==executingAdminId)
    deny("blocked review, exact Tenant and original initiating Admin required");

  const snapshot=review.preflight_snapshot;
  if(snapshot.inventory_fingerprint?.version!==2 ||
     snapshot.row_ownership?.version!==2 ||
     snapshot.schema_contract?.version!==1 ||
     !snapshot.schema_contract.matched ||
     !snapshot.inventory_fingerprint.bounded_resource_sets_complete ||
     !snapshot.row_ownership.bounded_complete ||
     snapshot.inventory_fingerprint.digest!==current.inventory_fingerprint.digest ||
     snapshot.row_ownership.digest!==current.row_ownership.digest)
    deny("consented review's inventory is stale or incomplete");

  const events=(await db.query(
    "SELECT event_kind,actor_id,inventory_sha256,ownership_sha256," +
    " expires_at,recorded_at FROM tenant_deletion_authority_events" +
    " WHERE review_id=$1 ORDER BY id FOR SHARE",[reviewId],
  )).rows as AuthorityRow[];
  if(events.length!==3 ||
     events[0].event_kind!=="admin_requested" ||
     events[1].event_kind!=="owner_consented" ||
     events[2].event_kind!=="independent_admin_confirmed")
    deny("complete, unrevoked and ordered independent consent required");

  const [requested,consented,confirmed]=events;
  if(requested.actor_id!==executingAdminId ||
     new Set(events.map(e=>e.actor_id)).size!==3 ||
     events.some(e=>e.inventory_sha256!==snapshot.inventory_fingerprint!.digest ||
       e.ownership_sha256!==snapshot.row_ownership!.digest ||
       new Date(e.expires_at).getTime()!==new Date(requested.expires_at).getTime()))
    deny("distinct signer or immutable fingerprint evidence invalid");
  const clock=await db.query("SELECT clock_timestamp() AS now");
  const now=new Date(clock.rows[0].now).getTime();
  if(now>=new Date(requested.expires_at).getTime() ||
     events.some(e=>new Date(e.recorded_at).getTime()>now) ||
     events.some((e,i)=>i>0 &&
       new Date(e.recorded_at).getTime()<new Date(events[i-1].recorded_at).getTime()))
    deny("consent expired or event chronology invalid");

  // Lock the actual accounts through commit. Deprovision or role changes
  // cannot slip between checking the signers and destructive SQL. Under
  // REPEATABLE READ an intervening update causes a serialization failure.
  const actors=(await db.query(
    "SELECT id,role FROM accounts WHERE id=ANY($1::uuid[])" +
    " AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>now())" +
    " ORDER BY id FOR SHARE",
    [[requested.actor_id,consented.actor_id,confirmed.actor_id]],
  )).rows as {id:string;role:string}[];
  if(actors.length!==3 ||
     actors.find(a=>a.id===requested.actor_id)?.role!=="platform_admin" ||
     actors.find(a=>a.id===confirmed.actor_id)?.role!=="platform_admin" ||
     actors.find(a=>a.id===consented.actor_id)?.role!=="tenant_admin")
    deny("all signers must still hold their distinct required account roles");

  const assignment=await db.query(
    "SELECT account_id FROM tenant_admin_assignments" +
    " WHERE namespace_id=$1 AND account_id=$2 AND revoked_at IS NULL FOR SHARE",
    [namespaceId,consented.actor_id],
  );
  if(assignment.rowCount!==1)
    deny("owner no longer has an effective Tenant Admin assignment");
  const claims=await db.query(
    "SELECT id FROM tenant_owner_claims WHERE namespace_id=$1" +
    " AND owner_account_id=$2 AND claimed_at IS NOT NULL" +
    " AND verified_at<=clock_timestamp() FOR SHARE",
    [namespaceId,consented.actor_id],
  );
  if(claims.rowCount!==1)
    deny("claimed, verified organisation owner no longer matches");

  return {
    review_id:reviewId,
    requested_by:requested.actor_id,
    owner_consented_by:consented.actor_id,
    independent_confirmed_by:confirmed.actor_id,
    inventory_sha256:current.inventory_fingerprint.digest,
    ownership_sha256:current.row_ownership.digest,
    expires_at:requested.expires_at,
    production_deletion_authorised:false,
  };
}
