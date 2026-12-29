/**
 * HLP-243: time-bounded, separate-owner/Platform Admin evidence for a BLOCKED
 * review. No execution token, Tenant fence, deletion state or live executor.
 */
import { pool } from "./index.js";
import { previewTenantDeletion } from "./tenant-deletion-preflight.js";

type Preview = NonNullable<Awaited<ReturnType<typeof previewTenantDeletion>>>;
export type AuthorityStep =
  "admin_requested" | "owner_consented" |
  "independent_admin_confirmed" | "revoked";
type Evidence = {
  event_kind: AuthorityStep;
  actor_id: string;
  expires_at: Date;
};
const fail=(statusCode:number,message:string)=>
  Object.assign(new Error(message),{statusCode});

async function activeAdmin(db:{query:Function},id:string) {
  const r=await db.query(
    "SELECT 1 FROM accounts WHERE id=$1 AND role='platform_admin'" +
    " AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>now())",[id],
  );
  if(!r.rowCount)throw fail(403,"Active Platform Admin required");
}
async function verifiedOwner(
  db:{query:Function},ns:string,id:string,allowFenced=false,
) {
  const r=await db.query(
    "SELECT 1 FROM tenant_owner_claims oc" +
    " JOIN accounts a ON a.id=oc.owner_account_id" +
    " JOIN tenant_admin_assignments taa ON taa.account_id=a.id" +
    " AND taa.namespace_id=oc.namespace_id AND taa.revoked_at IS NULL" +
    " JOIN tenant_namespaces n ON n.id=oc.namespace_id" +
    " WHERE oc.namespace_id=$1 AND oc.owner_account_id=$2" +
    " AND oc.claimed_at IS NOT NULL AND oc.verified_at<=now()" +
    " AND a.role='tenant_admin' AND a.disabled_at IS NULL" +
    " AND (a.expires_at IS NULL OR a.expires_at>now())" +
    (allowFenced ?
      " AND (n.disabled_at IS NULL OR n.deletion_fenced_at IS NOT NULL)" :
      " AND n.disabled_at IS NULL AND n.deletion_fenced_at IS NULL"),[ns,id],
  );
  if(!r.rowCount)throw fail(403,"Verified claimed Tenant owner required");
}
function summary(events:Evidence[],ns:string,review:string){
  const request=events.find(e=>e.event_kind==="admin_requested");
  const owner=events.find(e=>e.event_kind==="owner_consented");
  const admin=events.find(e=>e.event_kind==="independent_admin_confirmed");
  const revoked=events.some(e=>e.event_kind==="revoked");
  const expired=!request || new Date(request.expires_at).getTime()<=Date.now();
  return {
    namespace_id:ns,review_id:review,
    stage:revoked?"revoked":expired?"expired_or_not_requested":
      admin?"independent_admin_recorded":owner?"owner_consent_recorded":"awaiting_owner",
    expires_at:request?.expires_at??null,
    owner_consent_recorded:Boolean(owner),
    independent_admin_recorded:Boolean(admin),
    current_unexpired_two_party_evidence:!revoked&&!expired&&Boolean(owner&&admin),
    complete_manifest:false,production_deletion_authorised:false,execution_enabled:false,
  };
}
export async function listTenantAuthorityEvidence(namespaceId:string) {
  const items=await pool.query(
    "SELECT DISTINCT o.id,o.initiated_at FROM tenant_deletion_operations o" +
    " WHERE o.namespace_id=$1 AND o.state='blocked'" +
    " AND EXISTS(SELECT 1 FROM tenant_deletion_authority_events e WHERE e.review_id=o.id)" +
    " ORDER BY o.initiated_at DESC,o.id DESC LIMIT 20",[namespaceId],
  );
  const requests=[];
  for(const item of items.rows) {
    requests.push(await getTenantAuthorityEvidence(namespaceId,item.id));
  }
  return {requests,production_deletion_authorised:false};
}
export async function getTenantAuthorityEvidence(namespaceId:string,reviewId:string) {
  const op=await pool.query(
    "SELECT initiated_by,tenant_name,preflight_snapshot FROM tenant_deletion_operations WHERE id=$1 AND namespace_id=$2 AND state='blocked'",
    [reviewId,namespaceId],
  );
  if(!op.rowCount)throw fail(404,"Blocked review not found");
  const events=await pool.query(
    "SELECT event_kind,actor_id,expires_at FROM tenant_deletion_authority_events" +
    " WHERE review_id=$1 ORDER BY id",[reviewId],
  );
  const rows=events.rows as Evidence[];
  const result=summary(rows,namespaceId,reviewId);
  const request=rows.find(e=>e.event_kind==="admin_requested");
  const consent=rows.find(e=>e.event_kind==="owner_consented");
  const reviewer=rows.find(e=>e.event_kind==="independent_admin_confirmed");
  // A recorded signature is NOT automatically still valid. Each GET performs
  // a fresh principal check and compares server-derived inventory evidence.
  // Deprovisioning either signer, changing Tenant ownership or any scoped
  // resource makes the indication fail closed without editing audit history.
  let current=false;
  if(result.current_unexpired_two_party_evidence &&
     request && consent && reviewer &&
     request.actor_id!==consent.actor_id &&
     request.actor_id!==reviewer.actor_id &&
     consent.actor_id!==reviewer.actor_id &&
     op.rows[0].initiated_by===request.actor_id) {
    const stored=op.rows[0].preflight_snapshot as {
      inventory_fingerprint?:{version:number;digest:string;bounded_resource_sets_complete:boolean};
      row_ownership?:{version:number;digest:string;bounded_complete:boolean};
      schema_contract?:{matched:boolean};
    };
    try {
      await activeAdmin(pool,request.actor_id);
      await activeAdmin(pool,reviewer.actor_id);
      await verifiedOwner(pool,namespaceId,consent.actor_id,true);
      const latest=await previewTenantDeletion(namespaceId);
      current=Boolean(latest &&
        latest.tenant.name===op.rows[0].tenant_name &&
        latest.inventory_fingerprint.version===2 &&
        latest.row_ownership.version===2 &&
        latest.inventory_fingerprint.bounded_resource_sets_complete &&
        latest.row_ownership.bounded_complete &&
        latest.schema_dependencies.schema_contract_matched &&
        stored.schema_contract?.matched &&
        stored.inventory_fingerprint?.version===2 &&
        stored.row_ownership?.version===2 &&
        stored.inventory_fingerprint?.bounded_resource_sets_complete &&
        stored.row_ownership?.bounded_complete &&
        latest.inventory_fingerprint.digest===stored.inventory_fingerprint?.digest &&
        latest.row_ownership.digest===stored.row_ownership?.digest);
    } catch {
      current=false;
    }
  }
  return {...result,current_unexpired_two_party_evidence:current};
}
export async function recordTenantAuthorityStep(
  namespaceId:string,reviewId:string,actorId:string,
  typedName:string,step:AuthorityStep,preview?:Preview,
) {
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    await db.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1::text,243052))",[reviewId],
    );
    const op=(await db.query(
      "SELECT tenant_name,initiated_by,preflight_snapshot" +
      " FROM tenant_deletion_operations WHERE id=$1 AND namespace_id=$2 AND state='blocked'",
      [reviewId,namespaceId],
    )).rows[0] as {
      tenant_name:string;initiated_by:string|null;
      preflight_snapshot:{
        inventory_fingerprint?:{version:number;digest:string;bounded_resource_sets_complete:boolean};
        row_ownership?:{version:number;digest:string;bounded_complete:boolean};
        schema_contract?:{version:number;matched:boolean};
      };
    }|undefined;
    if(!op)throw fail(404,"Blocked review not found");
    if(op.tenant_name!==typedName || !typedName)
      throw fail(409,"Exact typed Tenant name required");
    const rows=(await db.query(
      "SELECT event_kind,actor_id,expires_at FROM tenant_deletion_authority_events" +
      " WHERE review_id=$1 ORDER BY id",[reviewId],
    )).rows as Evidence[];
    const request=rows.find(e=>e.event_kind==="admin_requested");
    const owner=rows.find(e=>e.event_kind==="owner_consented");
    const admin=rows.find(e=>e.event_kind==="independent_admin_confirmed");
    if(rows.some(e=>e.event_kind==="revoked"))
      throw fail(409,"Authority withdrawn; create a new blocked review");
    if(step==="revoked"){
      if(!request)throw fail(409,"No authority request to withdraw");
      if(actorId!==request.actor_id && actorId!==owner?.actor_id)
        throw fail(403,"Only requesting Admin or consenting owner can withdraw");
      if(actorId===request.actor_id)await activeAdmin(db,actorId);
      else await verifiedOwner(db,namespaceId,actorId);
    }else{
      const stored=op.preflight_snapshot;
      const inv=stored.inventory_fingerprint,own=stored.row_ownership;
      if(!preview || preview.tenant.id!==namespaceId || preview.tenant.name!==typedName ||
         inv?.version!==2 || !inv.bounded_resource_sets_complete ||
         own?.version!==2 || !own.bounded_complete ||
         stored.schema_contract?.version!==1 || !stored.schema_contract.matched ||
         !preview.inventory_fingerprint.bounded_resource_sets_complete ||
         !preview.row_ownership.bounded_complete ||
         !preview.schema_dependencies.schema_contract_matched ||
         inv.digest!==preview.inventory_fingerprint.digest ||
         own.digest!==preview.row_ownership.digest)
        throw fail(409,"Review inventory stale or incomplete; create a new blocked review");
      if(request && new Date(request.expires_at).getTime()<=Date.now())
        throw fail(409,"Authority request expired; create a new blocked review");
      if(step==="admin_requested"){
        await activeAdmin(db,actorId);
        if(rows.length || op.initiated_by!==actorId)
          throw fail(409,"Original reviewing Admin may request only once");
      }else if(step==="owner_consented"){
        await verifiedOwner(db,namespaceId,actorId);
        if(!request || owner || admin || actorId===request.actor_id)
          throw fail(409,"Current independent owner request required");
      }else if(step==="independent_admin_confirmed"){
        await activeAdmin(db,actorId);
        if(!request || !owner || admin || actorId===request.actor_id ||
           actorId===owner.actor_id)
          throw fail(409,"Independent Platform Admin and verified owner required");
        await verifiedOwner(db,namespaceId,owner.actor_id);
      }
    }
    const expires=request?.expires_at??new Date(Date.now()+30*60*1000);
    const inv=op.preflight_snapshot.inventory_fingerprint?.digest;
    const own=op.preflight_snapshot.row_ownership?.digest;
    if(!inv || !own)throw fail(409,"Review lacks immutable inventory evidence");
    await db.query(
      "INSERT INTO tenant_deletion_authority_events" +
      "(review_id,namespace_id,tenant_name,event_kind,actor_id," +
      " inventory_sha256,ownership_sha256,expires_at)" +
      " VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
      [reviewId,namespaceId,typedName,step,actorId,inv,own,expires],
    );
    await db.query("COMMIT");
    return getTenantAuthorityEvidence(namespaceId,reviewId);
  }catch(error){
    await db.query("ROLLBACK");
    throw error;
  }finally{db.release();}
}
