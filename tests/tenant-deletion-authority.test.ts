import {
  test,
  before,
  after,
} from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  mkdtemp,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

if(!process.env.TEST_DATABASE_URL ||
   !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test"))
  throw new Error("Authority tests require an isolated *_test database");
process.env.DATABASE_URL=process.env.TEST_DATABASE_URL;
process.env.DATA_DIR=await mkdtemp(join(tmpdir(),"hlp243-authority-"));

const {pool}=await import("../packages/database/src/index.js");
const {createAccount}=await import("../packages/database/src/accounts.js");
const {migrate}=await import("../scripts/migrate.js");
const {createApi}=await import("../apps/api/src/server.js");
const app=await createApi();
type Identity={id:string;user:string;pass:string;cookie:string;csrf:string};
let initiator:Identity,independent:Identity,owner:Identity,other:Identity;
let ns="",nsOther="";
const headers=(who:Identity)=>({cookie:who.cookie,"x-csrf-token":who.csrf});
const url=(review:string,suffix:string)=>
  "/api/v1/admin/namespaces/"+ns+"/deletion-reviews/"+review+"/"+suffix;
const ownerUrl=(review:string,suffix:string,scope=ns)=>
  "/api/v1/tenant-admin/tenants/"+scope+"/deletion-reviews/"+review+"/"+suffix;
async function account(label:string,role:"platform_admin"|"tenant_admin"){
  const created=await createAccount(label,undefined,"mailtest.local");
  await pool.query("UPDATE accounts SET role=$2 WHERE id=$1",[created.id,role]);
  const login=await app.inject({method:"POST",url:"/api/v1/session",
    payload:{user:created.user,pass:created.pass}});
  assert.equal(login.statusCode,200,login.body);
  return {...created,cookie:String(login.headers["set-cookie"]).split(";")[0],
    csrf:login.json().csrf} as Identity;
}
async function newReview(){
  const r=await app.inject({method:"POST",
    url:"/api/v1/admin/namespaces/"+ns+"/deletion-reviews",
    headers:headers(initiator),payload:{}});
  assert.equal(r.statusCode,201,r.body);
  return r.json().id as string;
}
const payload={typedName:"HLP243 Consent Fixture"};
before(async()=>{
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  initiator=await account("authority-initial","platform_admin");
  independent=await account("authority-second","platform_admin");
  owner=await account("authority-owner","tenant_admin");
  other=await account("authority-nonowner","tenant_admin");
  const consumer=randomUUID();
  ns=randomUUID();nsOther=randomUUID();
  await pool.query(
    "INSERT INTO consumers(id,slug,name) VALUES($1,'hlp243-authority','HLP243 authority fixture')",
    [consumer],
  );
  await pool.query(
    "INSERT INTO tenant_namespaces(id,consumer_id,name,disabled_at)" +
    " VALUES($1,$3,'HLP243 Consent Fixture',now()),($2,$3,'Other Tenant',now())",
    [ns,nsOther,consumer],
  );
  await pool.query(
    "INSERT INTO tenant_admin_assignments(account_id,namespace_id,granted_by)" +
    " VALUES($1,$3,$4),($2,$3,$4)",
    [owner.id,other.id,ns,initiator.id],
  );
  await pool.query("UPDATE tenant_namespaces SET disabled_at=NULL WHERE id=$1",[ns]);
  await pool.query(
    "INSERT INTO tenant_owner_claims" +
    "(id,consumer_id,namespace_id,external_ref,owner_subject,owner_email," +
    " verified_at,token_expires_at,claimed_at,owner_account_id)" +
    " SELECT $1,$2,$3,'owner-claim','verified-hlp243-owner',a.email_address," +
    " now(),now()+interval '1 day',now(),a.id FROM accounts a WHERE a.id=$4",
    [randomUUID(),consumer,ns,owner.id],
  );
});
after(async()=>{
  await app.close();
  await pool.end();
  await rm(process.env.DATA_DIR!,{recursive:true,force:true});
});
test("all 43 reviewed tables have an exact read-only census and matching FK policy",async()=>{
  const {previewTenantDeletion}=await import(
    "../packages/database/src/tenant-deletion-preflight.js");
  const {attestFullTenantDeletionTableCensus}=await import(
    "../packages/database/src/tenant-deletion-table-census.js");
  const {deleteStatements}=await import(
    "../packages/database/src/tenant-deletion-execution.js");
  const db=await pool.connect();
  try {
    await db.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const preview=await previewTenantDeletion(ns,db);
    assert.ok(preview);
    const one=await attestFullTenantDeletionTableCensus(
      db,preview.schema_dependencies,deleteStatements.map(([,sql])=>sql),
    );
    const two=await attestFullTenantDeletionTableCensus(
      db,preview.schema_dependencies,deleteStatements.map(([,sql])=>sql),
    );
    assert.equal(one.table_count,43);
    assert.equal(one.direct_tables,13);
    assert.equal(one.rows_by_table.length,43);
    assert.equal(one.census_sha256,two.census_sha256);
    assert.equal(one.complete_global_table_census,true);
    assert.equal(one.complete_tenant_ownership_proven,false);
    assert.equal(one.historical_blob_ownership_proven,false);
    assert.equal(one.production_deletion_authorised,false);
    assert.equal(one.rows_by_table.every(row=>/^[0-9]+$/.test(row.rows)),true);
    await db.query("COMMIT");
  }catch(error){
    await db.query("ROLLBACK").catch(()=>{});
    throw error;
  }finally{db.release();}
});

test("release inspector refuses an incomplete or tampered dual SQL guard contract",async()=>{
  const {assertReviewedDeletionTriggerClosure}=await import(
    "../packages/database/src/tenant-deletion-production-inspection.js");
  const {deleteStatements}=await import(
    "../packages/database/src/tenant-deletion-reviewed-sql.js");
  const guards=deleteStatements.flatMap(([,sql])=>{
    const table=/^DELETE FROM ([a-z_]+) WHERE/.exec(sql)![1];
    return [
      {table_name:table,trigger_name:"hlp243_unreleased_deletion_role_guard",
        trigger_function:"refuse_unreleased_production_deletion_role",enabled:"O"},
      {table_name:table,trigger_name:"zz_hlp243_operation_scope_guard",
        trigger_function:"hlp243_verify_transaction_scoped_delete",enabled:"O"},
    ];
  });
  const checked=assertReviewedDeletionTriggerClosure(guards);
  assert.equal(checked.active_trigger_count,26);
  assert.equal(checked.production_deletion_authorised,false);
  assert.throws(()=>assertReviewedDeletionTriggerClosure(guards.slice(1)),
    /missing or additional SQL deletion guard/);
  assert.throws(()=>assertReviewedDeletionTriggerClosure(guards.map((row,i)=>
    i===0?{...row,enabled:"D"}:row)),
    /disabled, replaced or unreviewed direct DELETE guard/);
  assert.throws(()=>assertReviewedDeletionTriggerClosure(guards.map((row,i)=>
    i===1?{...row,trigger_function:"arbitrary_bypass"}:row)),
    /disabled, replaced or unreviewed direct DELETE guard/);
  assert.throws(()=>assertReviewedDeletionTriggerClosure(guards.map((row,i)=>
    i===1?{...row,table_name:"another_tenant_family"}:row)),
    /disabled, replaced or unreviewed direct DELETE guard/);
});

test("large SQL ownership keyset scans all 1200 rows with no truncated last page",async()=>{
  const {pageTenantResourceRows}=await import(
    "../packages/database/src/tenant-deletion-paged-rows.js");
  const db=await pool.connect();
  try {
    await db.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    let total=0,previous="";
    let pages=0;
    const source="SELECT lpad(i::text,5,'0') AS resource_id"+
      " FROM generate_series(1,1200) AS i WHERE $1::uuid IS NOT NULL"+
      " ORDER BY resource_id LIMIT 10001";
    for await(const rows of pageTenantResourceRows(db,source,ns)){
      pages++;
      assert.ok(rows.length<=512);
      for(const row of rows){
        assert.ok(typeof row.resource_id==="string");
        assert.ok((row.resource_id as string)>previous);
        previous=row.resource_id as string;
        total++;
      }
    }
    await db.query("COMMIT");
    assert.equal(total,1200);
    assert.equal(pages,3);
    assert.equal(previous,"01200");
  }catch(e){
    await db.query("ROLLBACK").catch(()=>{});
    throw e;
  }finally{db.release();}
});

test("only original Admin can request; consent requires verified owner; final Admin is different",async()=>{
  const review=await newReview();
  const noCsrf=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:{cookie:initiator.cookie},payload});
  assert.equal(noCsrf.statusCode,403);
  const wrongName=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:headers(initiator),payload:{typedName:"Other Tenant"}});
  assert.equal(wrongName.statusCode,409);
  const wrongInitiator=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:headers(independent),payload});
  assert.equal(wrongInitiator.statusCode,409);
  const request=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:headers(initiator),payload});
  assert.equal(request.statusCode,200,request.body);
  assert.equal(request.json().production_deletion_authorised,false);
  assert.equal(request.json().stage,"awaiting_owner");
  const duplicate=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:headers(initiator),payload});
  assert.equal(duplicate.statusCode,409);
  const premature=await app.inject({method:"POST",url:url(review,"authority-confirm"),
    headers:headers(independent),payload});
  assert.equal(premature.statusCode,409);
  const imposter=await app.inject({method:"POST",url:ownerUrl(review,"owner-consent"),
    headers:headers(other),payload});
  assert.equal(imposter.statusCode,403);
  const crossTenant=await app.inject({method:"POST",url:ownerUrl(review,"owner-consent",nsOther),
    headers:headers(owner),payload});
  assert.ok([403,404,409].includes(crossTenant.statusCode),crossTenant.body);
  const consent=await app.inject({method:"POST",url:ownerUrl(review,"owner-consent"),
    headers:headers(owner),payload});
  assert.equal(consent.statusCode,200,consent.body);
  assert.equal(consent.json().stage,"owner_consent_recorded");
  const self=await app.inject({method:"POST",url:url(review,"authority-confirm"),
    headers:headers(initiator),payload});
  assert.equal(self.statusCode,409);
  const confirmed=await app.inject({method:"POST",url:url(review,"authority-confirm"),
    headers:headers(independent),payload});
  assert.equal(confirmed.statusCode,200,confirmed.body);
  assert.equal(confirmed.json().current_unexpired_two_party_evidence,true);
  assert.equal(confirmed.json().execution_enabled,false);
  assert.equal(confirmed.json().production_deletion_authorised,false);
  // Confirmation is historical evidence, not an irrevocable grant.
  // The read API must reflect subsequent reviewer deprovisioning immediately.
  await pool.query("UPDATE accounts SET role='mailbox' WHERE id=$1",[independent.id]);
  const revokedReviewer=await app.inject({
    url:url(review,"authority"),headers:{cookie:initiator.cookie},
  });
  assert.equal(revokedReviewer.statusCode,200,revokedReviewer.body);
  assert.equal(revokedReviewer.json().current_unexpired_two_party_evidence,false);
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1",[independent.id]);
  const restoredReviewer=await app.inject({
    url:url(review,"authority"),headers:{cookie:initiator.cookie},
  });
  assert.equal(restoredReviewer.statusCode,200,restoredReviewer.body);
  assert.equal(restoredReviewer.json().current_unexpired_two_party_evidence,true);
  const state=await pool.query("SELECT state FROM tenant_deletion_operations WHERE id=$1",[review]);
  assert.equal(state.rows[0].state,"blocked");
  const forged=await pool.query(
    "SELECT count(*)::int AS n FROM tenant_deletion_authority_events WHERE review_id=$1",
    [review]);
  assert.equal(forged.rows[0].n,3);
  await assert.rejects(
    pool.query("DELETE FROM tenant_deletion_authority_events WHERE review_id=$1",[review]),
    (e:any)=>e.code==="23514",
  );
  const withdrawn=await app.inject({method:"POST",url:ownerUrl(review,"authority-revoke"),
    headers:headers(owner),payload});
  assert.equal(withdrawn.statusCode,200,withdrawn.body);
  assert.equal(withdrawn.json().stage,"revoked");
  assert.equal(withdrawn.json().current_unexpired_two_party_evidence,false);
  const retry=await app.inject({method:"POST",url:url(review,"authority-confirm"),
    headers:headers(independent),payload});
  assert.equal(retry.statusCode,409);
});
test("stale review and disabled verified owner both fail closed",async()=>{
  const fresh=await newReview();
  const requested=await app.inject({method:"POST",url:url(fresh,"authority-request"),
    headers:headers(initiator),payload});
  assert.equal(requested.statusCode,200,requested.body);
  // A real ownership/permission change, rather than retained audit
  // growth, must invalidate the pending consent snapshot.
  await pool.query(
    "UPDATE tenant_admin_assignments SET revoked_at=now()" +
    " WHERE account_id=$1 AND namespace_id=$2",[other.id,ns],
  );
  const stale=await app.inject({method:"POST",url:ownerUrl(fresh,"owner-consent"),
    headers:headers(owner),payload});
  assert.equal(stale.statusCode,409,stale.body);
  const replacement=await newReview();
  const requestedAgain=await app.inject({method:"POST",url:url(replacement,"authority-request"),
    headers:headers(initiator),payload});
  assert.equal(requestedAgain.statusCode,200,requestedAgain.body);
  await pool.query("UPDATE tenant_owner_claims SET owner_account_id=NULL WHERE namespace_id=$1",[ns]);
  const unclaimed=await app.inject({method:"POST",url:ownerUrl(replacement,"owner-consent"),
    headers:headers(owner),payload});
  assert.equal(unclaimed.statusCode,403,unclaimed.body);
});

test("fencing adds immutable audit but does not invalidate two-person consent",async()=>{
  await pool.query(
    "UPDATE tenant_owner_claims SET owner_account_id=$2 WHERE namespace_id=$1",
    [ns,owner.id],
  );
  const review=await newReview();
  const request=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:headers(initiator),payload});
  assert.equal(request.statusCode,200,request.body);
  const consent=await app.inject({method:"POST",url:ownerUrl(review,"owner-consent"),
    headers:headers(owner),payload});
  assert.equal(consent.statusCode,200,consent.body);
  const approved=await app.inject({method:"POST",url:url(review,"authority-confirm"),
    headers:headers(independent),payload});
  assert.equal(approved.statusCode,200,approved.body);
  assert.equal(approved.json().current_unexpired_two_party_evidence,true);
  const {prepareTenantDeletionFence,releaseTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  await prepareTenantDeletionFence(ns,initiator.id,payload.typedName);
  try {
    const checked=await app.inject({
      url:url(review,"authority"),headers:{cookie:initiator.cookie},
    });
    assert.equal(checked.statusCode,200,checked.body);
    assert.equal(checked.json().current_unexpired_two_party_evidence,true,
      "Fencing audit must not make a valid signature stale");
    const {previewTenantDeletion}=await import(
      "../packages/database/src/tenant-deletion-preflight.js");
    const current=await previewTenantDeletion(ns);
    assert.equal(current?.inventory_fingerprint.version,2);
    assert.equal(current?.row_ownership.version,2);
    const saved=(await pool.query(
      "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",
      [review],
    )).rows[0].preflight_snapshot;
    assert.equal(current?.inventory_fingerprint.digest,
      saved.inventory_fingerprint.digest);
    assert.equal(current?.row_ownership.digest,saved.row_ownership.digest);
  } finally {
    await releaseTenantDeletionFence(ns,initiator.id,payload.typedName);
  }
  const after=await app.inject({
    url:url(review,"authority"),headers:{cookie:initiator.cookie},
  });
  assert.equal(after.statusCode,200,after.body);
  assert.equal(after.json().current_unexpired_two_party_evidence,true);
});



test("production release verifier binds three humans to one fenced review, SHA and manifest without execution",async()=>{
  const {assertTransactionBoundReleaseAcceptance}=await import(
    "../packages/database/src/tenant-deletion-production-release.js");
  const {prepareTenantDeletionFence,releaseTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  const review=await newReview();
  const sha="a".repeat(40);
  const digest="b".repeat(64);
  const db=await pool.connect();
  try {
    await db.query("BEGIN");
    await assert.rejects(
      ()=>assertTransactionBoundReleaseAcceptance(db,ns,review,payload.typedName,sha,digest),
      /exact blocked and fenced Tenant review required/,
    );
    await db.query("ROLLBACK");
    await prepareTenantDeletionFence(ns,initiator.id,payload.typedName);
    const acceptance=async(
      decision:string, identity:string,
    )=>pool.query(
      "INSERT INTO tenant_deletion_release_acceptances"+
      "(review_id,namespace_id,tenant_name,decision,reviewer_identity,"+
      "exact_commit_sha,evidence_sha256,evidence_url)"+
      " VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
      [review,ns,payload.typedName,decision,identity,sha,digest,
        "https://example.invalid/hlp243-disposable-synthetic-evidence"],
    );
    // A partial release ledger must never qualify for a production action.
    await acceptance("independent_security_review","fixture-independent-security");
    await acceptance("isolated_staging_acceptance","fixture-isolated-staging");
    await db.query("BEGIN");
    await assert.rejects(
      ()=>assertTransactionBoundReleaseAcceptance(db,ns,review,payload.typedName,sha,digest),
      /three different acceptance decisions/,
    );
    await db.query("ROLLBACK");
    await acceptance("service_owner_authorisation","fixture-service-owner");
    await db.query("BEGIN");
    for (const [tenant,reviewId,commit,manifest] of [
      ["Other Tenant",review,sha,digest],
      [payload.typedName,randomUUID(),sha,digest],
      [payload.typedName,review,"c".repeat(40),digest],
      [payload.typedName,review,sha,"d".repeat(64)],
    ]) {
      await assert.rejects(
        ()=>assertTransactionBoundReleaseAcceptance(db,ns,reviewId,tenant,commit,manifest),
        /HLP243_RELEASE_EVIDENCE_REFUSED/,
      );
    }
    const verified=await assertTransactionBoundReleaseAcceptance(
      db,ns,review,payload.typedName,sha,digest);
    assert.equal(verified.review_id,review);
    assert.equal(verified.accepted_decisions.length,3);
    assert.equal(verified.production_deletion_authorised,false);
    assert.equal(verified.executor_enabled,false);
    assert.equal(verified.external_identity_provenance_verified,false);
    await db.query("COMMIT");
    // Verification does not create an executable operation or delete a row.
    assert.equal((await pool.query(
      "SELECT state FROM tenant_deletion_operations WHERE id=$1",
      [review],
    )).rows[0].state,"blocked");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",
      [ns],
    )).rows[0].n,1);
  } finally {
    await db.query("ROLLBACK").catch(()=>{});
    await releaseTenantDeletionFence(ns,initiator.id,payload.typedName).catch(()=>{});
    db.release();
  }
});

test("simultaneous release signers cannot commit different full historical inventories",async()=>{
  const {prepareTenantDeletionFence,releaseTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  const review=await newReview();
  await prepareTenantDeletionFence(ns,initiator.id,payload.typedName);
  const first=await pool.connect(),second=await pool.connect();
  let resultPromise:Promise<{accepted:boolean;error?:Error}>|undefined;
  try {
    await first.query("BEGIN");
    await second.query("BEGIN");
    await second.query("SET LOCAL lock_timeout='5s'");
    const sql="INSERT INTO tenant_deletion_release_acceptances"+
      "(review_id,namespace_id,tenant_name,decision,reviewer_identity,"+
      "exact_commit_sha,evidence_sha256,evidence_url,"+
      "full_restored_inventory_sha256,retained_unattributed_files,"+
      "restored_contents_sha256)"+
      " VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)";
    const record=(decision:string,reviewer:string,fullDigest:string)=>[
      review,ns,payload.typedName,decision,reviewer,"a".repeat(40),
      "b".repeat(64),"https://example.invalid/concurrent-inventory",fullDigest,2,
      "d".repeat(64),
    ];
    await first.query(sql,record(
      "independent_security_review","fixture-race-security","c".repeat(64)));
    let finished=false;
    resultPromise=second.query(sql,record(
      "isolated_staging_acceptance","fixture-race-staging","d".repeat(64)))
      .then(()=>{finished=true;return {accepted:true};},
        (error:Error)=>{finished=true;return {accepted:false,error};});
    await new Promise(resolve=>setTimeout(resolve,150));
    assert.equal(finished,false,
      "Second signer must wait for first transaction's review lock");
    await first.query("COMMIT");
    const outcome=await resultPromise;
    assert.equal(outcome.accepted,false);
    assert.match(outcome.error?.message??"",/inconsistent full staging inventory acceptance/);
    await second.query("ROLLBACK");
    const records=(await pool.query(
      "SELECT full_restored_inventory_sha256 FROM tenant_deletion_release_acceptances"+
      " WHERE review_id=$1",[review],
    )).rows;
    assert.equal(records.length,1);
    assert.equal(records[0].full_restored_inventory_sha256,"c".repeat(64));
  } finally {
    await first.query("ROLLBACK").catch(()=>{});
    await second.query("ROLLBACK").catch(()=>{});
    if(resultPromise)await resultPromise.catch(()=>{});
    first.release();second.release();
    await releaseTenantDeletionFence(ns,initiator.id,payload.typedName).catch(()=>{});
  }
});

test("approved isolated executor consumes current two-principal signatures atomically",async()=>{
  const {
    executeApprovedIsolatedTenantDeletionForTests,
    executeReleaseAcceptedIsolatedTenantDeletionForTests,
  }=await import(
    "../packages/database/src/tenant-deletion-execution.js");
  const {prepareTenantDeletionFence}=await import(
    "../packages/database/src/tenant-deletion-fence.js");
  const review=await newReview();
  const request=await app.inject({method:"POST",url:url(review,"authority-request"),
    headers:headers(initiator),payload});
  assert.equal(request.statusCode,200,request.body);
  const consent=await app.inject({method:"POST",url:ownerUrl(review,"owner-consent"),
    headers:headers(owner),payload});
  assert.equal(consent.statusCode,200,consent.body);
  const confirmation=await app.inject({method:"POST",url:url(review,"authority-confirm"),
    headers:headers(independent),payload});
  assert.equal(confirmation.statusCode,200,confirmation.body);
  const originalCount=(await pool.query(
    "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[ns],
  )).rows[0].n;
  assert.equal(originalCount,1);

  process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION="1";
  try{
    await prepareTenantDeletionFence(ns,initiator.id,payload.typedName);
    await assert.rejects(
      ()=>executeApprovedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,""),
      /recorded review ID/,
    );
    await assert.rejects(
      ()=>executeApprovedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,randomUUID()),
      /blocked review, exact Tenant/,
    );
    await assert.rejects(
      ()=>executeApprovedIsolatedTenantDeletionForTests(
        ns,independent.id,payload.typedName,review),
      /original initiating Admin/,
    );
    // Deprovision an independent signer while review history remains
    // immutable. The transaction must reject BEFORE deleting any rows.
    await pool.query("UPDATE accounts SET role='mailbox' WHERE id=$1",
      [independent.id]);
    await assert.rejects(
      ()=>executeApprovedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review),
      /required account roles/,
    );
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[ns],
    )).rows[0].n,1,"Failed approval must leave the Tenant intact");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_operations" +
      " WHERE namespace_id=$1 AND state<>'blocked'",[ns],
    )).rows[0].n,0,"No committed operation on failed approval");

    await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1",
      [independent.id]);
    const {verifyTenantPhysicalManifest}=await import(
      "../packages/database/src/tenant-deletion-physical-manifest.js");
    const manifest=await verifyTenantPhysicalManifest(ns);
    assert.equal(manifest.verified_for_test_execution,true);
    const exactCommit="f".repeat(40);
    const staging={
      event:"HLP243_RESTORED_STAGING_CAPTURE" as const,
      sql_snapshot:"repeatable_read_read_only" as const,
      sql_and_filesystem_writers_excluded_by_this_program:false as const,
      production_deletion_authorised:false as const,
      restored_blob_inventory:{
        version:2,inventory_sha256:"b".repeat(64),
        restored_contents_sha256:"d".repeat(64),
        content_digest_version:1,content_files_hashed:1,physical_files:1,
        restored_inventory_consistent:true,complete_keyset_scan:true,
        retained_unattributed_files:0,missing_referenced_files:0,
        unsafe_directory_entries:0,unexplained_physical_files:0,
        missing_preserved_files:0,invalid_preserved_references:0,
        conflicting_hold_cleanup_intents:0,
      },
    };
    const acceptance=async(decision:string,signer:string)=>pool.query(
      "INSERT INTO tenant_deletion_release_acceptances"+
      "(review_id,namespace_id,tenant_name,decision,reviewer_identity,"+
      "exact_commit_sha,evidence_sha256,evidence_url,"+
      "full_restored_inventory_sha256,retained_unattributed_files,"+
      "restored_contents_sha256)"+
      " VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
      [review,ns,payload.typedName,decision,signer,exactCommit,
        manifest.digest,"https://example.invalid/hlp243-synthetic-acceptance",
        staging.restored_blob_inventory.inventory_sha256,0,
        staging.restored_blob_inventory.restored_contents_sha256],
    );
    const intent=(
      commit=exactCommit,
      evidence=manifest.digest,
      target=ns,
    )=>pool.query(
      "INSERT INTO tenant_deletion_execution_intents"+
      "(review_id,namespace_id,tenant_name,exact_commit_sha,"+
      "physical_manifest_sha256,expires_at)"+
      " VALUES($1,$2,$3,$4,$5,now()+interval '15 minutes')",
      [review,target,payload.typedName,commit,evidence],
    );
    // Missing review digests must fail closed even when SQL NULL would
    // otherwise make a boolean OR evaluate to unknown.
    const missingDigestReview=randomUUID();
    await pool.query(
      "INSERT INTO tenant_deletion_operations"+
      "(id,namespace_id,tenant_name,initiated_by,preflight_snapshot)"+
      " VALUES($1,$2,$3,$4,'{}'::jsonb)",
      [missingDigestReview,ns,payload.typedName,initiator.id],
    );
    await assert.rejects(
      ()=>pool.query(
        "INSERT INTO tenant_deletion_execution_intents"+
        "(review_id,namespace_id,tenant_name,exact_commit_sha,physical_manifest_sha256,expires_at)"+
        " VALUES($1,$2,$3,$4,$5,now()+interval '15 minutes')",
        [missingDigestReview,ns,payload.typedName,exactCommit,manifest.digest],
      ),/exact blocked fenced review and digest required/,
    );
    await acceptance("independent_security_review","fixture-independent-security");
    await acceptance("isolated_staging_acceptance","fixture-isolated-staging");
    await assert.rejects(
      ()=>intent(),/three distinct exact-commit\/manifest release acceptances required/,
    );
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,exactCommit,staging),
      /three different acceptance decisions/,
    );
    await acceptance("service_owner_authorisation","fixture-service-owner");
    await assert.rejects(
      ()=>intent("e".repeat(40)),/three distinct exact-commit\/manifest release acceptances required/,
    );
    await assert.rejects(
      ()=>intent(exactCommit,"0".repeat(64)),/three distinct exact-commit\/manifest release acceptances required/,
    );
    await assert.rejects(
      ()=>intent(exactCommit,manifest.digest,nsOther),/exact blocked fenced review and digest required/,
    );
    // Even three accepted release records cannot execute without the
    // independently prepared, one-operation intent row.
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,exactCommit,staging),
      /missing, expired or mismatched single-operation intent/,
    );
    const prepared=await intent();
    assert.equal(prepared.rowCount,1);
    // A failed/cancelled execution must not permanently consume its intent.
    // PostgreSQL rolls this reservation back with the deletion transaction.
    const reservation=await pool.connect();
    try {
      await reservation.query("BEGIN");
      await reservation.query(
        "INSERT INTO tenant_deletion_execution_claims"+
        "(review_id,namespace_id,operation_id) VALUES($1,$2,$3)",
        [review,ns,randomUUID()],
      );
      const reserved=(await reservation.query(
        "SELECT count(*)::int AS n,max(execution_txid)::text AS execution_txid,"+
        " txid_current()::text AS current_txid FROM tenant_deletion_execution_claims"+
        " WHERE review_id=$1",[review],
      )).rows[0];
      assert.equal(reserved.n,1);
      assert.equal(reserved.execution_txid,reserved.current_txid,
        "Only PostgreSQL can mint the exact executing transaction identity");
      await reservation.query("ROLLBACK");
    } finally {
      reservation.release();
    }
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_execution_claims WHERE review_id=$1",
      [review],
    )).rows[0].n,0);
    await assert.rejects(()=>intent(),/duplicate key value violates unique constraint/);
    await assert.rejects(
      ()=>pool.query(
        "UPDATE tenant_deletion_execution_intents SET tenant_name=tenant_name WHERE review_id=$1",
        [review],
      ),/append-only/,
    );
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_execution_intents WHERE namespace_id=$1",
      [ns],
    )).rows[0].n,1);
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,"e".repeat(40),staging),
      /release evidence does not match/,
    );
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[ns],
    )).rows[0].n,1,"Rejected release must not remove a Tenant");
    const {inspectNonExecutingTenantDeletionRelease}=await import(
      "../packages/database/src/tenant-deletion-production-inspection.js");
    await assert.rejects(
      ()=>inspectNonExecutingTenantDeletionRelease(
        ns,initiator.id,payload.typedName,review,"e".repeat(40),staging),
      /release evidence does not match/,
    );
    await assert.rejects(
      ()=>inspectNonExecutingTenantDeletionRelease(
        ns,initiator.id,payload.typedName,review,exactCommit,
        {...staging,restored_blob_inventory:{
          ...staging.restored_blob_inventory,inventory_sha256:"c".repeat(64),
        }},
      ),/three independently accepted full restored inventories/);
    await assert.rejects(
      ()=>inspectNonExecutingTenantDeletionRelease(
        ns,initiator.id,payload.typedName,review,exactCommit,
        {...staging,restored_blob_inventory:{
          ...staging.restored_blob_inventory,restored_contents_sha256:"e".repeat(64),
        }},
      ),/three independently accepted full restored inventories/);
    await assert.rejects(
      ()=>inspectNonExecutingTenantDeletionRelease(
        ns,initiator.id,payload.typedName,review,exactCommit,
        {...staging,restored_blob_inventory:{
          ...staging.restored_blob_inventory,missing_preserved_files:1,
        }},
      ),/complete safe restored staging witness required/);
    const inspection=await inspectNonExecutingTenantDeletionRelease(
      ns,initiator.id,payload.typedName,review,exactCommit,staging);
    assert.equal(inspection.review_id,review);
    assert.equal(inspection.namespace_id,ns);
    assert.equal(inspection.relational_tables_checked,43);
    assert.equal(inspection.sql_direct_delete_guard_families,13);
    assert.equal(inspection.sql_active_delete_guard_triggers,26);
    assert.equal(inspection.dormant_role_sql_denial_active,true);
    assert.equal(inspection.transaction_scoped_sql_guard_active,true);
    assert.equal(inspection.detached_evidence_tables_checked,4);
    assert.equal(inspection.owner_admin_consent_checked,true);
    assert.equal(inspection.three_party_release_records_checked,true);
    assert.equal(inspection.exact_prepared_intent_checked,true);
    assert.equal(inspection.three_party_full_staging_signoff_matched,true);
    assert.equal(inspection.full_restored_inventory_sha256,"b".repeat(64));
    assert.equal(inspection.restored_contents_sha256,"d".repeat(64));
    assert.equal(inspection.retained_unattributed_files,0);
    assert.equal(inspection.physical_manifest_sha256,manifest.digest);
    assert.equal(inspection.execution_claim_consumed,false);
    assert.equal(inspection.production_deletion_authorised,false);
    assert.equal(inspection.production_executor_enabled,false);
    assert.equal(inspection.inspection_only,true);
    assert.equal(inspection.external_human_signatures_verified,false);
    assert.ok(inspection.blockers.length>=4);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_execution_claims"+
      " WHERE review_id=$1",[review],
    )).rows[0].n,0,"Release inspection must not consume a prepared intent");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[ns],
    )).rows[0].n,1,"Release inspection must never remove a Tenant");
    // Execute the SAME destructive coordinator, not just a read-only
    // inspector. Full staging/content mismatches must refuse before INSERT
    // of a claim/outbox/operation; the immutable intent stays unconsumed.
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,exactCommit,undefined as never),
      /complete safe restored staging witness required/);
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,exactCommit,
        {...staging,restored_blob_inventory:{
          ...staging.restored_blob_inventory,inventory_sha256:"9".repeat(64),
        }},
      ),/three independently accepted full restored inventories/);
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,exactCommit,
        {...staging,restored_blob_inventory:{
          ...staging.restored_blob_inventory,restored_contents_sha256:"8".repeat(64),
        }},
      ),/three independently accepted full restored inventories/);
    await assert.rejects(
      ()=>executeReleaseAcceptedIsolatedTenantDeletionForTests(
        ns,initiator.id,payload.typedName,review,exactCommit,
        {...staging,restored_blob_inventory:{
          ...staging.restored_blob_inventory,missing_preserved_files:1,
        }},
      ),/complete safe restored staging witness required/);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_execution_claims WHERE review_id=$1",
      [review],
    )).rows[0].n,0,"Rejected staging execution cannot consume single-use claim");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_blob_cleanup"+
      " WHERE operation_id IN (SELECT id FROM tenant_deletion_operations"+
      " WHERE namespace_id=$1 AND state='test_db_committed')",[ns],
    )).rows[0].n,0,"Rejected staging execution cannot queue blob deletion");
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[ns],
    )).rows[0].n,1,"Rejected staging execution must preserve Tenant");
    const committed=await executeReleaseAcceptedIsolatedTenantDeletionForTests(
      ns,initiator.id,payload.typedName,review,exactCommit,staging);
    assert.equal(committed.state,"test_db_committed");
    assert.equal(committed.production_authorised,false);
    assert.equal(committed.deleted.tenant,1);
    const evidence=(await pool.query(
      "SELECT preflight_snapshot FROM tenant_deletion_operations" +
      " WHERE id=$1",[committed.operation_id],
    )).rows[0].preflight_snapshot.test_only_dual_authority;
    assert.equal(evidence.review_id,review);
    assert.equal(evidence.requested_by,initiator.id);
    assert.equal(evidence.owner_consented_by,owner.id);
    assert.equal(evidence.independent_confirmed_by,independent.id);
    assert.equal(evidence.production_deletion_authorised,false);
    const releaseEvidence=(await pool.query(
      "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",
      [committed.operation_id],
    )).rows[0].preflight_snapshot.test_only_release_acceptance;
    assert.equal(releaseEvidence.review_id,review);
    assert.equal(releaseEvidence.exact_commit_sha,exactCommit);
    assert.equal(releaseEvidence.manifest_sha256,manifest.digest);
    assert.equal(releaseEvidence.production_deletion_authorised,false);
    assert.equal(releaseEvidence.external_identity_provenance_verified,false);
    const stagedExecutionEvidence=(await pool.query(
      "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",
      [committed.operation_id],
    )).rows[0].preflight_snapshot.test_only_full_staging_acceptance;
    assert.equal(stagedExecutionEvidence.review_id,review);
    assert.equal(stagedExecutionEvidence.full_restored_inventory_sha256,"b".repeat(64));
    assert.equal(stagedExecutionEvidence.restored_contents_sha256,"d".repeat(64));
    assert.equal(stagedExecutionEvidence.retained_unattributed_files,0);
    assert.equal(stagedExecutionEvidence.production_deletion_authorised,false);
    const censusEvidence=(await pool.query(
      "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",
      [committed.operation_id],
    )).rows[0].preflight_snapshot.test_only_full_table_census;
    assert.equal(censusEvidence.table_count,43);
    assert.equal(censusEvidence.direct_tables,13);
    assert.equal(censusEvidence.complete_global_table_census,true);
    assert.equal(censusEvidence.complete_tenant_ownership_proven,false);
    assert.equal(censusEvidence.production_deletion_authorised,false);
    assert.equal(censusEvidence.rows_by_table.length,43);
    assert.equal(censusEvidence.protected_detached_evidence_count,4);
    assert.equal(censusEvidence.protected_detached_evidence_rows.length,4);
    assert.equal(censusEvidence.complete_protected_evidence_census,true);
    assert.match(censusEvidence.protected_detached_evidence_sha256,/^[0-9a-f]{64}$/);
    assert.deepEqual(censusEvidence.protected_detached_evidence_rows.map((r:{table:string})=>r.table),[
      "tenant_deletion_legacy_blob_holds",
      "tenant_deletion_release_acceptances",
      "tenant_deletion_execution_intents",
      "tenant_deletion_execution_claims",
    ]);

    const postEvidence=(await pool.query(
      "SELECT resource_counts FROM tenant_deletion_execution_checkpoints"+
      " WHERE operation_id=$1",[committed.operation_id],
    )).rows[0].resource_counts;
    const afterCensus=postEvidence.test_only_post_deletion_census;
    const reconciliation=postEvidence.test_only_transactional_census_reconciliation;
    assert.equal(afterCensus.table_count,43);
    assert.equal(afterCensus.protected_detached_evidence_count,4);
    assert.equal(reconciliation.reconciled_table_count,47);
    assert.equal(reconciliation.expected_destructive_table_count,27);
    assert.equal(reconciliation.all_reviewed_deltas_verified,true);
    assert.equal(reconciliation.tenant_row_identity_proven,false);
    assert.equal(reconciliation.production_deletion_authorised,false);
    assert.equal(reconciliation.table_deltas.length,47);
    assert.deepEqual(reconciliation.table_deltas.find((r:{table:string})=>
      r.table==="tenant_namespaces").net_change,"-1");
    const {assertTenantDeletionCensusDelta}=await import(
      "../packages/database/src/tenant-deletion-table-census.js");
    const claimed=Object.fromEntries(reconciliation.table_deltas
      .filter((r:{disposition:string})=>r.disposition==="direct" || r.disposition==="cascade")
      .map((r:{table:string;net_change:string})=>[r.table,-Number(r.net_change)]));
    assert.throws(()=>assertTenantDeletionCensusDelta(censusEvidence,afterCensus,
      {...claimed,tenant_namespaces:0}),/unexpected deletion delta/);
    const alteredAfter={...afterCensus,rows_by_table:afterCensus.rows_by_table.map(
      (r:{table:string;rows:string})=>r.table==="security_known_ips"
        ? {...r,rows:"0"}:r,
    )};
    // Even if a retained table was altered by an unrelated write, fail closed
    // rather than treating the successful Tenant DELETEs as sufficient proof.
    if(censusEvidence.rows_by_table.find((r:{table:string})=>
      r.table==="security_known_ips").rows!=="0")
      assert.throws(()=>assertTenantDeletionCensusDelta(censusEvidence,alteredAfter,
        claimed),/retained shared resource row count changed/);

    const preparedEvidence=(await pool.query(
      "SELECT preflight_snapshot FROM tenant_deletion_operations WHERE id=$1",
      [committed.operation_id],
    )).rows[0].preflight_snapshot.test_only_execution_intent;
    assert.equal(preparedEvidence.review_id,review);
    assert.equal(preparedEvidence.exact_commit_sha,exactCommit);
    assert.equal(preparedEvidence.manifest_sha256,manifest.digest);
    assert.equal(preparedEvidence.transaction_verified,true);
    assert.equal(preparedEvidence.production_deletion_authorised,false);
    // Committed evidence survives destruction of the original namespace.
    const claim=(await pool.query(
      "SELECT namespace_id,operation_id FROM tenant_deletion_execution_claims"+
      " WHERE review_id=$1",[review],
    )).rows[0];
    assert.equal(claim.namespace_id,ns);
    assert.equal(claim.operation_id,committed.operation_id);
    const claimTx=(await pool.query(
      "SELECT execution_txid::text AS recorded,txid_current()::text AS now"+
      " FROM tenant_deletion_execution_claims WHERE review_id=$1",[review],
    )).rows[0];
    assert.match(claimTx.recorded,/^[0-9]+$/);
    assert.notEqual(claimTx.recorded,claimTx.now,
      "Committed claims must not grant a fresh transaction any DELETE authority");
    await assert.rejects(
      ()=>pool.query(
        "INSERT INTO tenant_deletion_execution_claims"+
        "(review_id,namespace_id,operation_id) VALUES($1,$2,$3)",
        [review,ns,randomUUID()],
      ),/duplicate key value violates unique constraint/,
    );
    // Authority events remain append-only long after removal of namespace.
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_deletion_authority_events" +
      " WHERE review_id=$1",[review],
    )).rows[0].n,3);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[ns],
    )).rows[0].n,0);
    assert.equal((await pool.query(
      "SELECT count(*)::int AS n FROM tenant_namespaces WHERE id=$1",[nsOther],
    )).rows[0].n,1,"Other Tenant must survive independently");
  }finally{
    delete process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION;
  }
});
