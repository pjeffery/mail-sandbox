/**
 * HLP-243: non-executing production release inspection.
 *
 * This is a deliberately read-only decision witness, NOT an executor.
 * All evidence is checked under ONE serialised repeatable-read transaction
 * and Tenant row lock, then the transaction is ALWAYS rolled back.
 *
 * No DELETE, claim INSERT, cleanup queue, role change, service shutdown,
 * deploy, API or production caller is provided here.
 *
 * Even a successful inspection cannot establish external human signatures,
 * total on-disk historical attribution or durable privileged writer lockout.
 * Those are independently required and the return value NEVER authorises
 * production deletion.
 */
import { pool } from "./index.js";
import { previewTenantDeletion } from "./tenant-deletion-preflight.js";
import { verifyTenantPhysicalManifest } from "./tenant-deletion-physical-manifest.js";
import { assertTenantDeletionPlanCoverage } from "./tenant-deletion-plan-coverage.js";
import { attestFullTenantDeletionTableCensus } from "./tenant-deletion-table-census.js";
import { assertTransactionBoundDeletionAuthority } from "./tenant-deletion-execution-authority.js";
import {
  assertTransactionBoundFullStagingAcceptance,
  assertTransactionBoundReleaseAcceptance,
} from "./tenant-deletion-production-release.js";
import type { RestoredStagingWitness } from "./tenant-deletion-production-release.js";
import { deleteStatements } from "./tenant-deletion-reviewed-sql.js";

function refuse(reason:string):never {
  throw Object.assign(new Error("HLP243_RELEASE_INSPECTION_REFUSED: "+reason),{
    statusCode:409,
  });
}

type GuardRow={table_name:string;trigger_name:string;trigger_function:string;enabled:string};

/** Reject a missing, disabled, repointed or unreviewed DELETE trigger before
 * a future executor can mistake release records for actual SQL protection. */
export function assertReviewedDeletionTriggerClosure(
  rows:readonly GuardRow[],
) {
  const expected=deleteStatements.map(([,sql])=>{
    const table=/^DELETE FROM ([a-z_]+) WHERE/.exec(sql)?.[1];
    if(!table)refuse("unrecognised direct SQL table");
    return table;
  });
  if(expected.length!==13 || new Set(expected).size!==13)
    refuse("incomplete reviewed direct DELETE families");
  const required=new Map([
    ["hlp243_unreleased_deletion_role_guard","refuse_unreleased_production_deletion_role"],
    ["zz_hlp243_operation_scope_guard","hlp243_verify_transaction_scoped_delete"],
  ]);
  if(rows.length!==expected.length*required.size)
    refuse("missing or additional SQL deletion guard");
  const seen=new Set<string>();
  for(const row of rows) {
    const fn=required.get(row.trigger_name);
    const key=row.table_name+":"+row.trigger_name;
    if(!expected.includes(row.table_name) || !fn ||
       row.trigger_function!==fn || row.enabled!=="O" || seen.has(key))
      refuse("disabled, replaced or unreviewed direct DELETE guard");
    seen.add(key);
  }
  for(const table of expected)
    for(const trigger of required.keys())
      if(!seen.has(table+":"+trigger))
        refuse("unprotected reviewed direct DELETE family");
  return {reviewed_direct_families:expected.length,
    active_trigger_count:seen.size,active_dormant_denial:true,
    active_same_transaction_scope_guard:true,
    production_deletion_authorised:false} as const;
}

export async function inspectNonExecutingTenantDeletionRelease(
  namespaceId:string,
  initiatingAdminId:string,
  typedName:string,
  reviewId:string,
  exactCommitSha:string,
  restoredWitness:RestoredStagingWitness,
) {
  if(!/^[0-9a-f-]{36}$/.test(namespaceId) ||
     !/^[0-9a-f-]{36}$/.test(initiatingAdminId) ||
     !/^[0-9a-f-]{36}$/.test(reviewId) ||
     !/^[0-9a-f]{40}$/.test(exactCommitSha) ||
     !typedName || typedName.length>120)
    refuse("invalid Tenant, review, initiating Admin or exact commit");

  const db=await pool.connect();
  let heldReviewLock=false,broken=false;
  try {
    // In the same advisory namespace as consent/revocation. It is acquired
    // BEFORE the MVCC snapshot; never wait on withdrawal with an old view.
    await db.query(
      "SELECT pg_advisory_lock(hashtextextended($1::text,243052))",
      [reviewId],
    );
    heldReviewLock=true;
    await db.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
    const tenant=(await db.query(
      "SELECT id,name,deletion_fenced_at FROM tenant_namespaces"+
      " WHERE id=$1 FOR UPDATE",[namespaceId],
    )).rows[0] as {id:string;name:string;deletion_fenced_at:Date|null}|undefined;
    if(!tenant || tenant.name!==typedName || !tenant.deletion_fenced_at)
      refuse("exact target Tenant is not write-fenced");
    const current=await previewTenantDeletion(namespaceId,db);
    if(!current || current.tenant.id!==namespaceId ||
       current.tenant.name!==typedName || !current.tenant.write_fenced ||
       !current.inventory_fingerprint.bounded_resource_sets_complete ||
       !current.row_ownership.bounded_complete ||
       !current.schema_dependencies.schema_contract_matched ||
       Object.values(current.row_ownership.external_dependencies).some(n=>n>0) ||
       current.blob_ownership.shared_with_other_tenants!==0 ||
       current.blob_ownership.queued_but_still_referenced!==0)
      refuse("incomplete or cross-Tenant inventory under the locked snapshot");

    const policy=assertTenantDeletionPlanCoverage(
      current.schema_dependencies,deleteStatements.map(([,sql])=>sql),
    );
    const physical=await verifyTenantPhysicalManifest(namespaceId,{client:db});
    if(!physical.verified_for_test_execution ||
       physical.referenced_blob_keys!==current.blob_ownership.distinct_keys)
      refuse("missing, unsafe, shared or unreconciled referenced physical blob");
    const census=await attestFullTenantDeletionTableCensus(
      db,current.schema_dependencies,deleteStatements.map(([,sql])=>sql),
    );
    const approval=await assertTransactionBoundDeletionAuthority(
      db,namespaceId,reviewId,initiatingAdminId,typedName,current,
    );
    const release=await assertTransactionBoundReleaseAcceptance(
      db,namespaceId,reviewId,typedName,exactCommitSha,physical.digest,
    );
    const fullStaging=await assertTransactionBoundFullStagingAcceptance(
      db,namespaceId,reviewId,exactCommitSha,restoredWitness,
    );
    // This MUST be a read-only peek. No execution claim is consumed by a
    // readiness inspection. Committed claims can never be replayed.
    const intent=(await db.query(
      "SELECT tenant_name,exact_commit_sha,physical_manifest_sha256,expires_at"+
      " FROM tenant_deletion_execution_intents"+
      " WHERE review_id=$1 AND namespace_id=$2 FOR SHARE",
      [reviewId,namespaceId],
    )).rows[0] as {tenant_name:string;exact_commit_sha:string;
      physical_manifest_sha256:string;expires_at:Date}|undefined;
    const now=(await db.query("SELECT clock_timestamp() AS instant")).rows[0] as {instant:Date};
    if(!intent || intent.tenant_name!==typedName ||
       intent.exact_commit_sha!==exactCommitSha ||
       intent.physical_manifest_sha256!==physical.digest ||
       new Date(intent.expires_at).getTime()<=new Date(now.instant).getTime())
      refuse("missing, stale or mismatched prepared execution intent");
    const replay=(await db.query(
      "SELECT 1 FROM tenant_deletion_execution_claims"+
      " WHERE review_id=$1 OR namespace_id=$2 LIMIT 1",
      [reviewId,namespaceId],
    )).rowCount;
    if(replay!==0)refuse("already consumed execution intent");

    const guardRows=(await db.query(
      "SELECT c.relname AS table_name,t.tgname AS trigger_name,"+
      " p.proname AS trigger_function,t.tgenabled AS enabled"+
      " FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid"+
      " JOIN pg_namespace n ON n.oid=c.relnamespace"+
      " JOIN pg_proc p ON p.oid=t.tgfoid"+
      " WHERE n.nspname='public' AND NOT t.tgisinternal"+
      " AND t.tgname=ANY($1::text[]) ORDER BY c.relname,t.tgname",
      [[
        "hlp243_unreleased_deletion_role_guard",
        "zz_hlp243_operation_scope_guard",
      ]],
    )).rows as GuardRow[];
    const activeSqlGuards=assertReviewedDeletionTriggerClosure(guardRows);

    const roleRows=(await db.query(
      "SELECT rolname,rolcanlogin,"+
      " has_database_privilege(rolname,current_database(),'CONNECT') AS can_connect"+
      " FROM pg_roles WHERE rolname=ANY($1::text[]) ORDER BY rolname",
      [["mail_sandbox_runtime","mail_sandbox_cleanup","mail_sandbox_deletion"]],
    )).rows as {rolname:string;rolcanlogin:boolean;can_connect:boolean}[];
    const writerLoginsDisabled=roleRows.length===3 &&
      roleRows.every(r=>r.rolname==="mail_sandbox_deletion" ||
        (!r.rolcanlogin && !r.can_connect)) &&
      roleRows.some(r=>r.rolname==="mail_sandbox_deletion" && !r.rolcanlogin);

    const result={
      version:1,
      review_id:reviewId,
      namespace_id:namespaceId,
      exact_commit_sha:exactCommitSha,
      inventory_sha256:current.inventory_fingerprint.digest,
      ownership_sha256:current.row_ownership.digest,
      relational_policy_sha256:policy.relational_policy_sha256,
      physical_manifest_sha256:physical.digest,
      referenced_blob_keys:physical.referenced_blob_keys,
      table_census_sha256:census.census_sha256,
      protected_evidence_sha256:census.protected_detached_evidence_sha256,
      full_restored_inventory_sha256:fullStaging.full_restored_inventory_sha256,
      restored_contents_sha256:fullStaging.restored_contents_sha256,
      retained_unattributed_files:fullStaging.retained_unattributed_files,
      three_party_full_staging_signoff_matched:true,
      relational_tables_checked:census.table_count,
      detached_evidence_tables_checked:census.protected_detached_evidence_count,
      owner_admin_consent_checked:approval.review_id===reviewId,
      three_party_release_records_checked:release.review_id===reviewId,
      exact_prepared_intent_checked:true,
      execution_claim_consumed:false,
      writer_roles_sql_disabled:writerLoginsDisabled,
      sql_direct_delete_guard_families:activeSqlGuards.reviewed_direct_families,
      sql_active_delete_guard_triggers:activeSqlGuards.active_trigger_count,
      dormant_role_sql_denial_active:activeSqlGuards.active_dormant_denial,
      transaction_scoped_sql_guard_active:
        activeSqlGuards.active_same_transaction_scope_guard,
      blockers:[
        ...(!writerLoginsDisabled?["database writer roles are not proved NOLOGIN and CONNECT-revoked"]:[]),
        "entire historical filesystem orphan/hold disposition is not attested",
        "all privileged sessions and writer restart prevention are not independently proven",
        "human reviewer identities and external evidence signatures are not verified",
        "a separately authorised, scoped production executor has not been released",
      ],
      external_human_signatures_verified:false,
      historical_filesystem_disposition_complete:false,
      production_deletion_authorised:false,
      production_executor_enabled:false,
      inspection_only:true,
    } as const;
    return result;
  } catch(error) {
    throw error;
  } finally {
    // Roll back even after a successful inspection; it must leave no durable
    // operation, claim, outbox, audit, Tenant state or role change.
    try{await db.query("ROLLBACK");}catch{broken=true;}
    if(heldReviewLock) {
      try {
        const unlocked=(await db.query(
          "SELECT pg_advisory_unlock(hashtextextended($1::text,243052)) AS ok",
          [reviewId],
        )).rows[0]?.ok;
        if(unlocked!==true)broken=true;
      }catch{broken=true;}
    }
    db.release(broken);
  }
}
