/**
 * Executable deletion prototype for HLP-241/HLP-242.
 *
 * CRITICAL: This module has NO HTTP/cron/production entrypoint. All public
 * functions require a separately-provisioned *_test PostgreSQL database and
 * the explicit per-process test execution gate. Runtime guard is repeated on
 * each entry, including resumed filesystem cleanup.
 *
 * Database deletion is one transaction; blob paths are idempotently removed
 * on later retries with durable, per-blob audit. A failure never rewrites
 * completed review history or deletes other Tenants' independently held blobs.
 */
import {
  createHash,
  randomUUID,
} from "node:crypto";
import { lstat } from "node:fs/promises";
import {
  CommitUncertainError,
  pool,
  transaction,
} from "./index.js";
import { previewTenantDeletion } from "./tenant-deletion-preflight.js";
import { verifyTenantPhysicalManifest } from "./tenant-deletion-physical-manifest.js";
import { assertTenantDeletionPlanCoverage } from "./tenant-deletion-plan-coverage.js";
import {
  assertTenantDeletionCensusDelta,
  attestFullTenantDeletionTableCensus,
} from "./tenant-deletion-table-census.js";
import { assertTransactionBoundDeletionAuthority } from "./tenant-deletion-execution-authority.js";
import {
  assertTransactionBoundFullStagingAcceptance,
  assertTransactionBoundReleaseAcceptance,
} from "./tenant-deletion-production-release.js";
import type { RestoredStagingWitness } from "./tenant-deletion-production-release.js";
import { assertTransactionBoundExecutionIntent } from "./tenant-deletion-production-intent.js";
import { deleteStatements } from "./tenant-deletion-reviewed-sql.js";
export { deleteStatements } from "./tenant-deletion-reviewed-sql.js";
import { retireBlobWithinTransaction } from "./blob-retirement.js";
import {
  blobPath,
  removeBlob,
} from "../../mail/src/storage.js";

function reject(message:string):Error & {statusCode:number} {
  return Object.assign(new Error(message),{statusCode:409});
}

async function assertTestDatabaseOnly() {
  const configured=process.env.TEST_DATABASE_URL;
  const active=process.env.DATABASE_URL;
  if (process.env.ENABLE_TENANT_DELETION_TEST_EXECUTION !== "1" ||
      !configured || !active || new URL(configured).toString()!==new URL(active).toString() ||
      !new URL(active).pathname.endsWith("_test")) {
    throw reject("Tenant deletion executor is disabled outside dedicated tests");
  }
  const result=await pool.query("SELECT current_database() AS name");
  if (!String(result.rows[0]?.name).endsWith("_test"))
    throw reject("Refusing Tenant deletion on a non-test database");
}



/** Compare the exact exclusive key set, not just the number of blobs.
 * The filesystem proof only reports aggregate SHA256. This same digest is
 * reproduced from the locked SQL transaction, without exposing storage keys.
 * A same-count replacement after physical inspection MUST fail closed.
 */
export function verifiedPhysicalKeysMatch(
  keys: readonly string[],
  physical: {
    referenced_blob_keys:number;
    digest:string;
    verified_for_test_execution:boolean;
  },
) {
  if (!physical.verified_for_test_execution ||
      keys.length !== physical.referenced_blob_keys ||
      new Set(keys).size !== keys.length)
    return false;
  const digest=createHash("sha256").update("hlp-243-physical-manifest-v1");
  for(const key of [...keys].sort()) {
    digest.update(JSON.stringify([key,"present",false]));
  }
  return digest.digest("hex")===physical.digest;
}

const cascadedFamilies = [
  ["native_maildir_catalog","imap_native_maildir_catalog",
    "SELECT count(*)::int AS total FROM imap_native_maildir_catalog c"+
    " JOIN accounts a ON a.id=c.mailbox_id WHERE a.namespace_id=$1"],
  ["attachments","attachments",
    "SELECT count(*)::int AS total FROM attachments x JOIN messages m ON m.id=x.message_id"+
    " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["recipients","message_recipients",
    "SELECT count(*)::int AS total FROM message_recipients r JOIN messages m ON m.id=r.message_id"+
    " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["sessions","sessions",
    "SELECT count(*)::int AS total FROM sessions s JOIN accounts a ON a.id=s.mailbox_id"+
    " WHERE a.namespace_id=$1"],
  ["api_keys","api_keys",
    "SELECT count(*)::int AS total FROM api_keys k JOIN accounts a ON a.id=k.mailbox_id"+
    " WHERE a.namespace_id=$1"],
  ["mailbox_test_sessions","mailbox_test_sessions",
    "SELECT count(*)::int AS total FROM mailbox_test_sessions s JOIN accounts a ON a.id=s.mailbox_id"+
    " WHERE a.namespace_id=$1"],
  ["simulator_credentials","provider_simulator_credentials",
    "SELECT count(*)::int AS total FROM provider_simulator_credentials c"+
    " JOIN accounts a ON a.id=c.mailbox_id WHERE a.namespace_id=$1"],
  ["message_submission_origins","message_submission_origins",
    "SELECT count(*)::int AS total FROM message_submission_origins o"+
    " JOIN messages m ON m.id=o.message_id"+
    " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"],
  ["local_recipient_rules","local_recipient_rules",
    "SELECT count(*)::int AS total FROM local_recipient_rules r"+
    " JOIN accounts a ON a.id=r.target_mailbox_id WHERE a.namespace_id=$1"],
  ["mailbox_retention_events","mailbox_retention_events",
    "SELECT count(*)::int AS total FROM mailbox_retention_events e"+
    " JOIN accounts a ON a.id=e.mailbox_id WHERE a.namespace_id=$1"],
  ["mailbox_test_session_events","mailbox_test_session_events",
    "SELECT count(*)::int AS total FROM mailbox_test_session_events e"+
    " JOIN mailbox_test_sessions s ON s.id=e.session_id"+
    " JOIN accounts a ON a.id=s.mailbox_id WHERE a.namespace_id=$1"],
  ["provider_simulator_events","provider_simulator_events",
    "SELECT count(*)::int AS total FROM provider_simulator_events e"+
    " JOIN accounts a ON a.id=e.mailbox_id WHERE a.namespace_id=$1"],
  ["provider_simulator_sequences","provider_simulator_sequences",
    "SELECT count(*)::int AS total FROM provider_simulator_sequences s"+
    " JOIN provider_simulator_credentials c ON c.id=s.credential_id"+
    " JOIN accounts a ON a.id=c.mailbox_id WHERE a.namespace_id=$1"],
  ["provider_simulator_settings","provider_simulator_settings",
    "SELECT count(*)::int AS total FROM provider_simulator_settings s"+
    " JOIN accounts a ON a.id=s.mailbox_id WHERE a.namespace_id=$1"],
] as const;

/** Begin once. No irreversible work occurs before the fence and manifest checks. */
export async function executeIsolatedTenantDeletionForTests(
  namespaceId:string, actorId:string, typedName:string,
  options:{
    failAfterFamily?:string;
    approvalReviewId?:string;
    releaseCommitSha?:string;
    restoredWitness?:RestoredStagingWitness;
  }={},
) {
  await assertTestDatabaseOnly();
  if(options.releaseCommitSha && !options.approvalReviewId)
    throw reject("Release acceptance requires the exact original blocked review");
  if(options.restoredWitness && !options.releaseCommitSha)
    throw reject("Restored historical evidence cannot replace signed release approval");
  const preflight=await previewTenantDeletion(namespaceId);
  if (!preflight || preflight.tenant.name!==typedName || !preflight.tenant.write_fenced)
    throw reject("Tenant must be fenced and confirmed by exact name");
  if (!preflight.schema_dependencies.schema_contract_matched ||
      !preflight.row_ownership.bounded_complete ||
      !preflight.inventory_fingerprint.bounded_resource_sets_complete ||
      Object.values(preflight.row_ownership.external_dependencies).some(n=>n>0))
    throw reject("Tenant inventory or external preservation checks are not safe");
  if (preflight.blob_ownership.shared_with_other_tenants>0)
    throw reject("Shared physical blob keys require independent cleanup policy");
  // Every reachable FK table must have an independently reviewed disposition.
  // Fail before allocating any outbox/operation or executing destructive SQL.
  const plan=assertTenantDeletionPlanCoverage(
    preflight.schema_dependencies,
    deleteStatements.map(([,sql])=>sql),
  );
  const physical=await verifyTenantPhysicalManifest(namespaceId);
  if(!physical.verified_for_test_execution ||
     physical.referenced_blob_keys!==preflight.blob_ownership.distinct_keys)
    throw reject("Physical blob reconciliation failed; no deletion attempted");
  // No active worker can provision new Tenant-owned messages while fenced.
  // All destructive SQL plus queued blob identities are committed atomically.
  const db=await pool.connect();
  // This session lock serialises with consent and withdrawal, and is
  // acquired BEFORE opening a REPEATABLE READ snapshot. Otherwise a
  // revocation committed while waiting could be invisible to the executor.
  let heldReviewLock=false;
  let broken=false;
  try {
    if(options.approvalReviewId) {
      await db.query(
        "SELECT pg_advisory_lock(hashtextextended($1::text,243052))",
        [options.approvalReviewId],
      );
      heldReviewLock=true;
    }
    await db.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
    await db.query("SELECT set_config('app.tenant_deletion_test_executor','on',true)");
    const actor=(await db.query(
      "SELECT role FROM accounts WHERE id=$1 AND disabled_at IS NULL"+
      " AND (expires_at IS NULL OR expires_at>now()) FOR SHARE",[actorId],
    )).rows[0] as {role:string}|undefined;
    if(actor?.role!=="platform_admin")throw reject("Active Platform Admin required");
    const tenant=(await db.query(
      "SELECT id,name,deletion_fenced_at FROM tenant_namespaces WHERE id=$1 FOR UPDATE",
      [namespaceId],
    )).rows[0] as {id:string;name:string;deletion_fenced_at:Date|null}|undefined;
    if(!tenant?.deletion_fenced_at || tenant.name!==typedName)
      throw reject("Tenant fence or exact name changed");
    // Do the entire inventory and schema check inside the very same
    // transaction as the DELETEs, after holding the Tenant row lock.
    const current=await previewTenantDeletion(namespaceId,db);
    if(!current || current.tenant.name!==typedName ||
       !current.tenant.write_fenced ||
       !current.schema_dependencies.schema_contract_matched ||
       !current.inventory_fingerprint.bounded_resource_sets_complete ||
       current.inventory_fingerprint.digest!==preflight.inventory_fingerprint.digest ||
       !current.row_ownership.bounded_complete ||
       current.row_ownership.version!==preflight.row_ownership.version ||
       current.row_ownership.digest!==preflight.row_ownership.digest ||
       Object.values(current.row_ownership.external_dependencies).some(n=>n>0) ||
       current.blob_ownership.shared_with_other_tenants>0)
      throw reject("Tenant inventory changed inside deletion transaction");
    const lockedPlan=assertTenantDeletionPlanCoverage(
      current.schema_dependencies,
      deleteStatements.map(([,sql])=>sql),
    );
    if(lockedPlan.relational_policy_sha256!==plan.relational_policy_sha256)
      throw reject("Relational disposition drifted inside transaction");
    // Reinspect every referenced physical file while holding the same Tenant
    // row lock and database snapshot as the destructive SQL. A stale earlier
    // filesystem witness must never be accepted by digest agreement alone.
    // This still requires an independently proven all-writer barrier in prod.
    const lockedPhysical=await verifyTenantPhysicalManifest(namespaceId,{client:db});
    if(!lockedPhysical.verified_for_test_execution ||
       lockedPhysical.referenced_blob_keys!==physical.referenced_blob_keys ||
       lockedPhysical.digest!==physical.digest)
      throw reject("Physical blob manifest drifted under deletion transaction");
    // Capture every direct/cascade/retained table's exact row count under the
    // DELETE transaction's snapshot. Not per-Tenant ownership attribution.
    const completeTableCensus=options.releaseCommitSha
      ? await attestFullTenantDeletionTableCensus(
        db,current.schema_dependencies,deleteStatements.map(([,sql])=>sql),
      )
      : null;
    const authority=options.approvalReviewId
      ? await assertTransactionBoundDeletionAuthority(
        db,namespaceId,options.approvalReviewId,actorId,typedName,current,
      )
      : null;
    // Exercise the future release gate in the SAME deletion transaction as
    // revocable owner/Admin approval. The digest is obtained from the actual
    // verified physical key set, not supplied by an untrusted caller.
    // This remains strictly *_test only and does not grant production power.
    const operationId=randomUUID();
    const release=options.releaseCommitSha
      ? await assertTransactionBoundReleaseAcceptance(
        db,namespaceId,options.approvalReviewId!,typedName,
        options.releaseCommitSha,physical.digest,
      )
      : null;
    // CRITICAL: an earlier inspection is not a deletion credential. The
    // complete SQL+disk staging witness, separately signed file-content root
    // and retained-unknown-owner count MUST be rechecked against all three
    // immutable release acceptances inside the actual destructive transaction
    // BEFORE the unique operation claim, outbox, audit or DELETE statements.
    // A missing/changed witness rolls back ALL effects and leaves the
    // prepared intent unconsumed. This remains strictly a *_test rehearsal.
    const fullStaging=options.releaseCommitSha
      ? await assertTransactionBoundFullStagingAcceptance(
        db,namespaceId,options.approvalReviewId!,options.releaseCommitSha,
        options.restoredWitness as RestoredStagingWitness,
      )
      : null;
    const preparedIntent=options.releaseCommitSha
      ? await assertTransactionBoundExecutionIntent(
        db,namespaceId,options.approvalReviewId!,typedName,
        options.releaseCommitSha,physical.digest,operationId,
      )
      : null;
    const allBlobRows=(await db.query(
      "SELECT DISTINCT storage_key FROM ("+
      " SELECT m.raw_message AS storage_key FROM messages m"+
      " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"+
      " UNION ALL SELECT t.storage_key FROM attachments t"+
      " JOIN messages m ON m.id=t.message_id"+
      " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"+
      ") refs",[namespaceId],
    )).rows as {storage_key:string}[];
    if(!verifiedPhysicalKeysMatch(
      allBlobRows.map(row=>row.storage_key),physical,
    ))
      throw reject("Exact physical blob key set changed after verification");
    // Re-evaluate external references in this serialization transaction.
    // Locks and the fence prevent new scoped records; direct foreign
    // references and FK restrict rules also fail closed at commit.
    await db.query(
      "INSERT INTO tenant_deletion_operations"+
      "(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)"+
      " VALUES($1,$2,$3,'test_db_committed',$4,$5::jsonb)",
      [operationId,namespaceId,typedName,actorId,JSON.stringify({
        preview_only:false,test_only:true,deletion_authorised:false,
        inventory_fingerprint:preflight.inventory_fingerprint,
        row_ownership:preflight.row_ownership,
        schema_contract:preflight.schema_dependencies.schema_contract_version,
        physical_manifest:physical,
        relational_plan:lockedPlan,
        test_only_full_table_census:completeTableCensus,
        test_only_dual_authority:authority,
        test_only_release_acceptance:release,
        test_only_full_staging_acceptance:fullStaging,
        test_only_execution_intent:preparedIntent,
      })],
    );
    for(const row of allBlobRows) {
      await db.query(
        "INSERT INTO tenant_deletion_blob_cleanup(operation_id,storage_key)"+
        " VALUES($1,$2)",[operationId,row.storage_key],
      );
    }
    const deleted:Record<string,number>={};
    const expectedTableLoss:Record<string,number>={};
    // Enforce exact coverage of the 14 known cascade families before any
    // destructive SQL. A new cascade cannot silently escape reconciliation.
    const requiredCascade=new Set(current.schema_dependencies.reachable_tables.filter(
      table=>table in {
        api_keys:1,attachments:1,imap_native_maildir_catalog:1,local_recipient_rules:1,mailbox_retention_events:1,
        mailbox_test_session_events:1,mailbox_test_sessions:1,message_recipients:1,
        message_submission_origins:1,provider_simulator_credentials:1,
        provider_simulator_events:1,provider_simulator_sequences:1,
        provider_simulator_settings:1,sessions:1,
      },
    ));
    if(requiredCascade.size!==14 || cascadedFamilies.length!==14 ||
       cascadedFamilies.some(([,table])=>!requiredCascade.has(table)))
      throw reject("Cascade census does not cover the reviewed schema");
    // Pre-cascade counts are recorded as observed evidence, not misleading
    // direct DELETE row counts. All observations commit or roll back with
    // the corresponding SQL deletion and immutable audit operation.
    for(const [family,table,sql] of cascadedFamilies) {
      const observed=Number((await db.query(sql,[namespaceId])).rows[0].total);
      deleted["cascade_"+family]=observed;
      expectedTableLoss[table]=observed;
      await db.query(
        "INSERT INTO tenant_deletion_resource_events"+
        "(operation_id,event_kind,resource_type,observed_count)"+
        " VALUES($1,'test_cascade_observed',$2,$3)",
        [operationId,family,observed],
      );
    }
    for(const [family,sql] of deleteStatements) {
      const result=await db.query(sql,[namespaceId]);
      deleted[family]=result.rowCount??0;
      const table=/^DELETE FROM ([a-z_]+) WHERE/.exec(sql)?.[1];
      if(!table || Object.hasOwn(expectedTableLoss,table))
        throw reject("Duplicate or unknown direct deletion table");
      expectedTableLoss[table]=deleted[family];
      if(options.failAfterFamily===family)
        throw reject("Injected database-phase interruption");
      await db.query(
        "INSERT INTO tenant_deletion_resource_events"+
        "(operation_id,event_kind,resource_type,observed_count)"+
        " VALUES($1,'test_deleted',$2,$3)",[operationId,family,deleted[family]],
      );
    }
    await db.query(
      "INSERT INTO tenant_deletion_execution_checkpoints"+
      "(operation_id,resource_counts) VALUES($1,$2::jsonb)",
      [operationId,JSON.stringify(deleted)],
    );
    if(completeTableCensus) {
      const afterCensus=await attestFullTenantDeletionTableCensus(
        db,current.schema_dependencies,deleteStatements.map(([,sql])=>sql),
      );
      const reconciliation=assertTenantDeletionCensusDelta(
        completeTableCensus,afterCensus,expectedTableLoss,
      );
      await db.query(
        "UPDATE tenant_deletion_execution_checkpoints"+
        " SET resource_counts=resource_counts || $2::jsonb WHERE operation_id=$1",
        [operationId,JSON.stringify({test_only_post_deletion_census:afterCensus,
          test_only_transactional_census_reconciliation:reconciliation})],
      );
    }
    await db.query("COMMIT");
    return {operation_id:operationId,state:"test_db_committed" as const,
      deleted,queued_blobs:allBlobRows.length,production_authorised:false};
  } catch(error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    if(heldReviewLock){
      try {
        const out=await db.query(
          "SELECT pg_advisory_unlock(hashtextextended($1::text,243052)) AS released",
          [options.approvalReviewId],
        );
        if(out.rows[0]?.released!==true)broken=true;
      }catch{broken=true;}
    }
    db.release(broken);
  }
}

/** The compulsory dual-approval execution path prototype. It retains the
 * hard *_test database requirement and has no production/API entrypoint.
 */
export async function executeApprovedIsolatedTenantDeletionForTests(
  namespaceId:string,initiatorId:string,typedName:string,reviewId:string,
  options:{failAfterFamily?:string}={},
) {
  if(!reviewId)throw reject("Approved deletion requires a recorded review ID");
  return executeIsolatedTenantDeletionForTests(
    namespaceId,initiatorId,typedName,
    {...options,approvalReviewId:reviewId},
  );
}

/** Integrated owner/Admin plus three-party release-proof deletion rehearsal.
 * Still requires the *_test database, disabled in all production databases.
 */
export async function executeReleaseAcceptedIsolatedTenantDeletionForTests(
  namespaceId:string,initiatorId:string,typedName:string,reviewId:string,
  releaseCommitSha:string,restoredWitness:RestoredStagingWitness,
  options:{failAfterFamily?:string}={},
) {
  if(!reviewId || !releaseCommitSha)
    throw reject("Exact blocked review and release commit required");
  return executeIsolatedTenantDeletionForTests(
    namespaceId,initiatorId,typedName,
    {...options,approvalReviewId:reviewId,releaseCommitSha,restoredWitness},
  );
}

/** Test-only, durable unlink intent and exactly-once-per-worker cleanup.
 * Each key has a session advisory lock held across both DB commits and the
 * filesystem operation. Only confirmed filesystem errors are marked failed;
 * an unacknowledged COMMIT remains uncertain and is never falsely audited.
 */
export async function resumeIsolatedTenantBlobCleanupForTests(operationId:string,
  options:{failAfter?:number;failAfterUnlink?:number}={}) {
  await assertTestDatabaseOnly();
  const result=await pool.query(
    "SELECT state FROM tenant_deletion_operations WHERE id=$1",[operationId],
  );
  if(!result.rowCount || !["test_db_committed","test_cleanup_pending","test_completed","test_completed_with_retained"].includes(result.rows[0].state))
    throw reject("No isolated committed deletion operation");
  await pool.query(
    "UPDATE tenant_deletion_operations SET state='test_cleanup_pending'"+
    " WHERE id=$1 AND state='test_db_committed'",[operationId],
  );
  const rows=(await pool.query(
    "SELECT storage_key FROM tenant_deletion_blob_cleanup WHERE operation_id=$1"+
    " AND status NOT IN ('completed','retained_referenced') ORDER BY storage_key",
    [operationId],
  )).rows as {storage_key:string}[];
  let completed=0,retained=0;
  for(const row of rows) {
    if(options.failAfter!==undefined && completed>=options.failAfter) {
      await pool.query(
        "UPDATE tenant_deletion_operations SET state='test_cleanup_pending' WHERE id=$1",
        [operationId],
      );
      throw reject("Injected cleanup interruption");
    }
    const key=row.storage_key;
    const keyDigest=createHash("sha256").update(key).digest("hex");
    const lock=await pool.connect();
    let broken=false;
    let phase:"prepare"|"unlink"|"finalize"|"injected"="prepare";
    try {
      // Unlike a row FOR UPDATE lock this survives both DB commits while
      // preventing competing cleanup workers from unlinking the same file.
      await lock.query(
        "SELECT pg_advisory_lock(hashtextextended($1::text,921338))",[key],
      );
      const choice=await transaction(async db=>{
        const candidate=await db.query(
          "SELECT status,unlink_intent_at FROM tenant_deletion_blob_cleanup"+
          " WHERE operation_id=$1 AND storage_key=$2"+
          " AND status NOT IN ('completed','retained_referenced') FOR UPDATE",
          [operationId,key],
        );
        if(!candidate.rowCount)return {result:"skipped" as const,prior_intent:false};
        const priorIntent=Boolean(candidate.rows[0].unlink_intent_at);
        const refs=(await db.query(
          "SELECT EXISTS(SELECT 1 FROM messages WHERE raw_message=$1)"+
          " OR EXISTS(SELECT 1 FROM attachments WHERE storage_key=$1) AS alive",
          [key],
        )).rows[0].alive as boolean;
        if(refs) {
          await db.query(
            "UPDATE tenant_deletion_blob_cleanup SET status='retained_referenced',"+
            "last_attempt_at=now(),last_error_code=NULL WHERE operation_id=$1 AND storage_key=$2",
            [operationId,key],
          );
          await db.query(
            "INSERT INTO tenant_deletion_resource_events"+
            "(operation_id,event_kind,resource_type,observed_count,storage_key_sha256)"+
            " VALUES($1,'test_blob_retained','blob',1,$2)",[operationId,keyDigest],
          );
          return {result:"retained" as const,prior_intent:priorIntent};
        }
        const retirement=await retireBlobWithinTransaction(db,key,{allowIsolatedOutbox:true});
        if(retirement!=="retired")throw reject("Blob retirement refused; no unlink attempted");
        await db.query(
          "UPDATE tenant_deletion_blob_cleanup SET status='unlink_intent',"+
          "unlink_intent_at=COALESCE(unlink_intent_at,now()),"+
          "attempt_count=attempt_count+1,last_attempt_at=now(),last_error_code=NULL"+
          " WHERE operation_id=$1 AND storage_key=$2",
          [operationId,key],
        );
        await db.query(
          "INSERT INTO tenant_deletion_resource_events"+
          "(operation_id,event_kind,resource_type,observed_count,storage_key_sha256)"+
          " VALUES($1,'test_blob_unlink_intent','blob',1,$2)",
          [operationId,keyDigest],
        );
        // The dedicated outbox now exclusively owns physical cleanup.
        await db.query("DELETE FROM blob_garbage WHERE storage_key=$1",[key]);
        return {result:"unlink" as const,prior_intent:priorIntent};
      });
      if(choice.result==="skipped")continue;
      if(choice.result==="retained") {retained++;continue;}
      phase="unlink";
      let existed=false;
      try {
        const info=await lstat(blobPath(key));
        if(!info.isFile() || info.isSymbolicLink())
          throw reject("Unsafe non-regular blob path; refusing unlink");
        existed=true;
      } catch(e) {
        if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;
      }
      if(existed)await removeBlob(key);
      if(options.failAfterUnlink!==undefined && completed>=options.failAfterUnlink) {
        phase="injected";
        await pool.query(
          "UPDATE tenant_deletion_operations SET state='test_cleanup_pending' WHERE id=$1",
          [operationId],
        );
        throw reject("Injected crash after filesystem unlink");
      }
      phase="finalize";
      await transaction(async db=>{
        const current=await db.query(
          "SELECT status FROM tenant_deletion_blob_cleanup"+
          " WHERE operation_id=$1 AND storage_key=$2 FOR UPDATE",
          [operationId,key],
        );
        if(current.rows[0]?.status==="completed")return;
        await db.query(
          "UPDATE tenant_deletion_blob_cleanup SET status='completed',completed_at=now(),"+
          "last_error_code=$3 WHERE operation_id=$1 AND storage_key=$2",
          [operationId,key,existed?null:
            (choice.prior_intent?"missing_after_prior_intent":"missing_without_prior_intent")],
        );
        await db.query(
          "INSERT INTO tenant_deletion_resource_events"+
          "(operation_id,event_kind,resource_type,observed_count,storage_key_sha256,prior_intent)"+
          " VALUES($1,$2,'blob',1,$3,$4)",
          [operationId,existed?"test_blob_completed":"test_blob_reconciled_missing",
            keyDigest,choice.prior_intent],
        );
      });
      completed++;
    } catch(error) {
      // CommitUncertainError is not a filesystem failure. A later retry
      // inspects the durable checkpoint; never write contradictory events.
      if(error instanceof CommitUncertainError) {broken=true;throw error;}
      if(phase==="unlink") {
        try {
          await transaction(async db=>{
            await db.query(
              "UPDATE tenant_deletion_blob_cleanup"+
              " SET status='failed',last_attempt_at=now(),last_error_code='unlink_failed'"+
              " WHERE operation_id=$1 AND storage_key=$2 AND status<>'completed'",
              [operationId,key],
            );
            await db.query(
              "INSERT INTO tenant_deletion_resource_events"+
              "(operation_id,event_kind,resource_type,observed_count,storage_key_sha256)"+
              " VALUES($1,'test_blob_failed','blob',1,$2)",[operationId,keyDigest],
            );
          });
        } catch {
          // The first failure remains authoritative; never hide it or
          // falsely claim a failed/unconfirmed durable audit commit.
        }
      }
      throw error;
    } finally {
      try {
        await lock.query(
          "SELECT pg_advisory_unlock(hashtextextended($1::text,921338))",[key],
        );
      } catch { broken=true; }
      lock.release(broken);
    }
  }
  const final=await transaction(async db=>{
    const counts=(await db.query(
      "SELECT count(*) FILTER (WHERE status='retained_referenced')::int AS retained,"+
      " count(*) FILTER (WHERE status NOT IN ('completed','retained_referenced'))::int AS unfinished"+
      " FROM tenant_deletion_blob_cleanup WHERE operation_id=$1",[operationId],
    )).rows[0] as {retained:number;unfinished:number};
    if(counts.unfinished>0)throw reject("Incomplete cleanup cannot be marked complete");
    const state=counts.retained>0?"test_completed_with_retained":"test_completed";
    await db.query(
      "UPDATE tenant_deletion_operations SET state=$2 WHERE id=$1",
      [operationId,state],
    );
    await db.query(
      "UPDATE tenant_deletion_execution_checkpoints"+
      " SET finished_at=COALESCE(finished_at,now()),"+
      " resource_counts=jsonb_set(resource_counts,'{retained_blobs}',to_jsonb($2::int),true)"+
      " WHERE operation_id=$1",[operationId,counts.retained],
    );
    return {state,retained:counts.retained};
  });
  return {operation_id:operationId,state:final.state,
    completed,retained:final.retained,production_authorised:false};
}
