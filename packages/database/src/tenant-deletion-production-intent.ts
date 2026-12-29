/**
 * HLP-243: consume prepared single-operation proof in the same database
 * transaction as release review, resource validation and (isolated) DELETE.
 * An intent is not an execution token and this function grants no privileges.
 */
import type { PoolClient } from "pg";

export async function assertTransactionBoundExecutionIntent(
  db:PoolClient,
  namespaceId:string,
  reviewId:string,
  typedName:string,
  exactCommitSha:string,
  physicalManifestSha256:string,
  operationId:string,
) {
  const result=await db.query(
    "SELECT review_id,namespace_id,tenant_name,exact_commit_sha,"+
    " physical_manifest_sha256,recorded_by,expires_at"+
    " FROM tenant_deletion_execution_intents"+
    " WHERE review_id=$1 AND namespace_id=$2 FOR SHARE",
    [reviewId,namespaceId],
  );
  const intent=result.rows[0] as {
    review_id:string;namespace_id:string;tenant_name:string;
    exact_commit_sha:string;physical_manifest_sha256:string;
    recorded_by:string;expires_at:Date;
  }|undefined;
  const current=(await db.query("SELECT clock_timestamp() AS now")).rows[0] as {now:Date};
  if(!intent || intent.tenant_name!==typedName ||
     intent.exact_commit_sha!==exactCommitSha ||
     intent.physical_manifest_sha256!==physicalManifestSha256 ||
     new Date(intent.expires_at).getTime()<=new Date(current.now).getTime())
    throw Object.assign(
      new Error("HLP243: missing, expired or mismatched single-operation intent"),
      {statusCode:409},
    );
  // Uniqueness is enforced by PostgreSQL, not an in-memory or time-based
  // token. This INSERT and every DELETE must share the same transaction:
  // rollback releases the claim; COMMIT permanently prevents replay.
  await db.query(
    "INSERT INTO tenant_deletion_execution_claims"+
    "(review_id,namespace_id,operation_id) VALUES($1,$2,$3)",
    [reviewId,namespaceId,operationId],
  );
  return {
    operation_id:operationId,
    review_id:reviewId,namespace_id:namespaceId,
    exact_commit_sha:exactCommitSha,
    manifest_sha256:physicalManifestSha256,
    prepared_by:intent.recorded_by,
    expires_at:intent.expires_at,
    transaction_verified:true,
    production_deletion_authorised:false,
  } as const;
}
