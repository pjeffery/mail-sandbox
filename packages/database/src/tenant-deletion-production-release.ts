/**
 * HLP-243: transaction-bound verification of an existing human-release
 * acceptance record for ONE blocked Tenant review and ONE exact code/manifest.
 *
 * This is evidence validation, NOT production deletion authority. It cannot
 * activate the dormant deletion role, bypass SQL fences, execute a DELETE,
 * grant credentials, or certify that an external identity is a real human.
 *
 * Caller MUST hold the same transaction through its eventual operation,
 * separately prove external signature provenance, and compare manifestSha256
 * against a newly verified database + physical inventory under writer lockout.
 * The production deletion coordinator has no shipping caller yet.
 */
import type { PoolClient } from "pg";

export type ReleaseAcceptanceKind =
  "independent_security_review" |
  "isolated_staging_acceptance" |
  "service_owner_authorisation";

const REQUIRED:readonly ReleaseAcceptanceKind[] = [
  "independent_security_review",
  "isolated_staging_acceptance",
  "service_owner_authorisation",
];

function refuse(reason:string):never {
  throw Object.assign(new Error("HLP243_RELEASE_EVIDENCE_REFUSED: "+reason),{
    statusCode:409,
  });
}

type Acceptance = {
  decision:string;
  reviewer_identity:string;
  exact_commit_sha:string;
  evidence_sha256:string;
  evidence_url:string;
};

/** Check release records under locks, without introducing executable power. */
export async function assertTransactionBoundReleaseAcceptance(
  db:PoolClient,
  namespaceId:string,
  reviewId:string,
  typedName:string,
  exactCommitSha:string,
  manifestSha256:string,
) {
  if(!/^[0-9a-f]{40}$/.test(exactCommitSha) ||
     !/^[0-9a-f]{64}$/.test(manifestSha256) ||
     !/^[0-9a-f-]{36}$/.test(namespaceId) ||
     !/^[0-9a-f-]{36}$/.test(reviewId) ||
     !typedName || typedName.length>120)
    refuse("invalid exact identity or evidence digest");

  // Serialise against admission of additional signed evidence for this review.
  // This is the same advisory namespace used by migration 056's admission
  // trigger. The enclosing caller transaction MUST remain open thereafter.
  await db.query(
    "SELECT pg_advisory_xact_lock(hashtextextended($1::text,243056))",
    [reviewId],
  );
  const review=(await db.query(
    "SELECT o.namespace_id,o.tenant_name,o.state,n.name,n.deletion_fenced_at"+
    " FROM tenant_deletion_operations o"+
    " JOIN tenant_namespaces n ON n.id=o.namespace_id"+
    " WHERE o.id=$1 AND o.namespace_id=$2 FOR SHARE OF o,n",
    [reviewId,namespaceId],
  )).rows[0] as {
    namespace_id:string;tenant_name:string;state:string;
    name:string;deletion_fenced_at:Date|null;
  }|undefined;
  if(!review || review.state!=="blocked" ||
     review.tenant_name!==typedName || review.name!==typedName ||
     !review.deletion_fenced_at)
    refuse("exact blocked and fenced Tenant review required");

  const rows=(await db.query(
    "SELECT decision,reviewer_identity,exact_commit_sha,evidence_sha256,evidence_url"+
    " FROM tenant_deletion_release_acceptances"+
    " WHERE review_id=$1 ORDER BY decision FOR SHARE",
    [reviewId],
  )).rows as Acceptance[];
  if(rows.length!==3 ||
     rows.some(row=>!REQUIRED.includes(row.decision as ReleaseAcceptanceKind)) ||
     new Set(rows.map(row=>row.decision)).size!==3 ||
     new Set(rows.map(row=>row.reviewer_identity.toLowerCase())).size!==3)
    refuse("three different acceptance decisions from three different reviewers required");
  if(rows.some(row=>row.exact_commit_sha!==exactCommitSha ||
       row.evidence_sha256!==manifestSha256 ||
       !row.evidence_url.startsWith("https://")))
    refuse("release evidence does not match the exact code and physical manifest");

  // Human signatures are checked OUTSIDE SQL by the release controller.
  return {
    namespace_id:namespaceId,
    review_id:reviewId,
    exact_commit_sha:exactCommitSha,
    manifest_sha256:manifestSha256,
    accepted_decisions:[...REQUIRED],
    external_identity_provenance_verified:false,
    production_deletion_authorised:false,
    executor_enabled:false,
  } as const;
}

/** A full restored inventory and the currently referenced key set are
 * DIFFERENT commitments. All three humans must approve both, and actual
 * staging file/SQL freeze and external identities remain independently gated.
 */
export type RestoredStagingWitness={
  event:"HLP243_RESTORED_STAGING_CAPTURE";
  sql_snapshot:"repeatable_read_read_only";
  restored_blob_inventory:{
    version:number;inventory_sha256:string;restored_contents_sha256:string;
    content_digest_version:number;content_files_hashed:number;
    physical_files:number;restored_inventory_consistent:boolean;
    complete_keyset_scan:boolean;retained_unattributed_files:number;
    missing_referenced_files:number;unsafe_directory_entries:number;
    unexplained_physical_files:number;missing_preserved_files:number;
    invalid_preserved_references:number;conflicting_hold_cleanup_intents:number;
  };
  sql_and_filesystem_writers_excluded_by_this_program:false;
  production_deletion_authorised:false;
};

export async function assertTransactionBoundFullStagingAcceptance(
  db:PoolClient,namespaceId:string,reviewId:string,exactSha:string,
  witness:RestoredStagingWitness,
){
  const inventory=witness?.restored_blob_inventory;
  if(witness?.event!=="HLP243_RESTORED_STAGING_CAPTURE" ||
     witness?.sql_snapshot!=="repeatable_read_read_only" ||
     witness?.sql_and_filesystem_writers_excluded_by_this_program!==false ||
     witness?.production_deletion_authorised!==false ||
     inventory?.version!==2 ||
     inventory.restored_inventory_consistent!==true ||
     inventory.complete_keyset_scan!==true ||
     !/^[0-9a-f]{64}$/.test(inventory.inventory_sha256) ||
     !/^[0-9a-f]{64}$/.test(inventory.restored_contents_sha256) ||
     inventory.content_digest_version!==1 ||
     !Number.isSafeInteger(inventory.content_files_hashed) ||
     inventory.content_files_hashed<1 ||
     inventory.content_files_hashed!==inventory.physical_files ||
     !Number.isSafeInteger(inventory.retained_unattributed_files) ||
     inventory.retained_unattributed_files<0 ||
     [
       inventory.missing_referenced_files,inventory.unsafe_directory_entries,
       inventory.unexplained_physical_files,inventory.missing_preserved_files,
       inventory.invalid_preserved_references,
       inventory.conflicting_hold_cleanup_intents,
     ].some(n=>n!==0))
    refuse("complete safe restored staging witness required");
  const rows=(await db.query(
    "SELECT full_restored_inventory_sha256,retained_unattributed_files,"+
    " restored_contents_sha256,exact_commit_sha FROM tenant_deletion_release_acceptances"+
    " WHERE review_id=$1 AND namespace_id=$2 ORDER BY decision FOR SHARE",
    [reviewId,namespaceId],
  )).rows as {full_restored_inventory_sha256:string|null;
    retained_unattributed_files:string|null;
    restored_contents_sha256:string|null;exact_commit_sha:string}[];
  if(rows.length!==3 || rows.some(row=>
       row.exact_commit_sha!==exactSha ||
       row.full_restored_inventory_sha256!==inventory.inventory_sha256 ||
       row.restored_contents_sha256!==inventory.restored_contents_sha256 ||
       row.retained_unattributed_files===null ||
       Number(row.retained_unattributed_files)!==inventory.retained_unattributed_files))
    refuse("three independently accepted full restored inventories must match exactly");
  return {review_id:reviewId,
    full_restored_inventory_sha256:inventory.inventory_sha256,
    restored_contents_sha256:inventory.restored_contents_sha256,
    retained_unattributed_files:inventory.retained_unattributed_files,
    filesystem_writers_excluded:false,external_signatures_verified:false,
    production_deletion_authorised:false} as const;
}
