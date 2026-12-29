import { createHash } from "node:crypto";
import { pool } from "./index.js";
import type { previewTenantDeletion } from "./tenant-deletion-preflight.js";
type Preview = NonNullable<Awaited<ReturnType<typeof previewTenantDeletion>>>;

function unavailable() {
  return Object.assign(new Error("Blocked deletion review not found"), { statusCode: 404 });
}

/**
 * Compare a blocked review's immutable partial inventory fingerprint with
 * fresh server-generated evidence. This is not exhaustive manifest approval.
 * Retry inserts at most one event for an unchanged observation.
 */
export async function revalidateBlockedTenantDeletionReview(
  namespaceId: string,
  reviewId: string,
  actorId: string,
  preview: Preview,
) {
  if (preview.tenant.id !== namespaceId) throw unavailable();
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    // Serialize retries without requiring UPDATE rights on immutable operations.
    // Both review paths must use this same transaction-level advisory lock.
    await db.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 243037))",
      [reviewId],
    );
    const result = await db.query(
      "SELECT state,preflight_snapshot FROM tenant_deletion_operations" +
      " WHERE id=$1 AND namespace_id=$2",
      [reviewId,namespaceId],
    );
    if (!result.rowCount || result.rows[0].state !== "blocked") throw unavailable();
    const original = result.rows[0].preflight_snapshot as {
      inventory_fingerprint?: {
        version:number;
        digest:string;
        bounded_resource_sets_complete:boolean;
      };
      schema_contract?: {version:number;matched:boolean};
      row_ownership?: {version:number;digest:string;bounded_complete:boolean};
    };
    const expected = original.inventory_fingerprint;
    const current = preview.inventory_fingerprint;
    const verifiable = expected?.version === 2 && current.version === 2 &&
      expected.bounded_resource_sets_complete === true &&
      current.bounded_resource_sets_complete === true &&
      original.schema_contract?.version === 1 &&
      original.schema_contract.matched === true &&
      preview.schema_dependencies.schema_contract_matched === true &&
      original.row_ownership?.version === 2 &&
      original.row_ownership.bounded_complete === true &&
      preview.row_ownership.version === 2 &&
      preview.row_ownership.bounded_complete === true &&
      typeof original.row_ownership.digest === "string" &&
      typeof expected.digest === "string";
    // The audit evidence digest includes schema shape as well as bounded
    // inventory. An unexpected FK with identical resource counts must still
    // generate distinguishable, immutable observations.
    const observedEvidenceDigest = createHash("sha256")
      .update(JSON.stringify({
        inventory:current.digest,
        ownership:preview.row_ownership.digest,
        schema:preview.schema_dependencies,
      })).digest("hex");
    const outcome = !verifiable ? "unverifiable"
      : expected.digest === current.digest &&
        original.row_ownership?.digest === preview.row_ownership.digest
        ? "fingerprint_match" : "fingerprint_stale";

    const inserted = await db.query(
      "INSERT INTO tenant_deletion_review_revalidations" +
      "(operation_id,actor_id,expected_digest,observed_digest,outcome)" +
      " VALUES($1,$2,$3,$4,$5)" +
      " ON CONFLICT(operation_id,observed_digest,outcome) DO NOTHING",
      [reviewId,actorId,expected?.digest ?? null,observedEvidenceDigest,outcome],
    );
    await db.query("COMMIT");
    return {
      operation_id:reviewId,
      namespace_id:namespaceId,
      outcome,
      inventory_version:current.version,
      newly_recorded_observation:(inserted.rowCount ?? 0)>0,
      inventory_fingerprint_match:outcome === "fingerprint_match",
      complete_manifest:false,
      physical_files_verified:false,
      deletion_authorised:false,
      state:"blocked" as const,
    };
  } catch(error) {
    await db.query("ROLLBACK");
    throw error;
  } finally { db.release(); }
}
