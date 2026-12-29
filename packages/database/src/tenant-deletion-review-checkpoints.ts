import { createHash } from "node:crypto";
import { pool } from "./index.js";

type ReviewSnapshot = {
  preview_only: boolean;
  complete_manifest: boolean;
  counts: Record<string, number>;
  inventory_fingerprint?: { version: number; digest: string };
  blob_ownership: Record<string, number | boolean>;
  blockers: string[];
  foreign_key_dependency_count: number;
  independent_external_transmission_copies: number;
};

type Stage = {
  step: "inventory" | "blob_classification" | "safety_gate";
  result: "observed" | "blocked";
  evidence: unknown;
};

function invalidReview(): Error & { statusCode: number } {
  return Object.assign(new Error("Blocked deletion review is unavailable"), {
    statusCode: 404,
  });
}

/**
 * Reconstruct immutable REVIEW checkpoints from the saved snapshot, never
 * from untrusted browser counts or changing live tables.
 *
 * PostgreSQL FOR UPDATE serializes concurrent retries. Crash before commit
 * rolls back the whole checkpoint group; retry inserts any missing steps.
 * This does NOT prepare a Tenant fence, grant approval, enqueue blob cleanup,
 * remove any resource or make an incomplete manifest authoritative.
 */
export async function resumeBlockedTenantDeletionReview(
  namespaceId: string,
  operationId: string,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    // Serialize retries without requiring UPDATE rights on immutable operations.
    // Both review paths must use this same transaction-level advisory lock.
    await db.query(
      "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 243037))",
      [operationId],
    );
    const result = await db.query(
      "SELECT state,preflight_snapshot FROM tenant_deletion_operations" +
        " WHERE namespace_id=$1 AND id=$2",
      [namespaceId, operationId],
    );
    if (!result.rowCount || result.rows[0].state !== "blocked")
      throw invalidReview();

    const snap = result.rows[0].preflight_snapshot as ReviewSnapshot;
    if (
      !snap || snap.preview_only !== true || snap.complete_manifest !== false ||
      !snap.counts || typeof snap.counts !== "object" ||
      !snap.blob_ownership || typeof snap.blob_ownership !== "object" ||
      !Array.isArray(snap.blockers)
    )
      throw Object.assign(new Error("Invalid saved blocked-review snapshot"), {
        statusCode: 409,
      });

    const stages: Stage[] = [
      {
        step: "inventory",
        result: "observed",
        evidence: {
          counts: snap.counts,
          ...(snap.inventory_fingerprint ? { inventory_fingerprint:snap.inventory_fingerprint } : {}),
          foreign_key_dependency_count: snap.foreign_key_dependency_count,
          independent_external_transmission_copies:
            snap.independent_external_transmission_copies,
        },
      },
      {
        step: "blob_classification",
        result: "observed",
        evidence: { blob_ownership: snap.blob_ownership },
      },
      {
        step: "safety_gate",
        result: "blocked",
        evidence: {
          blockers: snap.blockers,
          complete_manifest: false,
          deletion_authorised: false,
        },
      },
    ];
    let newCheckpoints = 0;
    for (const stage of stages) {
      const hash = createHash("sha256")
        .update(JSON.stringify(stage.evidence))
        .digest("hex");
      const recorded = await db.query(
        "INSERT INTO tenant_deletion_review_checkpoints" +
          "(operation_id,step,result,evidence_sha256) VALUES($1,$2,$3,$4)" +
          " ON CONFLICT(operation_id,step) DO NOTHING",
        [operationId,stage.step,stage.result,hash],
      );
      newCheckpoints += recorded.rowCount ?? 0;
      const check = (await db.query(
        "SELECT result,evidence_sha256 FROM tenant_deletion_review_checkpoints" +
          " WHERE operation_id=$1 AND step=$2",
        [operationId,stage.step],
      )).rows[0];
      if (check?.result !== stage.result || check?.evidence_sha256 !== hash)
        throw Object.assign(new Error("Review checkpoint evidence mismatch"), {
          statusCode: 409,
        });
    }
    await db.query("COMMIT");
    return {
      operation_id: operationId,
      namespace_id: namespaceId,
      completed_review_steps: stages.length,
      newly_recorded_steps: newCheckpoints,
      state: "blocked" as const,
      deletion_authorised: false,
      complete_manifest: false,
    };
  } catch(error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}
