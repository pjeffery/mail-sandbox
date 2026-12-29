import { randomUUID } from "node:crypto";
import { pool } from "./index.js";
import type { previewTenantDeletion } from "./tenant-deletion-preflight.js";

type Preview = NonNullable<Awaited<ReturnType<typeof previewTenantDeletion>>>;

/**
 * Record a _blocked_ review, not a deletion request or approval.
 * All data is derived server-side from an authenticated Platform Admin
 * preflight. The client cannot supply counts, resource IDs or storage keys.
 */
export async function recordTenantDeletionReview(actorId: string, preview: Preview) {
  const id = randomUUID();
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = await db.query(
      "SELECT 1 FROM tenant_namespaces WHERE id=$1 FOR SHARE",
      [preview.tenant.id],
    );
    if (!current.rowCount) {
      await db.query("ROLLBACK");
      return null;
    }
    // The snapshot is intentionally non-authoritative and may become stale;
    // every future destructive turn would need a fresh fenced preflight.
    const snapshot = {
      observed_at: new Date().toISOString(),
      preview_only: true,
      complete_manifest: false,
      counts: preview.counts,
      inventory_fingerprint: preview.inventory_fingerprint,
      // Only aggregate counts, classification and cryptographic digests.
      // No mailbox identifiers, policy addresses or secret material.
      row_ownership: preview.row_ownership,
      schema_contract: {
        version: preview.schema_dependencies.schema_contract_version,
        matched: preview.schema_dependencies.schema_contract_matched,
        unknown_count: preview.schema_dependencies.unknown_constraints.length,
        missing_count: preview.schema_dependencies.missing_expected_constraints.length,
      },
      // Counts only; never persist or expose physical storage keys.
      blob_ownership: preview.blob_ownership,
      blockers: preview.blockers,
      foreign_key_dependency_count: preview.foreign_key_dependencies.length,
      independent_external_transmission_copies:
        preview.independent_external_transmission_copies,
    };
    await db.query(
      "INSERT INTO tenant_deletion_operations" +
      "(id,namespace_id,tenant_name,state,initiated_by,preflight_snapshot)" +
      " VALUES($1,$2,$3,'blocked',$4,$5::jsonb)",
      [id,preview.tenant.id,preview.tenant.name,actorId,JSON.stringify(snapshot)],
    );
    for (const [kind,count] of Object.entries(preview.counts)) {
      await db.query(
        "INSERT INTO tenant_deletion_resource_events" +
        "(operation_id,event_kind,resource_type,observed_count)" +
        " VALUES($1,'preflight_observed',$2,$3)",
        [id,kind,count],
      );
    }
    for (const family of preview.row_ownership.sampled_families) {
      await db.query(
        "INSERT INTO tenant_deletion_resource_events" +
        "(operation_id,event_kind,resource_type,observed_count)" +
        " VALUES($1,'preflight_observed',$2,$3)",
        [id,"rows_"+family.family,family.observed_rows],
      );
    }
    for (const [kind,count] of Object.entries(preview.row_ownership.external_dependencies)) {
      await db.query(
        "INSERT INTO tenant_deletion_resource_events" +
        "(operation_id,event_kind,resource_type,observed_count)" +
        " VALUES($1,'preflight_observed',$2,$3)",
        [id,"external_"+kind,count],
      );
    }
    for (const [kind,count] of Object.entries(preview.blob_ownership)) {
      if (typeof count !== "number") continue;
      await db.query(
        "INSERT INTO tenant_deletion_resource_events" +
        "(operation_id,event_kind,resource_type,observed_count)" +
        " VALUES($1,'preflight_observed',$2,$3)",
        [id, "blob_" + kind, count],
      );
    }
    await db.query(
      "INSERT INTO tenant_deletion_resource_events" +
      "(operation_id,event_kind,resource_type,observed_count)" +
      " VALUES($1,'preflight_blocked','tenant',0)",
      [id],
    );
    await db.query("COMMIT");
    return { id, namespace_id: preview.tenant.id, state: "blocked" as const,
      deletion_authorised: false, preview_only: true };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally { db.release(); }
}

/**
 * Historical audits are retained without an FK to the live Tenant row.
 * Never expose cleanup keys or preview bearer material.
 */
export async function listTenantDeletionReviews(namespaceId: string) {
  const result = await pool.query(
    "SELECT o.id,o.namespace_id,o.tenant_name,o.state,o.initiated_at," +
    " o.initiated_by,o.initiated_by_at_event,o.preflight_snapshot," +
    " (SELECT count(*)::int FROM tenant_deletion_resource_events e" +
    " WHERE e.operation_id=o.id) AS event_count," +
    " (SELECT count(*)::int FROM tenant_deletion_review_checkpoints cp" +
    " WHERE cp.operation_id=o.id) AS checkpoint_count" +
    " FROM tenant_deletion_operations o WHERE o.namespace_id=$1" +
    " ORDER BY o.initiated_at DESC,o.id DESC LIMIT 30",
    [namespaceId],
  );
  return { reviews: result.rows, deletion_authorised: false };
}
