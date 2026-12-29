import { randomUUID } from "node:crypto";
import { pool } from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

export type AuthenticatedApplicationReconciliationKey = {
  id: string;
  consumer_id: string;
  consumer_slug: string;
};

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

export async function createApplicationReconciliationKey(
  actorId: string,
  consumerId: string,
  nameValue: string,
) {
  const name = nameValue.trim();
  if (!name || name.length > 100)
    throw fail(400, "Credential name is required");

  const application = (
    await pool.query(
      `SELECT c.id,c.disabled_at,
              EXISTS(
                SELECT 1 FROM consumer_capabilities cc
                WHERE cc.consumer_id=c.id
                  AND cc.capability='tenant_reconcile'
              ) AS supports_reconciliation
       FROM consumers c
       WHERE c.id=$1`,
      [consumerId],
    )
  ).rows[0];
  if (!application) throw fail(404, "Application not found");
  if (application.disabled_at) throw fail(409, "Application is disabled");
  if (!application.supports_reconciliation)
    throw fail(
      409,
      "Application must declare Tenant reconciliation capability before creating a reconciliation credential",
    );

  const id = randomUUID();
  const secret = `sandbox_reconcile_${token()}`;
  const { rows } = await pool.query(
    `INSERT INTO application_reconciliation_keys(
       id,consumer_id,name,token_hash,created_by
     ) VALUES($1,$2,$3,$4,$5)
     RETURNING id,consumer_id,name,created_at,last_used_at,revoked_at`,
    [id, consumerId, name, digest(secret), actorId],
  );
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,NULL,'application-reconciliation-key.create',
       'application-reconciliation-key',$3,'created',$4::jsonb)`,
    [actorId, consumerId, id, JSON.stringify({ name })],
  );
  return { ...rows[0], reconciliation_key: secret };
}

export async function listApplicationReconciliationKeys(consumerId: string) {
  const application = await pool.query("SELECT id FROM consumers WHERE id=$1", [
    consumerId,
  ]);
  if (!application.rowCount) throw fail(404, "Application not found");
  const { rows } = await pool.query(
    `SELECT id,consumer_id,name,created_at,last_used_at,revoked_at
     FROM application_reconciliation_keys
     WHERE consumer_id=$1
     ORDER BY created_at DESC,id`,
    [consumerId],
  );
  return rows;
}

export async function revokeApplicationReconciliationKey(
  actorId: string,
  consumerId: string,
  id: string,
) {
  const { rows } = await pool.query(
    `UPDATE application_reconciliation_keys
     SET revoked_at=COALESCE(revoked_at,now())
     WHERE consumer_id=$1 AND id=$2
     RETURNING id,name,revoked_at`,
    [consumerId, id],
  );
  if (!rows[0]) return false;
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,NULL,'application-reconciliation-key.revoke',
       'application-reconciliation-key',$3,'revoked',$4::jsonb)`,
    [actorId, consumerId, id, JSON.stringify({ name: rows[0].name })],
  );
  return true;
}

export async function authenticateApplicationReconciliationKey(
  secret: string,
): Promise<AuthenticatedApplicationReconciliationKey | null> {
  if (!/^sandbox_reconcile_[A-Za-z0-9_-]{43}$/.test(secret)) return null;
  const { rows } = await pool.query(
    `SELECT k.id,k.consumer_id,c.slug AS consumer_slug
     FROM application_reconciliation_keys k
     JOIN consumers c ON c.id=k.consumer_id
     JOIN consumer_capabilities cc
       ON cc.consumer_id=c.id
      AND cc.capability='tenant_reconcile'
     WHERE k.token_hash=$1
       AND k.revoked_at IS NULL
       AND c.disabled_at IS NULL`,
    [digest(secret)],
  );
  return (rows[0] as AuthenticatedApplicationReconciliationKey | undefined) ?? null;
}
