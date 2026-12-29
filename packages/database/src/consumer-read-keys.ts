import { randomUUID } from "node:crypto";
import { pool } from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

async function audit(
  actorId: string,
  action: string,
  consumerId: string,
  objectRef: string,
  result: string,
  metadata: Record<string, unknown> = {},
) {
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,NULL,$3,'consumer-read-key',$4,$5,$6::jsonb)`,
    [actorId, consumerId, action, objectRef, result, JSON.stringify(metadata)],
  );
}

export async function createConsumerReadKey(
  actorId: string,
  consumerId: string,
  nameValue: string,
) {
  const name = nameValue.trim();
  if (!name || name.length > 100) throw fail(400, "Credential name is required");

  const consumer = (
    await pool.query(
      `SELECT c.id,c.slug,c.disabled_at,
              EXISTS(
                SELECT 1
                FROM consumer_capabilities cc
                WHERE cc.consumer_id=c.id
                  AND cc.capability='tenant_status_read'
              ) AS supports_tenant_status_read
       FROM consumers c
       WHERE c.id=$1`,
      [consumerId],
    )
  ).rows[0];
  if (!consumer) throw fail(404, "Consumer not found");
  if (consumer.disabled_at) throw fail(409, "Consumer is disabled");
  if (!consumer.supports_tenant_status_read)
    throw fail(
      409,
      "Application must declare the Tenant status read capability before creating a read credential",
    );

  const id = randomUUID();
  const secret = `sandbox_consumer_${token()}`;
  const { rows } = await pool.query(
    `INSERT INTO consumer_read_keys(id,consumer_id,name,token_hash)
     VALUES($1,$2,$3,$4)
     RETURNING id,consumer_id,name,created_at,last_used_at,revoked_at`,
    [id, consumerId, name, digest(secret)],
  );
  await audit(actorId, "consumer-read-key.create", consumerId, id, "created", {
    name,
  });
  return { ...rows[0], consumer_key: secret };
}

export async function listConsumerReadKeys(consumerId: string) {
  const consumer = await pool.query("SELECT id FROM consumers WHERE id=$1", [
    consumerId,
  ]);
  if (!consumer.rowCount) throw fail(404, "Consumer not found");
  const { rows } = await pool.query(
    `SELECT id,consumer_id,name,created_at,last_used_at,revoked_at
     FROM consumer_read_keys
     WHERE consumer_id=$1
     ORDER BY created_at DESC,id`,
    [consumerId],
  );
  return rows;
}

export async function revokeConsumerReadKey(
  actorId: string,
  consumerId: string,
  id: string,
) {
  const { rows } = await pool.query(
    `UPDATE consumer_read_keys
     SET revoked_at=COALESCE(revoked_at,now())
     WHERE consumer_id=$1 AND id=$2
     RETURNING id,name,revoked_at`,
    [consumerId, id],
  );
  if (!rows[0]) return false;
  await audit(actorId, "consumer-read-key.revoke", consumerId, id, "revoked", {
    name: rows[0].name,
  });
  return true;
}

export async function authenticateConsumerReadKey(secret: string) {
  if (!/^sandbox_consumer_[A-Za-z0-9_-]{43}$/.test(secret)) return null;
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const { rows } = await db.query(
      `SELECT k.id,k.consumer_id,c.slug AS consumer_slug
       FROM consumer_read_keys k
       JOIN consumers c ON c.id=k.consumer_id
       JOIN consumer_capabilities cc
         ON cc.consumer_id=c.id
        AND cc.capability='tenant_status_read'
       WHERE k.token_hash=$1
         AND k.revoked_at IS NULL
         AND c.disabled_at IS NULL
       FOR UPDATE OF k`,
      [digest(secret)],
    );
    const credential = rows[0] as
      | { id: string; consumer_id: string; consumer_slug: string }
      | undefined;
    if (!credential) {
      await db.query("ROLLBACK");
      return null;
    }
    await db.query(
      "UPDATE consumer_read_keys SET last_used_at=now() WHERE id=$1",
      [credential.id],
    );
    await db.query("COMMIT");
    return credential;
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function getConsumerBindingStatus(
  consumerId: string,
  externalRef: string,
) {
  const ref = externalRef.trim();
  if (!ref || ref.length > 200) throw fail(400, "Invalid external reference");

  const { rows } = await pool.query(
    `SELECT
       b.consumer_id,
       c.slug AS consumer_slug,
       b.external_ref,
       b.namespace_id,
       n.name AS namespace_name,
       b.disabled_at AS binding_disabled_at,
       n.disabled_at AS namespace_disabled_at,
       COALESCE(
         jsonb_agg(
           jsonb_build_object(
             'domain',d.domain,
             'disabled_at',d.disabled_at
           ) ORDER BY d.domain
         ) FILTER (WHERE d.domain IS NOT NULL),
         '[]'::jsonb
       ) AS domains
     FROM consumer_namespace_bindings b
     JOIN consumers c ON c.id=b.consumer_id
     JOIN tenant_namespaces n ON n.id=b.namespace_id
     JOIN consumer_capabilities cc
       ON cc.consumer_id=b.consumer_id
      AND cc.capability='tenant_status_read'
     JOIN consumer_namespace_permissions p
       ON p.consumer_id=b.consumer_id
      AND p.namespace_id=b.namespace_id
      AND p.permission='tenant_status_read'
     LEFT JOIN restricted_domains d ON d.namespace_id=n.id
     WHERE b.consumer_id=$1 AND b.external_ref=$2
     GROUP BY b.consumer_id,c.slug,b.external_ref,b.namespace_id,n.name,
              b.disabled_at,n.disabled_at`,
    [consumerId, ref],
  );
  if (!rows[0]) return null;
  const row = rows[0] as {
    consumer_id: string;
    consumer_slug: string;
    external_ref: string;
    namespace_id: string;
    namespace_name: string;
    binding_disabled_at: Date | null;
    namespace_disabled_at: Date | null;
    domains: Array<{ domain: string; disabled_at: string | null }>;
  };
  const domains = row.domains.map((item) => ({
    domain: item.domain,
    active: item.disabled_at === null,
  }));
  return {
    consumer: { id: row.consumer_id, slug: row.consumer_slug },
    external_ref: row.external_ref,
    namespace: { id: row.namespace_id, name: row.namespace_name },
    domains,
    active:
      row.binding_disabled_at === null &&
      row.namespace_disabled_at === null &&
      domains.length > 0 &&
      domains.every((item) => item.active),
  };
}
