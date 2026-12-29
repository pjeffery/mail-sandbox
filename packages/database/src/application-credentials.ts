import { randomUUID } from "node:crypto";
import {
  pool,
  transaction,
} from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

export type ApplicationCredentialScopeMode = "application" | "restricted";

export type AuthenticatedApplicationCredential = {
  id: string;
  consumer_id: string;
  consumer_slug: string;
  scope_mode: ApplicationCredentialScopeMode;
};

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

async function validateCapabilities(
  consumerId: string,
  capabilities: readonly string[],
) {
  if (!capabilities.length) return;
  const { rows } = await pool.query(
    `SELECT capability
       FROM consumer_capabilities
       WHERE consumer_id=$1 AND capability = ANY($2::text[])`,
    [consumerId, capabilities],
  );
  const current = new Set(rows.map((row) => row.capability as string));
  const invalid = capabilities.filter((capability) => !current.has(capability));
  if (invalid.length)
    throw fail(
      409,
      `Credential scope cannot grant undeclared Application capabilities: ${invalid.join(", ")}`,
    );
}

export async function createApplicationCredential(
  actorId: string,
  consumerId: string,
  nameValue: string,
  capabilities?: readonly string[],
) {
  const name = nameValue.trim();
  if (!name || name.length > 100)
    throw fail(400, "Credential name is required");

  const application = (
    await pool.query(
      "SELECT id,disabled_at FROM consumers WHERE id=$1",
      [consumerId],
    )
  ).rows[0];
  if (!application) throw fail(404, "Application not found");
  if (application.disabled_at) throw fail(409, "Application is disabled");

  const scopeMode: ApplicationCredentialScopeMode =
    capabilities === undefined ? "application" : "restricted";
  const uniqueCapabilities = [...new Set(capabilities ?? [])];
  if (scopeMode === "restricted" && !uniqueCapabilities.length)
    throw fail(400, "A restricted credential requires at least one capability");
  await validateCapabilities(consumerId, uniqueCapabilities);

  const id = randomUUID();
  const secret = `sandbox_application_${token()}`;
  const created = await transaction(async (db) => {
    const { rows } = await db.query(
      `INSERT INTO application_credentials(
         id,consumer_id,name,token_hash,scope_mode,created_by
       ) VALUES($1,$2,$3,$4,$5,$6)
       RETURNING id,consumer_id,name,scope_mode,created_at,last_used_at,revoked_at`,
      [id, consumerId, name, digest(secret), scopeMode, actorId],
    );
    for (const capability of uniqueCapabilities)
      await db.query(
        `INSERT INTO application_credential_capabilities(credential_id,capability)
         VALUES($1,$2)`,
        [id, capability],
      );
    await db.query(
      `INSERT INTO namespace_admin_events(
         actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,$2,NULL,'application-credential.create',
         'application-credential',$3,'created',$4::jsonb)`,
      [
        actorId,
        consumerId,
        id,
        JSON.stringify({ name, scopeMode, capabilities: uniqueCapabilities }),
      ],
    );
    return rows[0];
  });
  return { ...created, application_key: secret, capabilities: uniqueCapabilities };
}

export async function listApplicationCredentials(consumerId: string) {
  const application = await pool.query("SELECT id FROM consumers WHERE id=$1", [
    consumerId,
  ]);
  if (!application.rowCount) throw fail(404, "Application not found");
  const { rows } = await pool.query(
    `SELECT k.id,k.consumer_id,k.name,k.scope_mode,k.created_at,k.last_used_at,k.revoked_at,
            COALESCE(
              array_agg(c.capability ORDER BY c.capability)
                FILTER (WHERE c.capability IS NOT NULL),
              ARRAY[]::text[]
            ) AS capabilities
       FROM application_credentials k
       LEFT JOIN application_credential_capabilities c ON c.credential_id=k.id
       WHERE k.consumer_id=$1
       GROUP BY k.id
       ORDER BY k.created_at DESC,k.id`,
    [consumerId],
  );
  return rows;
}

export async function setApplicationCredentialCapabilities(
  actorId: string,
  consumerId: string,
  id: string,
  scopeMode: ApplicationCredentialScopeMode,
  capabilities: readonly string[],
) {
  const uniqueCapabilities = [...new Set(capabilities)];
  if (scopeMode === "restricted" && !uniqueCapabilities.length)
    throw fail(400, "A restricted credential requires at least one capability");
  if (scopeMode === "application" && uniqueCapabilities.length)
    throw fail(
      400,
      "Application-scoped credentials follow Application capabilities and do not store a capability list",
    );
  await validateCapabilities(consumerId, uniqueCapabilities);

  return transaction(async (db) => {
    const { rows } = await db.query(
      `UPDATE application_credentials
       SET scope_mode=$3
       WHERE id=$1 AND consumer_id=$2 AND revoked_at IS NULL
       RETURNING id,name,scope_mode`,
      [id, consumerId, scopeMode],
    );
    if (!rows[0]) return null;
    await db.query(
      "DELETE FROM application_credential_capabilities WHERE credential_id=$1",
      [id],
    );
    for (const capability of uniqueCapabilities)
      await db.query(
        `INSERT INTO application_credential_capabilities(credential_id,capability)
         VALUES($1,$2)`,
        [id, capability],
      );
    await db.query(
      `INSERT INTO namespace_admin_events(
         actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,$2,NULL,'application-credential.scope.update',
         'application-credential',$3,'updated',$4::jsonb)`,
      [
        actorId,
        consumerId,
        id,
        JSON.stringify({ scopeMode, capabilities: uniqueCapabilities }),
      ],
    );
    return { ...rows[0], capabilities: uniqueCapabilities };
  });
}

export async function revokeApplicationCredential(
  actorId: string,
  consumerId: string,
  id: string,
) {
  const { rows } = await pool.query(
    `UPDATE application_credentials
     SET revoked_at=COALESCE(revoked_at,now())
     WHERE consumer_id=$1 AND id=$2
     RETURNING id,name,revoked_at`,
    [consumerId, id],
  );
  if (!rows[0]) return false;
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,NULL,'application-credential.revoke',
       'application-credential',$3,'revoked',$4::jsonb)`,
    [actorId, consumerId, id, JSON.stringify({ name: rows[0].name })],
  );
  return true;
}

export async function authenticateApplicationCredential(
  secret: string,
  requiredCapability: string,
): Promise<AuthenticatedApplicationCredential | null> {
  if (!/^sandbox_application_[A-Za-z0-9_-]{43}$/.test(secret)) return null;
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const { rows } = await db.query(
      `SELECT k.id,k.consumer_id,k.scope_mode,c.slug AS consumer_slug
       FROM application_credentials k
       JOIN consumers c ON c.id=k.consumer_id
       JOIN consumer_capabilities cc
         ON cc.consumer_id=k.consumer_id
        AND cc.capability=$2
       WHERE k.token_hash=$1
         AND k.revoked_at IS NULL
         AND c.disabled_at IS NULL
         AND (
           k.scope_mode='application'
           OR EXISTS(
             SELECT 1
             FROM application_credential_capabilities kc
             WHERE kc.credential_id=k.id
               AND kc.capability=$2
           )
         )
       FOR UPDATE OF k`,
      [digest(secret), requiredCapability],
    );
    const credential =
      (rows[0] as AuthenticatedApplicationCredential | undefined) ?? null;
    if (!credential) {
      await db.query("ROLLBACK");
      return null;
    }
    await db.query(
      "UPDATE application_credentials SET last_used_at=now() WHERE id=$1",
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
