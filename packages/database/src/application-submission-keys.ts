import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import { pool } from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

export type ApplicationSubmissionPermission =
  | "api_submission"
  | "smtp_submission";

export type AuthenticatedApplicationSubmissionKey = {
  id: string;
  consumer_id: string;
  consumer_slug: string;
  credential_source?: "submission" | "application";
};

export type ApplicationSubmissionAuthority = {
  credentialId: string;
  consumerId: string;
  consumerSlug: string;
  namespaceId: string;
  namespaceName: string;
  externalRef: string;
  permission: ApplicationSubmissionPermission;
  credentialSource: "submission" | "application";
};

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

function capabilityFor(permission: ApplicationSubmissionPermission) {
  return permission;
}

export async function createApplicationSubmissionKey(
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
                  AND cc.capability IN ('api_submission','smtp_submission')
              ) AS supports_submission
       FROM consumers c
       WHERE c.id=$1`,
      [consumerId],
    )
  ).rows[0];
  if (!application) throw fail(404, "Application not found");
  if (application.disabled_at) throw fail(409, "Application is disabled");
  if (!application.supports_submission)
    throw fail(
      409,
      "Application must declare API or SMTP submission capability before creating a submission credential",
    );

  const id = randomUUID();
  const secret = `sandbox_app_${token()}`;
  const { rows } = await pool.query(
    `INSERT INTO application_submission_keys(
       id,consumer_id,name,token_hash,created_by
     ) VALUES($1,$2,$3,$4,$5)
     RETURNING id,consumer_id,name,created_at,last_used_at,revoked_at`,
    [id, consumerId, name, digest(secret), actorId],
  );
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,NULL,'application-submission-key.create',
       'application-submission-key',$3,'created',$4::jsonb)`,
    [actorId, consumerId, id, JSON.stringify({ name })],
  );
  return { ...rows[0], submission_key: secret };
}

export async function listApplicationSubmissionKeys(consumerId: string) {
  const application = await pool.query("SELECT id FROM consumers WHERE id=$1", [
    consumerId,
  ]);
  if (!application.rowCount) throw fail(404, "Application not found");
  const { rows } = await pool.query(
    `SELECT id,consumer_id,name,created_at,last_used_at,revoked_at
     FROM application_submission_keys
     WHERE consumer_id=$1
     ORDER BY created_at DESC,id`,
    [consumerId],
  );
  return rows;
}

export async function revokeApplicationSubmissionKey(
  actorId: string,
  consumerId: string,
  id: string,
) {
  const { rows } = await pool.query(
    `UPDATE application_submission_keys
     SET revoked_at=COALESCE(revoked_at,now())
     WHERE consumer_id=$1 AND id=$2
     RETURNING id,name,revoked_at`,
    [consumerId, id],
  );
  if (!rows[0]) return false;
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,NULL,'application-submission-key.revoke',
       'application-submission-key',$3,'revoked',$4::jsonb)`,
    [actorId, consumerId, id, JSON.stringify({ name: rows[0].name })],
  );
  return true;
}

export async function authenticateApplicationSubmissionKey(
  secret: string,
): Promise<AuthenticatedApplicationSubmissionKey | null> {
  if (!/^sandbox_app_[A-Za-z0-9_-]{43}$/.test(secret)) return null;
  const { rows } = await pool.query(
    `SELECT k.id,k.consumer_id,c.slug AS consumer_slug
     FROM application_submission_keys k
     JOIN consumers c ON c.id=k.consumer_id
     WHERE k.token_hash=$1
       AND k.revoked_at IS NULL
       AND c.disabled_at IS NULL`,
    [digest(secret)],
  );
  return (rows[0] as AuthenticatedApplicationSubmissionKey | undefined) ?? null;
}

export async function resolveApplicationSubmissionAuthority(
  credential: AuthenticatedApplicationSubmissionKey,
  externalRefValue: string,
  permission: ApplicationSubmissionPermission,
): Promise<ApplicationSubmissionAuthority | null> {
  const externalRef = externalRefValue.trim();
  if (!externalRef || externalRef.length > 200)
    throw fail(400, "A valid Tenant reference is required");

  const capability = capabilityFor(permission);
  const { rows } = await pool.query(
    `SELECT b.namespace_id,n.name AS namespace_name,b.external_ref
     FROM consumer_namespace_bindings b
     JOIN consumers c ON c.id=b.consumer_id
     JOIN tenant_namespaces n ON n.id=b.namespace_id
     JOIN consumer_capabilities cc
       ON cc.consumer_id=b.consumer_id
      AND cc.capability=$3
     JOIN consumer_namespace_permissions p
       ON p.consumer_id=b.consumer_id
      AND p.namespace_id=b.namespace_id
      AND p.permission=$3
     WHERE b.consumer_id=$1
       AND b.external_ref=$2
       AND b.disabled_at IS NULL
       AND c.disabled_at IS NULL
       AND n.disabled_at IS NULL
       AND EXISTS(
         SELECT 1 FROM restricted_domains d
         WHERE d.namespace_id=b.namespace_id
           AND d.disabled_at IS NULL
       )`,
    [credential.consumer_id, externalRef, capability],
  );
  const row = rows[0] as
    | { namespace_id: string; namespace_name: string; external_ref: string }
    | undefined;
  if (!row) return null;
  return {
    credentialId: credential.id,
    consumerId: credential.consumer_id,
    consumerSlug: credential.consumer_slug,
    namespaceId: row.namespace_id,
    namespaceName: row.namespace_name,
    externalRef: row.external_ref,
    permission,
    credentialSource:
      credential.credential_source === "application" ? "application" : "submission",
  };
}

/**
 * Serialize final capture acceptance with credential revocation and the live
 * Application/Tenant capability+permission boundary.
 */
export async function recheckApplicationSubmissionAuthority(
  db: PoolClient,
  authority: ApplicationSubmissionAuthority,
) {
  const credentialTable =
    authority.credentialSource === "application"
      ? "application_credentials"
      : "application_submission_keys";
  const credentialScope =
    authority.credentialSource === "application"
      ? `AND (
           k.scope_mode='application'
           OR EXISTS(
             SELECT 1
             FROM application_credential_capabilities kc
             WHERE kc.credential_id=k.id
               AND kc.capability=$4
           )
         )`
      : "";
  const { rows } = await db.query(
    `SELECT k.id
     FROM ${credentialTable} k
     JOIN consumers c ON c.id=k.consumer_id
     JOIN consumer_namespace_bindings b
       ON b.consumer_id=k.consumer_id
      AND b.namespace_id=$3
     JOIN tenant_namespaces n ON n.id=b.namespace_id
     JOIN consumer_capabilities cc
       ON cc.consumer_id=k.consumer_id
      AND cc.capability=$4
     JOIN consumer_namespace_permissions p
       ON p.consumer_id=k.consumer_id
      AND p.namespace_id=b.namespace_id
      AND p.permission=$4
     WHERE k.id=$1
       AND k.consumer_id=$2
       AND k.revoked_at IS NULL
       AND c.disabled_at IS NULL
       AND b.disabled_at IS NULL
       AND n.disabled_at IS NULL
       ${credentialScope}
       AND EXISTS(
         SELECT 1 FROM restricted_domains d
         WHERE d.namespace_id=b.namespace_id
           AND d.disabled_at IS NULL
       )
     FOR UPDATE OF k`,
    [
      authority.credentialId,
      authority.consumerId,
      authority.namespaceId,
      authority.permission,
    ],
  );
  if (!rows[0]) return false;
  await db.query(
    `UPDATE ${credentialTable} SET last_used_at=now() WHERE id=$1`,
    [authority.credentialId],
  );
  return true;
}
