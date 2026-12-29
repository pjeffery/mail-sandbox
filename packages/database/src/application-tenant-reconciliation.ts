import {
  createHash,
  randomUUID,
} from "node:crypto";
import { pool } from "./index.js";
import {
  hashPassword,
  token,
} from "../../shared/src/security.js";
import type { AuthenticatedApplicationReconciliationKey } from "./application-reconciliation-keys.js";

type ApplicationTenantCredential = AuthenticatedApplicationReconciliationKey & {
  credential_source?: "reconciliation" | "application";
};

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

function domainLabel(externalRef: string) {
  const cleaned = externalRef
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 40)
    .replace(/-$/g, "");
  if (cleaned.length >= 3) return cleaned;
  return `tenant-${createHash("sha256")
    .update(externalRef)
    .digest("hex")
    .slice(0, 12)}`;
}

export function serviceDomain(externalRef: string, consumerSlug: string) {
  const domain = `${domainLabel(externalRef)}.${consumerSlug}.internal`;
  if (domain.length > 253)
    throw fail(400, "Derived Tenant sandbox domain is too long");
  return domain;
}

async function activeSenderForNamespace(
  db: import("pg").PoolClient,
  namespaceId: string,
) {
  const { rows } = await db.query(
    `SELECT a.id,a.email_address
     FROM accounts a
     JOIN restricted_domains d
       ON d.namespace_id=a.namespace_id
      AND d.domain=lower(split_part(a.email_address,'@',2))
     WHERE a.namespace_id=$1
       AND lower(split_part(a.email_address,'@',1))='no-reply'
       AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())
       AND d.disabled_at IS NULL
     ORDER BY a.created_at ASC
     LIMIT 1`,
    [namespaceId],
  );
  return (rows[0] as { id: string; email_address: string } | undefined) ?? null;
}

export async function ensureServiceSender(
  db: import("pg").PoolClient,
  namespaceId: string,
  domain: string,
  consumerSlug: string,
) {
  const existing = await activeSenderForNamespace(db, namespaceId);
  if (existing) return existing;

  const email = `no-reply@${domain}`;
  const byEmail = (
    await db.query(
      `SELECT id,email_address,namespace_id,disabled_at
       FROM accounts
       WHERE lower(email_address)=$1
       FOR UPDATE`,
      [email],
    )
  ).rows[0] as
    | {
        id: string;
        email_address: string;
        namespace_id: string | null;
        disabled_at: Date | null;
      }
    | undefined;

  if (byEmail) {
    if (byEmail.namespace_id !== namespaceId)
      throw fail(409, "Service sender identity belongs to another Tenant");
    if (byEmail.disabled_at)
      throw fail(
        409,
        "Tenant service sender is disabled and requires administrator review",
      );
    return { id: byEmail.id, email_address: byEmail.email_address };
  }

  const id = randomUUID();
  const passwordHash = await hashPassword(token());
  await db.query(
    `INSERT INTO accounts(
       id,email_address,username,password_hash,requestor,version,expires_at,
       first_name,last_name,managed_external_identity,namespace_id
     ) VALUES($1,$2,$2,$3,$4,'tenant-reconcile',NULL,'','',true,$5)`,
    [
      id,
      email,
      passwordHash,
      `application:${consumerSlug}:tenant-reconcile`,
      namespaceId,
    ],
  );
  await db.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES(NULL,NULL,$1,'mailbox.create','mailbox',$2,'created',$3::jsonb)`,
    [namespaceId, id, JSON.stringify({ email, authority: "application-reconcile" })],
  );
  return { id, email_address: email };
}

export type ApplicationTenantReconciliationResult = {
  external_ref: string;
  active: boolean;
  namespace: { id: string; name: string };
  domains: Array<{ domain: string; active: boolean }>;
  sender: string | null;
};

/**
 * Idempotently reconcile one Application-specific external tenant reference.
 *
 * The Application may create only its own binding. It never receives general
 * namespace/domain mutation authority, cannot move an existing domain, and cannot
 * silently bind itself to an unrelated existing Tenant with the same name.
 */
export async function reconcileApplicationTenant(
  credential: ApplicationTenantCredential,
  externalRefValue: string,
  nameValue: string,
  enabled = true,
): Promise<ApplicationTenantReconciliationResult> {
  const externalRef = externalRefValue.trim();
  const name = nameValue.trim();
  if (!externalRef || externalRef.length > 200)
    throw fail(400, "A valid external Tenant reference is required");
  if (!name || name.length > 120)
    throw fail(400, "Tenant name is required");

  const db = await pool.connect();
  try {
    await db.query("BEGIN");

    const credentialTable =
      credential.credential_source === "application"
        ? "application_credentials"
        : "application_reconciliation_keys";
    const applicationScope =
      credential.credential_source === "application"
        ? `AND (
             k.scope_mode='application'
             OR EXISTS(
               SELECT 1
               FROM application_credential_capabilities kc
               WHERE kc.credential_id=k.id
                 AND kc.capability='tenant_reconcile'
             )
           )`
        : "";
    const liveCredential = (
      await db.query(
        `SELECT k.id,k.consumer_id,c.slug,c.name,
                COALESCE((
                  SELECT array_agg(cc2.capability ORDER BY cc2.capability)
                  FROM consumer_capabilities cc2
                  WHERE cc2.consumer_id=c.id
                ),'{}'::text[]) AS capabilities
         FROM ${credentialTable} k
         JOIN consumers c ON c.id=k.consumer_id
         JOIN consumer_capabilities cc
           ON cc.consumer_id=c.id
          AND cc.capability='tenant_reconcile'
         WHERE k.id=$1
           AND k.consumer_id=$2
           AND k.revoked_at IS NULL
           AND c.disabled_at IS NULL
           ${applicationScope}
         FOR UPDATE OF k`,
        [credential.id, credential.consumer_id],
      )
    ).rows[0] as
      | {
          id: string;
          consumer_id: string;
          slug: string;
          name: string;
          capabilities: string[];
        }
      | undefined;
    if (!liveCredential) throw fail(401, "Application credential unavailable");

    const existing = (
      await db.query(
        `SELECT b.consumer_id,b.namespace_id,b.external_ref,b.disabled_at,
                n.name,n.disabled_at AS namespace_disabled_at
         FROM consumer_namespace_bindings b
         JOIN tenant_namespaces n ON n.id=b.namespace_id
         WHERE b.consumer_id=$1 AND b.external_ref=$2
         FOR UPDATE OF b`,
        [credential.consumer_id, externalRef],
      )
    ).rows[0] as
      | {
          consumer_id: string;
          namespace_id: string;
          external_ref: string;
          disabled_at: Date | null;
          name: string;
          namespace_disabled_at: Date | null;
        }
      | undefined;

    if (existing) {
      if (existing.name.toLocaleLowerCase("en-AU") !== name.toLocaleLowerCase("en-AU"))
        throw fail(
          409,
          "Existing Tenant Access resolves to a different canonical Tenant name",
        );
      if (existing.namespace_disabled_at)
        throw fail(409, "Canonical Tenant is disabled");

      await db.query(
        `UPDATE consumer_namespace_bindings
         SET disabled_at=$3
         WHERE consumer_id=$1 AND namespace_id=$2`,
        [
          credential.consumer_id,
          existing.namespace_id,
          enabled ? null : new Date(),
        ],
      );

      const domains = (
        await db.query(
          `SELECT domain,disabled_at
           FROM restricted_domains
           WHERE namespace_id=$1
           ORDER BY domain`,
          [existing.namespace_id],
        )
      ).rows as Array<{ domain: string; disabled_at: Date | null }>;

      let sender: { id: string; email_address: string } | null = null;
      if (enabled) {
        const activeDomain = domains.find((item) => !item.disabled_at);
        if (!activeDomain)
          throw fail(
            409,
            "Canonical Tenant has no active restricted domain; Platform Admin reconciliation is required",
          );
        sender = await ensureServiceSender(
          db,
          existing.namespace_id,
          activeDomain.domain,
          liveCredential.slug,
        );
      }

      await db.query(
        `UPDATE ${
          credential.credential_source === "application"
            ? "application_credentials"
            : "application_reconciliation_keys"
        } SET last_used_at=now() WHERE id=$1`,
        [credential.id],
      );
      await db.query(
        `INSERT INTO namespace_admin_events(
           actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
         ) VALUES(NULL,$1,$2,'application.tenant.reconcile',
           'consumer-namespace-binding',$3,$4,$5::jsonb)`,
        [
          credential.consumer_id,
          existing.namespace_id,
          externalRef,
          enabled ? "active" : "disabled",
          JSON.stringify({
            credentialId: credential.id,
            reused: true,
            enabled,
          }),
        ],
      );

      await db.query("COMMIT");
      return {
        external_ref: externalRef,
        active: enabled,
        namespace: { id: existing.namespace_id, name: existing.name },
        domains: domains.map((item) => ({
          domain: item.domain,
          active: item.disabled_at === null,
        })),
        sender: sender?.email_address ?? null,
      };
    }

    if (!enabled) throw fail(404, "Tenant Access does not exist");

    await db.query("SELECT pg_advisory_xact_lock(hashtext(lower($1)))", [name]);
    // Legacy reconciliation cannot activate another Tenant while the
    // canonical name is reserved for a verified-owner handoff.
    const pendingOwner = await db.query(
      `SELECT 1 FROM tenant_namespaces n
       JOIN tenant_owner_claims claim ON claim.namespace_id=n.id
       WHERE lower(n.name)=lower($1) AND claim.claimed_at IS NULL
       LIMIT 1 FOR SHARE OF n`,
      [name],
    );
    if (pendingOwner.rowCount)
      throw fail(409, "Tenant awaits verified owner claim; active reconciliation is blocked");
    // A disabled canonical name remains reserved. Creating another active
    // Tenant of the same name would silently split ownership and references.
    const disabledCanonical = await db.query(
      `SELECT 1 FROM tenant_namespaces
       WHERE lower(name)=lower($1) AND disabled_at IS NOT NULL
       LIMIT 1 FOR SHARE`,
      [name],
    );
    if (disabledCanonical.rowCount)
      throw fail(409, "Canonical Tenant is disabled; administrator reconciliation required");
    const canonical = (
      await db.query(
        `SELECT id,name
         FROM tenant_namespaces
         WHERE lower(name)=lower($1)
           AND disabled_at IS NULL
         LIMIT 1
         FOR SHARE`,
        [name],
      )
    ).rows[0] as { id: string; name: string } | undefined;

    let namespaceId: string;
    let canonicalName: string;
    let reusedCanonical = false;
    let adoptedReference = false;

    if (canonical) {
      const existingPair = (
        await db.query(
          `SELECT external_ref,disabled_at
           FROM consumer_namespace_bindings
           WHERE consumer_id=$1 AND namespace_id=$2
           FOR UPDATE`,
          [credential.consumer_id, canonical.id],
        )
      ).rows[0] as
        | { external_ref: string | null; disabled_at: Date | null }
        | undefined;
      if (existingPair?.external_ref)
        throw fail(
          409,
          `Canonical Tenant is already bound to this Application as ${existingPair.external_ref}`,
        );
      if (existingPair?.disabled_at)
        throw fail(
          409,
          "Tenant Access is disabled; Platform Admin reconciliation is required",
        );

      namespaceId = canonical.id;
      canonicalName = canonical.name;
      reusedCanonical = true;
      // Access granted by a Platform Admin without a reference takes the one
      // the Application now supplies. The access itself is not widened.
      adoptedReference = existingPair !== undefined;
      await db.query(
        adoptedReference
          ? `UPDATE consumer_namespace_bindings
             SET external_ref=$3
             WHERE consumer_id=$1 AND namespace_id=$2`
          : `INSERT INTO consumer_namespace_bindings(
               consumer_id,namespace_id,external_ref
             ) VALUES($1,$2,$3)`,
        [credential.consumer_id, namespaceId, externalRef],
      );
    } else {
      namespaceId = randomUUID();
      canonicalName = name;
      await db.query(
        `INSERT INTO tenant_namespaces(id,name)
         VALUES($1,$2)`,
        [namespaceId, name],
      );
      await db.query(
        `INSERT INTO consumer_namespace_bindings(
           consumer_id,namespace_id,external_ref
         ) VALUES($1,$2,$3)`,
        [credential.consumer_id, namespaceId, externalRef],
      );
    }

    // A reconciliation credential is an explicit Platform Admin delegation for
    // onboarding. A newly created binding receives only bounded permissions
    // already supported by the Application. Existing bindings are never rewritten.
    for (const permission of ["api_submission", "tenant_status_read"] as const) {
      if (adoptedReference) break;
      if (!liveCredential.capabilities.includes(permission)) continue;
      await db.query(
        `INSERT INTO consumer_namespace_permissions(
           consumer_id,namespace_id,permission,granted_by
         ) VALUES($1,$2,$3,NULL)
         ON CONFLICT DO NOTHING`,
        [credential.consumer_id, namespaceId, permission],
      );
    }

    let domain: string;
    if (reusedCanonical) {
      const activeDomain = (
        await db.query(
          `SELECT domain
           FROM restricted_domains
           WHERE namespace_id=$1 AND disabled_at IS NULL
           ORDER BY domain
           LIMIT 1
           FOR SHARE`,
          [namespaceId],
        )
      ).rows[0] as { domain: string } | undefined;
      if (!activeDomain)
        throw fail(
          409,
          "Canonical Tenant has no active restricted domain; Platform Admin reconciliation is required",
        );
      domain = activeDomain.domain;
    } else {
      domain = serviceDomain(externalRef, liveCredential.slug);
      const domainOwner = (
        await db.query(
          "SELECT namespace_id FROM restricted_domains WHERE domain=$1 FOR UPDATE",
          [domain],
        )
      ).rows[0] as { namespace_id: string } | undefined;
      if (domainOwner && domainOwner.namespace_id !== namespaceId)
        throw fail(
          409,
          "Derived Tenant sandbox domain already belongs to another Tenant",
        );
      if (!domainOwner)
        await db.query(
          `INSERT INTO restricted_domains(domain,namespace_id,created_by)
           VALUES($1,$2,NULL)`,
          [domain, namespaceId],
        );
    }

    const sender = await ensureServiceSender(
      db,
      namespaceId,
      domain,
      liveCredential.slug,
    );
    await db.query(
      `UPDATE ${
        credential.credential_source === "application"
          ? "application_credentials"
          : "application_reconciliation_keys"
      } SET last_used_at=now() WHERE id=$1`,
      [credential.id],
    );
    await db.query(
      `INSERT INTO namespace_admin_events(
         actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES(NULL,$1,$2,'application.tenant.reconcile',
         'consumer-namespace-binding',$3,$5,$4::jsonb)`,
      [
        credential.consumer_id,
        namespaceId,
        externalRef,
        JSON.stringify({
          credentialId: credential.id,
          reused: reusedCanonical,
          canonicalReuse: reusedCanonical,
          adoptedReference,
          domain,
          sender: sender.email_address,
        }),
        adoptedReference ? "updated" : "created",
      ],
    );

    await db.query("COMMIT");
    return {
      external_ref: externalRef,
      active: true,
      namespace: { id: namespaceId, name: canonicalName },
      domains: [{ domain, active: true }],
      sender: sender.email_address,
    };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}
