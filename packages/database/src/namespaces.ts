import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import { pool } from "./index.js";
import { internalMailDomains } from "../../config/src/index.js";
import { requireDomainRiskAcknowledgement } from "../../shared/src/domain-risk.js";

const domainPattern =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export const APPLICATION_CAPABILITY_KEYS = [
  "smtp_submission",
  "api_submission",
  "tenant_status_read",
  "tenant_reconcile",
] as const;

export const APPLICATION_CAPABILITIES = [
  {
    key: "smtp_submission",
    label: "SMTP submission",
    description: "Can submit mail through authenticated SMTP.",
  },
  {
    key: "api_submission",
    label: "API submission",
    description: "Can submit mail through the Mail Sandbox HTTP send API.",
  },
  {
    key: "tenant_status_read",
    label: "Tenant status read",
    description:
      "Can query its own Tenant Access status using an application-scoped read credential.",
  },
  {
    key: "tenant_reconcile",
    label: "Tenant reconciliation",
    description:
      "Can idempotently reconcile its own Mail Sandbox Tenant relationships using a dedicated Application credential.",
  },
] as const;

const applicationCapabilityKeys = new Set<string>(APPLICATION_CAPABILITY_KEYS);

export const TENANT_ACCESS_PERMISSION_KEYS = [
  "tenant_status_read",
  "api_submission",
  "smtp_submission",
] as const;

export const TENANT_ACCESS_PERMISSIONS = [
  {
    key: "tenant_status_read",
    capability: "tenant_status_read",
    label: "Tenant status read",
    description:
      "May read this Tenant Access status through an application-scoped read credential.",
  },
  {
    key: "api_submission",
    capability: "api_submission",
    label: "API submission",
    description:
      "May submit mail for this Tenant through an Application-scoped HTTP submission credential.",
  },
  {
    key: "smtp_submission",
    capability: "smtp_submission",
    label: "SMTP submission",
    description:
      "May submit mail for this Tenant through Application-scoped SMTP authentication.",
  },
] as const;

const tenantAccessPermissionKeys = new Set<string>(TENANT_ACCESS_PERMISSION_KEYS);
const tenantAccessPermissionCapability = new Map<string, string>(
  TENANT_ACCESS_PERMISSIONS.map((item) => [item.key, item.capability]),
);

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

export function normalizeRestrictedDomain(value: string) {
  const domain = value.trim().toLowerCase();
  if (!domainPattern.test(domain)) throw fail(400, "Invalid restricted domain");
  return domain;
}

function normalizeSlug(value: string) {
  const slug = value.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/.test(slug))
    throw fail(
      400,
      "Consumer slug must use lower-case letters, numbers and hyphens",
    );
  return slug;
}

function duplicate(error: unknown, message: string): never {
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: string }).code;
    if (code === "23505") throw fail(409, message);
    if (code === "23514")
      throw fail(409, "Namespace ownership policy rejected the change");
  }
  throw error;
}
async function audit(
  db: PoolClient,
  actorId: string,
  action: string,
  objectType: string,
  objectRef: string | null,
  result: string,
  consumerId: string | null,
  namespaceId: string | null,
  metadata: Record<string, unknown> = {},
) {
  await db.query(
    `INSERT INTO namespace_admin_events(
       actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
    [
      actorId,
      consumerId,
      namespaceId,
      action,
      objectType,
      objectRef,
      result,
      JSON.stringify(metadata),
    ],
  );
}

export async function listNamespaceAdministration(query = "") {
  const pattern = `%${query.trim()}%`;
  const [consumers, namespaces, domains, mailboxes, events] = await Promise.all(
    [
      pool.query(
        `SELECT c.id,c.slug,c.name,c.created_at,c.disabled_at,
              count(DISTINCT b.namespace_id)::int AS namespace_count,
              count(DISTINCT d.domain)::int AS domain_count,
              count(DISTINCT a.id)::int AS mailbox_count,
              COALESCE((
                SELECT jsonb_agg(cc.capability ORDER BY cc.capability)
                FROM consumer_capabilities cc
                WHERE cc.consumer_id=c.id
              ), '[]'::jsonb) AS capabilities
       FROM consumers c
       LEFT JOIN consumer_namespace_bindings b ON b.consumer_id=c.id
       LEFT JOIN tenant_namespaces n ON n.id=b.namespace_id
       LEFT JOIN restricted_domains d ON d.namespace_id=n.id
       LEFT JOIN accounts a ON a.namespace_id=n.id
       WHERE ($1='%%' OR c.name ILIKE $1 OR c.slug ILIKE $1)
       GROUP BY c.id
       ORDER BY c.name ASC
       LIMIT 200`,
        [pattern],
      ),
      pool.query(
        `SELECT n.id,n.name,n.created_at,n.disabled_at,
              COALESCE(array_agg(DISTINCT d.domain)
                FILTER (WHERE d.domain IS NOT NULL), '{}') AS domains,
              count(DISTINCT a.id)::int AS mailbox_count,
              COALESCE((
                SELECT jsonb_agg(
                  jsonb_build_object(
                    'consumer_id',c2.id,
                    'consumer_name',c2.name,
                    'consumer_slug',c2.slug,
                    'external_ref',b2.external_ref,
                    'disabled_at',b2.disabled_at,
                    'consumer_disabled_at',c2.disabled_at,
                    'permissions',COALESCE((
                      SELECT jsonb_agg(p.permission ORDER BY p.permission)
                      FROM consumer_namespace_permissions p
                      WHERE p.consumer_id=b2.consumer_id
                        AND p.namespace_id=b2.namespace_id
                    ), '[]'::jsonb)
                  ) ORDER BY c2.name
                )
                FROM consumer_namespace_bindings b2
                JOIN consumers c2 ON c2.id=b2.consumer_id
                WHERE b2.namespace_id=n.id
              ), '[]'::jsonb) AS bindings
       FROM tenant_namespaces n
       LEFT JOIN restricted_domains d ON d.namespace_id=n.id
       LEFT JOIN accounts a ON a.namespace_id=n.id
       WHERE (
         $1='%%' OR n.name ILIKE $1 OR EXISTS(
           SELECT 1
           FROM consumer_namespace_bindings bx
           JOIN consumers cx ON cx.id=bx.consumer_id
           WHERE bx.namespace_id=n.id
             AND (cx.name ILIKE $1 OR cx.slug ILIKE $1
                  OR COALESCE(bx.external_ref,'') ILIKE $1)
         )
       )
       GROUP BY n.id
       ORDER BY n.name ASC
       LIMIT 300`,
        [pattern],
      ),
      pool.query(
        `SELECT d.domain,d.namespace_id,d.created_at,d.disabled_at,
              n.name AS namespace_name,n.disabled_at AS namespace_disabled_at
       FROM restricted_domains d
       JOIN tenant_namespaces n ON n.id=d.namespace_id
       WHERE ($1='%%' OR d.domain ILIKE $1 OR n.name ILIKE $1)
       ORDER BY n.name ASC,d.domain ASC
       LIMIT 500`,
        [pattern],
      ),
      pool.query(
        `SELECT a.id,a.email_address,a.namespace_id,a.disabled_at,a.role,
              a.managed_external_identity,a.created_at,a.first_name,a.last_name,
              n.name AS namespace_name,
              (SELECT count(*)::int FROM messages m WHERE m.mailbox_id=a.id) AS message_count,
              (SELECT count(*)::int FROM local_recipient_rules r WHERE r.target_mailbox_id=a.id) AS recipient_rule_count,
              (SELECT count(*)::int FROM api_keys k WHERE k.mailbox_id=a.id) AS api_key_count
       FROM accounts a
       JOIN tenant_namespaces n ON n.id=a.namespace_id
       WHERE ($1='%%' OR a.email_address ILIKE $1 OR n.name ILIKE $1)
       ORDER BY n.name ASC,a.email_address ASC
       LIMIT 1000`,
        [pattern],
      ),
      pool.query(
        `SELECT e.id,e.action,e.object_type,e.object_ref,e.result,e.metadata,e.created_at,
              c.name AS consumer_name,n.name AS namespace_name,a.email_address AS actor_email,
              e.actor_id_at_event,e.namespace_id_at_event,e.consumer_id_at_event
       FROM namespace_admin_events e
       LEFT JOIN consumers c ON c.id=e.consumer_id
       LEFT JOIN tenant_namespaces n ON n.id=e.namespace_id
       LEFT JOIN accounts a ON a.id=e.actor_id
       ORDER BY e.created_at DESC,e.id DESC
       LIMIT 100`,
      ),
    ],
  );
  return {
    consumers: consumers.rows,
    namespaces: namespaces.rows,
    domains: domains.rows,
    mailboxes: mailboxes.rows,
    events: events.rows,
    application_capabilities: APPLICATION_CAPABILITIES,
    tenant_access_permissions: TENANT_ACCESS_PERMISSIONS,
  };
}

function normalizeTenantAccessPermissions(values: readonly string[]) {
  const permissions = [...new Set(values.map((value) => value.trim()))].sort();
  for (const permission of permissions)
    if (!tenantAccessPermissionKeys.has(permission))
      throw fail(400, `Unsupported Tenant Access permission: ${permission}`);
  return permissions;
}

export async function setTenantAccessPermissions(
  actorId: string,
  consumerId: string,
  namespaceId: string,
  values: readonly string[],
) {
  const permissions = normalizeTenantAccessPermissions(values);
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const binding = (
      await db.query(
        `SELECT b.consumer_id,b.namespace_id
         FROM consumer_namespace_bindings b
         WHERE b.consumer_id=$1 AND b.namespace_id=$2
         FOR UPDATE`,
        [consumerId, namespaceId],
      )
    ).rows[0];
    if (!binding) {
      await db.query("ROLLBACK");
      return null;
    }

    const capabilities = new Set(
      (
        await db.query(
          `SELECT capability
           FROM consumer_capabilities
           WHERE consumer_id=$1`,
          [consumerId],
        )
      ).rows.map((row) => String(row.capability)),
    );

    for (const permission of permissions) {
      const requiredCapability = tenantAccessPermissionCapability.get(permission);
      if (!requiredCapability || !capabilities.has(requiredCapability))
        throw fail(
          409,
          `Application lacks capability required for Tenant Access permission: ${permission}`,
        );
    }

    const existing = (
      await db.query(
        `SELECT permission
         FROM consumer_namespace_permissions
         WHERE consumer_id=$1 AND namespace_id=$2
         ORDER BY permission`,
        [consumerId, namespaceId],
      )
    ).rows.map((row) => String(row.permission));

    const wanted = new Set(permissions);
    const current = new Set(existing);
    const added = permissions.filter((permission) => !current.has(permission));
    const removed = existing.filter((permission) => !wanted.has(permission));

    if (removed.length)
      await db.query(
        `DELETE FROM consumer_namespace_permissions
         WHERE consumer_id=$1
           AND namespace_id=$2
           AND permission = ANY($3::text[])`,
        [consumerId, namespaceId, removed],
      );

    for (const permission of added)
      await db.query(
        `INSERT INTO consumer_namespace_permissions(
           consumer_id,namespace_id,permission,granted_by
         ) VALUES($1,$2,$3,$4)
         ON CONFLICT (consumer_id,namespace_id,permission) DO NOTHING`,
        [consumerId, namespaceId, permission, actorId],
      );

    if (added.length || removed.length)
      await audit(
        db,
        actorId,
        "tenant-access.permissions.update",
        "tenant-access-permissions",
        `${consumerId}:${namespaceId}`,
        "updated",
        consumerId,
        namespaceId,
        { added, removed, permissions },
      );

    await db.query("COMMIT");
    return { consumer_id: consumerId, namespace_id: namespaceId, permissions };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

function normalizeApplicationCapabilities(values: readonly string[]) {
  const capabilities = [...new Set(values.map((value) => value.trim()))].sort();
  for (const capability of capabilities)
    if (!applicationCapabilityKeys.has(capability))
      throw fail(400, `Unsupported Application capability: ${capability}`);
  return capabilities;
}

export async function setApplicationCapabilities(
  actorId: string,
  consumerId: string,
  values: readonly string[],
) {
  const capabilities = normalizeApplicationCapabilities(values);
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const consumer = (
      await db.query("SELECT id FROM consumers WHERE id=$1 FOR UPDATE", [
        consumerId,
      ])
    ).rows[0];
    if (!consumer) {
      await db.query("ROLLBACK");
      return null;
    }

    const existing = (
      await db.query(
        `SELECT capability
         FROM consumer_capabilities
         WHERE consumer_id=$1
         ORDER BY capability`,
        [consumerId],
      )
    ).rows.map((row) => String(row.capability));

    const wanted = new Set(capabilities);
    const current = new Set(existing);
    const added = capabilities.filter((capability) => !current.has(capability));
    const removed = existing.filter((capability) => !wanted.has(capability));

    const permissionsBlockedByRemoval = TENANT_ACCESS_PERMISSIONS.filter(
      (permission) => removed.includes(permission.capability),
    ).map((permission) => permission.key);
    if (permissionsBlockedByRemoval.length) {
      const blocked = (
        await db.query(
          `SELECT permission
           FROM consumer_namespace_permissions
           WHERE consumer_id=$1
             AND permission = ANY($2::text[])
           ORDER BY permission
           LIMIT 1`,
          [consumerId, permissionsBlockedByRemoval],
        )
      ).rows[0];
      if (blocked)
        throw fail(
          409,
          `Cannot remove Application capability while Tenant Access permission is granted: ${blocked.permission}`,
        );
    }

    if (removed.length)
      await db.query(
        `DELETE FROM consumer_capabilities
         WHERE consumer_id=$1 AND capability = ANY($2::text[])`,
        [consumerId, removed],
      );
    for (const capability of added)
      await db.query(
        `INSERT INTO consumer_capabilities(
           consumer_id,capability,declared_by
         ) VALUES($1,$2,$3)
         ON CONFLICT (consumer_id,capability) DO NOTHING`,
        [consumerId, capability, actorId],
      );

    if (added.length || removed.length)
      await audit(
        db,
        actorId,
        "application.capabilities.update",
        "application-capabilities",
        consumerId,
        "updated",
        consumerId,
        null,
        { added, removed, capabilities },
      );

    await db.query("COMMIT");
    return { id: consumerId, capabilities };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function createConsumer(
  actorId: string,
  nameValue: string,
  slugValue: string,
) {
  const name = nameValue.trim();
  const slug = normalizeSlug(slugValue);
  if (!name || name.length > 120) throw fail(400, "Consumer name is required");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const id = randomUUID();
    const { rows } = await db.query(
      `INSERT INTO consumers(id,slug,name) VALUES($1,$2,$3)
       RETURNING id,slug,name,created_at,disabled_at`,
      [id, slug, name],
    );
    await audit(
      db,
      actorId,
      "consumer.create",
      "consumer",
      id,
      "created",
      id,
      null,
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    return duplicate(error, "Consumer slug already exists");
  } finally {
    db.release();
  }
}

export async function setConsumerDisabled(
  actorId: string,
  consumerId: string,
  disabled: boolean,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = (
      await db.query(
        "SELECT id,disabled_at FROM consumers WHERE id=$1 FOR UPDATE",
        [consumerId],
      )
    ).rows[0];
    if (!current) {
      await db.query("ROLLBACK");
      return null;
    }
    const { rows } = await db.query(
      `UPDATE consumers SET disabled_at=$2 WHERE id=$1
       RETURNING id,slug,name,created_at,disabled_at`,
      [consumerId, disabled ? new Date() : null],
    );
    await audit(
      db,
      actorId,
      disabled ? "consumer.disable" : "consumer.enable",
      "consumer",
      consumerId,
      disabled ? "disabled" : "enabled",
      consumerId,
      null,
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function createNamespace(actorId: string, nameValue: string, initialAdminAccountId?: string, pending = false) {
  const name = nameValue.trim();
  if (!name || name.length > 120) throw fail(400, "Namespace name is required");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    // Migration 010 must tolerate the historical duplicate Degrassi rows until
    // HLP-140 reconciles them, so a global unique index cannot be introduced
    // yet. Serialize creates by canonical name to prevent new race duplicates.
    await db.query("SELECT pg_advisory_xact_lock(hashtext(lower($1)))", [name]);
    const existing = await db.query(
      `SELECT id FROM tenant_namespaces
       WHERE lower(name)=lower($1) AND disabled_at IS NULL
       LIMIT 1 FOR SHARE`,
      [name],
    );
    if (existing.rowCount)
      throw fail(409, "An active namespace with this name already exists");
    const id = randomUUID();
    // Initial admin assignment and Tenant creation either both commit or neither does.
    let initialAdmin: { id: string; role: string } | null = null;
    if (initialAdminAccountId) {
      initialAdmin = (
        await db.query(
          `SELECT id,role FROM accounts
           WHERE id=$1 AND role IN ('mailbox','tenant_admin')
             AND disabled_at IS NULL AND expires_at IS NULL
           FOR UPDATE`,
          [initialAdminAccountId],
        )
      ).rows[0] ?? null;
      if (!initialAdmin)
        throw fail(409, "Initial Tenant administrator must be an active, non-expiring mailbox or Tenant Admin account");
    }
    const { rows } = await db.query(
      `INSERT INTO tenant_namespaces(id,name,disabled_at) VALUES($1,$2,$3)
       RETURNING id,name,created_at,disabled_at`,
      [id, name, pending ? new Date() : null],
    );
    if (initialAdmin) {
      await db.query(
        `INSERT INTO tenant_admin_assignments(account_id,namespace_id,granted_by)
         VALUES($1,$2,$3)`,
        [initialAdmin.id, id, actorId],
      );
      if (initialAdmin.role !== 'tenant_admin')
        await db.query("UPDATE accounts SET role='tenant_admin' WHERE id=$1", [initialAdmin.id]);
      await audit(db, actorId, "tenant-admin.grant", "account",
        initialAdmin.id, "granted", null, id, { initialAssignment: true });
    }
    await audit(
      db,
      actorId,
      "namespace.create",
      "namespace",
      id,
      pending ? "pending" : "created",
      null,
      id,
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function createNamespaceBinding(
  actorId: string,
  consumerId: string,
  namespaceId: string,
  externalRefValue?: string | null,
) {
  const externalRef = externalRefValue?.trim() || null;
  if (externalRef && externalRef.length > 200)
    throw fail(400, "External reference is too long");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const target = (
      await db.query(
        `SELECT c.id AS consumer_id,c.disabled_at AS consumer_disabled_at,
                n.id AS namespace_id,n.disabled_at AS namespace_disabled_at
         FROM consumers c CROSS JOIN tenant_namespaces n
         WHERE c.id=$1 AND n.id=$2
         FOR SHARE OF c,n`,
        [consumerId, namespaceId],
      )
    ).rows[0];
    if (!target) throw fail(404, "Consumer or namespace not found");
    if (target.consumer_disabled_at) throw fail(409, "Consumer is disabled");
    if (target.namespace_disabled_at) throw fail(409, "Namespace is disabled");
    const { rows } = await db.query(
      `INSERT INTO consumer_namespace_bindings(
         consumer_id,namespace_id,external_ref
       ) VALUES($1,$2,$3)
       RETURNING consumer_id,namespace_id,external_ref,created_at,disabled_at`,
      [consumerId, namespaceId, externalRef],
    );
    await audit(
      db,
      actorId,
      "consumer-namespace.bind",
      "consumer-namespace-binding",
      `${consumerId}:${namespaceId}`,
      "created",
      consumerId,
      namespaceId,
      { externalRef },
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    return duplicate(
      error,
      "Consumer is already bound or external reference is already in use",
    );
  } finally {
    db.release();
  }
}

export async function setNamespaceBindingDisabled(
  actorId: string,
  consumerId: string,
  namespaceId: string,
  disabled: boolean,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = (
      await db.query(
        `SELECT b.consumer_id,b.namespace_id,b.disabled_at,
                c.disabled_at AS consumer_disabled_at,
                n.disabled_at AS namespace_disabled_at
         FROM consumer_namespace_bindings b
         JOIN consumers c ON c.id=b.consumer_id
         JOIN tenant_namespaces n ON n.id=b.namespace_id
         WHERE b.consumer_id=$1 AND b.namespace_id=$2
         FOR UPDATE OF b`,
        [consumerId, namespaceId],
      )
    ).rows[0];
    if (!current) {
      await db.query("ROLLBACK");
      return null;
    }
    if (
      !disabled &&
      (current.consumer_disabled_at || current.namespace_disabled_at)
    )
      throw fail(
        409,
        "Cannot enable a binding while its consumer or namespace is disabled",
      );
    const { rows } = await db.query(
      `UPDATE consumer_namespace_bindings
       SET disabled_at=$3
       WHERE consumer_id=$1 AND namespace_id=$2
       RETURNING consumer_id,namespace_id,external_ref,created_at,disabled_at`,
      [consumerId, namespaceId, disabled ? new Date() : null],
    );
    await audit(
      db,
      actorId,
      disabled ? "consumer-namespace.revoke" : "consumer-namespace.enable",
      "consumer-namespace-binding",
      `${consumerId}:${namespaceId}`,
      disabled ? "disabled" : "enabled",
      consumerId,
      namespaceId,
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function setNamespaceBindingExternalRef(
  actorId: string,
  consumerId: string,
  namespaceId: string,
  externalRefValue: string | null,
) {
  const externalRef = externalRefValue?.trim() || null;
  if (externalRef && externalRef.length > 200)
    throw fail(400, "External reference is too long");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = (
      await db.query(
        `SELECT external_ref
         FROM consumer_namespace_bindings
         WHERE consumer_id=$1 AND namespace_id=$2
         FOR UPDATE`,
        [consumerId, namespaceId],
      )
    ).rows[0];
    if (!current) {
      await db.query("ROLLBACK");
      return null;
    }
    const { rows } = await db.query(
      `UPDATE consumer_namespace_bindings
       SET external_ref=$3
       WHERE consumer_id=$1 AND namespace_id=$2
       RETURNING consumer_id,namespace_id,external_ref,created_at,disabled_at`,
      [consumerId, namespaceId, externalRef],
    );
    await audit(
      db,
      actorId,
      "consumer-namespace.external-ref",
      "consumer-namespace-binding",
      `${consumerId}:${namespaceId}`,
      "updated",
      consumerId,
      namespaceId,
      { previous: current.external_ref, externalRef },
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    return duplicate(
      error,
      "External reference already belongs to another namespace binding",
    );
  } finally {
    db.release();
  }
}

export async function assertConsumerNamespaceBinding(
  consumerId: string,
  namespaceId: string,
) {
  const { rows } = await pool.query(
    `SELECT b.consumer_id,b.namespace_id,b.external_ref
     FROM consumer_namespace_bindings b
     JOIN consumers c ON c.id=b.consumer_id
     JOIN tenant_namespaces n ON n.id=b.namespace_id
     WHERE b.consumer_id=$1
       AND b.namespace_id=$2
       AND b.disabled_at IS NULL
       AND c.disabled_at IS NULL
       AND n.disabled_at IS NULL`,
    [consumerId, namespaceId],
  );
  if (!rows[0])
    throw fail(409, "Consumer is not actively bound to the namespace");
  return rows[0] as {
    consumer_id: string;
    namespace_id: string;
    external_ref: string | null;
  };
}

export async function setNamespaceDisabled(
  actorId: string,
  namespaceId: string,
  disabled: boolean,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = (
      await db.query(
        "SELECT id,disabled_at FROM tenant_namespaces WHERE id=$1 FOR UPDATE",
        [namespaceId],
      )
    ).rows[0];
    if (!current) {
      await db.query("ROLLBACK");
      return null;
    }
    if (!disabled && current.disabled_at) {
      const unclaimed = await db.query(
        `SELECT 1 FROM tenant_owner_claims
         WHERE namespace_id=$1 AND claimed_at IS NULL LIMIT 1`,
        [namespaceId],
      );
      if (unclaimed.rowCount)
        throw fail(409, "Pending verified-owner claim must complete before activation");
      const coverage = await db.query(
        `SELECT 1 FROM tenant_admin_assignments taa
         JOIN accounts a ON a.id=taa.account_id
         WHERE taa.namespace_id=$1 AND taa.revoked_at IS NULL
           AND a.role='tenant_admin' AND a.disabled_at IS NULL
           AND a.expires_at IS NULL LIMIT 1`,
        [namespaceId],
      );
      if (!coverage.rowCount)
        throw fail(409, "Assign an active, non-expiring Tenant administrator before activation");
    }
    const { rows } = await db.query(
      `UPDATE tenant_namespaces SET disabled_at=$2 WHERE id=$1
       RETURNING id,name,created_at,disabled_at`,
      [namespaceId, disabled ? new Date() : null],
    );
    await audit(
      db,
      actorId,
      disabled ? "namespace.disable" : "namespace.enable",
      "namespace",
      namespaceId,
      disabled ? "disabled" : "enabled",
      null,
      namespaceId,
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function createRestrictedDomain(
  actorId: string,
  namespaceId: string,
  domainValue: string,
  riskAcknowledged = false,
) {
  const risk = requireDomainRiskAcknowledgement(domainValue, riskAcknowledged);
  const domain = normalizeRestrictedDomain(domainValue);
  if (internalMailDomains.includes(domain)) throw fail(409, "Domain is already configured as an internal identity domain");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const owner = (
      await db.query(
        "SELECT id,disabled_at FROM tenant_namespaces WHERE id=$1 FOR SHARE",
        [namespaceId],
      )
    ).rows[0];
    if (!owner) throw fail(404, "Namespace not found");
    if (owner.disabled_at) throw fail(409, "Namespace is not active");
    const conflicts = await db.query(
      `SELECT
         EXISTS(
           SELECT 1 FROM accounts
           WHERE lower(split_part(email_address,'@',2))=$1
             AND namespace_id IS DISTINCT FROM $2
         ) AS mailbox_conflict,
         EXISTS(
           SELECT 1
           FROM local_recipient_rules r
           JOIN accounts a ON a.id=r.target_mailbox_id
           WHERE lower(split_part(r.pattern,'@',2))=$1
             AND a.namespace_id IS DISTINCT FROM $2
         ) AS rule_conflict`,
      [domain, namespaceId],
    );
    if (conflicts.rows[0].mailbox_conflict || conflicts.rows[0].rule_conflict)
      throw fail(
        409,
        "Existing domain identities must be migrated into the namespace first",
      );
    const { rows } = await db.query(
      `INSERT INTO restricted_domains(domain,namespace_id,created_by)
       VALUES($1,$2,$3)
       RETURNING domain,namespace_id,created_at,disabled_at`,
      [domain, namespaceId, actorId],
    );
    await audit(
      db,
      actorId,
      "restricted-domain.create",
      "restricted-domain",
      domain,
      "created",
      null,
      namespaceId,
    );
    await db.query(
      `INSERT INTO domain_registration_audit
        (actor_id,domain,domain_category,namespace_id,risk_class,risk_acknowledged,tld_snapshot)
        VALUES($1,$2,'restricted',$3,$4,$5,$6)`,
      [actorId, domain, namespaceId, risk.riskClass, risk.requiresAcknowledgement, risk.tldSnapshot],
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    return duplicate(error, "Restricted domain already belongs to a namespace");
  } finally {
    db.release();
  }
}

export async function setRestrictedDomainDisabled(
  actorId: string,
  domainValue: string,
  disabled: boolean,
) {
  const domain = normalizeRestrictedDomain(domainValue);
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = (
      await db.query(
        `SELECT d.domain,d.namespace_id,d.disabled_at,
                n.disabled_at AS namespace_disabled_at
         FROM restricted_domains d
         JOIN tenant_namespaces n ON n.id=d.namespace_id
         WHERE d.domain=$1 FOR UPDATE OF d`,
        [domain],
      )
    ).rows[0];
    if (!current) {
      await db.query("ROLLBACK");
      return null;
    }
    if (!disabled && current.namespace_disabled_at)
      throw fail(409, "Cannot enable a domain while its namespace is disabled");
    const { rows } = await db.query(
      `UPDATE restricted_domains SET disabled_at=$2 WHERE domain=$1
       RETURNING domain,namespace_id,created_at,disabled_at`,
      [domain, disabled ? new Date() : null],
    );
    await audit(
      db,
      actorId,
      disabled ? "restricted-domain.disable" : "restricted-domain.enable",
      "restricted-domain",
      domain,
      disabled ? "disabled" : "enabled",
      null,
      current.namespace_id,
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function removeRestrictedDomain(
  actorId: string,
  domainValue: string,
) {
  const domain = normalizeRestrictedDomain(domainValue);
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const current = (
      await db.query(
        "SELECT domain,namespace_id FROM restricted_domains WHERE domain=$1 FOR UPDATE",
        [domain],
      )
    ).rows[0];
    if (!current) {
      await db.query("ROLLBACK");
      return null;
    }
    const dependants = await db.query(
      `SELECT
         EXISTS(SELECT 1 FROM accounts
                WHERE lower(split_part(email_address,'@',2))=$1) AS has_mailboxes,
         EXISTS(SELECT 1 FROM local_recipient_rules
                WHERE lower(split_part(pattern,'@',2))=$1) AS has_rules`,
      [domain],
    );
    if (dependants.rows[0].has_mailboxes || dependants.rows[0].has_rules)
      throw fail(
        409,
        "Restricted domain still has dependent mailboxes or recipient rules",
      );
    await db.query("DELETE FROM restricted_domains WHERE domain=$1", [domain]);
    await audit(
      db,
      actorId,
      "restricted-domain.remove",
      "restricted-domain",
      domain,
      "removed",
      null,
      current.namespace_id,
    );
    await db.query("COMMIT");
    return true;
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function restrictedDomainOwner(domainValue: string) {
  const domain = normalizeRestrictedDomain(domainValue);
  const { rows } = await pool.query(
    `SELECT d.domain,d.namespace_id,d.disabled_at,
            n.name AS namespace_name,n.disabled_at AS namespace_disabled_at,
            COALESCE((
              SELECT jsonb_agg(
                jsonb_build_object(
                  'consumer_id',c.id,
                  'consumer_name',c.name,
                  'consumer_slug',c.slug,
                  'external_ref',b.external_ref,
                  'disabled_at',b.disabled_at,
                  'consumer_disabled_at',c.disabled_at
                ) ORDER BY c.name
              )
              FROM consumer_namespace_bindings b
              JOIN consumers c ON c.id=b.consumer_id
              WHERE b.namespace_id=n.id
            ), '[]'::jsonb) AS bindings
     FROM restricted_domains d
     JOIN tenant_namespaces n ON n.id=d.namespace_id
     WHERE d.domain=$1`,
    [domain],
  );
  return rows[0] ?? null;
}

export async function validateTenantMailboxBoundary(
  namespaceId: string,
  domainValue: string,
  db: PoolClient,
) {
  const domain = normalizeRestrictedDomain(domainValue);
  const { rows } = await db.query(
    `SELECT d.domain,d.namespace_id
     FROM restricted_domains d
     JOIN tenant_namespaces n ON n.id=d.namespace_id
     WHERE d.domain=$1
       AND d.namespace_id=$2
       AND d.disabled_at IS NULL
       AND n.disabled_at IS NULL
     FOR SHARE OF d,n`,
    [domain, namespaceId],
  );
  if (!rows[0])
    throw fail(409, "Mailbox domain does not belong to the active namespace");
  return rows[0] as { domain: string; namespace_id: string };
}

export async function attachMailboxNamespace(
  actorId: string,
  mailboxId: string,
  namespaceId: string,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const mailbox = (
      await db.query(
        `SELECT id,email_address,namespace_id
         FROM accounts WHERE id=$1 FOR UPDATE`,
        [mailboxId],
      )
    ).rows[0];
    if (!mailbox) throw fail(404, "Mailbox not found");
    const domain = mailbox.email_address.toLowerCase().split("@").pop();
    await validateTenantMailboxBoundary(namespaceId, domain, db);
    const { rows } = await db.query(
      `UPDATE accounts SET namespace_id=$2 WHERE id=$1
       RETURNING id,email_address,namespace_id`,
      [mailboxId, namespaceId],
    );
    await audit(
      db,
      actorId,
      "mailbox.attach-namespace",
      "mailbox",
      mailboxId,
      "attached",
      null,
      namespaceId,
      { email: mailbox.email_address },
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function recordNamespaceMailboxCreated(
  db: PoolClient,
  actorId: string,
  namespaceId: string,
  mailboxId: string,
  email: string,
) {
  await audit(
    db,
    actorId,
    "mailbox.create",
    "mailbox",
    mailboxId,
    "created",
    null,
    namespaceId,
    { email },
  );
}

export async function setTenantMailboxDisabled(
  actorId: string,
  mailboxId: string,
  disabled: boolean,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const mailbox = (
      await db.query(
        `SELECT id,email_address,namespace_id,role FROM accounts WHERE id=$1 FOR UPDATE`,
        [mailboxId],
      )
    ).rows[0];
    if (!mailbox) {
      await db.query("ROLLBACK");
      return null;
    }
    if (!mailbox.namespace_id)
      throw fail(409, "Mailbox is not owned by a tenant namespace");
    if (mailbox.role !== "mailbox")
      throw fail(409, "Only tenant service mailboxes can use this lifecycle");
    if (!disabled) {
      const domain = mailbox.email_address.toLowerCase().split("@").pop();
      await validateTenantMailboxBoundary(mailbox.namespace_id, domain, db);
    }
    const { rows } = await db.query(
      `UPDATE accounts SET disabled_at=$2 WHERE id=$1
       RETURNING id,email_address,namespace_id,disabled_at`,
      [mailboxId, disabled ? new Date() : null],
    );
    if (disabled)
      await db.query("DELETE FROM sessions WHERE mailbox_id=$1", [mailboxId]);
    await audit(
      db, actorId, disabled ? "mailbox.disable" : "mailbox.enable",
      "mailbox", mailboxId, disabled ? "disabled" : "enabled",
      null, mailbox.namespace_id, { email: mailbox.email_address },
    );
    await db.query("COMMIT");
    return rows[0];
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function removeTenantMailbox(actorId: string, mailboxId: string) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const mailbox = (
      await db.query(
        `SELECT id,email_address,namespace_id,role FROM accounts WHERE id=$1 FOR UPDATE`,
        [mailboxId],
      )
    ).rows[0];
    if (!mailbox) {
      await db.query("ROLLBACK");
      return null;
    }
    if (!mailbox.namespace_id)
      throw fail(409, "Mailbox is not owned by a tenant namespace");
    if (mailbox.role !== "mailbox")
      throw fail(409, "Only tenant service mailboxes can be deleted here");
    const dependencies = (
      await db.query(
        `SELECT
           (SELECT count(*)::int FROM messages WHERE mailbox_id=$1) AS messages,
           (SELECT count(*)::int FROM local_recipient_rules WHERE target_mailbox_id=$1) AS recipient_rules,
           (SELECT count(*)::int FROM api_keys WHERE mailbox_id=$1) AS api_keys`,
        [mailboxId],
      )
    ).rows[0];
    const blockers: string[] = [];
    if (dependencies.messages)
      blockers.push(`${dependencies.messages} captured message${dependencies.messages === 1 ? "" : "s"}`);
    if (dependencies.recipient_rules)
      blockers.push(`${dependencies.recipient_rules} local-recipient routing rule${dependencies.recipient_rules === 1 ? "" : "s"}`);
    if (dependencies.api_keys)
      blockers.push(`${dependencies.api_keys} API key${dependencies.api_keys === 1 ? "" : "s"}`);
    if (blockers.length)
      throw fail(409, `Remove dependent ${blockers.join(", ")} before deleting this tenant mailbox`);
    await audit(
      db, actorId, "mailbox.delete", "mailbox", mailboxId, "deleted",
      null, mailbox.namespace_id, { email: mailbox.email_address },
    );
    await db.query("DELETE FROM accounts WHERE id=$1", [mailboxId]);
    await db.query("COMMIT");
    return { id: mailboxId, email_address: mailbox.email_address };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function assertUnscopedDomainAllowed(domainValue: string) {
  const domain = normalizeRestrictedDomain(domainValue);
  const { rowCount } = await pool.query(
    "SELECT 1 FROM restricted_domains WHERE domain=$1",
    [domain],
  );
  if (rowCount)
    throw fail(
      409,
      "Restricted domains require tenant-aware mailbox provisioning",
    );
}

export async function migrateExistingMailboxDomain(
  actorId: string,
  mailboxEmailValue: string,
  namespaceId: string,
  domainValue: string,
) {
  const mailboxEmail = mailboxEmailValue.trim().toLowerCase();
  const domain = normalizeRestrictedDomain(domainValue);
  if (!mailboxEmail.endsWith(`@${domain}`))
    throw fail(400, "Mailbox does not belong to the requested domain");
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const owner = (
      await db.query(
        "SELECT id,disabled_at FROM tenant_namespaces WHERE id=$1 FOR SHARE",
        [namespaceId],
      )
    ).rows[0];
    if (!owner) throw fail(404, "Namespace not found");
    if (owner.disabled_at) throw fail(409, "Namespace is not active");
    const mailbox = (
      await db.query(
        `SELECT id,email_address,namespace_id
         FROM accounts WHERE lower(email_address)=$1 FOR UPDATE`,
        [mailboxEmail],
      )
    ).rows[0];
    if (!mailbox) throw fail(404, "Existing mailbox not found");
    if (mailbox.namespace_id && mailbox.namespace_id !== namespaceId)
      throw fail(409, "Mailbox already belongs to another namespace");
    const conflict = await db.query(
      `SELECT EXISTS(
         SELECT 1 FROM accounts
         WHERE lower(split_part(email_address,'@',2))=$1
           AND id<>$2 AND namespace_id IS DISTINCT FROM $3
       ) AS other_mailbox`,
      [domain, mailbox.id, namespaceId],
    );
    if (conflict.rows[0].other_mailbox)
      throw fail(
        409,
        "Another mailbox in this domain is outside the namespace",
      );
    const existingDomain = (
      await db.query(
        "SELECT domain,namespace_id FROM restricted_domains WHERE domain=$1 FOR UPDATE",
        [domain],
      )
    ).rows[0];
    if (existingDomain && existingDomain.namespace_id !== namespaceId)
      throw fail(409, "Restricted domain already belongs to another namespace");
    if (mailbox.namespace_id !== namespaceId)
      await db.query("UPDATE accounts SET namespace_id=$2 WHERE id=$1", [
        mailbox.id,
        namespaceId,
      ]);
    if (!existingDomain)
      await db.query(
        `INSERT INTO restricted_domains(domain,namespace_id,created_by)
         VALUES($1,$2,$3)`,
        [domain, namespaceId, actorId],
      );
    await audit(
      db,
      actorId,
      "mailbox.migrate-restricted-domain",
      "mailbox",
      mailbox.id,
      "migrated",
      null,
      namespaceId,
      { email: mailboxEmail, domain },
    );
    await db.query("COMMIT");
    return {
      mailboxId: mailbox.id as string,
      email: mailbox.email_address as string,
      namespaceId,
      domain,
      domainCreated: !existingDomain,
    };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function setNamespaceExternalRef(
  actorId: string,
  namespaceId: string,
  externalRefValue: string | null,
) {
  const bindings = (
    await pool.query(
      `SELECT consumer_id FROM consumer_namespace_bindings
       WHERE namespace_id=$1 ORDER BY created_at ASC LIMIT 2`,
      [namespaceId],
    )
  ).rows;
  if (bindings.length !== 1)
    throw fail(
      409,
      "Namespace external references are consumer-specific; select a consumer binding",
    );
  return setNamespaceBindingExternalRef(
    actorId,
    bindings[0].consumer_id,
    namespaceId,
    externalRefValue,
  );
}
