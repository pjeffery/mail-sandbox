import { pool } from "./index.js";

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

export async function grantTenantAdminAssignment(
  actorId: string,
  accountId: string,
  namespaceId: string,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const target = (
      await db.query(
        `SELECT id,email_address,role,disabled_at,expires_at
         FROM accounts WHERE id=$1 FOR UPDATE`,
        [accountId],
      )
    ).rows[0];
    if (!target) throw fail(404, "Account not found");
    if (
      target.disabled_at ||
      (target.expires_at && new Date(target.expires_at).getTime() <= Date.now())
    )
      throw fail(409, "Tenant administrator account must be active");
    if (target.expires_at)
      throw fail(
        409,
        "Tenant administrator accounts must not have an automatic expiry",
      );
    if (target.role === "platform_admin")
      throw fail(
        409,
        "Platform administrators already have global authority and cannot receive Tenant Admin assignments",
      );

    const tenant = (
      await db.query(
        `SELECT id,name FROM tenant_namespaces
         WHERE id=$1 FOR SHARE`,
        [namespaceId],
      )
    ).rows[0];
    if (!tenant) throw fail(404, "Tenant not found");
    // Pending Tenants can receive the first administrator, but remain
    // inaccessible until an explicit, coverage-checked activation.

    await db.query(
      `INSERT INTO tenant_admin_assignments(
         account_id,namespace_id,granted_by,revoked_at
       ) VALUES($1,$2,$3,NULL)
       ON CONFLICT(account_id,namespace_id)
       DO UPDATE SET granted_by=EXCLUDED.granted_by,
                     granted_at=now(),
                     revoked_at=NULL`,
      [accountId, namespaceId, actorId],
    );
    if (target.role !== "tenant_admin")
      await db.query("UPDATE accounts SET role='tenant_admin' WHERE id=$1", [
        accountId,
      ]);

    await db.query(
      `INSERT INTO namespace_admin_events(
         actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,NULL,$2,'tenant-admin.grant','account',$3,'granted',$4::jsonb)`,
      [
        actorId,
        namespaceId,
        accountId,
        JSON.stringify({ email: target.email_address }),
      ],
    );
    await db.query("COMMIT");
    return {
      account_id: accountId,
      namespace_id: namespaceId,
      tenant_name: tenant.name,
      role: "tenant_admin" as const,
    };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function revokeTenantAdminAssignment(
  actorId: string,
  accountId: string,
  namespaceId: string,
) {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const assignment = (
      await db.query(
        `SELECT taa.account_id,taa.namespace_id,a.email_address
         FROM tenant_admin_assignments taa
         JOIN accounts a ON a.id=taa.account_id
         WHERE taa.account_id=$1
           AND taa.namespace_id=$2
           AND taa.revoked_at IS NULL
         FOR UPDATE OF taa`,
        [accountId, namespaceId],
      )
    ).rows[0];
    if (!assignment) {
      await db.query("ROLLBACK");
      return false;
    }

    await db.query(
      `UPDATE tenant_admin_assignments
       SET revoked_at=now()
       WHERE account_id=$1 AND namespace_id=$2`,
      [accountId, namespaceId],
    );

    const remaining = await db.query(
      `SELECT 1 FROM tenant_admin_assignments
       WHERE account_id=$1 AND revoked_at IS NULL LIMIT 1`,
      [accountId],
    );
    if (!remaining.rowCount)
      await db.query(
        `UPDATE accounts
         SET role='mailbox'
         WHERE id=$1 AND role='tenant_admin'`,
        [accountId],
      );

    await db.query(
      `INSERT INTO namespace_admin_events(
         actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,NULL,$2,'tenant-admin.revoke','account',$3,'revoked',$4::jsonb)`,
      [
        actorId,
        namespaceId,
        accountId,
        JSON.stringify({ email: assignment.email_address }),
      ],
    );
    await db.query("COMMIT");
    return true;
  } catch (error) {
    await db.query("ROLLBACK");
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      error.code === "23514"
    )
      throw fail(
        409,
        "Cannot remove the final active Tenant administrator; assign a replacement first",
      );
    throw error;
  } finally {
    db.release();
  }
}

export async function listTenantAdminAssignments(accountId: string) {
  const account = (
    await pool.query("SELECT id,email_address,role FROM accounts WHERE id=$1", [
      accountId,
    ])
  ).rows[0];
  if (!account) throw fail(404, "Account not found");
  const { rows } = await pool.query(
    `SELECT taa.account_id,taa.namespace_id,taa.granted_at,taa.revoked_at,
            n.name AS tenant_name,n.disabled_at AS tenant_disabled_at
     FROM tenant_admin_assignments taa
     JOIN tenant_namespaces n ON n.id=taa.namespace_id
     WHERE taa.account_id=$1
     ORDER BY n.name,taa.granted_at`,
    [accountId],
  );
  return {
    account: {
      id: account.id,
      email: account.email_address,
      role: account.role,
    },
    assignments: rows,
  };
}

export async function assertTenantAdminNamespace(
  accountId: string,
  namespaceId: string,
) {
  const { rows } = await pool.query(
    `SELECT n.id,n.name
     FROM tenant_admin_assignments taa
     JOIN accounts a ON a.id=taa.account_id
     JOIN tenant_namespaces n ON n.id=taa.namespace_id
     WHERE taa.account_id=$1
       AND taa.namespace_id=$2
       AND taa.revoked_at IS NULL
       AND a.role='tenant_admin'
       AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())
       AND n.disabled_at IS NULL`,
    [accountId, namespaceId],
  );
  return (rows[0] as { id: string; name: string } | undefined) ?? null;
}

export async function listTenantAdminTenants(accountId: string) {
  const { rows } = await pool.query(
    `SELECT n.id,n.name,
            COALESCE((
              SELECT jsonb_agg(
                jsonb_build_object(
                  'domain',d.domain,
                  'active',d.disabled_at IS NULL
                ) ORDER BY d.domain
              )
              FROM restricted_domains d
              WHERE d.namespace_id=n.id
            ),'[]'::jsonb) AS domains,
            COALESCE((
              SELECT jsonb_agg(
                jsonb_build_object(
                  'id',m.id,
                  'email',m.email_address,
                  'active',m.disabled_at IS NULL
                    AND (m.expires_at IS NULL OR m.expires_at>now()),
                  'api_key_count',(
                    SELECT count(*)::int FROM api_keys k
                    WHERE k.mailbox_id=m.id AND k.revoked_at IS NULL
                  )
                ) ORDER BY m.email_address
              )
              FROM accounts m
              WHERE m.namespace_id=n.id
                AND m.role='mailbox'
            ),'[]'::jsonb) AS mailboxes
     FROM tenant_admin_assignments taa
     JOIN accounts a ON a.id=taa.account_id
     JOIN tenant_namespaces n ON n.id=taa.namespace_id
     WHERE taa.account_id=$1
       AND taa.revoked_at IS NULL
       AND a.role='tenant_admin'
       AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())
       AND n.disabled_at IS NULL
     ORDER BY n.name`,
    [accountId],
  );
  return rows;
}

export async function tenantAdminMailbox(accountId: string, mailboxId: string) {
  const { rows } = await pool.query(
    `SELECT m.id,m.email_address,m.namespace_id,m.disabled_at
     FROM accounts m
     JOIN tenant_admin_assignments taa
       ON taa.namespace_id=m.namespace_id
      AND taa.account_id=$1
      AND taa.revoked_at IS NULL
     JOIN accounts actor ON actor.id=taa.account_id
     JOIN tenant_namespaces n ON n.id=taa.namespace_id
     WHERE m.id=$2
       AND m.role='mailbox'
       AND actor.role='tenant_admin'
       AND actor.disabled_at IS NULL
       AND (actor.expires_at IS NULL OR actor.expires_at>now())
       AND n.disabled_at IS NULL`,
    [accountId, mailboxId],
  );
  return (
    (rows[0] as
      | {
          id: string;
          email_address: string;
          namespace_id: string;
          disabled_at: Date | null;
        }
      | undefined) ?? null
  );
}

export async function listTenantAdminActivity(
  accountId: string,
  namespaceId: string,
) {
  if (!(await assertTenantAdminNamespace(accountId, namespaceId))) return null;
  const { rows } = await pool.query(
    `SELECT e.id,e.action,e.object_type,e.object_ref,e.result,e.metadata,
            e.created_at,a.email_address AS actor_email
     FROM namespace_admin_events e
     LEFT JOIN accounts a ON a.id=e.actor_id
     WHERE e.namespace_id=$1
     ORDER BY e.created_at DESC,e.id DESC
     LIMIT 100`,
    [namespaceId],
  );
  return rows;
}

/** Platform-only inventory for deliberate backfill before mandatory coverage rollout. */
export async function listTenantAdminCoverage() {
  const { rows } = await pool.query(
    `SELECT n.id AS namespace_id,n.name,n.disabled_at,
            count(DISTINCT taa.account_id) FILTER (
              WHERE taa.revoked_at IS NULL
            )::int AS assignments,
            count(DISTINCT taa.account_id) FILTER (
              WHERE taa.revoked_at IS NULL
                AND a.role='tenant_admin'
                AND a.disabled_at IS NULL
                AND (a.expires_at IS NULL OR a.expires_at>now())
            )::int AS effective_admins
     FROM tenant_namespaces n
     LEFT JOIN tenant_admin_assignments taa ON taa.namespace_id=n.id
     LEFT JOIN accounts a ON a.id=taa.account_id
     GROUP BY n.id
     ORDER BY n.name,n.id`,
  );
  return {
    tenants: rows.map((row) => ({
      ...row,
      requires_admin: row.disabled_at === null && row.effective_admins === 0,
    })),
  };
}
