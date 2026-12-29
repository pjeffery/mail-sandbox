import { pool } from "./index.js";
import { config } from "../../config/src/index.js";
import { getInternalMailDomains } from "./internal-domains.js";
import {
  hashPassword,
  token,
} from "../../shared/src/security.js";

export type AccountRole = "mailbox" | "tenant_admin" | "platform_admin";

export async function getAccountRole(accountId: string): Promise<AccountRole> {
  const { rows } = await pool.query("SELECT role FROM accounts WHERE id=$1", [
    accountId,
  ]);
  if (!rows[0]) throw new Error("Account not found");
  return rows[0].role as AccountRole;
}

/** Aggregate platform information for the protected administration dashboard. */
export async function platformOverview() {
  const [accounts, messages, delivery] = await Promise.all([
    pool.query(`
      SELECT
        count(*)::int AS total,
        count(*) FILTER (
          WHERE disabled_at IS NULL AND (expires_at IS NULL OR expires_at > now())
        )::int AS active,
        count(*) FILTER (WHERE disabled_at IS NOT NULL)::int AS disabled,
        count(*) FILTER (WHERE role = 'platform_admin')::int AS platform_admins,
        count(*) FILTER (WHERE role = 'tenant_admin')::int AS tenant_admins
      FROM accounts
    `),
    pool.query(`
      SELECT
        count(*)::int AS total,
        count(*) FILTER (WHERE received_at >= now() - interval '24 hours')::int AS last_24_hours,
        COALESCE(sum(size_bytes), 0)::bigint AS captured_bytes
      FROM messages
    `),
    pool.query(`
      WITH transmissions AS (
        SELECT
          COALESCE(smtp_session_id, 'legacy:' || id::text) AS transmission_id,
          min(received_at) AS accepted_at,
          count(*)::int AS stored_copies,
          CASE
            WHEN smtp_session_id LIKE 'api:%' THEN 'api'
            WHEN smtp_session_id LIKE 'web:%' THEN 'web'
            ELSE 'smtp'
          END AS transport,
          CASE
            WHEN smtp_session_id LIKE 'api:mail_sandbox:%' THEN 'mail_sandbox'
            WHEN smtp_session_id LIKE 'api:smtp2go:%' THEN 'smtp2go'
            ELSE NULL
          END AS api_profile
        FROM messages
        GROUP BY
          COALESCE(smtp_session_id, 'legacy:' || id::text),
          CASE
            WHEN smtp_session_id LIKE 'api:%' THEN 'api'
            WHEN smtp_session_id LIKE 'web:%' THEN 'web'
            ELSE 'smtp'
          END,
          CASE
            WHEN smtp_session_id LIKE 'api:mail_sandbox:%' THEN 'mail_sandbox'
            WHEN smtp_session_id LIKE 'api:smtp2go:%' THEN 'smtp2go'
            ELSE NULL
          END
      )
      SELECT
        count(*)::int AS accepted,
        count(*) FILTER (WHERE accepted_at >= now() - interval '24 hours')::int AS last_24_hours,
        count(*) FILTER (WHERE transport = 'smtp')::int AS smtp,
        count(*) FILTER (WHERE transport = 'api')::int AS api,
        count(*) FILTER (WHERE transport = 'web')::int AS web,
        count(*) FILTER (WHERE api_profile = 'mail_sandbox')::int AS api_mail_sandbox,
        count(*) FILTER (WHERE api_profile = 'smtp2go')::int AS api_smtp2go,
        COALESCE(sum(GREATEST(stored_copies - 1, 0)), 0)::bigint AS internal_deliveries,
        count(*) FILTER (WHERE stored_copies = 1)::int AS capture_only
      FROM transmissions
    `),
  ]);

  return {
    accounts: accounts.rows[0],
    messages: {
      ...messages.rows[0],
      captured_bytes: Number(messages.rows[0].captured_bytes),
    },
    delivery: {
      ...delivery.rows[0],
      internal_deliveries: Number(delivery.rows[0].internal_deliveries),
    },
    domains: await getInternalMailDomains(),
    policy: {
      messageRetentionDays: config.MESSAGE_RETENTION_DAYS,
      accountTtlHours: config.ACCOUNT_TTL_HOURS,
      maxMessageSizeMb: config.MAX_MESSAGE_SIZE_MB,
      maxAttachments: config.MAX_ATTACHMENTS,
      smtpRequireTls: config.SMTP_REQUIRE_TLS,
      captureOnly: true,
    },
  };
}

/** Return bounded account rows for platform administration. */
export async function listPlatformAccounts(query = "") {
  const pattern = `%${query.trim()}%`;
  const { rows } = await pool.query(
    `SELECT
       a.id,
       a.email_address,
       a.first_name,
       a.last_name,
       a.requestor,
       a.version,
       a.role,
       a.created_at,
       a.last_used_at,
       a.retention_exempt,
       retention.cleared_at AS mail_cleared_at,
       retention.message_count AS mail_cleared_count,
       a.expires_at,
       a.disabled_at,
       a.managed_external_identity,
       a.namespace_id,
       n.name AS namespace_name,
       COALESCE(
         string_agg(DISTINCT c.name, ', ' ORDER BY c.name)
           FILTER (WHERE b.disabled_at IS NULL AND c.disabled_at IS NULL),
         ''
       ) AS consumer_name,
       count(DISTINCT m.id)::int AS message_count
     FROM accounts a
     LEFT JOIN tenant_namespaces n ON n.id = a.namespace_id
     LEFT JOIN consumer_namespace_bindings b ON b.namespace_id = n.id
     LEFT JOIN consumers c ON c.id = b.consumer_id
     LEFT JOIN messages m ON m.mailbox_id = a.id
     LEFT JOIN mailbox_retention_events retention ON retention.mailbox_id = a.id
     WHERE ($1 = '%%'
       OR a.email_address ILIKE $1
       OR COALESCE(a.requestor, '') ILIKE $1
       OR COALESCE(a.first_name, '') ILIKE $1
       OR COALESCE(a.last_name, '') ILIKE $1
       OR COALESCE(n.name, '') ILIKE $1
       OR COALESCE(c.name, '') ILIKE $1)
     GROUP BY a.id,n.id,retention.mailbox_id
     ORDER BY a.created_at DESC
     LIMIT 200`,
    [pattern],
  );
  return rows;
}

/**
 * Rotate one active account's shared SMTP/web password. The caller receives the
 * generated value only once; PostgreSQL retains only its salted scrypt hash.
 */
export async function resetPlatformAccountPassword(
  actorId: string,
  targetId: string,
) {
  if (actorId === targetId)
    throw Object.assign(
      new Error(
        "A platform administrator cannot reset their own password from the dashboard",
      ),
      { statusCode: 409 },
    );

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = (
      await client.query(
        `SELECT id,email_address,
                disabled_at IS NULL AND (expires_at IS NULL OR expires_at > now()) AS active
         FROM accounts
         WHERE id=$1
         FOR UPDATE`,
        [targetId],
      )
    ).rows[0];
    if (!existing) {
      await client.query("ROLLBACK");
      return null;
    }
    if (!existing.active)
      throw Object.assign(
        new Error("Only active accounts can have their password reset"),
        { statusCode: 409 },
      );

    const pass = token();
    const passwordHash = await hashPassword(pass);
    await client.query("UPDATE accounts SET password_hash=$2 WHERE id=$1", [
      targetId,
      passwordHash,
    ]);
    await client.query("DELETE FROM sessions WHERE mailbox_id=$1", [targetId]);
    await client.query("COMMIT");
    return {
      id: existing.id as string,
      user: existing.email_address as string,
      pass,
    };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

/**
 * Change role or disabled state. An administrator cannot disable or demote their
 * own account, preventing an accidental self-lockout from the dashboard.
 */
export async function updatePlatformAccount(
  actorId: string,
  targetId: string,
  changes: {
    role?: AccountRole;
    disabled?: boolean;
    retentionExempt?: boolean;
  },
) {
  if (
    actorId === targetId &&
    (changes.disabled === true ||
      (changes.role !== undefined && changes.role !== "platform_admin"))
  )
    throw Object.assign(
      new Error(
        "A platform administrator cannot disable or demote their own account",
      ),
      { statusCode: 409 },
    );

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = (
      await client.query(
        "SELECT id,role,disabled_at,retention_exempt FROM accounts WHERE id=$1 FOR UPDATE",
        [targetId],
      )
    ).rows[0];
    if (!existing) {
      await client.query("ROLLBACK");
      return null;
    }

    const role = changes.role ?? existing.role;
    const disabledAt =
      changes.disabled === undefined
        ? existing.disabled_at
        : changes.disabled
          ? new Date()
          : null;

    const { rows } = await client.query(
      `UPDATE accounts
       SET role=$2, disabled_at=$3, retention_exempt=$4
       WHERE id=$1
       RETURNING id,email_address,role,disabled_at,retention_exempt`,
      [
        targetId,
        role,
        disabledAt,
        changes.retentionExempt ?? existing.retention_exempt,
      ],
    );

    // Disabled accounts should not retain usable browser sessions.
    if (changes.disabled === true)
      await client.query("DELETE FROM sessions WHERE mailbox_id=$1", [
        targetId,
      ]);

    await client.query("COMMIT");
    return rows[0];
  } catch (error) {
    await client.query("ROLLBACK");
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      error.code === "23514"
    )
      throw Object.assign(
        new Error(
          "Cannot remove the final active Tenant administrator; assign a replacement first",
        ),
        { statusCode: 409 },
      );
    throw error;
  } finally {
    client.release();
  }
}
