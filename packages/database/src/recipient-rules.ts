import { randomUUID } from "node:crypto";
import { pool } from "./index.js";

const domainPattern =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function normalizeRecipientPattern(value: string) {
  const pattern = value.trim().toLowerCase();
  const at = pattern.lastIndexOf("@");
  if (at <= 0 || at === pattern.length - 1 || pattern.length > 254)
    throw Object.assign(new Error("Invalid recipient pattern"), {
      statusCode: 400,
    });
  const local = pattern.slice(0, at);
  const domain = pattern.slice(at + 1);
  if (!domainPattern.test(domain) || domain.includes("*"))
    throw Object.assign(new Error("Recipient rule domain must be explicit"), {
      statusCode: 400,
    });
  if (
    (local.match(/\*/g) ?? []).length !== 1 ||
    local.replace("*", "").length < 3
  )
    throw Object.assign(
      new Error("Recipient rule must contain one bounded local-part wildcard"),
      { statusCode: 400 },
    );
  if (!/^[a-z0-9.!#$%&'+/=?^_`{|}~*-]+$/.test(local))
    throw Object.assign(new Error("Invalid recipient rule local part"), {
      statusCode: 400,
    });
  return pattern;
}

export function recipientPatternMatches(pattern: string, address: string) {
  const escaped = pattern
    .split("*")
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${escaped}$`, "i").test(address);
}

export async function listLocalRecipientRules() {
  const { rows } = await pool.query(`
    SELECT
      r.id,r.pattern,r.target_mailbox_id,r.created_at,r.disabled_at,
      a.email_address AS target_email,
      a.disabled_at AS target_disabled_at,
      a.expires_at AS target_expires_at
    FROM local_recipient_rules r
    JOIN accounts a ON a.id=r.target_mailbox_id
    WHERE a.namespace_id IS NULL
    ORDER BY r.created_at DESC
    LIMIT 200
  `);
  return rows;
}

export async function createLocalRecipientRule(
  patternValue: string,
  targetMailboxId: string,
  actorMailboxId: string,
) {
  const pattern = normalizeRecipientPattern(patternValue);
  const target = (
    await pool.query(
      `SELECT id,email_address,namespace_id FROM accounts
       WHERE id=$1
         AND disabled_at IS NULL
         AND (expires_at IS NULL OR expires_at>now())`,
      [targetMailboxId],
    )
  ).rows[0];
  if (!target)
    throw Object.assign(new Error("Target mailbox is not active"), {
      statusCode: 409,
    });
  if (target.namespace_id)
    throw Object.assign(
      new Error(
        "Tenant-owned mailboxes cannot be targets of global Local Recipient routing",
      ),
      { statusCode: 409 },
    );

  const ruleDomain = pattern.slice(pattern.lastIndexOf("@") + 1);
  const restricted = (
    await pool.query(
      `SELECT d.namespace_id,d.disabled_at,
              n.disabled_at AS namespace_disabled_at
       FROM restricted_domains d
       JOIN tenant_namespaces n ON n.id=d.namespace_id
       WHERE d.domain=$1`,
      [ruleDomain],
    )
  ).rows[0];
  if (
    restricted &&
    (restricted.disabled_at ||
      restricted.namespace_disabled_at ||
      target.namespace_id !== restricted.namespace_id)
  )
    throw Object.assign(
      new Error(
        "Restricted recipient rules must target a mailbox in the owning namespace",
      ),
      { statusCode: 409 },
    );

  try {
    const { rows } = await pool.query(
      `INSERT INTO local_recipient_rules(
         id,pattern,target_mailbox_id,created_by
       ) VALUES($1,$2,$3,$4)
       RETURNING id,pattern,target_mailbox_id,created_at,disabled_at`,
      [randomUUID(), pattern, targetMailboxId, actorMailboxId],
    );
    return { ...rows[0], target_email: target.email_address };
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      (error as { code?: string }).code === "23505"
    )
      throw Object.assign(new Error("Recipient rule already exists"), {
        statusCode: 409,
      });
    throw error;
  }
}

export async function deleteLocalRecipientRule(id: string) {
  const result = await pool.query(
    "DELETE FROM local_recipient_rules WHERE id=$1 RETURNING id",
    [id],
  );
  return Boolean(result.rowCount);
}

export type ResolvedRecipientRow = {
  id: string;
  email_address: string;
  matched_address: string;
};

export async function resolveLocalRecipients(
  recipientAddresses: string[],
): Promise<ResolvedRecipientRow[]> {
  if (!recipientAddresses.length) return [];

  const exactRows = (
    await pool.query(
      `SELECT id,email_address FROM accounts
       WHERE email_address=ANY($1::text[])
         AND disabled_at IS NULL
         AND (expires_at IS NULL OR expires_at>now())`,
      [recipientAddresses],
    )
  ).rows as Array<{ id: string; email_address: string }>;
  const exact = new Map(
    exactRows.map((row) => [row.email_address.toLowerCase(), row]),
  );

  const ruleRows = (
    await pool.query(`
      SELECT r.pattern,a.id,a.email_address
      FROM local_recipient_rules r
      JOIN accounts a ON a.id=r.target_mailbox_id
      WHERE r.disabled_at IS NULL
        AND a.namespace_id IS NULL
        AND a.disabled_at IS NULL
        AND (a.expires_at IS NULL OR a.expires_at>now())
      ORDER BY r.created_at ASC,r.id ASC
    `)
  ).rows as Array<{ pattern: string; id: string; email_address: string }>;

  const resolved: ResolvedRecipientRow[] = [];
  for (const address of recipientAddresses) {
    const direct = exact.get(address);
    if (direct) {
      resolved.push({ ...direct, matched_address: address });
      continue;
    }
    const rule = ruleRows.find((candidate) =>
      recipientPatternMatches(candidate.pattern, address),
    );
    if (rule)
      resolved.push({
        id: rule.id,
        email_address: rule.email_address,
        matched_address: address,
      });
  }
  return resolved;
}
