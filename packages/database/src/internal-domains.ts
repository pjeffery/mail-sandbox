/** Database-owned internal identities; a managed domain is not a Tenant. */
import {
  pool,
  transaction,
} from "./index.js";
import { internalMailDomains } from "../../config/src/index.js";
import { requireDomainRiskAcknowledgement } from "../../shared/src/domain-risk.js";

const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

export async function listManagedInternalDomains() {
  const { rows } = await pool.query(
    "SELECT domain,created_at,risk_class,risk_acknowledged,tld_snapshot FROM managed_internal_domains ORDER BY domain",
  );
  return rows;
}

/** Legacy configured domains are always included; new database entries are additive. */
export async function getInternalMailDomains() {
  const rows = await listManagedInternalDomains();
  return [
    ...new Set([
      ...internalMailDomains,
      ...rows.map((row) => String(row.domain)),
    ]),
  ];
}

export async function createManagedInternalDomain(
  actorId: string,
  domainValue: string,
  riskAcknowledged = false,
) {
  const risk = requireDomainRiskAcknowledgement(domainValue, riskAcknowledged);
  if (internalMailDomains.includes(risk.domain))
    throw fail(409, "Domain is already configured through the environment");
  try {
    return await transaction(async (db) => {
      const conflicts = await db.query(
        `SELECT EXISTS(
          SELECT 1 FROM accounts
          WHERE lower(split_part(email_address,'@',2))=$1 AND namespace_id IS NOT NULL
        ) AS owned_accounts`,
        [risk.domain],
      );
      if (conflicts.rows[0].owned_accounts)
        throw fail(
          409,
          "Domain has Tenant-owned mailboxes and cannot be made global",
        );
      const result = await db.query(
        `INSERT INTO managed_internal_domains
          (domain,created_by,risk_class,risk_acknowledged,tld_snapshot)
          VALUES ($1,$2,$3,$4,$5) RETURNING *`,
        [
          risk.domain,
          actorId,
          risk.riskClass,
          risk.requiresAcknowledgement,
          risk.tldSnapshot,
        ],
      );
      await db.query(
        `INSERT INTO domain_registration_audit
          (actor_id,domain,domain_category,risk_class,risk_acknowledged,tld_snapshot)
          VALUES ($1,$2,'internal',$3,$4,$5)`,
        [
          actorId,
          risk.domain,
          risk.riskClass,
          risk.requiresAcknowledgement,
          risk.tldSnapshot,
        ],
      );
      return result.rows[0];
    });
  } catch (error) {
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      (error as { code?: string }).code === "23505"
    )
      throw fail(409, "Domain is already registered or belongs to a Tenant");
    throw error;
  }
}
