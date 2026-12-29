import {
  createHash,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import type { PoolClient } from "pg";
import { pool } from "./index.js";
import {
  ensureServiceSender,
  serviceDomain,
} from "./application-tenant-reconciliation.js";
import {
  hashPassword,
  token,
} from "../../shared/src/security.js";
import type { AuthenticatedApplicationReconciliationKey } from "./application-reconciliation-keys.js";

type Credential = AuthenticatedApplicationReconciliationKey & {
  credential_source?: "reconciliation" | "application";
};

export type OwnerAttestation = {
  subject: string;
  email: string;
  verifiedAt: string;
};

const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const normEmail = (email: string) => email.trim().toLowerCase();

function assertRecentProof(proof: OwnerAttestation) {
  const verified = Date.parse(proof.verifiedAt);
  if (!Number.isFinite(verified) ||
      verified > Date.now() + 60_000 ||
      verified < Date.now() - 15 * 60_000)
    throw fail(409, "Organisation owner verification must be recent");
}

async function liveApplication(db: PoolClient, credential: Credential) {
  const table = credential.credential_source === "application"
    ? "application_credentials" : "application_reconciliation_keys";
  const scope = credential.credential_source === "application"
    ? `AND (k.scope_mode='application' OR EXISTS (
        SELECT 1 FROM application_credential_capabilities kc
        WHERE kc.credential_id=k.id AND kc.capability='tenant_reconcile'
      ))` : "";
  const row = (await db.query(
    `SELECT c.id,c.slug,COALESCE((
         SELECT array_agg(capability) FROM consumer_capabilities
         WHERE consumer_id=c.id
       ),'{}'::text[]) AS capabilities
       FROM ${table} k JOIN consumers c ON c.id=k.consumer_id
       JOIN consumer_capabilities cc ON cc.consumer_id=c.id
         AND cc.capability='tenant_reconcile'
       WHERE k.id=$1 AND k.consumer_id=$2
         AND k.revoked_at IS NULL AND c.disabled_at IS NULL
         ${scope} FOR UPDATE OF k`,
    [credential.id, credential.consumer_id],
  )).rows[0] as { id: string; slug: string; capabilities: string[] } | undefined;
  if (!row) throw fail(401, "Application reconciliation credential unavailable");
  return row;
}

async function audit(db: PoolClient, consumerId: string, namespaceId: string,
                     action: string, type: string, objectRef: string, result: string) {
  await db.query(
    `INSERT INTO namespace_admin_events(
      actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
    ) VALUES(NULL,$1,$2,$3,$4,$5,$6,'{}'::jsonb)`,
    [consumerId, namespaceId, action, type, objectRef, result],
  );
}

/**
 * Two-stage onboarding: the Application authenticates a recently verified owner,
 * then hands a short-lived, one-use claim to that same signed-in owner.
 * Neither the owner email nor a normal reconciliation credential alone grants
 * Tenant Admin authority. Pending Tenants/bindings are unusable for sending.
 */
export async function prepareTenantOwnerClaim(
  credential: Credential, externalRef: string, name: string,
  owner: OwnerAttestation, renew = false,
) {
  assertRecentProof(owner);
  const email = normEmail(owner.email);
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const app = await liveApplication(db, credential);
    // Serialises same canonical Tenant name across consumer integrations.
    await db.query("SELECT pg_advisory_xact_lock(hashtext(lower($1)))", [name]);
    const current = (await db.query(
      `SELECT n.id,n.name,n.disabled_at,b.disabled_at AS binding_disabled,
              o.owner_subject,o.owner_email,o.token_expires_at,o.claimed_at
       FROM consumer_namespace_bindings b
       JOIN tenant_namespaces n ON n.id=b.namespace_id
       LEFT JOIN tenant_owner_claims o ON o.namespace_id=n.id
       WHERE b.consumer_id=$1 AND b.external_ref=$2
       FOR UPDATE OF n,b`,
      [app.id, externalRef],
    )).rows[0];

    if (current) {
      if (current.name !== name || !current.owner_subject ||
          current.owner_subject !== owner.subject ||
          current.owner_email !== email)
        throw fail(409, "Existing Tenant owner onboarding identity mismatch");
      if (current.claimed_at) {
        await db.query("COMMIT");
        return { active: current.disabled_at === null &&
                  current.binding_disabled === null,
          namespace: { id: current.id, name: current.name },
          onboarding: { status: "claimed" }, claim_token: null };
      }
      let claimToken: string | null = null;
      if (renew) {
        claimToken = token();
        await db.query(
          `UPDATE tenant_owner_claims
             SET token_hash=$2,token_expires_at=now()+interval '15 minutes',
                 verified_at=$3
             WHERE namespace_id=$1 AND claimed_at IS NULL`,
          [current.id, hash(claimToken), owner.verifiedAt],
        );
        await audit(db, app.id, current.id, "tenant-owner.claim.renew",
                    "tenant-owner-claim", current.id, "renewed");
      }
      const expiry = renew
        ? new Date(Date.now() + 15 * 60_000).toISOString()
        : current.token_expires_at;
      await db.query("COMMIT");
      return { active: false, namespace: { id: current.id, name: current.name },
        onboarding: { status: "pending_owner_claim", expires_at: expiry },
        claim_token: claimToken };
    }

    const occupied = await db.query(
      "SELECT id FROM tenant_namespaces WHERE lower(name)=lower($1) LIMIT 1 FOR SHARE",
      [name],
    );
    if (occupied.rowCount)
      throw fail(409, "A canonical Tenant with this name already exists; Platform Admin reconciliation required");
    const namespaceId = randomUUID();
    const domain = serviceDomain(externalRef, app.slug);
    const claimToken = token();
    await db.query(
      "INSERT INTO tenant_namespaces(id,name,disabled_at) VALUES($1,$2,now())",
      [namespaceId, name],
    );
    await db.query(
      `INSERT INTO consumer_namespace_bindings(
           consumer_id,namespace_id,external_ref,disabled_at
         ) VALUES($1,$2,$3,now())`,
      [app.id, namespaceId, externalRef],
    );
    await db.query(
      `INSERT INTO restricted_domains(domain,namespace_id,created_by,disabled_at)
         VALUES($1,$2,NULL,now())`,
      [domain, namespaceId],
    );
    await db.query(
      `INSERT INTO tenant_owner_claims(
           id,consumer_id,namespace_id,external_ref,owner_subject,owner_email,
           verified_at,token_hash,token_expires_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '15 minutes')`,
      [randomUUID(), app.id, namespaceId, externalRef,
       owner.subject, email, owner.verifiedAt, hash(claimToken)],
    );
    await audit(db, app.id, namespaceId, "tenant-owner.claim.create",
                "tenant-owner-claim", namespaceId, "pending");
    await db.query("COMMIT");
    return { active: false, namespace: { id: namespaceId, name },
      domains: [{ domain, active: false }], sender: null,
      onboarding: { status: "pending_owner_claim",
                    expires_at: new Date(Date.now() + 15*60_000).toISOString() },
      claim_token: claimToken };
  } catch (error) {
    await db.query("ROLLBACK");
    if (error && typeof error === "object" && "code" in error &&
        (error.code === "23505" || error.code === "23503"))
      throw fail(409, "Tenant owner onboarding conflicts with existing ownership");
    throw error;
  } finally { db.release(); }
}

/** Claim happens only through a credential-authenticated consumer backend after
 * checking that the same signed-in, verified user holds the claim. */
export async function claimTenantOwner(
  credential: Credential, externalRef: string, owner: OwnerAttestation,
  claimToken: string,
) {
  assertRecentProof(owner);
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const app = await liveApplication(db, credential);
    const claim = (await db.query(
      `SELECT o.namespace_id,o.owner_subject,o.owner_email,o.token_hash,
              o.claimed_at,o.token_expires_at,n.name,n.disabled_at,
              d.domain,b.disabled_at AS binding_disabled
         FROM tenant_owner_claims o
         JOIN tenant_namespaces n ON n.id=o.namespace_id
         JOIN consumer_namespace_bindings b
           ON b.namespace_id=n.id AND b.consumer_id=o.consumer_id
         JOIN restricted_domains d ON d.namespace_id=n.id
         WHERE o.consumer_id=$1 AND o.external_ref=$2
         FOR UPDATE OF o,n,b`,
      [app.id, externalRef],
    )).rows[0];
    if (!claim || claim.claimed_at || !claim.disabled_at ||
        claim.binding_disabled === null || !claim.token_hash ||
        claim.owner_subject !== owner.subject ||
        claim.owner_email !== normEmail(owner.email) ||
        new Date(claim.token_expires_at).getTime() <= Date.now())
      throw fail(409, "Tenant owner claim unavailable or expired");
    const got = Buffer.from(hash(claimToken), "hex");
    const expected = Buffer.from(claim.token_hash, "hex");
    if (got.length !== expected.length || !timingSafeEqual(got, expected))
      throw fail(409, "Tenant owner claim unavailable or expired");

    let account = (await db.query(
      `SELECT id,role,disabled_at,expires_at FROM accounts
         WHERE lower(email_address)=$1 FOR UPDATE`,
      [claim.owner_email],
    )).rows[0] as
      {id: string; role: string; disabled_at: Date|null; expires_at: Date|null}
      | undefined;
    let firstTimePassword: string | null = null;
    if (account) {
      if (account.role === "platform_admin" || account.disabled_at ||
          account.expires_at)
        throw fail(409, "Owner account requires Platform Admin review");
    } else {
      const domainOwner = await db.query(
        "SELECT 1 FROM restricted_domains WHERE domain=split_part($1,'@',2)",
        [claim.owner_email],
      );
      if (domainOwner.rowCount)
        throw fail(409, "Owner email belongs to a restricted Tenant domain; use a verified existing account");
      firstTimePassword = token();
      const id = randomUUID();
      await db.query(
        `INSERT INTO accounts(
          id,email_address,username,password_hash,requestor,version,
          expires_at,first_name,last_name,managed_external_identity,role
         ) VALUES($1,$2,$2,$3,$4,'tenant-owner',NULL,'','',true,'tenant_admin')`,
        [id, claim.owner_email, await hashPassword(firstTimePassword),
         `application:${app.slug}:verified-owner`],
      );
      account = { id, role: "tenant_admin", disabled_at: null, expires_at: null };
    }

    await db.query(
      `INSERT INTO tenant_admin_assignments(
          account_id,namespace_id,granted_by,revoked_at
         ) VALUES($1,$2,NULL,NULL)
         ON CONFLICT(account_id,namespace_id)
         DO UPDATE SET revoked_at=NULL,granted_at=now()`,
      [account.id, claim.namespace_id],
    );
    if (account.role !== "tenant_admin")
      await db.query(
        "UPDATE accounts SET role='tenant_admin' WHERE id=$1", [account.id],
      );
    // Enable only after the replacement/initial administrator is committed.
    await db.query(
      "UPDATE tenant_namespaces SET disabled_at=NULL WHERE id=$1",
      [claim.namespace_id],
    );
    await db.query(
      "UPDATE restricted_domains SET disabled_at=NULL WHERE namespace_id=$1",
      [claim.namespace_id],
    );
    const sender = await ensureServiceSender(
      db, claim.namespace_id, claim.domain, app.slug,
    );
    for (const permission of ["api_submission", "tenant_status_read"] as const) {
      if (!app.capabilities.includes(permission)) continue;
      await db.query(
        `INSERT INTO consumer_namespace_permissions(
             consumer_id,namespace_id,permission,granted_by
           ) VALUES($1,$2,$3,NULL) ON CONFLICT DO NOTHING`,
        [app.id, claim.namespace_id, permission],
      );
    }
    await db.query(
      `UPDATE consumer_namespace_bindings SET disabled_at=NULL
         WHERE consumer_id=$1 AND namespace_id=$2`,
      [app.id, claim.namespace_id],
    );
    await db.query(
      `UPDATE tenant_owner_claims
         SET claimed_at=now(), token_hash=NULL, owner_account_id=$2
         WHERE namespace_id=$1`,
      [claim.namespace_id, account.id],
    );
    await audit(db, app.id, claim.namespace_id, "tenant-owner.claim.complete",
                "account", account.id, "granted");
    await db.query("COMMIT");
    return { active: true, namespace: { id: claim.namespace_id, name: claim.name },
      domains: [{ domain: claim.domain, active: true }],
      sender: sender.email_address, onboarding: { status: "claimed" },
      owner: { account_id: account.id, email: claim.owner_email },
      // Never logged or stored by Mail Sandbox: deliver only through the
      // consumer's authenticated verified-owner session.
      owner_credentials: firstTimePassword
        ? { user: claim.owner_email, pass: firstTimePassword }
        : null };
  } catch (error) {
    await db.query("ROLLBACK");
    if (error && typeof error === "object" && "code" in error &&
        error.code === "23505")
      throw fail(409, "Owner identity conflicts with an existing Mail Sandbox account");
    throw error;
  } finally { db.release(); }
}
