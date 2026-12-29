/**
 * Account provisioning and shared SMTP/web password authentication.
 * Faker produces readable identities; node:crypto produces passwords and internal IDs.
 */
import { randomUUID } from "node:crypto";
import { fakerEN as faker } from "@faker-js/faker";
import { pool } from "./index.js";
import {
  assertUnscopedDomainAllowed,
  recordNamespaceMailboxCreated,
  validateTenantMailboxBoundary,
} from "./namespaces.js";
import { config } from "../../config/src/index.js";
import { selectInternalMailDomain } from "../../shared/src/domains.js";
import { getInternalMailDomains } from "./internal-domains.js";
import {
  token,
  hashPassword,
  verifyPassword,
} from "../../shared/src/security.js";
// Unknown usernames still perform password hashing, reducing a simple timing clue
// about which accounts exist. This dummy hash is generated once per process.
const dummy = await hashPassword(token());

/**
 * Create a disposable identity and return its plaintext password exactly here.
 * Only the salted password hash is persisted. requestor/version are descriptive
 * client metadata, not authorization controls or mailbox-routing instructions.
 */
export async function createAccount(
  requestor?: string,
  version?: string,
  requestedDomain?: string,
) {
  const id = randomUUID(),
    pass = token(),
    domain = selectInternalMailDomain(await getInternalMailDomains(), requestedDomain);
  await assertUnscopedDomainAllowed(domain);
  // A zero account TTL means no automatic account expiry (stored as SQL NULL).
  const expiresAt = config.ACCOUNT_TTL_HOURS
    ? new Date(Date.now() + config.ACCOUNT_TTL_HOURS * 3600000).toISOString()
    : null;
  const passwordHash = await hashPassword(pass);
  let firstName = "",
    lastName = "",
    user = "",
    inserted = false;
  // Faker identities are not unique or secret. Let PostgreSQL arbitrate collisions,
  // including concurrent provisioning, and keep security tokens on node:crypto.
  for (let attempt = 0; attempt < 10; attempt++) {
    firstName = faker.person.firstName();
    lastName = faker.person.lastName();
    user = faker.internet
      .email({
        firstName,
        lastName,
        provider: domain,
        allowSpecialCharacters: false,
      })
      .toLowerCase();
    const result = await pool.query(
      "INSERT INTO accounts(id,email_address,username,password_hash,requestor,version,expires_at,first_name,last_name) VALUES($1,$2,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (username) DO NOTHING RETURNING id",
      [
        id,
        user,
        passwordHash,
        requestor,
        version,
        expiresAt,
        firstName,
        lastName,
      ],
    );
    if (result.rowCount) {
      inserted = true;
      break;
    }
  }
  if (!inserted) throw new Error("Could not allocate a unique account email");
  console.log(
    JSON.stringify({ event: "account_created", mailboxId: id, domain }),
  );
  // Public connection settings tell clients where to connect; they may differ
  // from the interface address on which the SMTP process listens.
  return {
    id,
    user,
    pass,
    domain,
    firstName,
    lastName,
    smtp: {
      host: config.SMTP_PUBLIC_HOST,
      port: config.SMTP_PORT,
      secure: false,
      starttls: Boolean(config.SMTP_TLS_CERT),
      requireTLS: config.SMTP_REQUIRE_TLS,
    },
    web: `${config.PUBLIC_BASE_URL}/mailbox`,
    expiresAt,
  };
}
/** Return the enabled, unexpired mailbox UUID on success, or null for invalid credentials.
 * Database errors propagate so SMTP/API can report service failure instead of bad credentials.
 */
/**
 * Create one explicit administrator-managed mailbox identity. This may use a
 * public-looking domain, but remains a local Mail Sandbox identity only.
 */
export async function createManagedExternalAccount(
  requestedEmail: string,
  requestor?: string,
  version?: string,
) {
  const email = requestedEmail.trim().toLowerCase();
  const at = email.lastIndexOf("@");
  if (
    at <= 0 ||
    at === email.length - 1 ||
    email.length > 254 ||
    /\s/.test(email)
  )
    throw Object.assign(new Error("Invalid mailbox email address"), {
      statusCode: 400,
    });

  const domain = email.slice(at + 1);
  await assertUnscopedDomainAllowed(domain);

  const id = randomUUID();
  const pass = token();
  const passwordHash = await hashPassword(pass);
  const expiresAt = config.ACCOUNT_TTL_HOURS
    ? new Date(Date.now() + config.ACCOUNT_TTL_HOURS * 3600000).toISOString()
    : null;
  const result = await pool.query(
    `INSERT INTO accounts(
       id,email_address,username,password_hash,requestor,version,expires_at,
       first_name,last_name,managed_external_identity
     ) VALUES($1,$2,$2,$3,$4,$5,$6,'','',true)
     ON CONFLICT (username) DO NOTHING
     RETURNING id`,
    [id, email, passwordHash, requestor, version, expiresAt],
  );
  if (!result.rowCount)
    throw Object.assign(new Error("Mailbox identity already exists"), {
      statusCode: 409,
    });

  console.log(
    JSON.stringify({
      event: "managed_external_account_created",
      mailboxId: id,
      domain: email.slice(at + 1),
    }),
  );
  return {
    id,
    user: email,
    pass,
    domain: email.slice(at + 1),
    firstName: "",
    lastName: "",
    managedExternalIdentity: true,
    smtp: {
      host: config.SMTP_PUBLIC_HOST,
      port: config.SMTP_PORT,
      secure: false,
      starttls: Boolean(config.SMTP_TLS_CERT),
      requireTLS: config.SMTP_REQUIRE_TLS,
    },
    web: `${config.PUBLIC_BASE_URL}/mailbox`,
    expiresAt,
  };
}

export async function createTenantManagedAccount(
  requestedEmail: string,
  namespaceId: string,
  actorId: string,
  requestor?: string,
  version?: string,
  // A mailbox for a person has a name; a service mailbox has none.
  person?: { firstName: string; lastName: string },
) {
  const email = requestedEmail.trim().toLowerCase();
  const at = email.lastIndexOf("@");
  if (
    at <= 0 ||
    at === email.length - 1 ||
    email.length > 254 ||
    /\s/.test(email)
  )
    throw Object.assign(new Error("Invalid mailbox email address"), {
      statusCode: 400,
    });

  const domain = email.slice(at + 1);
  const id = randomUUID();
  const pass = token();
  const passwordHash = await hashPassword(pass);
  const expiresAt = config.ACCOUNT_TTL_HOURS
    ? new Date(Date.now() + config.ACCOUNT_TTL_HOURS * 3600000).toISOString()
    : null;
  const db = await pool.connect();

  try {
    await db.query("BEGIN");
    await validateTenantMailboxBoundary(namespaceId, domain, db);
    const result = await db.query(
      `INSERT INTO accounts(
         id,email_address,username,password_hash,requestor,version,expires_at,
         first_name,last_name,managed_external_identity,namespace_id
       ) VALUES($1,$2,$2,$3,$4,$5,$6,$8,$9,true,$7)
       ON CONFLICT (username) DO NOTHING
       RETURNING id`,
      [
        id, email, passwordHash, requestor, version, expiresAt, namespaceId,
        person?.firstName ?? "", person?.lastName ?? "",
      ],
    );
    if (!result.rowCount)
      throw Object.assign(new Error("Mailbox identity already exists"), {
        statusCode: 409,
      });
    await recordNamespaceMailboxCreated(db, actorId, namespaceId, id, email);
    await db.query("COMMIT");
  } catch (error) {
    await db.query("ROLLBACK");
    if (
      error &&
      typeof error === "object" &&
      "code" in error &&
      (error as { code?: string }).code === "23514"
    )
      throw Object.assign(
        new Error("Namespace ownership policy rejected the mailbox"),
        {
          statusCode: 409,
        },
      );
    throw error;
  } finally {
    db.release();
  }

  console.log(
    JSON.stringify({
      event: "tenant_managed_account_created",
      mailboxId: id,
      namespaceId,
      domain,
    }),
  );
  return {
    id,
    user: email,
    pass,
    domain,
    firstName: "",
    lastName: "",
    managedExternalIdentity: true,
    namespaceId,
    smtp: {
      host: config.SMTP_PUBLIC_HOST,
      port: config.SMTP_PORT,
      secure: false,
      starttls: Boolean(config.SMTP_TLS_CERT),
      requireTLS: config.SMTP_REQUIRE_TLS,
    },
    web: `${config.PUBLIC_BASE_URL}/mailbox`,
    expiresAt,
  };
}

// Shared by sign-in and the open-session check so the two cannot drift apart.
const maySignIn =
  "a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())" +
  " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id" +
  " AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))";
export async function accountsStillAllowed(ids: string[]): Promise<string[]> {
  const { rows } = await pool.query(
    "SELECT a.id::text AS id FROM accounts a WHERE a.id::text=ANY($1::text[]) AND " + maySignIn,
    [ids],
  );
  return rows.map((row) => row.id as string);
}
export async function authenticate(user: string, pass: string) {
  const { rows } = await pool.query(
    "SELECT a.id,a.password_hash FROM accounts a WHERE a.username=$1 AND " + maySignIn,
    [user],
  );
  const valid = await verifyPassword(pass, rows[0]?.password_hash ?? dummy);
  if (!valid || !rows[0]) return null;
  await pool.query("UPDATE accounts SET last_used_at=now() WHERE id=$1", [
    rows[0].id,
  ]);
  return rows[0].id as string;
}
