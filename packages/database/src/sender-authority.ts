import { randomUUID } from "node:crypto";
import addressparser from "nodemailer/lib/addressparser/index.js";
import { pool } from "./index.js";

export type TenantSenderIdentity = {
  id: string | null;
  address: string;
  namespaceId: string;
  captureMailboxId: string;
  kind: "mailbox" | "alias";
};

function fail(statusCode: number, message: string) {
  return Object.assign(new Error(message), { statusCode });
}

function emailAddress(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = addressparser(trimmed);
  if (
    parsed.length !== 1 ||
    !("address" in parsed[0]) ||
    !parsed[0].address
  )
    return null;
  return parsed[0].address.trim().toLowerCase();
}

function duplicate(error: unknown, message: string): never {
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: string }).code;
    if (code === "23505" || code === "23514") throw fail(409, message);
  }
  throw error;
}

/**
 * Resolve one active sender identity in one active Tenant.
 *
 * Mailbox addresses and explicit sender aliases are both identities. An alias is
 * deliberately separate from login identity and points to a same-Tenant capture
 * mailbox for retained Application-submitted Sent copies.
 */
export async function resolveTenantSenderIdentity(
  namespaceId: string,
  senderValue: string,
): Promise<TenantSenderIdentity | null> {
  const sender = emailAddress(senderValue);
  if (!sender) return null;

  const { rows } = await pool.query(
    `SELECT NULL::uuid AS identity_id,
            a.email_address AS address,
            a.namespace_id,
            a.id AS capture_mailbox_id,
            'mailbox'::text AS kind
     FROM accounts a
     JOIN tenant_namespaces n ON n.id=a.namespace_id
     JOIN restricted_domains d
       ON d.namespace_id=a.namespace_id
      AND d.domain=lower(split_part(a.email_address,'@',2))
     WHERE a.namespace_id=$1
       AND lower(a.email_address)=$2
       AND a.role='mailbox'
       AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())
       AND n.disabled_at IS NULL
       AND d.disabled_at IS NULL

     UNION ALL

     SELECT i.id AS identity_id,
            i.address,
            i.namespace_id,
            i.submission_mailbox_id AS capture_mailbox_id,
            'alias'::text AS kind
     FROM tenant_sender_identities i
     JOIN tenant_namespaces n ON n.id=i.namespace_id
     JOIN restricted_domains d
       ON d.namespace_id=i.namespace_id
      AND d.domain=lower(split_part(i.address,'@',2))
     JOIN accounts capture ON capture.id=i.submission_mailbox_id
     WHERE i.namespace_id=$1
       AND i.address=$2
       AND i.disabled_at IS NULL
       AND n.disabled_at IS NULL
       AND d.disabled_at IS NULL
       AND capture.namespace_id=i.namespace_id
       AND capture.role='mailbox'
       AND capture.disabled_at IS NULL
       AND (capture.expires_at IS NULL OR capture.expires_at>now())
     LIMIT 1`,
    [namespaceId, sender],
  );
  const row = rows[0] as
    | {
        identity_id: string | null;
        address: string;
        namespace_id: string;
        capture_mailbox_id: string;
        kind: "mailbox" | "alias";
      }
    | undefined;
  return row
    ? {
        id: row.identity_id,
        address: row.address,
        namespaceId: row.namespace_id,
        captureMailboxId: row.capture_mailbox_id,
        kind: row.kind,
      }
    : null;
}

/** Backward-compatible name retained for callers that specifically require a mailbox. */
export async function resolveTenantSenderMailbox(
  namespaceId: string,
  senderValue: string,
) {
  const identity = await resolveTenantSenderIdentity(namespaceId, senderValue);
  if (!identity || identity.kind !== "mailbox") return null;
  return {
    id: identity.captureMailboxId,
    email: identity.address,
    namespaceId: identity.namespaceId,
  };
}

/**
 * Account role controls administrative authority, not mailbox capability.
 * Ordinary unscoped account credentials retain their pre-HLP-138 sender behaviour
 * during migration. Tenant-owned accounts may send only as themselves or an
 * explicitly granted sender alias in the same Tenant.
 */
export async function mailboxSenderAuthorised(
  mailboxId: string,
  senderValue: string,
  options: { allowNullReversePath?: boolean } = {},
) {
  if (!senderValue.trim() && options.allowNullReversePath) return true;
  const sender = emailAddress(senderValue);
  if (!sender) return false;

  const mailbox = (
    await pool.query(
      `SELECT a.id,a.email_address,a.namespace_id
       FROM accounts a
       WHERE a.id=$1
         AND a.disabled_at IS NULL
         AND (a.expires_at IS NULL OR a.expires_at>now())`,
      [mailboxId],
    )
  ).rows[0] as
    | { id: string; email_address: string; namespace_id: string | null }
    | undefined;
  if (!mailbox) return false;

  // Explicit bounded migration compatibility for ordinary, non-Tenant mailboxes.
  if (!mailbox.namespace_id) return true;

  if (mailbox.email_address.toLowerCase() === sender) {
    const { rows } = await pool.query(
      `SELECT n.id
       FROM tenant_namespaces n
       JOIN restricted_domains d
         ON d.namespace_id=n.id
        AND d.domain=lower(split_part($2,'@',2))
       WHERE n.id=$1
         AND n.disabled_at IS NULL
         AND d.disabled_at IS NULL
       LIMIT 1`,
      [mailbox.namespace_id, sender],
    );
    return Boolean(rows[0]);
  }

  const { rows } = await pool.query(
    `SELECT i.id
     FROM mailbox_sender_authorizations g
     JOIN tenant_sender_identities i ON i.id=g.sender_identity_id
     JOIN tenant_namespaces n ON n.id=i.namespace_id
     JOIN restricted_domains d
       ON d.namespace_id=i.namespace_id
      AND d.domain=lower(split_part(i.address,'@',2))
     JOIN accounts capture ON capture.id=i.submission_mailbox_id
     WHERE g.mailbox_id=$1
       AND i.address=$2
       AND g.revoked_at IS NULL
       AND i.disabled_at IS NULL
       AND i.namespace_id=$3
       AND n.disabled_at IS NULL
       AND d.disabled_at IS NULL
       AND capture.namespace_id=i.namespace_id
       AND capture.role='mailbox'
       AND capture.disabled_at IS NULL
       AND (capture.expires_at IS NULL OR capture.expires_at>now())
     LIMIT 1`,
    [mailboxId, sender, mailbox.namespace_id],
  );
  return Boolean(rows[0]);
}

export async function listTenantSenderIdentities(namespaceId: string) {
  const { rows } = await pool.query(
    `SELECT i.id,i.namespace_id,i.address,i.label,i.submission_mailbox_id,
            capture.email_address AS submission_mailbox_address,
            i.created_at,i.disabled_at
     FROM tenant_sender_identities i
     JOIN accounts capture ON capture.id=i.submission_mailbox_id
     WHERE i.namespace_id=$1
     ORDER BY i.address`,
    [namespaceId],
  );
  return rows;
}

export async function createTenantSenderIdentity(
  actorId: string,
  namespaceId: string,
  addressValue: string,
  submissionMailboxId: string,
  labelValue = "",
) {
  const address = emailAddress(addressValue);
  const label = labelValue.trim();
  if (!address || address !== addressValue.trim().toLowerCase())
    throw fail(400, "Sender identity must be one plain email address");
  if (label.length > 120) throw fail(400, "Sender identity label is too long");

  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    const scope = (
      await db.query(
        `SELECT n.id
         FROM tenant_namespaces n
         JOIN restricted_domains d
           ON d.namespace_id=n.id
          AND d.domain=$2
         JOIN accounts capture
           ON capture.id=$3
          AND capture.namespace_id=n.id
         WHERE n.id=$1
           AND n.disabled_at IS NULL
           AND d.disabled_at IS NULL
           AND capture.role='mailbox'
           AND capture.disabled_at IS NULL
           AND (capture.expires_at IS NULL OR capture.expires_at>now())
         FOR SHARE OF n,d,capture`,
        [namespaceId, address.split("@")[1], submissionMailboxId],
      )
    ).rows[0];
    if (!scope)
      throw fail(
        409,
        "Sender identity requires an active same-Tenant domain and capture mailbox",
      );

    const id = randomUUID();
    try {
      await db.query(
        `INSERT INTO tenant_sender_identities(
           id,namespace_id,address,label,submission_mailbox_id,created_by
         ) VALUES($1,$2,$3,$4,$5,$6)`,
        [id, namespaceId, address, label, submissionMailboxId, actorId],
      );
    } catch (error) {
      duplicate(error, "Sender identity conflicts with an existing mailbox or alias");
    }

    await db.query(
      `INSERT INTO namespace_admin_events(
         actor_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,$2,'sender-identity.create','sender-identity',$3,'created',$4::jsonb)`,
      [
        actorId,
        namespaceId,
        id,
        JSON.stringify({ address, label, submissionMailboxId }),
      ],
    );
    await db.query("COMMIT");
    return {
      id,
      namespace_id: namespaceId,
      address,
      label,
      submission_mailbox_id: submissionMailboxId,
      disabled_at: null,
    };
  } catch (error) {
    await db.query("ROLLBACK");
    throw error;
  } finally {
    db.release();
  }
}

export async function setTenantSenderIdentityDisabled(
  actorId: string,
  namespaceId: string,
  id: string,
  disabled: boolean,
) {
  const { rows } = await pool.query(
    `UPDATE tenant_sender_identities
     SET disabled_at=$3
     WHERE id=$1 AND namespace_id=$2
     RETURNING id,address,disabled_at`,
    [id, namespaceId, disabled ? new Date() : null],
  );
  const row = rows[0];
  if (!row) return null;
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,'sender-identity.state','sender-identity',$3,$4,$5::jsonb)`,
    [
      actorId,
      namespaceId,
      id,
      disabled ? "disabled" : "enabled",
      JSON.stringify({ address: row.address }),
    ],
  );
  return row;
}

export async function grantMailboxSenderAuthorization(
  actorId: string,
  namespaceId: string,
  mailboxId: string,
  senderIdentityId: string,
) {
  const scope = (
    await pool.query(
      `SELECT
         EXISTS(SELECT 1 FROM accounts WHERE id=$1) AS mailbox_exists,
         EXISTS(SELECT 1 FROM tenant_sender_identities WHERE id=$2) AS identity_exists,
         (SELECT namespace_id FROM accounts WHERE id=$1) AS mailbox_namespace_id,
         (SELECT namespace_id FROM tenant_sender_identities WHERE id=$2) AS identity_namespace_id`,
      [mailboxId, senderIdentityId],
    )
  ).rows[0] as {
    mailbox_exists: boolean;
    identity_exists: boolean;
    mailbox_namespace_id: string | null;
    identity_namespace_id: string | null;
  };

  if (!scope.mailbox_exists || !scope.identity_exists)
    throw fail(404, "Mailbox or sender identity not found");
  if (
    scope.mailbox_namespace_id !== namespaceId ||
    scope.identity_namespace_id !== namespaceId
  )
    throw fail(409, "Sender authorization must remain inside one Tenant");

  try {
    const { rows } = await pool.query(
      `INSERT INTO mailbox_sender_authorizations(
         mailbox_id,sender_identity_id,created_by,revoked_at
       )
       SELECT $2,$3,$1,NULL
       FROM accounts a
       JOIN tenant_sender_identities i ON i.id=$3
       WHERE a.id=$2
         AND a.namespace_id=$4
         AND i.namespace_id=$4
       ON CONFLICT(mailbox_id,sender_identity_id)
       DO UPDATE SET created_by=EXCLUDED.created_by,
                     created_at=now(),
                     revoked_at=NULL
       RETURNING mailbox_id,sender_identity_id,created_at,revoked_at`,
      [actorId, mailboxId, senderIdentityId, namespaceId],
    );
    if (!rows[0]) throw fail(404, "Mailbox or sender identity not found");
    await pool.query(
      `INSERT INTO namespace_admin_events(
         actor_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,$2,'sender-authorization.grant','sender-authorization',$3,'granted',$4::jsonb)`,
      [
        actorId,
        namespaceId,
        `${mailboxId}:${senderIdentityId}`,
        JSON.stringify({ mailboxId, senderIdentityId }),
      ],
    );
    return rows[0];
  } catch (error) {
    duplicate(error, "Sender authorization must remain inside one Tenant");
  }
}

export async function revokeMailboxSenderAuthorization(
  actorId: string,
  namespaceId: string,
  mailboxId: string,
  senderIdentityId: string,
) {
  const { rows } = await pool.query(
    `UPDATE mailbox_sender_authorizations g
     SET revoked_at=now()
     FROM accounts a,tenant_sender_identities i
     WHERE g.mailbox_id=$1
       AND g.sender_identity_id=$2
       AND a.id=g.mailbox_id
       AND i.id=g.sender_identity_id
       AND a.namespace_id=$3
       AND i.namespace_id=$3
       AND g.revoked_at IS NULL
     RETURNING g.mailbox_id,g.sender_identity_id,g.revoked_at`,
    [mailboxId, senderIdentityId, namespaceId],
  );
  if (!rows[0]) return false;
  await pool.query(
    `INSERT INTO namespace_admin_events(
       actor_id,namespace_id,action,object_type,object_ref,result,metadata
     ) VALUES($1,$2,'sender-authorization.revoke','sender-authorization',$3,'revoked',$4::jsonb)`,
    [
      actorId,
      namespaceId,
      `${mailboxId}:${senderIdentityId}`,
      JSON.stringify({ mailboxId, senderIdentityId }),
    ],
  );
  return true;
}

export async function listMailboxSenderAuthorizations(
  namespaceId: string,
  mailboxId: string,
) {
  const { rows } = await pool.query(
    `SELECT g.mailbox_id,g.sender_identity_id,g.created_at,g.revoked_at,
            i.address,i.label,i.disabled_at AS sender_disabled_at
     FROM mailbox_sender_authorizations g
     JOIN accounts a ON a.id=g.mailbox_id
     JOIN tenant_sender_identities i ON i.id=g.sender_identity_id
     WHERE g.mailbox_id=$1
       AND a.namespace_id=$2
       AND i.namespace_id=$2
     ORDER BY i.address`,
    [mailboxId, namespaceId],
  );
  return rows;
}
