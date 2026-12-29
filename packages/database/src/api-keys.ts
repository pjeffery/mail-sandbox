import { randomUUID } from "node:crypto";
import { pool } from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

export async function createApiKey(mailboxId: string, name: string) {
  const id = randomUUID(),
    secret = `sandbox_${token()}`;
  const { rows } = await pool.query(
    `INSERT INTO api_keys(id,mailbox_id,name,token_hash) VALUES($1,$2,$3,$4)
     RETURNING id,name,created_at,last_used_at,revoked_at`,
    [id, mailboxId, name, digest(secret)],
  );
  return { ...rows[0], api_key: secret };
}

export async function listApiKeys(mailboxId: string) {
  const { rows } = await pool.query(
    `SELECT id,name,created_at,last_used_at,revoked_at FROM api_keys
     WHERE mailbox_id=$1 ORDER BY created_at DESC,id`,
    [mailboxId],
  );
  return rows;
}

export async function revokeApiKey(mailboxId: string, id: string) {
  const result = await pool.query(
    "UPDATE api_keys SET revoked_at=COALESCE(revoked_at,now()) WHERE mailbox_id=$1 AND id=$2",
    [mailboxId, id],
  );
  return Boolean(result.rowCount);
}

export async function authenticateApiKey(secret: string) {
  if (!/^sandbox_[A-Za-z0-9_-]{43}$/.test(secret)) return null;
  const { rows } = await pool.query(
    `SELECT k.id,k.mailbox_id FROM api_keys k JOIN accounts a ON a.id=k.mailbox_id
     WHERE k.token_hash=$1 AND k.revoked_at IS NULL AND a.disabled_at IS NULL
     AND (a.expires_at IS NULL OR a.expires_at>now())
     AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id
       AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))`,
    [digest(secret)],
  );
  return (rows[0] as { id: string; mailbox_id: string } | undefined) ?? null;
}
