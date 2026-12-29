import { randomUUID } from "node:crypto";
import { pool } from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

export const MAILBOX_TEST_SESSION_HOURS = 2;
export const MAILBOX_TEST_LAUNCH_MINUTES = 5;

const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

export function mailboxTestSessionCookieName(id: string) {
  return `sandbox_test_${id.replaceAll("-", "")}`;
}

async function event(
  client: { query: (sql: string, values?: unknown[]) => Promise<unknown> },
  sessionId: string,
  name: string,
  result: string,
  actorId: string | null,
  metadata: Record<string, unknown> = {},
) {
  await client.query(
    `INSERT INTO mailbox_test_session_events(
       session_id,actor_id,event,result,metadata
     ) VALUES($1,$2,$3,$4,$5::jsonb)
     ON CONFLICT(session_id,event,result) DO NOTHING`,
    [sessionId, actorId, name, result, JSON.stringify(metadata)],
  );
}

async function recordUnavailableTestSessionAccess(
  sessionId: string,
  kind: "bearer_rejected" | "expired_while_unavailable",
) {
  // This security journal has no FK into a fenced Tenant: it must remain
  // writable while the mailbox's own event table is protected from writes.
  // First denial per session/type only; leave historical records unchanged.
  await pool.query(
    "INSERT INTO tenant_deletion_credential_denials(session_id,namespace_id,kind,event_day)"+
    " SELECT s.id,a.namespace_id,$2,CURRENT_DATE FROM mailbox_test_sessions s"+
    " JOIN accounts a ON a.id=s.mailbox_id"+
    " JOIN tenant_namespaces ns ON ns.id=a.namespace_id"+
    " WHERE s.id=$1 AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)"+
    " AND NOT EXISTS (SELECT 1 FROM tenant_deletion_credential_denials d"+
    " WHERE d.session_id=s.id AND d.kind=$2)"+
    " ON CONFLICT DO NOTHING",
    [sessionId,kind],
  );
}

export async function recordExpiredMailboxTestSessions() {
  await pool.query(
    "INSERT INTO tenant_deletion_credential_denials(session_id,namespace_id,kind,event_day)"+
    " SELECT s.id,a.namespace_id,'expired_while_unavailable',CURRENT_DATE"+
    " FROM mailbox_test_sessions s JOIN accounts a ON a.id=s.mailbox_id"+
    " JOIN tenant_namespaces ns ON ns.id=a.namespace_id"+
    " WHERE s.expires_at<=now()"+
    " AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)"+
    " AND NOT EXISTS (SELECT 1 FROM tenant_deletion_credential_denials d"+
    " WHERE d.session_id=s.id AND d.kind='expired_while_unavailable')"+
    " LIMIT 100 ON CONFLICT DO NOTHING",
  );
  const { rows } = await pool.query(
    `SELECT id FROM mailbox_test_sessions
     WHERE expires_at<=now()
        AND NOT EXISTS (SELECT 1 FROM accounts a JOIN tenant_namespaces ns ON ns.id=a.namespace_id WHERE a.id=mailbox_test_sessions.mailbox_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
        AND NOT EXISTS (
         SELECT 1 FROM mailbox_test_session_events e
         WHERE e.session_id=mailbox_test_sessions.id
           AND e.event='expired'
           AND e.result='expired'
       )
     LIMIT 100`,
  );
  for (const row of rows)
    await event(pool, row.id, "expired", "expired", null);
}

export async function createMailboxTestSession(
  actorId: string,
  targetMailboxId: string,
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const actor = (
      await client.query(
        `SELECT id,role FROM accounts
         WHERE id=$1
            AND disabled_at IS NULL
            AND (expires_at IS NULL OR expires_at>now())
            AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=accounts.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
          FOR SHARE`,
        [actorId],
      )
    ).rows[0];
    if (!actor || actor.role !== "platform_admin")
      throw fail(403, "Platform administrator required");

    const target = (
      await client.query(
        `SELECT id,email_address
         FROM accounts
         WHERE id=$1
            AND disabled_at IS NULL
            AND (expires_at IS NULL OR expires_at>now())
            AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=accounts.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
          FOR SHARE`,
        [targetMailboxId],
      )
    ).rows[0];
    if (!target) throw fail(409, "Only active mailboxes can be opened for testing");

    const id = randomUUID();
    const launchToken = token();
    const launchExpiresAt = new Date(
      Date.now() + MAILBOX_TEST_LAUNCH_MINUTES * 60_000,
    );
    const expiresAt = new Date(
      Date.now() + MAILBOX_TEST_SESSION_HOURS * 3_600_000,
    );
    await client.query(
      `INSERT INTO mailbox_test_sessions(
         id,mailbox_id,created_by,launch_token_hash,launch_expires_at,expires_at
       ) VALUES($1,$2,$3,$4,$5,$6)`,
      [id, target.id, actorId, digest(launchToken), launchExpiresAt, expiresAt],
    );
    await event(client, id, "created", "created", actorId, {
      mailboxId: target.id,
      email: target.email_address,
      expiresAt: expiresAt.toISOString(),
    });
    await client.query("COMMIT");
    return {
      id,
      mailboxId: target.id as string,
      email: target.email_address as string,
      launchToken,
      launchExpiresAt: launchExpiresAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
    };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function exchangeMailboxTestSession(
  sessionId: string,
  launchToken: string,
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const row = (
      await client.query(
        `SELECT s.*,a.email_address,a.first_name,a.last_name,
                a.disabled_at IS NULL
                  AND (a.expires_at IS NULL OR a.expires_at>now()) AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)) AS target_active
         FROM mailbox_test_sessions s
         JOIN accounts a ON a.id=s.mailbox_id
         WHERE s.id=$1
         FOR UPDATE OF s`,
        [sessionId],
      )
    ).rows[0];
    if (!row) throw fail(404, "Test session not found");

    const reject = (reason: string, statusCode = 401): never => {
      throw Object.assign(
        fail(statusCode, "Test session launch is invalid or expired"),
        { testSessionRejection: reason },
      );
    };

    if (row.revoked_at) reject("revoked");
    if (!row.target_active) reject("target_unavailable");
    if (new Date(row.expires_at).getTime() <= Date.now()) reject("expired");
    if (row.exchanged_at || !row.launch_token_hash)
      reject("already_exchanged", 409);
    if (new Date(row.launch_expires_at).getTime() <= Date.now())
      reject("launch_expired");
    if (digest(launchToken) !== row.launch_token_hash)
      reject("invalid_launch_token");

    const secret = token();
    const csrf = token();
    await client.query(
      `UPDATE mailbox_test_sessions
       SET token_hash=$2,
           csrf=$3,
           exchanged_at=now(),
           launch_token_hash=NULL,
           last_used_at=now()
       WHERE id=$1`,
      [sessionId, digest(secret), csrf],
    );
    await event(client, sessionId, "exchanged", "success", null, {
      mailboxId: row.mailbox_id,
    });
    await client.query("COMMIT");
    return {
      id: sessionId,
      secret,
      csrf,
      expiresAt: new Date(row.expires_at).toISOString(),
      user: {
        id: row.mailbox_id as string,
        email: row.email_address as string,
        firstName: (row.first_name as string | null) ?? "",
        lastName: (row.last_name as string | null) ?? "",
      },
    };
  } catch (error) {
    await client.query("ROLLBACK");
    const reason = (error as { testSessionRejection?: string })
      .testSessionRejection;
    if (reason) {
      await event(pool, sessionId, "exchange_rejected", reason, null);
      if (reason === "expired")
        await event(pool, sessionId, "expired", "expired", null);
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function authenticateMailboxTestSession(
  sessionId: string,
  secret: string | undefined,
) {
  // Expiry recording is scheduled via cleanup, never a scan on every auth.
  if (!secret) {
    const known = await pool.query(
      `SELECT s.id,s.revoked_at,s.expires_at, EXISTS(SELECT 1 FROM accounts a JOIN tenant_namespaces ns ON ns.id=a.namespace_id WHERE a.id=s.mailbox_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)) AS tenant_unavailable FROM mailbox_test_sessions s WHERE s.id=$1`,
      [sessionId],
    );
    if (known.rows[0]?.tenant_unavailable)
      await recordUnavailableTestSessionAccess(sessionId,"bearer_rejected");
    else if (known.rows[0])
      await event(pool, sessionId, "use_rejected", "missing_cookie", null);
    return null;
  }

  const { rows } = await pool.query(
    `SELECT s.id,s.mailbox_id,s.csrf,s.expires_at,
            a.email_address,a.first_name,a.last_name
     FROM mailbox_test_sessions s
     JOIN accounts a ON a.id=s.mailbox_id
     WHERE s.id=$1
       AND s.token_hash=$2
       AND s.exchanged_at IS NOT NULL
       AND s.revoked_at IS NULL
       AND s.expires_at>now()
       AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())
        AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))`,
    [sessionId, digest(secret)],
  );
  const row = rows[0];
  if (!row) {
    const known = await pool.query(
      `SELECT s.revoked_at,s.expires_at, EXISTS(SELECT 1 FROM accounts a JOIN tenant_namespaces ns ON ns.id=a.namespace_id WHERE a.id=s.mailbox_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)) AS tenant_unavailable FROM mailbox_test_sessions s WHERE s.id=$1`,
      [sessionId],
    );
    if (known.rows[0]?.tenant_unavailable)
      await recordUnavailableTestSessionAccess(sessionId,"bearer_rejected");
    else if (known.rows[0]) {
      const reason = known.rows[0].revoked_at
        ? "revoked"
        : new Date(known.rows[0].expires_at).getTime() <= Date.now()
          ? "expired"
          : "invalid_cookie";
      await event(pool, sessionId, "use_rejected", reason, null);
    }
    return null;
  }
  await pool.query(
    "UPDATE mailbox_test_sessions SET last_used_at=now() WHERE id=$1",
    [sessionId],
  );
  return {
    id: row.id as string,
    mailboxId: row.mailbox_id as string,
    csrf: row.csrf as string,
    expiresAt: new Date(row.expires_at).toISOString(),
    user: {
      id: row.mailbox_id as string,
      email: row.email_address as string,
      firstName: (row.first_name as string | null) ?? "",
      lastName: (row.last_name as string | null) ?? "",
    },
  };
}

export async function endMailboxTestSession(
  sessionId: string,
  mailboxId: string,
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const row = (
      await client.query(
        `SELECT id FROM mailbox_test_sessions
         WHERE id=$1 AND mailbox_id=$2 AND revoked_at IS NULL
         FOR UPDATE`,
        [sessionId, mailboxId],
      )
    ).rows[0];
    if (!row) {
      await client.query("ROLLBACK");
      return false;
    }
    await client.query(
      `UPDATE mailbox_test_sessions
       SET revoked_at=now(),revoked_by=$2
       WHERE id=$1`,
      [sessionId, mailboxId],
    );
    await event(client, sessionId, "ended", "ended_by_mailbox", mailboxId);
    await client.query("COMMIT");
    return true;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function revokeMailboxTestSession(
  actorId: string,
  sessionId: string,
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const actor = (
      await client.query(
        `SELECT role FROM accounts
         WHERE id=$1 AND disabled_at IS NULL
           AND (expires_at IS NULL OR expires_at>now())`,
        [actorId],
      )
    ).rows[0];
    if (!actor || actor.role !== "platform_admin")
      throw fail(403, "Platform administrator required");
    const row = (
      await client.query(
        `SELECT id,mailbox_id FROM mailbox_test_sessions
         WHERE id=$1
         FOR UPDATE`,
        [sessionId],
      )
    ).rows[0];
    if (!row) {
      await client.query("ROLLBACK");
      return null;
    }
    await client.query(
      `UPDATE mailbox_test_sessions
       SET revoked_at=COALESCE(revoked_at,now()),
           revoked_by=COALESCE(revoked_by,$2)
       WHERE id=$1`,
      [sessionId, actorId],
    );
    await event(client, sessionId, "revoked", "revoked_by_admin", actorId, {
      mailboxId: row.mailbox_id,
    });
    await client.query("COMMIT");
    return { id: sessionId, mailboxId: row.mailbox_id as string };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

export async function listMailboxTestSessions() {
  await recordExpiredMailboxTestSessions();
  const { rows } = await pool.query(
    `SELECT s.id,s.mailbox_id,s.created_by,s.created_at,s.launch_expires_at,
            s.exchanged_at,s.expires_at,s.revoked_at,s.last_used_at,
            target.email_address AS mailbox_email,
            creator.email_address AS creator_email,
            CASE
              WHEN s.revoked_at IS NOT NULL THEN 'revoked'
              WHEN s.expires_at<=now() THEN 'expired'
              WHEN s.exchanged_at IS NULL AND s.launch_expires_at<=now() THEN 'launch_expired'
              WHEN s.exchanged_at IS NULL THEN 'pending'
              ELSE 'active'
            END AS state
     FROM mailbox_test_sessions s
     JOIN accounts target ON target.id=s.mailbox_id
     JOIN accounts creator ON creator.id=s.created_by
     WHERE s.created_at>=now()-interval '24 hours'
     ORDER BY s.created_at DESC
     LIMIT 100`,
  );
  return rows;
}
