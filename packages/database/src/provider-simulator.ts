/**
 * HLP-125: deliberately narrow first-party provider-simulator boundary.
 * Simulation is mailbox-scoped, disabled by default, credential-isolated,
 * and transport-specific. No provider, relay, DNS or network connection exists.
 */
import { randomUUID } from "node:crypto";
import {
  pool,
  transaction,
} from "./index.js";
import {
  digest,
  token,
} from "../../shared/src/security.js";

export type SimulatorTransport = "api" | "smtp";
export const apiSimulationModes = [
  "accepted", "unavailable", "recipient_rejected", "bad_request",
  "unauthorized", "forbidden", "unprocessable", "rate_limited",
  "server_error", "delayed_timeout", "malformed_json", "ambiguous_after_accept",
] as const;
export const smtpSimulationModes = [
  "accepted", "unavailable", "smtp_temp_unavailable", "smtp_throttled",
  "smtp_auth_rejected", "smtp_recipient_rejected", "smtp_message_rejected",
  "smtp_delayed_timeout", "smtp_disconnect_before", "smtp_disconnect_after",
] as const;
export const simulatorModes = [...apiSimulationModes, ...smtpSimulationModes] as const;
export type SimulatorMode = (typeof apiSimulationModes)[number] | (typeof smtpSimulationModes)[number];
export type SimulatorCredential = {
  id: string;
  mailbox_id: string;
  transport: SimulatorTransport;
  mode: SimulatorMode;
};

const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

export async function getSimulatorSettings(mailboxId: string) {
  const { rows } = await pool.query(
    `SELECT a.id AS mailbox_id,
            COALESCE(s.api_enabled,false) AS api_enabled,
            COALESCE(s.smtp_enabled,false) AS smtp_enabled
       FROM accounts a LEFT JOIN provider_simulator_settings s
         ON s.mailbox_id=a.id WHERE a.id=$1`,
    [mailboxId],
  );
  return rows[0] ?? null;
}

export async function setSimulatorSettings(
  mailboxId: string,
  apiEnabled: boolean,
  smtpEnabled: boolean,
) {
  const { rows } = await pool.query(
    `INSERT INTO provider_simulator_settings(mailbox_id,api_enabled,smtp_enabled)
       SELECT id,$2,$3 FROM accounts WHERE id=$1
       ON CONFLICT(mailbox_id) DO UPDATE SET
         api_enabled=EXCLUDED.api_enabled,
         smtp_enabled=EXCLUDED.smtp_enabled,
         updated_at=now()
       RETURNING *`,
    [mailboxId, apiEnabled, smtpEnabled],
  );
  return rows[0] ?? null;
}

export async function listSimulatorCredentials(mailboxId: string) {
  const { rows } = await pool.query(
    `SELECT c.id,c.name,c.transport,c.mode,c.created_at,c.last_used_at,
            c.revoked_at,s.attempt_count::text,s.fail_attempts,s.manually_recovered
       FROM provider_simulator_credentials c
       LEFT JOIN provider_simulator_sequences s ON s.credential_id=c.id
       WHERE c.mailbox_id=$1 ORDER BY c.created_at DESC,c.id`,
    [mailboxId],
  );
  return rows;
}

/** One-time plaintext credential, hash-only persistence; no secret in audit. */
export async function createSimulatorCredential(
  mailboxId: string,
  name: string,
  transport: SimulatorTransport,
  mode: SimulatorMode,
  failAttempts?: number,
) {
  if (failAttempts !== undefined &&
    (!Number.isInteger(failAttempts) || failAttempts < 1 || failAttempts > 20 ||
      !(transport === "api"
        ? ["unavailable", "rate_limited", "ambiguous_after_accept"].includes(mode)
        : ["unavailable", "smtp_temp_unavailable", "smtp_throttled",
           "smtp_recipient_rejected", "smtp_message_rejected",
           "smtp_delayed_timeout", "smtp_disconnect_before",
           "smtp_disconnect_after", "smtp_auth_rejected"].includes(mode))))
    throw fail(400, "Sequence needs a supported API/SMTP failure mode and 1–20 attempts");
  if (transport === "smtp" && !smtpSimulationModes.includes(mode as typeof smtpSimulationModes[number]))
    throw fail(400, "This mode is only available for API simulation");
  if (transport === "api" && !apiSimulationModes.includes(mode as typeof apiSimulationModes[number]))
    throw fail(400, "This mode is only available for SMTP simulation");
  return transaction(async (db) => {
    const { rows: accounts } = await db.query(
      `SELECT a.id, COALESCE(s.api_enabled,false) AS api_enabled,
              COALESCE(s.smtp_enabled,false) AS smtp_enabled
         FROM accounts a
         LEFT JOIN provider_simulator_settings s ON s.mailbox_id=a.id
         WHERE a.id=$1 AND a.disabled_at IS NULL
           AND (a.expires_at IS NULL OR a.expires_at>now())
         FOR UPDATE OF a`,
      [mailboxId],
    );
    if (!accounts[0] || accounts[0][transport + "_enabled"] !== true)
      throw fail(
        403,
        "Simulation is not enabled for this mailbox and transport",
      );
    const id = randomUUID();
    const secret = `sandbox_sim_${transport}_${token()}`;
    const { rows } = await db.query(
      `INSERT INTO provider_simulator_credentials
         (id,mailbox_id,name,transport,mode,token_hash)
       VALUES ($1,$2,$3,$4,$5,$6)
       RETURNING id,name,transport,mode,created_at,revoked_at`,
      [id, mailboxId, name, transport, mode, digest(secret)],
    );
    if (failAttempts !== undefined)
      await db.query(
        `INSERT INTO provider_simulator_sequences(credential_id,fail_attempts)
           VALUES ($1,$2)`,
        [id, failAttempts],
      );
    return { ...rows[0], credential: secret };
  });
}

export async function revokeSimulatorCredential(mailboxId: string, id: string) {
  const result = await pool.query(
    `UPDATE provider_simulator_credentials
       SET revoked_at=COALESCE(revoked_at,now())
       WHERE mailbox_id=$1 AND id=$2`,
    [mailboxId, id],
  );
  return Boolean(result.rowCount);
}

export async function authenticateSimulatorCredential(
  secret: string,
  transport: SimulatorTransport,
  mailboxUsername?: string,
): Promise<SimulatorCredential | null> {
  if (!new RegExp(`^sandbox_sim_${transport}_[A-Za-z0-9_-]{43}$`).test(secret))
    return null;
  const { rows } = await pool.query(
    `SELECT c.id,c.mailbox_id,c.transport,c.mode
       FROM provider_simulator_credentials c
       JOIN provider_simulator_settings s ON s.mailbox_id=c.mailbox_id
       JOIN accounts a ON a.id=c.mailbox_id
       WHERE c.token_hash=$1 AND c.transport=$2 AND c.revoked_at IS NULL
         AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())
          AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
          AND ((c.transport='api' AND s.api_enabled)
           OR (c.transport='smtp' AND s.smtp_enabled))
         AND ($3::text IS NULL OR a.username=$3)`,
    [digest(secret), transport, mailboxUsername ?? null],
  );
  return (rows[0] as SimulatorCredential | undefined) ?? null;
}

/** A second live-authority check between authentication and capture/dispatch. */
export async function simulatorDecision(
  credentialId: string,
  transport: SimulatorTransport,
) {
  const { rows } = await pool.query(
    `SELECT c.id,c.mailbox_id,c.mode
       FROM provider_simulator_credentials c
       JOIN provider_simulator_settings s ON s.mailbox_id=c.mailbox_id
       JOIN accounts a ON a.id=c.mailbox_id
       WHERE c.id=$1 AND c.transport=$2 AND c.revoked_at IS NULL
         AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())
          AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
          AND ((c.transport='api' AND s.api_enabled)
           OR (c.transport='smtp' AND s.smtp_enabled))`,
    [credentialId, transport],
  );
  return (rows[0] as SimulatorCredential | undefined) ?? null;
}

export async function recordSimulatorEvent(
  credential: SimulatorCredential,
  outcome:
    | "captured"
    | "simulated_unavailable"
    | "simulated_rejected"
    | "simulated_rate_limited"
    | "simulated_timeout"
    | "ambiguous_after_capture"
    | "simulated_disconnected",
  captureId?: string,
) {
  await pool.query(
    `INSERT INTO provider_simulator_events
       (mailbox_id,credential_id,transport,mode,outcome,captured_message_id)
       VALUES ($1,$2,$3,$4,$5,$6)`,
    [
      credential.mailbox_id,
      credential.id,
      credential.transport,
      credential.mode,
      outcome,
      captureId ?? null,
    ],
  );
}


/**
 * Atomic per-credential attempt. PostgreSQL row locking serialises
 * concurrent clients; attempts saturate at N+1 so counters are bounded.
 * No row means an ordinary fixed-mode simulator credential (HLP-125–127).
 */
export async function nextSimulatorSequenceStep(credentialId: string) {
  const { rows } = await pool.query(
    `UPDATE provider_simulator_sequences
       SET attempt_count=LEAST(attempt_count+1,fail_attempts::bigint+1),
           updated_at=now()
       WHERE credential_id=$1
       RETURNING attempt_count,fail_attempts,manually_recovered,updated_at`,
    [credentialId],
  );
  return (rows[0] as {
    attempt_count: string;
    fail_attempts: number;
    manually_recovered: boolean;
    updated_at: Date;
  } | undefined) ?? null;
}

export async function getSimulatorSequence(mailboxId: string, credentialId: string) {
  const { rows } = await pool.query(
    `SELECT s.credential_id,s.attempt_count,s.fail_attempts,
            s.manually_recovered,s.updated_at,
            c.transport,c.mode
       FROM provider_simulator_sequences s
       JOIN provider_simulator_credentials c ON c.id=s.credential_id
       WHERE c.mailbox_id=$1 AND c.id=$2 AND c.revoked_at IS NULL`,
    [mailboxId,credentialId],
  );
  return rows[0] ?? null;
}

export async function resetSimulatorSequence(
  mailboxId: string,
  credentialId: string,
  action: "restart" | "recover",
) {
  const { rows } = await pool.query(
    `UPDATE provider_simulator_sequences s
       SET attempt_count=CASE WHEN $3='restart' THEN 0 ELSE s.fail_attempts END,
           updated_at=now(),
           manually_recovered=($3='recover')
       FROM provider_simulator_credentials c
       WHERE c.id=s.credential_id AND c.id=$2
         AND c.mailbox_id=$1 AND c.revoked_at IS NULL
       RETURNING s.credential_id,s.attempt_count,s.fail_attempts,
                 s.manually_recovered,s.updated_at`,
    [mailboxId,credentialId,action],
  );
  return rows[0] ?? null;
}


/** Bounded synthetic telemetry only: deliberately excludes secrets and mail bodies. */
export async function listSimulatorEvents(
  mailboxId: string,
  before: string | undefined,
  limit: number,
) {
  const { rows } = await pool.query(
    `SELECT e.id::text AS id,e.credential_id,e.transport,e.mode,e.outcome,
            e.captured_message_id,e.created_at,c.name AS credential_name
       FROM provider_simulator_events e
       LEFT JOIN provider_simulator_credentials c ON c.id=e.credential_id
       WHERE e.mailbox_id=$1 AND ($2::bigint IS NULL OR e.id<$2::bigint)
       ORDER BY e.id DESC LIMIT $3`,
    [mailboxId, before ?? null, limit],
  );
  return { events: rows, nextBefore: rows.length === limit ? rows.at(-1)?.id : null };
}

/** Read-only Platform Admin index, including default-disabled mailboxes. */
export async function listSimulatorMailboxSettings() {
  const { rows } = await pool.query(
    `SELECT a.id AS mailbox_id,
            COALESCE(s.api_enabled,false) AS api_enabled,
            COALESCE(s.smtp_enabled,false) AS smtp_enabled
       FROM accounts a LEFT JOIN provider_simulator_settings s
         ON s.mailbox_id=a.id ORDER BY a.id`,
  );
  return rows;
}
