import { isIP } from "node:net";
import { pool } from "./index.js";

/** Accept an IPv4/IPv6 address or CIDR. Reject hostnames, zone IDs and invalid masks. */
export function validateKnownNetwork(value: string): string {
  const parts = value.trim().split("/");
  if (parts.length > 2 || !parts[0]) throw new Error("Enter a valid IPv4/IPv6 address or CIDR range");
  const family = isIP(parts[0]);
  if (!family) throw new Error("Enter a valid IPv4/IPv6 address or CIDR range");
  const maxBits = family === 4 ? 32 : 128;
  if (parts.length === 2 && !/^(0|[1-9]\d*)$/.test(parts[1]))
    throw new Error("CIDR prefix must be a whole number");
  const prefix = parts.length === 2 ? Number(parts[1]) : maxBits;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits)
    throw new Error("CIDR prefix is outside the address family's range");
  return `${parts[0]}/${prefix}`;
}

/** Recording has no effect on SMTP admission or authentication decisions. */
export async function recordSmtpConnection(
  address: string,
  outcome: "allowed" | "rate_limited" | "banned",
) {
  const ip = address.startsWith("::ffff:") ? address.slice(7) : address;
  if (!isIP(ip)) return;
  await pool.query(
    `INSERT INTO security_smtp_connections_daily(
       day, source_ip, outcome, first_seen, last_seen, connections
     ) VALUES((now() AT TIME ZONE 'UTC')::date, $1::inet, $2, now(), now(), 1)
     ON CONFLICT(day, source_ip, outcome)
     DO UPDATE SET last_seen=GREATEST(security_smtp_connections_daily.last_seen, EXCLUDED.last_seen),
                   first_seen=LEAST(security_smtp_connections_daily.first_seen, EXCLUDED.first_seen),
                   connections=security_smtp_connections_daily.connections+1`,
    [ip, outcome],
  );
}

export async function listKnownIps() {
  const { rows } = await pool.query(
    `SELECT network::text AS network, label, created_at
     FROM security_known_ips ORDER BY network::text`,
  );
  return rows;
}

export async function addKnownIp(value: string, label: string, actorId: string) {
  const network = validateKnownNetwork(value);
  const { rows } = await pool.query(
    `INSERT INTO security_known_ips(network,label,created_by)
     VALUES(network($1::inet)::cidr, $2, $3)
     ON CONFLICT DO NOTHING
     RETURNING network::text AS network, label, created_at`,
    [network, label.trim(), actorId],
  );
  return rows[0] ?? null;
}

export async function deleteKnownIp(value: string) {
  const network = validateKnownNetwork(value);
  const { rows } = await pool.query(
    `DELETE FROM security_known_ips WHERE network=network($1::inet)::cidr
     RETURNING network::text AS network, label`,
    [network],
  );
  return rows[0] ?? null;
}

/** Re-evaluate historical source addresses against today's known list on each read.
 * Existing history is never deleted when a source becomes known.
 */
export async function listForeignConnections(days: number, offset: number, limit = 100) {
  const { rows } = await pool.query(
    `SELECT d.day::text AS day, host(d.source_ip) AS source_ip, d.outcome,
            d.connections::text AS connections, d.first_seen, d.last_seen
     FROM security_smtp_connections_daily d
     WHERE NOT EXISTS (
       SELECT 1 FROM security_known_ips k WHERE d.source_ip <<= k.network
     )
       AND ($1::int = 0 OR d.day >= (now() AT TIME ZONE 'UTC')::date - ($1::int - 1))
     ORDER BY d.day DESC, d.last_seen DESC, d.source_ip, d.outcome
     LIMIT $2 OFFSET $3`,
    [days, limit + 1, offset],
  );
  return {
    rows: rows.slice(0, limit),
    hasMore: rows.length > limit,
    offset,
    days,
  };
}
