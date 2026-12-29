/**
 * Dedicated production blob-outbox drainer. No API/SMTP/IMAP service has the
 * credentials or table privileges to acknowledge deletion of queued keys.
 * The existing per-key retirement and reference checks remain authoritative.
 */
import { collectGarbage } from "../packages/database/src/messages.js";
import {
  assertProductionCleanupDbPrivileges,
  pool,
} from "../packages/database/src/index.js";

try {
  await assertProductionCleanupDbPrivileges();
  const reclaimed = await collectGarbage();
  const pending = await pool.query<{ count: number }>(
    "SELECT count(*)::int AS count FROM blob_garbage",
  );
  console.log(JSON.stringify({
    event: "cleanup_gc_cycle",
    reclaimed,
    queued: pending.rows[0]?.count ?? 0,
  }));
} finally {
  await pool.end();
}
