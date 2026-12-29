/** HLP-274: PostgreSQL SESSION-level mutually exclusive runtime ownership.
 * Both native and SQL->Maildir legacy processes must participate. The
 * currently deployed old mirror does not: its absence must be independently
 * witnessed BEFORE the exclusive native owner may start.
 *
 * Advisory locks are not durable mutation receipts. Never treat one as
 * permission to retry uncertain native writes or bypass the outbox ledger.
 */
import type {
  Pool,
  PoolClient,
} from "pg";

const scopeA = 274,
  scopeB = 251;
export type RuntimeOwnershipRole =
  "legacy-mirror" | "readonly-projection" | "native-writer";
export type RuntimeOwnership = Readonly<{
  role: RuntimeOwnershipRole;
  release: () => Promise<void>;
  assertHeld: () => Promise<boolean>;
}>;
export async function acquireRuntimeOwnership(
  pool: Pool,
  role: RuntimeOwnershipRole,
): Promise<RuntimeOwnership | null> {
  if (
    role !== "legacy-mirror" &&
    role !== "readonly-projection" &&
    role !== "native-writer"
  )
    throw Error("HLP274_INVALID_RUNTIME_OWNER");
  const db: PoolClient = await pool.connect();
  let owned = false;
  // A killed owner session can emit an asynchronous error. It must not
  // terminate the process before the durable outbox moves to HOLD.
  db.on("error", () => {});
  try {
    await db.query("SELECT set_config('application_name',$1,false)", [
      role === "native-writer"
        ? "hlp274-native-owner"
        : role === "readonly-projection"
          ? "hlp274-readonly-projection"
          : "hlp274-legacy-owner",
    ]);
    const sql =
      role === "legacy-mirror"
        ? "SELECT pg_try_advisory_lock_shared($1::int,$2::int) AS acquired"
        : "SELECT pg_try_advisory_lock($1::int,$2::int) AS acquired";
    const r = await db.query<{ acquired: boolean }>(sql, [scopeA, scopeB]);
    if (r.rowCount !== 1 || r.rows[0].acquired !== true) return null;
    owned = true;
    let released = false;
    return {
      role,
      assertHeld: async () => {
        try {
          const checked = await db.query<{ held: boolean }>(
            "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid()" +
              " AND locktype='advisory' AND granted=true" +
              " AND classid=($1::int)::oid AND objid=($2::int)::oid" +
              " AND mode=$3) AS held",
            [
              scopeA,
              scopeB,
              role === "legacy-mirror" ? "ShareLock" : "ExclusiveLock",
            ],
          );
          return checked.rowCount === 1 && checked.rows[0].held === true;
        } catch {
          return false;
        } // lost PG session never grants a receipt
      },
      release: async () => {
        if (released) return;
        released = true;
        // A dead/broken DB session will release its own locks. Never reuse
        // the session for application SQL or another owner.
        try {
          await db.query(
            role === "legacy-mirror"
              ? "SELECT pg_advisory_unlock_shared($1::int,$2::int)"
              : "SELECT pg_advisory_unlock($1::int,$2::int)",
            [scopeA, scopeB],
          );
        } finally {
          db.release(true);
        }
      },
    };
  } finally {
    if (!owned) db.release(true);
  }
}
