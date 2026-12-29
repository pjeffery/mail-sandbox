/**
 * Schema migration command: npm run db:migrate (or compiled JS during deployment).
 * Run from the repository/release root so migrations/ resolves to the checked-in SQL.
 * Applied filenames are recorded; add a new SQL file instead of editing an applied migration.
 */
import {
  readdir,
  readFile,
} from "node:fs/promises";
import {
  pool,
  transaction,
} from "../packages/database/src/index.js";
/** Apply pending files in filename order, atomically under a database-wide advisory lock. */
export async function migrate() {
  await transaction(async (db) => {
    // Serialize simultaneous deploy/migration processes. This transaction-scoped
    // lock is released automatically on commit or rollback.
    await db.query("SELECT pg_advisory_xact_lock(701923)");
    await db.query(
      "CREATE TABLE IF NOT EXISTS schema_migrations(name text PRIMARY KEY, applied_at timestamptz DEFAULT now())",
    );
    for (const name of (await readdir("migrations"))
      .filter((n) => n.endsWith(".sql"))
      .sort()) {
      if (
        (
          await db.query("SELECT 1 FROM schema_migrations WHERE name=$1", [
            name,
          ])
        ).rowCount
      )
        continue;
      await db.query(await readFile(`migrations/${name}`, "utf8"));
      await db.query("INSERT INTO schema_migrations(name) VALUES($1)", [name]);
    }
  });
}
// Integration tests import migrate() without ending their shared pool. Only the
// command-line entry path owns shutdown and the success message.
if (
  process.argv[1]?.endsWith("/migrate.ts") ||
  process.argv[1]?.endsWith("/migrate.js")
) {
  await migrate();
  await pool.end();
  console.log("Migrations applied");
}
