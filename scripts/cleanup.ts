/**
 * Retention command used by npm run cleanup and the systemd cleanup timer.
 * The deletion/repair workflow lives in packages/database/src/messages.ts.
 * Closing the pool in finally lets both successful and failed invocations terminate.
 */
import { cleanup } from "../packages/database/src/messages.js";
import { recordExpiredMailboxTestSessions } from "../packages/database/src/mailbox-test-sessions.js";
import {
  assertProductionCleanupDbPrivileges,
  pool,
} from "../packages/database/src/index.js";
try {
  await assertProductionCleanupDbPrivileges();
  await recordExpiredMailboxTestSessions();
  await cleanup();
} finally {
  await pool.end();
}
