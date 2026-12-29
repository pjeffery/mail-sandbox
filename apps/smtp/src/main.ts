/**
 * SMTP process entry point, used by npm scripts and the systemd SMTP unit.
 * Server construction lives in server.ts so tests can start and stop their own listener.
 */
import { createSmtp } from "./server.js";
import { config } from "../../../packages/config/src/index.js";
import {
  assertProductionRuntimeDbPrivileges,
  pool,
} from "../../../packages/database/src/index.js";
// Fail startup if PostgreSQL is unavailable instead of advertising a working capture service.
await assertProductionRuntimeDbPrivileges();
await pool.query("SELECT 1");
const server = createSmtp();
server.listen(config.SMTP_PORT, config.SMTP_HOST, () =>
  console.log(
    JSON.stringify({ event: "smtp_listening", port: config.SMTP_PORT }),
  ),
);
// Ctrl-C (SIGINT) and systemd stop (SIGTERM) use the same shutdown path.
// Let the listener close its sessions before closing the database pool.
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => {
    server.close(() => void pool.end().then(() => process.exit(0)));
  });
