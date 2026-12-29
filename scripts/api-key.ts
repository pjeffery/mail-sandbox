/** Issue a mailbox API key without putting the mailbox password in command arguments. */
import { config } from "../packages/config/src/index.js";

const index = process.argv.indexOf("--name");
const name = index >= 0 ? process.argv[index + 1] : undefined;
const user = process.env.MAIL_SANDBOX_USER,
  pass = process.env.MAIL_SANDBOX_PASS;
if (!name || !user || !pass)
  throw new Error(
    "Set MAIL_SANDBOX_USER and MAIL_SANDBOX_PASS; supply --name application/environment",
  );
const login = await fetch(new URL("/api/v1/session", config.PUBLIC_BASE_URL), {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ user, pass }),
  signal: AbortSignal.timeout(10000),
});
if (!login.ok) throw new Error(`Login failed (${login.status})`);
const cookie = login.headers
  .getSetCookie()
  .map((c) => c.split(";")[0])
  .join("; ");
const { csrf } = (await login.json()) as { csrf: string };
try {
  const response = await fetch(
    new URL("/api/v1/api-keys", config.PUBLIC_BASE_URL),
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie,
        "x-csrf-token": csrf,
      },
      body: JSON.stringify({ name }),
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!response.ok) throw new Error(`Key creation failed (${response.status})`);
  // The operator explicitly requested this one-time secret. Never log it in service logs.
  console.log(JSON.stringify(await response.json(), null, 2));
} finally {
  const response = await fetch(
    new URL("/api/v1/session", config.PUBLIC_BASE_URL),
    {
      method: "DELETE",
      headers: { cookie, "x-csrf-token": csrf },
      signal: AbortSignal.timeout(10000),
    },
  );
  if (!response.ok)
    throw new Error(`Temporary session cleanup failed (${response.status})`);
}
