/** HLP-381: the browser and the installed app (/app) keep separate sign-ins. */
import "dotenv/config";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  mkdtemp,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  after,
  before,
  test,
} from "node:test";

if (
  !process.env.TEST_DATABASE_URL ||
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("Refusing to reset a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-session-namespaces-"));
process.env.SMTP_REQUIRE_TLS = "false";
process.env.PUBLIC_SIGNUP_ENABLED = "true";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
});
after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

type Client = "" | "/app";

let accountNumber = 0;
async function account() {
  // Vary the client address so account creation stays under its rate limit.
  const created = await api.inject({
    remoteAddress: `10.0.0.${++accountNumber}`,
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor: `hlp381-${randomUUID().slice(0, 8)}` },
  });
  assert.equal(created.statusCode, 201);
  await pool.query("DELETE FROM sessions WHERE mailbox_id=$1", [created.json().id]);
  return created.json() as { id: string; user: string; pass: string };
}

/** One cookie jar, as a browser profile shared by a tab and the installed app. */
const jar = new Map<string, { value: string; path: string }>();
function cookies(url: string) {
  return [...jar]
    .filter(([, c]) => c.path === "/" || url === c.path || url.startsWith(`${c.path}/`))
    .map(([name, c]) => `${name}=${c.value}`)
    .join("; ");
}
async function request(
  client: Client,
  method: "GET" | "POST" | "DELETE",
  path: string,
  options: { csrf?: string; payload?: object } = {},
) {
  const url = `${client}${path}`;
  const response = await api.inject({
    remoteAddress: `10.1.0.${++accountNumber}`,
    method,
    url,
    payload: options.payload,
    headers: {
      cookie: cookies(url),
      ...(options.csrf ? { "x-csrf-token": options.csrf } : {}),
    },
  });
  for (const set of response.cookies) {
    if (set.value) jar.set(set.name, { value: String(set.value), path: String(set.path ?? "/") });
    else jar.delete(set.name);
  }
  return response;
}
async function signIn(client: Client, who: { user: string; pass: string }) {
  const response = await request(client, "POST", "/api/v1/session", {
    payload: { user: who.user, pass: who.pass },
  });
  assert.equal(response.statusCode, 200);
  return String(response.json().csrf);
}
async function who(client: Client) {
  const response = await request(client, "GET", "/api/v1/session");
  return response.statusCode === 200 ? response.json().mailboxId : response.statusCode;
}

test("the two clients stay independent in both sign-in orders", async () => {
  for (const order of [["", "/app"], ["/app", ""]] as const) {
    jar.clear();
    const a = await account();
    const b = await account();
    await signIn(order[0], a);
    await signIn(order[1], b);
    assert.equal(await who(order[0]), a.id);
    assert.equal(await who(order[1]), b.id);
  }
});

test("switching, signing out and expiry affect only the client concerned", async () => {
  jar.clear();
  const [a, b, c] = [await account(), await account(), await account()];
  const browserCsrf = await signIn("", a);
  await signIn("/app", b);
  const appCsrf = await signIn("/app", c);
  assert.equal(await who(""), a.id);
  assert.equal(await who("/app"), c.id);
  assert.deepEqual(
    [...jar].map(([name, cookie]) => [name, cookie.path]).sort(),
    [["sandbox_session", "/"], ["sandbox_session_app", "/app"]],
  );

  // One client's CSRF value is useless with the other client's cookie.
  const crossed = await request("/app", "DELETE", "/api/v1/session", { csrf: browserCsrf });
  assert.equal(crossed.statusCode, 403);
  assert.equal(await who("/app"), c.id);

  const out = await request("/app", "DELETE", "/api/v1/session", { csrf: appCsrf });
  assert.equal(out.statusCode, 204);
  assert.equal(await who("/app"), 401);
  assert.equal(await who(""), a.id);

  await signIn("/app", b);
  await pool.query("UPDATE sessions SET expires_at=now() WHERE mailbox_id=$1", [a.id]);
  assert.equal(await who(""), 401);
  assert.equal(await who("/app"), b.id);
});

test("the app never falls back to the browser sign-in, or the reverse", async () => {
  jar.clear();
  const a = await account();
  await signIn("", a);
  assert.equal(await who("/app"), 401);
  jar.clear();
  await signIn("/app", a);
  assert.equal(await who(""), 401);
  // Even if the app cookie were presented outside its path, its name is ignored.
  const outside = await api.inject({
    url: "/api/v1/session",
    headers: { cookie: `sandbox_session_app=${jar.get("sandbox_session_app")!.value}` },
  });
  assert.equal(outside.statusCode, 401);
});

test("password change and account disable reach both clients", async () => {
  jar.clear();
  const a = await account();
  const browserCsrf = await signIn("", a);
  await signIn("/app", a);
  const changed = await request("", "POST", "/api/v1/me/password", {
    csrf: browserCsrf,
    payload: { currentPassword: a.pass, newPassword: `${randomUUID()}Aa1!` },
  });
  assert.equal(changed.statusCode, 200, changed.body);
  assert.equal(await who(""), a.id);
  assert.equal(await who("/app"), 401);

  const b = await account();
  await signIn("", b);
  await signIn("/app", b);
  await pool.query("UPDATE accounts SET disabled_at=now() WHERE id=$1", [b.id]);
  assert.equal(await who(""), 401);
  assert.equal(await who("/app"), 401);
});

test("an administrator role in one client gives the other nothing", async () => {
  jar.clear();
  const admin = await account();
  const user = await account();
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [admin.id]);
  await signIn("/app", admin);
  await signIn("", user);
  assert.equal((await request("/app", "GET", "/api/v1/admin/overview")).statusCode, 200);
  assert.equal((await request("", "GET", "/api/v1/admin/overview")).statusCode, 403);
});
