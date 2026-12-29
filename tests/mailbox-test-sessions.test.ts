import "dotenv/config";
import {
  test,
  before,
  after,
} from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

if (!process.env.TEST_DATABASE_URL)
  throw new Error("TEST_DATABASE_URL is required");
if (
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("Refusing to reset a non-test database");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-test-sessions-"));
process.env.INTERNAL_MAIL_DOMAINS = "test.internal";
process.env.MAIL_DOMAIN = "test.internal";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();

let admin: any;
let adminCookie = "";
let adminCsrf = "";
let first: any;
let second: any;

const adminHeaders = () => ({
  cookie: adminCookie,
  "x-csrf-token": adminCsrf,
});

async function provision(requestor: string) {
  const created = await api.inject({
    method: "POST",
    url: "/api/v1/accounts",
    payload: { requestor },
  });
  assert.equal(created.statusCode, 201);
  return created.json();
}

async function createTestSession(targetMailboxId: string) {
  const response = await api.inject({
    method: "POST",
    url: "/api/v1/admin/test-sessions",
    headers: adminHeaders(),
    payload: { targetMailboxId },
  });
  assert.equal(response.statusCode, 201, response.body);
  const body = response.json();
  const launch = new URL(body.launchUrl, "https://mail-sandbox.test");
  const launchToken = new URLSearchParams(launch.hash.slice(1)).get("launch");
  assert.ok(launchToken);
  assert.equal(launch.search, "");
  return { ...body, launchToken };
}

async function exchange(id: string, launchToken: string) {
  const response = await api.inject({
    method: "POST",
    url: `/api/v1/test-sessions/${id}/exchange`,
    payload: { launchToken },
  });
  assert.equal(response.statusCode, 200, response.body);
  const cookie = String(response.headers["set-cookie"]).split(";")[0];
  return { ...response.json(), cookie };
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();

  admin = await provision("test-session-admin");
  adminCookie = String(
    (
      await api.inject({
        method: "POST",
        url: "/api/v1/session",
        payload: { user: admin.user, pass: admin.pass },
      })
    ).headers["set-cookie"],
  ).split(";")[0];

  const login = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user: admin.user, pass: admin.pass },
  });
  adminCookie = String(login.headers["set-cookie"]).split(";")[0];
  adminCsrf = login.json().csrf;
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);

  first = await provision("first-test-mailbox");
  second = await provision("second-test-mailbox");
});

after(async () => {
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("Platform Admin can open two isolated mailbox test sessions concurrently", async () => {
  const firstLaunch = await createTestSession(first.id);
  const secondLaunch = await createTestSession(second.id);

  const stored = await pool.query(
    "SELECT launch_token_hash FROM mailbox_test_sessions WHERE id=$1",
    [firstLaunch.id],
  );
  assert.notEqual(stored.rows[0].launch_token_hash, firstLaunch.launchToken);

  const firstSession = await exchange(firstLaunch.id, firstLaunch.launchToken);
  const secondSession = await exchange(secondLaunch.id, secondLaunch.launchToken);

  const replay = await api.inject({
    method: "POST",
    url: `/api/v1/test-sessions/${firstLaunch.id}/exchange`,
    payload: { launchToken: firstLaunch.launchToken },
  });
  assert.equal(replay.statusCode, 409);

  const cookies = [adminCookie, firstSession.cookie, secondSession.cookie].join("; ");

  const firstRead = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": firstLaunch.id,
      "x-csrf-token": firstSession.csrf,
    },
  });
  assert.equal(firstRead.statusCode, 200, firstRead.body);
  assert.equal(firstRead.json().mailboxId, first.id);
  assert.equal(firstRead.json().testSession, true);

  const secondRead = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": secondSession.csrf,
    },
  });
  assert.equal(secondRead.statusCode, 200, secondRead.body);
  assert.equal(secondRead.json().mailboxId, second.id);

  const crossSessionSubstitution = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": firstSession.csrf,
    },
  });
  assert.equal(crossSessionSubstitution.statusCode, 403);

  const composed = await api.inject({
    method: "POST",
    url: "/api/v1/messages/send",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": firstLaunch.id,
      "x-csrf-token": firstSession.csrf,
    },
    payload: {
      recipientId: second.id,
      subject: "Concurrent test-session message",
      body: "Sent from one isolated mailbox session to another.",
    },
  });
  assert.equal(composed.statusCode, 201, composed.body);

  const recipientInbox = await api.inject({
    url: "/api/v1/messages?folder=inbox",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": secondSession.csrf,
    },
  });
  assert.equal(recipientInbox.statusCode, 200, recipientInbox.body);
  assert.ok(
    recipientInbox
      .json()
      .messages.some(
        (message: any) => message.subject === "Concurrent test-session message",
      ),
  );

  const ordinaryDirectory = await api.inject({
    url: "/api/v1/directory",
    headers: { cookie: adminCookie },
  });
  assert.equal(ordinaryDirectory.statusCode, 200, ordinaryDirectory.body);
  assert.ok(
    ordinaryDirectory
      .json()
      .users.some((user: any) => user.id === second.id),
    "ordinary mailbox directory must include the active test-session mailbox",
  );

  const ordinaryToTest = await api.inject({
    method: "POST",
    url: "/api/v1/messages/send",
    headers: adminHeaders(),
    payload: {
      recipientId: second.id,
      subject: "Ordinary-to-test-session message",
      body: "Sent from the ordinary browser session to a test-session mailbox.",
    },
  });
  assert.equal(ordinaryToTest.statusCode, 201, ordinaryToTest.body);

  const testInboxAfterOrdinarySend = await api.inject({
    url: "/api/v1/messages?folder=inbox",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": secondSession.csrf,
    },
  });
  assert.equal(
    testInboxAfterOrdinarySend.statusCode,
    200,
    testInboxAfterOrdinarySend.body,
  );
  assert.ok(
    testInboxAfterOrdinarySend
      .json()
      .messages.some(
        (message: any) => message.subject === "Ordinary-to-test-session message",
      ),
  );

  const testToOrdinary = await api.inject({
    method: "POST",
    url: "/api/v1/messages/send",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": secondSession.csrf,
    },
    payload: {
      recipientId: admin.id,
      subject: "Test-session-to-ordinary message",
      body: "Sent from a test-session mailbox to the ordinary browser session.",
    },
  });
  assert.equal(testToOrdinary.statusCode, 201, testToOrdinary.body);

  const ordinaryInbox = await api.inject({
    url: "/api/v1/messages?folder=inbox",
    headers: { cookie: adminCookie },
  });
  assert.equal(ordinaryInbox.statusCode, 200, ordinaryInbox.body);
  assert.ok(
    ordinaryInbox
      .json()
      .messages.some(
        (message: any) => message.subject === "Test-session-to-ordinary message",
      ),
  );

  const adminStillLive = await api.inject({
    url: "/api/v1/admin/overview",
    headers: { cookie: adminCookie },
  });
  assert.equal(adminStillLive.statusCode, 200);

  const wrongCookie = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: [adminCookie, secondSession.cookie].join("; "),
      "x-mail-sandbox-test-session": firstLaunch.id,
      "x-csrf-token": firstSession.csrf,
    },
  });
  assert.equal(wrongCookie.statusCode, 401);

  const privilegedLaunch = await createTestSession(admin.id);
  const privilegedSession = await exchange(
    privilegedLaunch.id,
    privilegedLaunch.launchToken,
  );
  const privilegedCookies = [adminCookie, privilegedSession.cookie].join("; ");
  const adminDeniedInTestContext = await api.inject({
    url: "/api/v1/admin/overview",
    headers: {
      cookie: privilegedCookies,
      "x-mail-sandbox-test-session": privilegedLaunch.id,
    },
  });
  assert.equal(adminDeniedInTestContext.statusCode, 403);

  const tenantAdminDeniedInTestContext = await api.inject({
    url: "/api/v1/tenant-admin/tenants",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": firstLaunch.id,
    },
  });
  assert.equal(tenantAdminDeniedInTestContext.statusCode, 403);

  const keysDenied = await api.inject({
    url: "/api/v1/api-keys",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": firstLaunch.id,
    },
  });
  assert.equal(keysDenied.statusCode, 403);

  const firstEnd = await api.inject({
    method: "DELETE",
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": firstLaunch.id,
      "x-csrf-token": firstSession.csrf,
    },
  });
  assert.equal(firstEnd.statusCode, 204);

  const firstAfterEnd = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": firstLaunch.id,
      "x-csrf-token": firstSession.csrf,
    },
  });
  assert.equal(firstAfterEnd.statusCode, 401);

  const secondAfterFirstEnds = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": secondSession.csrf,
    },
  });
  assert.equal(secondAfterFirstEnds.statusCode, 200);

  const revoke = await api.inject({
    method: "DELETE",
    url: `/api/v1/admin/test-sessions/${secondLaunch.id}`,
    headers: adminHeaders(),
  });
  assert.equal(revoke.statusCode, 204);

  const secondAfterRevoke = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: cookies,
      "x-mail-sandbox-test-session": secondLaunch.id,
      "x-csrf-token": secondSession.csrf,
    },
  });
  assert.equal(secondAfterRevoke.statusCode, 401);
});

test("test-session lifecycle fails closed for inactive targets and expiry", async () => {
  const inactive = await provision("inactive-test-mailbox");
  const inactiveLaunch = await createTestSession(inactive.id);
  await pool.query("UPDATE accounts SET disabled_at=now() WHERE id=$1", [
    inactive.id,
  ]);
  const inactiveExchange = await api.inject({
    method: "POST",
    url: `/api/v1/test-sessions/${inactiveLaunch.id}/exchange`,
    payload: { launchToken: inactiveLaunch.launchToken },
  });
  assert.equal(inactiveExchange.statusCode, 401);

  const expiring = await provision("expiring-test-mailbox");
  const expiringLaunch = await createTestSession(expiring.id);
  const expiringSession = await exchange(
    expiringLaunch.id,
    expiringLaunch.launchToken,
  );
  await pool.query(
    `UPDATE mailbox_test_sessions
     SET expires_at=now()-interval '1 second',
         launch_expires_at=now()-interval '2 seconds'
     WHERE id=$1`,
    [expiringLaunch.id],
  );

  const expired = await api.inject({
    url: "/api/v1/session",
    headers: {
      cookie: expiringSession.cookie,
      "x-mail-sandbox-test-session": expiringLaunch.id,
      "x-csrf-token": expiringSession.csrf,
    },
  });
  assert.equal(expired.statusCode, 401);

  // Expiry journalling now runs in scheduled cleanup, not every bearer auth.
  const {recordExpiredMailboxTestSessions}=await import(
    "../packages/database/src/mailbox-test-sessions.js");
  await recordExpiredMailboxTestSessions();
  const events = await pool.query(
    "SELECT event,result FROM mailbox_test_session_events WHERE session_id=$1",
    [expiringLaunch.id],
  );
  assert.ok(
    events.rows.some(
      (row) => row.event === "expired" && row.result === "expired",
    ),
  );
});

test("test sessions expose bounded recent lifecycle state to Platform Admin", async () => {
  const list = await api.inject({
    url: "/api/v1/admin/test-sessions",
    headers: { cookie: adminCookie },
  });
  assert.equal(list.statusCode, 200);
  assert.ok(Array.isArray(list.json().sessions));
  assert.ok(list.json().sessions.length >= 3);

  const administration = await api.inject({
    url: "/api/v1/admin/administration-activity",
    headers: { cookie: adminCookie },
  });
  assert.equal(administration.statusCode, 200);
  const actions = administration.json().events.map((row: any) => row.action);
  assert.ok(actions.includes("account.test-session.open"));
  assert.ok(actions.includes("account.test-session.revoke"));
});
