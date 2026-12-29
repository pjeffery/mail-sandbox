import {
  before,
  after,
  test,
} from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  rm,
  readFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import nodemailer from "nodemailer";

if (!process.env.TEST_DATABASE_URL ||
    !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
    process.env.DATABASE_URL === process.env.TEST_DATABASE_URL)
  throw new Error("A separate disposable PostgreSQL database ending in _test is required");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-smtp-simulation-"));
process.env.SMTP_SECURITY_LOG_FILE = join(process.env.DATA_DIR, "smtp-security.log");
process.env.INTERNAL_MAIL_DOMAINS = "simulator.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
process.env.SMTP_REQUIRE_TLS = "false";
delete process.env.SMTP_TLS_CERT;
delete process.env.SMTP_TLS_KEY;
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { createApi } = await import("../apps/api/src/server.js");
const { createSmtp } = await import("../apps/smtp/src/server.js");
const api = await createApi();
const smtp = createSmtp();
let port = 0;
let mailbox: Awaited<ReturnType<typeof createAccount>>;
let adminCookie = "", adminCsrf = "";
let cookie = "", csrf = "";

const headers = () => ({ cookie, "x-csrf-token": csrf });
const count = async () => Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count);
async function login(user: string, pass: string) {
  const r = await api.inject({ method: "POST", url: "/api/v1/session", payload: { user, pass } });
  assert.equal(r.statusCode, 200, r.body);
  return {
    cookie: String(r.headers["set-cookie"]).split(";")[0],
    csrf: r.json().csrf as string,
  };
}
async function issue(mode: string, failAttempts?: number) {
  const r = await api.inject({
    method: "POST",
    url: "/api/v1/provider-simulator/credentials",
    headers: headers(),
    payload: { name: mode, transport: "smtp", mode, ...(failAttempts === undefined ? {} : { failAttempts }) },
  });
  assert.equal(r.statusCode, 201, r.body);
  return r.json() as { id: string; credential: string };
}
let clientIndex = 0;
async function send(user: string, pass: string, timeout = 3500, localAddress?: string) {
  // Model distinct SMTP clients: the service correctly limits all repeated
  // authentication attempts from one IP, including synthetic test requests.
  const source = localAddress ?? `127.0.0.${(clientIndex++ % 5) + 2}`;
  const transport = nodemailer.createTransport({
    host: "127.0.0.1",
    localAddress: source,
    port,
    secure: false,
    ignoreTLS: true,
    auth: { user, pass },
    connectionTimeout: 3000,
    greetingTimeout: 3000,
    socketTimeout: timeout,
  });
  try {
    return await transport.sendMail({
      from: mailbox.user,
      to: "external@example.test",
      subject: "Synthetic SMTP scenario",
      text: "Captured locally only",
    });
  } finally {
    transport.close();
  }
}
const simulatorUser = () => `sim:${mailbox.user}`;
const smtpError = async (secret: string, expected: number) => {
  await assert.rejects(send(simulatorUser(), secret), (error: unknown) => {
    const actual = error as { responseCode?: number; response?: string };
    assert.equal(actual.responseCode, expected, JSON.stringify(actual));
    return true;
  });
};
const latestEvent = async (mode: string) => {
  const { rows } = await pool.query(
    "SELECT outcome,captured_message_id FROM provider_simulator_events WHERE transport='smtp' AND mode=$1 ORDER BY id DESC LIMIT 1",
    [mode],
  );
  assert.ok(rows.length, `missing audit entry for ${mode}`);
  return rows[0] as { outcome: string; captured_message_id: string | null };
};

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  await migrate();
  await new Promise<void>(resolve => smtp.listen(0, "127.0.0.1", resolve));
  port = (smtp.server.address() as net.AddressInfo).port;
  const admin = await createAccount("smtp-scenario-admin", undefined, "simulator.internal");
  mailbox = await createAccount("smtp-scenario-mailbox", undefined, "simulator.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [admin.id]);
  ({ cookie: adminCookie, csrf: adminCsrf } = await login(admin.user, admin.pass));
  ({ cookie, csrf } = await login(mailbox.user, mailbox.pass));
  const enable = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/provider-simulator/${mailbox.id}`,
    headers: { cookie: adminCookie, "x-csrf-token": adminCsrf },
    payload: { apiEnabled: false, smtpEnabled: true },
  });
  assert.equal(enable.statusCode, 200, enable.body);
});
after(async () => {
  await api.close();
  await new Promise<void>(resolve => smtp.close(() => resolve()));
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("valid simulator credentials return exact 4xx/5xx SMTP outcomes without capture", async () => {
  const start = await count();
  const modes: Array<[string, number, string]> = [
    ["unavailable", 451, "simulated_unavailable"],
    ["smtp_temp_unavailable", 421, "simulated_unavailable"],
    ["smtp_throttled", 451, "simulated_rate_limited"],
    ["smtp_recipient_rejected", 550, "simulated_rejected"],
    ["smtp_message_rejected", 554, "simulated_rejected"],
  ];
  for (const [mode, code, outcome] of modes) {
    const { credential } = await issue(mode);
    await smtpError(credential, code);
    assert.equal((await latestEvent(mode)).outcome, outcome);
    assert.equal(await count(), start, mode);
  }
});

test("a deliberately rejected valid simulator AUTH is not a hostile auth failure", async () => {
  const { credential } = await issue("smtp_auth_rejected");
  const beforeCount = await count();
  await assert.rejects(send(simulatorUser(), credential, 3500, "127.0.0.9"),
    (error: unknown) => (error as { responseCode?: number }).responseCode === 535);
  const audit = await latestEvent("smtp_auth_rejected");
  assert.equal(audit.outcome, "simulated_rejected");
  assert.equal(await count(), beforeCount);
  const logs = await readFile(process.env.SMTP_SECURITY_LOG_FILE!, "utf8");
  assert.match(logs, /synthetic-auth-rejection/);
  // Accepted immediately afterwards proves an expected synthetic AUTH
  // failure did not poison the ban limiter for this client.
  const response = await send(mailbox.user, mailbox.pass, 3500, "127.0.0.9");
  assert.match(response.response, /250/);
});

test("a bounded delayed DATA acknowledgement times out for a short-lived client", async () => {
  const { credential } = await issue("smtp_delayed_timeout");
  const startCount = await count();
  const began = Date.now();
  await assert.rejects(
    send(simulatorUser(), credential, 400),
    (err: unknown) => {
      assert.match(String((err as Error).message), /timeout|timed out/i);
      return true;
    },
  );
  assert.ok(Date.now() - began < 1300, "client must not receive the delayed response");
  assert.equal(await count(), startCount);
  assert.equal((await latestEvent("smtp_delayed_timeout")).outcome, "simulated_timeout");
});

test("synthetic connection drop before DATA acceptance cannot capture a message", async () => {
  const { credential } = await issue("smtp_disconnect_before");
  const startCount = await count();
  await assert.rejects(send(simulatorUser(), credential), /socket|closed|connection|reset/i);
  assert.equal(await count(), startCount);
  assert.equal((await latestEvent("smtp_disconnect_before")).outcome, "simulated_disconnected");
});

test("synthetic connection drop AFTER durable capture is an ambiguous outcome", async () => {
  const { credential } = await issue("smtp_disconnect_after");
  const beforeCount = await count();
  await assert.rejects(send(simulatorUser(), credential), /socket|closed|connection|reset/i);
  assert.equal(await count(), beforeCount + 1, "accepted message must be durable exactly once");
  const audit = await latestEvent("smtp_disconnect_after");
  assert.equal(audit.outcome, "ambiguous_after_capture");
  assert.ok(audit.captured_message_id);
});

test("different simultaneous SMTP credentials do not share scenarios or affect ordinary AUTH", async () => {
  const accepted = await issue("accepted");
  const unavailable = await issue("smtp_temp_unavailable");
  const permanent = await issue("smtp_message_rejected");
  const beforeCount = await count();
  const results = await Promise.allSettled([
    send(simulatorUser(), accepted.credential),
    send(simulatorUser(), unavailable.credential),
    send(simulatorUser(), permanent.credential),
    send(mailbox.user, mailbox.pass),
  ]);
  assert.equal(results[0].status, "fulfilled");
  assert.equal((results[1] as PromiseRejectedResult).reason.responseCode, 421);
  assert.equal((results[2] as PromiseRejectedResult).reason.responseCode, 554);
  assert.equal(results[3].status, "fulfilled");
  assert.equal(await count(), beforeCount + 2);
});

test("normal SMTP or API credentials cannot select modes, revoked simulator keys fail closed", async () => {
  const { credential, id } = await issue("smtp_throttled");
  await assert.rejects(
    send(simulatorUser(), mailbox.pass),
    /Invalid|auth/i,
  );
  const status = await api.inject({ method: "POST", url: "/api/v1/send",
    headers: { authorization: `Bearer ${credential}` },
    payload: { from: mailbox.user, to: ["external@example.test"], text: "x" } });
  assert.equal(status.statusCode, 401);
  const revoke = await api.inject({
    method: "DELETE", url: `/api/v1/provider-simulator/credentials/${id}`, headers: headers(),
  });
  assert.equal(revoke.statusCode, 204);
  await assert.rejects(send(simulatorUser(), credential), /Invalid|auth/i);
  const normal = await send(mailbox.user, mailbox.pass);
  assert.match(normal.response, /250/);
});


const stateUrl = (id: string) => `/api/v1/provider-simulator/credentials/${id}/sequence`;
async function sequenceState(id: string) {
  const res = await api.inject({ url: stateUrl(id), headers: { cookie } });
  assert.equal(res.statusCode, 200, res.body);
  return res.json();
}
async function resetSequence(id: string, action: "recover" | "restart") {
  const res = await api.inject({
    method: "POST", url: stateUrl(id) + "/reset",
    headers: headers(), payload: { action },
  });
  assert.equal(res.statusCode, 200, res.body);
  return res.json();
}

test("SMTP stateful 421 outage recovers after N attempts, and restart/recover are explicit", async () => {
  const { id, credential } = await issue("smtp_temp_unavailable", 2);
  const initial = await count();
  await smtpError(credential, 421);
  await smtpError(credential, 421);
  assert.match((await send(simulatorUser(), credential)).response, /250/);
  assert.equal(await count(), initial + 1);
  assert.equal(Number((await sequenceState(id)).attempt_count), 3);
  await resetSequence(id, "restart");
  assert.equal(Number((await sequenceState(id)).attempt_count), 0);
  await smtpError(credential, 421);
  const state = await resetSequence(id, "recover");
  assert.equal(state.manually_recovered, true);
  assert.match((await send(simulatorUser(), credential)).response, /250/);
  assert.equal(Number((await sequenceState(id)).attempt_count), 3);
  assert.equal(await count(), initial + 2);
});

test("parallel SMTP sequences are credential-isolated with atomic counters", async () => {
  const a = await issue("smtp_throttled", 2);
  const b = await issue("smtp_message_rejected", 2);
  const initial = await count();
  const results = await Promise.allSettled([
    ...Array.from({ length: 4 }, () => send(simulatorUser(), a.credential)),
    ...Array.from({ length: 4 }, () => send(simulatorUser(), b.credential)),
  ]);
  const codes = (values: typeof results) => values.map(value => value.status === "fulfilled"
    ? 250 : (value.reason as {responseCode?:number}).responseCode).sort();
  assert.deepEqual(codes(results.slice(0,4)), [250,250,451,451]);
  assert.deepEqual(codes(results.slice(4)), [250,250,554,554]);
  assert.equal(await count(), initial + 4);
  assert.equal(Number((await sequenceState(a.id)).attempt_count), 3);
  assert.equal(Number((await sequenceState(b.id)).attempt_count), 3);
  assert.equal((await sequenceState(a.id)).manually_recovered, false);
});

test("RCPT TO rejection counts one attempt, then SMTP recipient acceptance recovers", async () => {
  const { id, credential } = await issue("smtp_recipient_rejected", 1);
  const initial = await count();
  await smtpError(credential, 550);
  assert.equal(Number((await sequenceState(id)).attempt_count), 1);
  assert.match((await send(simulatorUser(), credential)).response, /250/);
  assert.equal(Number((await sequenceState(id)).attempt_count), 2);
  assert.equal(await count(), initial + 1);
});

test("valid synthetic SMTP AUTH failure stays persistent until owner explicitly recovers", async () => {
  const { id, credential } = await issue("smtp_auth_rejected", 2);
  const initial = await count();
  for (let n = 0; n < 3; n++) await smtpError(credential, 535);
  const stillRejected = await sequenceState(id);
  assert.equal(Number(stillRejected.attempt_count), 3);
  assert.equal(stillRejected.manually_recovered, false);
  assert.equal(await count(), initial);
  const released = await resetSequence(id, "recover");
  assert.equal(released.manually_recovered, true);
  assert.match((await send(simulatorUser(), credential)).response, /250/);
  assert.equal(await count(), initial + 1);
  await resetSequence(id, "restart");
  await smtpError(credential, 535);
  assert.equal(await count(), initial + 1);
  const normal = await send(mailbox.user, mailbox.pass);
  assert.match(normal.response, /250/);
  const security = await readFile(process.env.SMTP_SECURITY_LOG_FILE!, "utf8");
  assert.match(security, /synthetic-auth-rejection/);
});

test("ambiguous accepted-then-disconnected SMTP sequence recovers to normal 250", async () => {
  const { id, credential } = await issue("smtp_disconnect_after", 1);
  const initial = await count();
  await assert.rejects(send(simulatorUser(), credential), /socket|closed|connection|reset/i);
  assert.equal(await count(), initial + 1, "an ambiguous acknowledgement follows a durable capture");
  assert.match((await send(simulatorUser(), credential)).response, /250/);
  assert.equal(await count(), initial + 2);
  assert.equal(Number((await sequenceState(id)).attempt_count), 2);
});

test("reset is owner-scoped and invalid SMTP sequence configurations fail closed", async () => {
  const { id } = await issue("smtp_throttled", 1);
  const denied = await api.inject({method:"POST", url:stateUrl(id)+"/reset",
    headers:{cookie},payload:{action:"recover"}});
  assert.equal(denied.statusCode,403,"CSRF required");
  const account = await createAccount("smtp-scenario-other",undefined,"simulator.internal");
  const other = await login(account.user, account.pass);
  const read = await api.inject({url:stateUrl(id),headers:{cookie:other.cookie}});
  assert.equal(read.statusCode,404);
  const reset = await api.inject({method:"POST",url:stateUrl(id)+"/reset",
    headers:{cookie:other.cookie,"x-csrf-token":other.csrf},payload:{action:"recover"}});
  assert.equal(reset.statusCode,404);
  const issueInvalid = async (mode:string,failAttempts:number) => api.inject({
    method:"POST",url:"/api/v1/provider-simulator/credentials",
    headers:headers(),payload:{name:"invalid",transport:"smtp",mode,failAttempts},
  });
  assert.equal((await issueInvalid("accepted",1)).statusCode,400);
  assert.equal((await issueInvalid("smtp_throttled",21)).statusCode,400);
});
