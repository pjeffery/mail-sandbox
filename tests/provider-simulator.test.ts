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
import net from "node:net";
import nodemailer from "nodemailer";

if (
  !process.env.TEST_DATABASE_URL ||
  !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
  process.env.TEST_DATABASE_URL === process.env.DATABASE_URL
)
  throw new Error("A separate disposable database ending in _test is required");

process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-provider-sim-"));
process.env.SMTP_SECURITY_LOG_FILE = join(
  process.env.DATA_DIR,
  "smtp-security.log",
);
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
let admin: Awaited<ReturnType<typeof createAccount>>;
let mailbox: Awaited<ReturnType<typeof createAccount>>;
let other: Awaited<ReturnType<typeof createAccount>>;
let adminCookie = "",
  adminCsrf = "";
let cookie = "",
  csrf = "";
let otherCookie = "",
  otherCsrf = "";
let normalApi = "",
  simulatorApi = "",
  simulatorSmtp = "";
let apiCredentialId = "";
const header = (c: string, token: string) => ({
  cookie: c,
  "x-csrf-token": token,
});
const adminHeader = () => header(adminCookie, adminCsrf);
const mailboxHeader = () => header(cookie, csrf);
const otherHeader = () => header(otherCookie, otherCsrf);
const count = async () =>
  Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count);
const payload = {
  from: "Sample <sender@simulator.internal>",
  to: ["recipient@example.test"],
  subject: "Simulator boundary",
  text: "No external delivery",
};
async function logIn(user: string, pass: string) {
  const res = await api.inject({
    method: "POST",
    url: "/api/v1/session",
    payload: { user, pass },
  });
  assert.equal(res.statusCode, 200, res.body);
  return {
    cookie: String(res.headers["set-cookie"]).split(";")[0],
    csrf: res.json().csrf as string,
  };
}
const send = (secret: string, body: object = payload) =>
  api.inject({
    method: "POST",
    url: "/api/v1/send",
    headers: { authorization: `Bearer ${secret}` },
    payload: body,
  });
async function createSimulator(
  transport: "api" | "smtp",
  mode: "accepted" | "unavailable",
) {
  return api.inject({
    method: "POST",
    url: "/api/v1/provider-simulator/credentials",
    headers: mailboxHeader(),
    payload: { name: `${transport}-${mode}`, transport, mode },
  });
}
async function smtpSend(user: string, pass: string) {
  const transport = nodemailer.createTransport({
    host: "127.0.0.1",
    port,
    secure: false,
    ignoreTLS: true,
    auth: { user, pass },
    connectionTimeout: 3000,
    greetingTimeout: 3000,
  });
  try {
    return await transport.sendMail({
      from: mailbox.user,
      to: "recipient@example.test",
      subject: "Simulator SMTP boundary",
      text: "No external delivery",
    });
  } finally {
    transport.close();
  }
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  await migrate();
  await new Promise<void>((resolve) => smtp.listen(0, "127.0.0.1", resolve));
  port = (smtp.server.address() as net.AddressInfo).port;
  admin = await createAccount("sim-admin", undefined, "simulator.internal");
  mailbox = await createAccount("sim-source", undefined, "simulator.internal");
  other = await createAccount("sim-peer", undefined, "simulator.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1", [
    admin.id,
  ]);
  ({ cookie: adminCookie, csrf: adminCsrf } = await logIn(
    admin.user,
    admin.pass,
  ));
  ({ cookie, csrf } = await logIn(mailbox.user, mailbox.pass));
  ({ cookie: otherCookie, csrf: otherCsrf } = await logIn(
    other.user,
    other.pass,
  ));
});
after(async () => {
  await api.close();
  await new Promise<void>((resolve) => smtp.close(() => resolve()));
  await pool.end();
  await rm(process.env.DATA_DIR!, { recursive: true, force: true });
});

test("disabled-by-default simulator has no credentials or active path", async () => {
  const res = await api.inject({
    url: "/api/v1/provider-simulator",
    headers: { cookie },
  });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().settings.api_enabled, false);
  assert.equal(res.json().settings.smtp_enabled, false);
  assert.deepEqual(res.json().credentials, []);
  assert.equal((await createSimulator("api", "unavailable")).statusCode, 403);
  assert.equal(
    (
      await api.inject({
        method: "PATCH",
        url: `/api/v1/admin/provider-simulator/${mailbox.id}`,
        headers: mailboxHeader(),
        payload: { apiEnabled: true, smtpEnabled: true },
      })
    ).statusCode,
    403,
  );
});

test("platform admin enables per-mailbox transports with CSRF", async () => {
  const url = `/api/v1/admin/provider-simulator/${mailbox.id}`;
  assert.equal(
    (
      await api.inject({
        method: "PATCH",
        url,
        headers: { cookie: adminCookie },
        payload: { apiEnabled: true, smtpEnabled: true },
      })
    ).statusCode,
    403,
  );
  const response = await api.inject({
    method: "PATCH",
    url,
    headers: adminHeader(),
    payload: { apiEnabled: true, smtpEnabled: true },
  });
  assert.equal(response.statusCode, 200, response.body);
  assert.equal(response.json().api_enabled, true);
  assert.equal(response.json().smtp_enabled, true);
  const otherStatus = await api.inject({
    url: `/api/v1/admin/provider-simulator/${other.id}`,
    headers: adminHeader(),
  });
  assert.equal(otherStatus.json().api_enabled, false);
});

test("simulation secrets are transport-scoped, hash-only, mailbox-specific and CSRF protected", async () => {
  const normal = await api.inject({
    method: "POST",
    url: "/api/v1/api-keys",
    headers: mailboxHeader(),
    payload: { name: "ordinary" },
  });
  assert.equal(normal.statusCode, 201, normal.body);
  normalApi = normal.json().api_key;
  const apiUnavailable = await createSimulator("api", "unavailable");
  assert.equal(apiUnavailable.statusCode, 201, apiUnavailable.body);
  ({ id: apiCredentialId, credential: simulatorApi } = apiUnavailable.json());
  assert.match(simulatorApi, /^sandbox_sim_api_[A-Za-z0-9_-]{43}$/);
  const smtpUnavailable = await createSimulator("smtp", "unavailable");
  assert.equal(smtpUnavailable.statusCode, 201, smtpUnavailable.body);
  simulatorSmtp = smtpUnavailable.json().credential;
  assert.match(simulatorSmtp, /^sandbox_sim_smtp_[A-Za-z0-9_-]{43}$/);
  const { rows } = await pool.query(
    "SELECT token_hash FROM provider_simulator_credentials WHERE id=$1",
    [apiCredentialId],
  );
  assert.equal(rows[0].token_hash.length, 64);
  assert.notEqual(rows[0].token_hash, simulatorApi);
  assert.equal(
    (
      await api.inject({
        url: "/api/v1/provider-simulator",
        headers: { cookie: otherCookie },
      })
    ).json().credentials.length,
    0,
  );
  const list = await api.inject({
    url: "/api/v1/provider-simulator",
    headers: { cookie },
  });
  assert.equal(list.json().credentials.length, 2);
  assert.ok(!list.body.includes(simulatorApi));
  assert.ok(!list.body.includes("token_hash"));
  assert.equal(
    (
      await api.inject({
        method: "DELETE",
        url: `/api/v1/provider-simulator/credentials/${apiCredentialId}`,
        headers: otherHeader(),
      })
    ).statusCode,
    404,
  );
});

test("ordinary credentials cannot select failures; simulator 503 produces no capture", async () => {
  assert.equal((await send(simulatorSmtp)).statusCode, 401, "wrong transport");
  const beforeCount = await count();
  const normal = await send(normalApi);
  assert.equal(normal.statusCode, 200, normal.body);
  assert.equal(normal.json().data.status, "captured");
  assert.equal(await count(), beforeCount + 1);
  const simulated = await send(simulatorApi);
  assert.equal(simulated.statusCode, 503, simulated.body);
  assert.equal(simulated.json().error.code, "SIMULATED_UNAVAILABLE");
  assert.equal(
    await count(),
    beforeCount + 1,
    "definite synthetic failure must not capture",
  );
  const { rows } = await pool.query(
    "SELECT transport,mode,outcome,captured_message_id FROM provider_simulator_events WHERE mailbox_id=$1",
    [mailbox.id],
  );
  assert.equal(rows.length, 1);
  assert.deepEqual(
    [rows[0].transport, rows[0].mode, rows[0].outcome],
    ["api", "unavailable", "simulated_unavailable"],
  );
  assert.equal(rows[0].captured_message_id, null);
});

test("dedicated SMTP simulation credentials return synthetic 451 without capture", async () => {
  const beforeCount = await count();
  await assert.rejects(
    smtpSend(`sim:${mailbox.user}`, mailbox.pass),
    /Invalid credentials|Invalid login/,
  );
  await assert.rejects(
    smtpSend(`sim:${mailbox.user}`, simulatorApi),
    /Invalid credentials|Invalid login/,
  );
  await assert.rejects(
    smtpSend(`sim:${other.user}`, simulatorSmtp),
    /Invalid credentials|Invalid login/,
  );
  await assert.rejects(
    smtpSend(`sim:${mailbox.user}`, simulatorSmtp),
    (error) => (error as { responseCode?: number }).responseCode === 451,
  );
  assert.equal(await count(), beforeCount);
  const { rows } = await pool.query(
    "SELECT outcome FROM provider_simulator_events WHERE transport='smtp'",
  );
  assert.equal(rows[0].outcome, "simulated_unavailable");
  const normal = await smtpSend(mailbox.user, mailbox.pass);
  assert.match(normal.response, /250/);
  assert.equal(await count(), beforeCount + 1);
});

test("simulated accepted capture is visible and authority changes take effect", async () => {
  const accepted = await createSimulator("api", "accepted");
  assert.equal(accepted.statusCode, 201, accepted.body);
  const acceptedKey = accepted.json().credential;
  const beforeCount = await count();
  const response = await send(acceptedKey);
  assert.equal(response.statusCode, 200, response.body);
  assert.equal(await count(), beforeCount + 1);
  const { rows } = await pool.query(
    "SELECT outcome,captured_message_id FROM provider_simulator_events WHERE mode='accepted'",
  );
  assert.equal(rows[0].outcome, "captured");
  assert.equal(rows[0].captured_message_id, response.json().data.message_id);
  const revoked = await api.inject({
    method: "DELETE",
    url: `/api/v1/provider-simulator/credentials/${apiCredentialId}`,
    headers: mailboxHeader(),
  });
  assert.equal(revoked.statusCode, 204);
  assert.equal((await send(simulatorApi)).statusCode, 401);
  const disable = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/provider-simulator/${mailbox.id}`,
    headers: adminHeader(),
    payload: { apiEnabled: false, smtpEnabled: false },
  });
  assert.equal(disable.statusCode, 200);
  assert.equal((await send(acceptedKey)).statusCode, 401);
  await assert.rejects(
    smtpSend(`sim:${mailbox.user}`, simulatorSmtp),
    /Invalid credentials|Invalid login/,
  );
  assert.equal(
    (await send(normalApi)).statusCode,
    200,
    "normal API key must remain unaffected when simulator disabled",
  );
});


test("an audit outage after accepted capture cannot cause false delivery failure or duplicate retries", async () => {
  const enable = await api.inject({
    method: "PATCH",
    url: `/api/v1/admin/provider-simulator/${mailbox.id}`,
    headers: adminHeader(),
    payload: { apiEnabled: true, smtpEnabled: true },
  });
  assert.equal(enable.statusCode, 200);
  const apiKey = await createSimulator("api", "accepted");
  const smtpKey = await createSimulator("smtp", "accepted");
  assert.equal(apiKey.statusCode, 201);
  assert.equal(smtpKey.statusCode, 201);
  await pool.query(`CREATE FUNCTION fail_synthetic_audit() RETURNS trigger
    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'temporary audit outage'; END $$`);
  await pool.query(`CREATE TRIGGER fail_synthetic_audit BEFORE INSERT ON provider_simulator_events
    FOR EACH ROW EXECUTE FUNCTION fail_synthetic_audit()`);
  try {
    const originalCount = await count();
    const apiResponse = await send(apiKey.json().credential);
    assert.equal(apiResponse.statusCode, 200, apiResponse.body);
    const smtpResponse = await smtpSend(`sim:${mailbox.user}`, smtpKey.json().credential);
    assert.match(smtpResponse.response, /250/);
    assert.equal(await count(), originalCount + 2, "both accepted messages were captured exactly once");
  } finally {
    await pool.query("DROP TRIGGER IF EXISTS fail_synthetic_audit ON provider_simulator_events");
    await pool.query("DROP FUNCTION IF EXISTS fail_synthetic_audit()");
  }
});

test("HLP-129 simulation activity is bounded, owner-only, and never leaks credentials or mail content", async () => {
  const activity = "/api/v1/provider-simulator/events?limit=1";
  const mine = await api.inject({url:activity,headers:{cookie}});
  assert.equal(mine.statusCode,200,mine.body);
  assert.equal(mine.json().events.length,1);
  assert.ok(mine.json().nextBefore);
  const event = mine.json().events[0];
  assert.deepEqual(Object.keys(event).sort(), [
    "captured_message_id", "created_at", "credential_id", "credential_name",
    "id", "mode", "outcome", "transport",
  ]);
  assert.ok(["api","smtp"].includes(event.transport));
  assert.doesNotMatch(mine.body,/sandbox_sim_|token_hash|password|subject|body|text_body/);
  const second = await api.inject({url:`/api/v1/provider-simulator/events?limit=1&before=${mine.json().nextBefore}`,headers:{cookie}});
  assert.equal(second.statusCode,200,second.body);
  assert.notEqual(second.json().events[0]?.id,event.id);
  const peer = await api.inject({url:activity,headers:{cookie:otherCookie}});
  assert.equal(peer.statusCode,200);
  assert.deepEqual(peer.json().events,[]);
  assert.equal((await api.inject({url:activity})).statusCode,401);
  assert.equal((await api.inject({url:"/api/v1/provider-simulator/events?limit=101",headers:{cookie}})).statusCode,400);
  assert.equal((await api.inject({url:"/api/v1/provider-simulator/events?before=not-an-id",headers:{cookie}})).statusCode,400);
});

test("HLP-129 Platform Admin indicators include disabled defaults and enforce mailbox-level access",async()=>{
  const url="/api/v1/admin/provider-simulator";
  const forbidden=await api.inject({url,headers:{cookie}});
  assert.equal(forbidden.statusCode,403);
  const index=await api.inject({url,headers:adminHeader()});
  assert.equal(index.statusCode,200,index.body);
  const mailboxRow=index.json().mailboxes.find((row:{mailbox_id:string})=>row.mailbox_id===mailbox.id);
  const otherRow=index.json().mailboxes.find((row:{mailbox_id:string})=>row.mailbox_id===other.id);
  assert.equal(mailboxRow.api_enabled,true);
  assert.equal(mailboxRow.smtp_enabled,true);
  assert.equal(otherRow.api_enabled,false);
  assert.equal(otherRow.smtp_enabled,false);
  assert.doesNotMatch(index.body,/token_hash|sandbox_sim_|password/);
  const activity=`/api/v1/admin/provider-simulator/${mailbox.id}/events?limit=25`;
  assert.equal((await api.inject({url:activity,headers:{cookie}})).statusCode,403);
  const allowed=await api.inject({url:activity,headers:adminHeader()});
  assert.equal(allowed.statusCode,200,allowed.body);
  assert.ok(allowed.json().events.length>=1);
  assert.doesNotMatch(allowed.body,/sandbox_sim_|token_hash|subject|message_body/);
  assert.equal((await api.inject({url:`/api/v1/admin/provider-simulator/${other.id}/events`,headers:adminHeader()})).statusCode,200);
});
