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

if (!process.env.TEST_DATABASE_URL ||
    !new URL(process.env.TEST_DATABASE_URL).pathname.endsWith("_test") ||
    process.env.DATABASE_URL === process.env.TEST_DATABASE_URL)
  throw new Error("A separate _test PostgreSQL database is required");
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.DATA_DIR = await mkdtemp(join(tmpdir(), "sandbox-api-simulator-"));
process.env.INTERNAL_MAIL_DOMAINS = "simulator.internal";
process.env.PUBLIC_SIGNUP_ENABLED = "false";
// Ensure concurrency tests exercise simulator state transitions rather than
// the orthogonal four-inflight-captures admission limit.
process.env.API_MAX_CAPTURES = "16";
process.env.SMTP_REQUIRE_TLS = "false";
process.env.SMTP_HOST = "127.0.0.1";

const { pool } = await import("../packages/database/src/index.js");
const { migrate } = await import("../scripts/migrate.js");
const { createAccount } = await import("../packages/database/src/accounts.js");
const { createApi } = await import("../apps/api/src/server.js");
const api = await createApi();
let mailbox: Awaited<ReturnType<typeof createAccount>>;
let cookie = "", csrf = "", adminCookie = "", adminCsrf = "", normalKey = "";
const payload = {
  from: "Sender <sender@simulator.internal>",
  to: ["first@example.test", "second@example.test"],
  subject: "Deterministic provider scenario",
  text: "Sandbox-only test message",
};
const smtp2goPayload = {
  sender: payload.from,
  to: payload.to,
  subject: payload.subject,
  text_body: payload.text,
};
const count = async () => Number((await pool.query("SELECT count(*) FROM messages")).rows[0].count);
const headers = () => ({ cookie, "x-csrf-token": csrf });
async function issue(mode: string, transport: "api"|"smtp" = "api", failAttempts?: number) {
  const r=await api.inject({ method: "POST", url: "/api/v1/provider-simulator/credentials",
    headers: headers(), payload: { name: `scenario-${mode}`, mode, transport, ...(failAttempts === undefined ? {} : { failAttempts }) } });
  return r;
}
async function send(key: string) {
  return api.inject({ method: "POST", url: "/api/v1/send",
    headers: { authorization: `Bearer ${key}` }, payload });
}
async function sendSmtp2go(key: string) {
  return api.inject({ method: "POST", url: "/v3/email/send",
    headers: { "x-smtp2go-api-key": key }, payload: smtp2goPayload });
}
async function login(user: string, pass: string) {
  const r=await api.inject({method: "POST",url:"/api/v1/session",payload:{user,pass}});
  assert.equal(r.statusCode,200,r.body);
  return { cookie:String(r.headers["set-cookie"]).split(";")[0],csrf:r.json().csrf as string };
}

before(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await migrate();
  const admin = await createAccount("api-sim-admin",undefined,"simulator.internal");
  mailbox = await createAccount("api-sim-source",undefined,"simulator.internal");
  await pool.query("UPDATE accounts SET role='platform_admin' WHERE id=$1",[admin.id]);
  ({cookie:adminCookie,csrf:adminCsrf}=await login(admin.user,admin.pass));
  ({cookie,csrf}=await login(mailbox.user,mailbox.pass));
  const enable = await api.inject({method:"PATCH",url:`/api/v1/admin/provider-simulator/${mailbox.id}`,
    headers:{cookie:adminCookie,"x-csrf-token":adminCsrf},
    payload:{apiEnabled:true,smtpEnabled:true}});
  assert.equal(enable.statusCode,200,enable.body);
  const key = await api.inject({method:"POST",url:"/api/v1/api-keys",
    headers:headers(),payload:{name:"normal-key"}});
  assert.equal(key.statusCode,201,key.body);
  normalKey=key.json().api_key;
});
after(async()=>{
  await api.close();
  await pool.end();
  await rm(process.env.DATA_DIR!,{recursive:true,force:true});
});

test("per-credential HTTP rejection scenarios use deterministic status, body and no capture",async()=>{
  const scenarios: Array<[string,number,string]> = [
    ["bad_request",400,"SIMULATED_BAD_REQUEST"],
    ["unauthorized",401,"SIMULATED_UNAUTHORIZED"],
    ["forbidden",403,"SIMULATED_FORBIDDEN"],
    ["unprocessable",422,"SIMULATED_UNPROCESSABLE"],
    ["rate_limited",429,"SIMULATED_RATE_LIMITED"],
    ["server_error",500,"SIMULATED_SERVER_ERROR"],
    ["unavailable",503,"SIMULATED_UNAVAILABLE"],
  ];
  const initial=await count();
  for(const [mode,status,code] of scenarios){
    const issued=await issue(mode);
    assert.equal(issued.statusCode,201,issued.body);
    const res=await send(issued.json().credential);
    assert.equal(res.statusCode,status,mode);
    assert.equal(res.json().error.code,code,mode);
    assert.equal(res.headers["x-mail-sandbox-simulated"],"true");
    if(mode==="rate_limited") assert.equal(res.headers["retry-after"],"3");
  }
  assert.equal(await count(),initial);
  const {rows}=await pool.query("SELECT mode,outcome FROM provider_simulator_events WHERE mailbox_id=$1",[mailbox.id]);
  for(const [mode] of scenarios){
    const entry=rows.find(row=>row.mode===mode);
    assert.ok(entry,`missing synthetic event for ${mode}`);
    assert.equal(entry.outcome,mode==="rate_limited"?"simulated_rate_limited":
      mode==="unavailable"?"simulated_unavailable":"simulated_rejected");
  }
});

test("SMTP2GO-compatible errors and zero-succeeded recipient rejection are bounded",async()=>{
  const beforeCount=await count();
  const rejected=await issue("recipient_rejected");
  assert.equal(rejected.statusCode,201);
  const response=await sendSmtp2go(rejected.json().credential);
  assert.equal(response.statusCode,200,response.body);
  const json=response.json();
  assert.equal(json.data.succeeded,0);
  assert.equal(json.data.failed,payload.to.length);
  assert.equal(json.data.failures.length,payload.to.length);
  assert.equal(json.data.sandbox,true);
  const native=await send(rejected.json().credential);
  assert.equal(native.statusCode,422);
  const rate=await issue("rate_limited");
  const limited=await sendSmtp2go(rate.json().credential);
  assert.equal(limited.statusCode,429);
  assert.equal(limited.headers["retry-after"],"3");
  assert.equal(limited.json().data.error_code,"SIMULATED_RATE_LIMITED");
  assert.equal(await count(),beforeCount);
});

test("malformed JSON and delayed timeout scenarios are test-only and bounded",async()=>{
  const beforeCount=await count();
  const malformed=await issue("malformed_json");
  const malformedResponse=await sendSmtp2go(malformed.json().credential);
  assert.equal(malformedResponse.statusCode,200);
  assert.match(String(malformedResponse.headers["content-type"]),/application\/json/);
  assert.throws(()=>JSON.parse(malformedResponse.body));
  const delayed=await issue("delayed_timeout");
  const start=Date.now();
  const delayedResponse=await send(delayed.json().credential);
  const elapsed=Date.now()-start;
  assert.ok(elapsed>=1050,`delay not applied: ${elapsed}ms`);
  assert.ok(elapsed<5000,`delay exceeded configured bound: ${elapsed}ms`);
  assert.equal(delayedResponse.statusCode,504);
  assert.equal(delayedResponse.json().error.code,"SIMULATED_TIMEOUT");
  assert.equal(await count(),beforeCount);
});

test("ambiguous response after acceptance persists one inspectable capture",async()=>{
  const beforeCount=await count();
  const scenario=await issue("ambiguous_after_accept");
  const reply=await send(scenario.json().credential);
  assert.equal(reply.statusCode,504,reply.body);
  assert.equal(reply.headers["x-mail-sandbox-ambiguous"],"true");
  assert.equal(reply.json().error.code,"SIMULATED_AMBIGUOUS_ACK");
  assert.equal(await count(),beforeCount+1);
  const {rows}=await pool.query("SELECT outcome,captured_message_id FROM provider_simulator_events WHERE mode=$1",["ambiguous_after_accept"]);
  assert.equal(rows[0].outcome,"ambiguous_after_capture");
  assert.ok(rows[0].captured_message_id);
});

test("ordinary credentials cannot select simulation and SMTP credentials reject API-only modes",async()=>{
  const forged=await api.inject({method:"POST",url:"/api/v1/send",
    headers:{authorization:`Bearer ${normalKey}`},payload:{...payload,simulate_mode:"rate_limited"}});
  assert.equal(forged.statusCode,400);
  const normal=await api.inject({method:"POST",url:"/api/v1/send",
    headers:{authorization:`Bearer ${normalKey}`,"x-mail-sandbox-simulated":"unavailable"},payload});
  assert.equal(normal.statusCode,200,normal.body);
  assert.equal(normal.headers["x-mail-sandbox-simulated"],undefined);
  assert.equal((await issue("rate_limited","smtp")).statusCode,400);
  assert.equal((await issue("malformed_json","smtp")).statusCode,400);
});


test("credential-scoped API outage recovers after N attempts; reset and recover are explicit", async () => {
  const credential = await issue("unavailable", "api", 2);
  assert.equal(credential.statusCode, 201, credential.body);
  const { id, credential: key } = credential.json();
  const beforeCount = await count();
  assert.equal((await send(key)).statusCode, 503);
  assert.equal((await send(key)).statusCode, 503);
  assert.equal((await send(key)).statusCode, 200);
  assert.equal(await count(), beforeCount + 1);
  const url = `/api/v1/provider-simulator/credentials/${id}/sequence`;
  let state = await api.inject({ url, headers: { cookie } });
  assert.equal(state.statusCode, 200);
  assert.equal(state.json().fail_attempts, 2);
  assert.equal(Number(state.json().attempt_count), 3);
  const restart = await api.inject({ method: "POST", url: url + "/reset",
    headers: headers(), payload: { action: "restart" } });
  assert.equal(restart.statusCode, 200);
  assert.equal(Number(restart.json().attempt_count), 0);
  assert.equal((await send(key)).statusCode, 503);
  const recover = await api.inject({ method: "POST", url: url + "/reset",
    headers: headers(), payload: { action: "recover" } });
  assert.equal(recover.statusCode, 200);
  assert.equal((await send(key)).statusCode, 200);
  state = await api.inject({ url, headers: { cookie } });
  assert.equal(Number(state.json().attempt_count), 3);
  assert.equal((await send(key)).statusCode, 200);
  state = await api.inject({ url, headers: { cookie } });
  assert.equal(Number(state.json().attempt_count), 3, "counter saturates at N+1");
});

test("parallel credential sequences are atomic, isolated and fail closed", async () => {
  const rate = await issue("rate_limited", "api", 2);
  const down = await issue("unavailable", "api", 2);
  assert.equal(rate.statusCode, 201);
  assert.equal(down.statusCode, 201);
  const a = rate.json(), b = down.json();
  const beforeCount = await count();
  const responses = await Promise.all([
    ...Array.from({ length: 4 }, () => send(a.credential)),
    ...Array.from({ length: 4 }, () => send(b.credential)),
  ]);
  assert.deepEqual(responses.slice(0,4).map(x => x.statusCode).sort(), [200,200,429,429]);
  assert.deepEqual(responses.slice(4).map(x => x.statusCode).sort(), [200,200,503,503]);
  assert.equal(await count(), beforeCount + 4);
  const states = await Promise.all([a,b].map(x => api.inject({
    url: `/api/v1/provider-simulator/credentials/${x.id}/sequence`,
    headers: { cookie },
  })));
  assert.deepEqual(states.map(x => Number(x.json().attempt_count)), [3,3]);
  assert.equal((await issue("bad_request","api",2)).statusCode,400);
  assert.equal((await issue("rate_limited","smtp",2)).statusCode,400);
  assert.equal((await issue("rate_limited","api",21)).statusCode,400);
  const forbidden = await api.inject({method:"POST",
    url:`/api/v1/provider-simulator/credentials/${a.id}/sequence/reset`,
    headers:{cookie},payload:{action:"restart"}});
  assert.equal(forbidden.statusCode,403,"CSRF required for reset");
});

test("a test consumer observes 429 Retry-After, pauses rather than hammering, and resumes after recovery", async () => {
  // This is a reference test consumer, not a claim that Sample-School/Sample-Travel
  // already implement equivalent backoff. Their acceptance is separate.
  const issued = await issue("rate_limited", "api", 1);
  assert.equal(issued.statusCode, 201, issued.body);
  const { credential, id } = issued.json();
  const initialCount = await count();
  const firstAt = Date.now();
  const first = await send(credential);
  assert.equal(first.statusCode, 429);
  assert.equal(first.json().error.code, "SIMULATED_RATE_LIMITED");
  assert.equal(await count(), initialCount, "a 429 must not create a captured message");
  const delaySeconds = Number(first.headers["retry-after"]);
  assert.equal(delaySeconds, 3);
  // A bounded, single-flight retry strategy honours the provider's window;
  // it does not retry in a tight loop or issue parallel requests.
  await new Promise<void>(resolve => setTimeout(resolve, delaySeconds * 1000));
  const resumedAt = Date.now();
  assert.ok(resumedAt - firstAt >= delaySeconds * 1000,
    "consumer must pause for Retry-After before its next attempt");
  const afterRecovery = await send(credential);
  assert.equal(afterRecovery.statusCode, 200, afterRecovery.body);
  assert.equal(await count(), initialCount + 1);
  const state = await api.inject({
    url: `/api/v1/provider-simulator/credentials/${id}/sequence`,
    headers: { cookie },
  });
  assert.equal(state.statusCode, 200);
  assert.equal(Number(state.json().attempt_count), 2);
});
