import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
const platform = await readFile("apps/web/public/platform.js","utf8");
const css = await readFile("apps/web/public/platform.css","utf8");
const app = await readFile("apps/web/src/App.tsx","utf8");
const main = await readFile("apps/web/src/main.tsx","utf8");
const simulation = await readFile("apps/web/src/ProviderSimulationAction.tsx","utf8");

test("Platform Admin offers per-account API/SMTP opt-in and distinct synthetic activity",()=>{
  assert.match(platform,/simulatorMailboxSettings/);
  assert.match(platform,/Provider simulation: /);
  assert.match(platform,/Enable API simulation/);
  assert.match(platform,/Enable SMTP simulation/);
  assert.match(platform,/\/admin\/provider-simulator/);
  assert.match(platform,/apiEnabled: .*\.checked/);
  assert.match(platform,/smtpEnabled: .*\.checked/);
  assert.match(platform,/Simulated: /);
  assert.match(css,/platform-simulator-form input\[type="checkbox"\]/);
});

test("Mailbox simulator is a distinct account action, never mounted in test sessions",()=>{
  assert.match(app,/!testSessionId && <div id="account-provider-simulation-slot"/);
  assert.match(main,/<ProviderSimulationAction \/>/);
  assert.match(simulation,/TEST DELIVERY ONLY/);
  assert.match(simulation,/Provider simulation/);
  assert.match(simulation,/Copy this simulation credential now/);
  assert.match(simulation,/setSecret\(""\)/);
  assert.match(simulation,/type=\{reveal \? "text" : "password"\}/);
  assert.match(simulation,/x-csrf-token/);
  assert.match(simulation,/\/api\/v1\/provider-simulator\/events/);
  assert.match(simulation,/Simulated: /);
});
