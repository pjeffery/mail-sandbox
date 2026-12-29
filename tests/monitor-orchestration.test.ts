import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp,
  readFile,
  rm,
  writeFile,
  chmod,
  access,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";

const wrapper = join(process.cwd(), "scripts/ops/run-monitored-check.sh");

async function exists(path: string) {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

async function run(env: NodeJS.ProcessEnv) {
  return await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn("bash", [wrapper], { env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk) => (stdout += chunk));
    child.stderr.setEncoding("utf8").on("data", (chunk) => (stderr += chunk));
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}
test("monitor sends one alert at threshold and one recovery", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mail-sandbox-monitor-"));
  try {
    const state = join(dir, "state");
    const check = join(dir, "check.sh");
    const sender = join(dir, "sender.sh");
    const sendLog = join(dir, "send.log");
    const monitorState = join(dir, "monitor");
    await writeFile(state, "healthy\n");
    await writeFile(check, `#!/usr/bin/env bash\n[[ $(cat "$FAKE_STATE") == healthy ]] && { echo healthy; exit 0; }\necho failed; exit 1\n`);
    await writeFile(sender, `#!/usr/bin/env bash\nset -euo pipefail\nsubject=''; body=''\nwhile (($#)); do case "$1" in --subject) subject=$2; shift 2;; --body-file) body=$2; shift 2;; *) exit 2;; esac; done\nprintf '%s\\n' "$subject" >>"$FAKE_SEND_LOG"\ngrep -E '^(state|consecutive_failures):' "$body" >>"$FAKE_SEND_LOG"\n`);
    await chmod(check, 0o755);
    await chmod(sender, 0o755);

    const env = {
      FAKE_STATE: state,
      FAKE_SEND_LOG: sendLog,
      MAIL_SANDBOX_MONITOR_CHECK: check,
      MAIL_SANDBOX_ALERT_SENDER: sender,
      MAIL_SANDBOX_MONITOR_STATE_DIR: monitorState,
      MAIL_SANDBOX_ALERT_THRESHOLD: "3",
    };
    assert.equal((await run(env)).status, 0);
    await writeFile(state, "failed\n");
    assert.equal((await run(env)).status, 1);
    assert.equal((await run(env)).status, 1);
    assert.equal((await run(env)).status, 1);
    assert.equal((await run(env)).status, 1);
    let log = await readFile(sendLog, "utf8");
    assert.equal((log.match(/ALERT: operational probe failed/g) ?? []).length, 1);
    assert.match(log, /state: FAILED/);
    assert.match(log, /consecutive_failures: 3/);
    assert.equal(await exists(join(monitorState, "alert-open")), true);

    await writeFile(state, "healthy\n");
    assert.equal((await run(env)).status, 0);
    log = await readFile(sendLog, "utf8");
    assert.equal((log.match(/RECOVERY: operational probe healthy/g) ?? []).length, 1);
    assert.match(log, /state: RECOVERED/);
    assert.equal(await exists(join(monitorState, "alert-open")), false);
    assert.equal((await readFile(join(monitorState, "consecutive-failures"), "utf8")).trim(), "0");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
test("monitor does not mark an alert open when no independent sender is configured", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mail-sandbox-monitor-nosender-"));
  try {
    const check = join(dir, "check.sh");
    const monitorState = join(dir, "monitor");
    await writeFile(check, "#!/usr/bin/env bash\necho failed\nexit 1\n");
    await chmod(check, 0o755);
    const env = {
      MAIL_SANDBOX_MONITOR_CHECK: check,
      MAIL_SANDBOX_MONITOR_STATE_DIR: monitorState,
      MAIL_SANDBOX_ALERT_THRESHOLD: "2",
      MAIL_SANDBOX_ALERT_SENDER: "",
    };

    assert.equal((await run(env)).status, 1);
    const threshold = await run(env);
    assert.equal(threshold.status, 1);
    assert.match(threshold.stderr, /no independent alert sender is configured/);
    assert.equal(await exists(join(monitorState, "alert-open")), false);
    assert.equal((await readFile(join(monitorState, "consecutive-failures"), "utf8")).trim(), "2");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
