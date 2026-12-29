import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("Standalone Fail2ban blocks Docker-published SMTP in DOCKER-USER", async () => {
  const jail = await readFile(
    new URL(
      "../deploy/standalone/fail2ban/jail.d/mail-sandbox-smtp.local",
      import.meta.url,
    ),
    "utf8",
  );

  assert.match(jail, /port\s*=\s*2525/);
  assert.match(
    jail,
    /action\s*=\s*iptables-multiport\[[^\]]*chain=DOCKER-USER[^\]]*\]/,
  );
  assert.doesNotMatch(jail, /banaction\s*=.*chain=/);
  assert.doesNotMatch(jail, /chain=INPUT/);
});
