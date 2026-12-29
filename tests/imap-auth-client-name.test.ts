import {
  test,
} from "node:test";
import assert from "node:assert/strict";
import {
  readFile,
} from "node:fs/promises";

// The mail writer treats any "mail-sandbox-imap" database session as the legacy
// bridge still running, so the sign-in service must use its own name.
test("sign-in service and its Compose files agree on a distinct database client name", async () => {
  const code = await readFile("apps/imap/src/auth-shadow-main.ts", "utf8");
  assert.match(code, /MAIL_SANDBOX_DB_CLIENT !== "mail-sandbox-imap-auth"/);
  for (const [file, service] of [
    ["deploy/standalone/compose.native-readonly.yml", "native-imap-auth"],
    ["deploy/standalone/compose.native-shadow.yml", "native-auth-shadow"],
  ]) {
    const text = await readFile(file, "utf8");
    const block = text.slice(text.indexOf("\n  " + service + ":"));
    assert.equal(/MAIL_SANDBOX_DB_CLIENT: (\S+)/.exec(block)?.[1], "mail-sandbox-imap-auth", file);
  }
});
