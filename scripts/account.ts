/**
 * CLI account provisioning. This intentionally prints the one-time password for the
 * operator; ordinary service logs must never do that. Provisioning talks directly to
 * the sandbox database so domain selection works even when the HTTP service is stopped.
 */
import { getInternalMailDomains } from "../packages/database/src/internal-domains.js";
import { createAccount } from "../packages/database/src/accounts.js";
import { pool } from "../packages/database/src/index.js";

function value(name: string) {
  const index = process.argv.indexOf(name);
  if (index < 0) return undefined;
  const result = process.argv[index + 1];
  if (!result || result.startsWith("--"))
    throw new Error(`${name} requires a value`);
  return result;
}

if (process.argv.includes("--list-domains")) {
  console.log("Configured internal mail domains:");
  for (const domain of await getInternalMailDomains()) console.log(`  ${domain}`);
  await pool.end();
  process.exit(0);
}

const requestedDomain = value("--domain");
const requestor = value("--requestor");
const version = value("--version");

try {
  const a = await createAccount(requestor, version, requestedDomain);
  console.log(
    `Account created\n\nFirst name: ${a.firstName}\nLast name:  ${a.lastName}\nDomain:     ${a.domain}\nSMTP host: ${a.smtp.host}\nSMTP port: ${a.smtp.port}\nSTARTTLS:  ${a.smtp.starttls}\nUsername:  ${a.user}\nPassword:  ${a.pass}\nMailbox:   ${a.web}\n\nPassword is shown only now. Store it securely.`,
  );
} finally {
  await pool.end();
}
