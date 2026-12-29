import { pool } from "../packages/database/src/index.js";

const userIndex = process.argv.indexOf("--user");
const roleIndex = process.argv.indexOf("--role");
const user = userIndex >= 0 ? process.argv[userIndex + 1] : undefined;
const role = roleIndex >= 0 ? process.argv[roleIndex + 1] : undefined;

if (!user || !role || !["mailbox", "platform_admin"].includes(role)) {
  console.error(
    "Usage: npm run account:role -- --user <email> --role <mailbox|platform_admin>",
  );
  process.exitCode = 2;
} else {
  try {
    const { rows } = await pool.query(
      "UPDATE accounts SET role=$2 WHERE username=$1 RETURNING id,email_address,role",
      [user.toLowerCase(), role],
    );
    if (!rows[0]) {
      console.error(`Account not found: ${user}`);
      process.exitCode = 1;
    } else {
      console.log(
        `Account role updated\n\nUser: ${rows[0].email_address}\nRole: ${rows[0].role}`,
      );
    }
  } finally {
    await pool.end();
  }
}
