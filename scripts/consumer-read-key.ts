import "dotenv/config";
import { pool } from "../packages/database/src/index.js";
import { createConsumerReadKey } from "../packages/database/src/consumer-read-keys.js";

function arg(name: string) {
  const index = process.argv.indexOf(name);
  if (index < 0) return undefined;
  const value = process.argv[index + 1];
  if (!value || value.startsWith("--"))
    throw new Error(`${name} requires a value`);
  return value;
}

const consumerSlug = arg("--consumer")?.trim().toLowerCase();
const name = arg("--name")?.trim();
const actorEmail = arg("--actor")?.trim().toLowerCase();
if (!consumerSlug || !name)
  throw new Error("Supply --consumer <slug> and --name <credential-name>");

const actorRows = (
  await pool.query(
    `SELECT id,email_address
     FROM accounts
     WHERE role='platform_admin'
       AND disabled_at IS NULL
       AND (expires_at IS NULL OR expires_at>now())
       AND ($1::text IS NULL OR lower(email_address)=$1)
     ORDER BY created_at ASC`,
    [actorEmail ?? null],
  )
).rows;
if (actorRows.length !== 1)
  throw new Error(
    actorEmail
      ? `Expected one active platform admin matching ${actorEmail}`
      : "Specify --actor because there is not exactly one active platform admin",
  );

const consumer = (
  await pool.query(
    "SELECT id,slug FROM consumers WHERE lower(slug)=lower($1)",
    [consumerSlug],
  )
).rows[0] as { id: string; slug: string } | undefined;
if (!consumer) throw new Error(`Consumer ${consumerSlug} not found`);

try {
  const created = await createConsumerReadKey(
    actorRows[0].id,
    consumer.id,
    name,
  );
  console.log(
    JSON.stringify(
      {
        consumer: consumer.slug,
        id: created.id,
        name: created.name,
        consumer_key: created.consumer_key,
        created_at: created.created_at,
      },
      null,
      2,
    ),
  );
} finally {
  await pool.end();
}
