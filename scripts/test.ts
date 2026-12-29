import "dotenv/config";
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import pg from "pg";

const baseUrl = process.env.DATABASE_URL;
if (!baseUrl) throw new Error("DATABASE_URL is required to run tests");

function databaseName(url: URL) {
  return decodeURIComponent(url.pathname.replace(/^\//, ""));
}

function deriveTestUrl() {
  if (process.env.TEST_DATABASE_URL) {
    const explicit = new URL(process.env.TEST_DATABASE_URL);
    const name = databaseName(explicit);
    if (!name.endsWith("_test"))
      throw new Error("TEST_DATABASE_URL database name must end in _test");
    if (explicit.toString() === new URL(baseUrl!).toString())
      throw new Error("TEST_DATABASE_URL must not equal DATABASE_URL");
    return { url: explicit, derived: false };
  }

  const application = new URL(baseUrl!);
  const applicationName = databaseName(application);
  if (!applicationName) throw new Error("DATABASE_URL must include a database name");
  const testName = `${applicationName}_test`;
  if (!/^[A-Za-z0-9_]+_test$/.test(testName))
    throw new Error(
      "Cannot safely derive a test database name; set TEST_DATABASE_URL explicitly",
    );
  const test = new URL(application.toString());
  test.pathname = `/${testName}`;
  return { url: test, derived: true };
}

const target = deriveTestUrl();
const testName = databaseName(target.url);

if (target.derived) {
  const admin = new pg.Client({ connectionString: baseUrl });
  try {
    await admin.connect();
    const exists = await admin.query(
      "SELECT 1 FROM pg_database WHERE datname=$1",
      [testName],
    );
    if (!exists.rowCount) {
      // testName is constrained above to a safe identifier shape before interpolation.
      await admin.query(`CREATE DATABASE "${testName}"`);
      console.log(`Created dedicated test database: ${testName}`);
    } else {
      console.log(`Using dedicated test database: ${testName}`);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Could not prepare dedicated test database ${testName}: ${message}. ` +
        "Set TEST_DATABASE_URL explicitly if the application database role cannot create databases.",
    );
  } finally {
    await admin.end().catch(() => {});
  }
} else {
  console.log(`Using configured dedicated test database: ${testName}`);
}

const testFiles = (await readdir("tests"))
  .filter((name) => name.endsWith(".test.ts"))
  .sort()
  .map((name) => join("tests", name));

const env = {
  ...process.env,
  TEST_DATABASE_URL: target.url.toString(),
  MAIL_DOMAIN: "mailtest.local",
  INTERNAL_MAIL_DOMAINS: "",
};

const tsx = join(
  process.cwd(),
  "node_modules",
  ".bin",
  process.platform === "win32" ? "tsx.cmd" : "tsx",
);
const nodeTests = spawnSync(
  tsx,
  ["--test", "--test-concurrency=1", ...testFiles],
  { stdio: "inherit", env },
);
if (nodeTests.status !== 0) process.exit(nodeTests.status ?? 1);

const npm = process.platform === "win32" ? "npm.cmd" : "npm";
const webTests = spawnSync(npm, ["test", "-w", "@sandbox/web"], {
  stdio: "inherit",
  env,
});
process.exit(webTests.status ?? 1);
