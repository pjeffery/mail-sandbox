import {
  after,
  before,
  test,
} from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  createServer,
  type Server,
} from "node:http";

let privateServer: Server;
let publicServer: Server;
let driftServer: Server;
let privatePort = 0;
let publicPort = 0;
let driftPort = 0;

const listen = (server: Server) =>
  new Promise<number>((resolve) =>
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      assert.ok(address && typeof address !== "string");
      resolve(address.port);
    }),
  );

before(async () => {
  privateServer = createServer((req, res) => {
    if (req.url === "/api/v1/info") {
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 200;
      res.end('{"name":"Mail Sandbox","version":"test-version"}');
      return;
    }
    res.statusCode = req.url === "/api/v1/ready" ? 200 : 404;
    res.end();
  });
  privatePort = await listen(privateServer);
  publicServer = createServer((req, res) => {
    res.setHeader("Strict-Transport-Security", "max-age=31536000");
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (req.url === "/api/v1/session" || req.url === "/api/v1/admin/overview") {
      res.statusCode = 401;
      res.end('{"error":"Sign in required"}');
      return;
    }
    if (req.url === "/api/v1/info") {
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 200;
      res.end('{"name":"Mail Sandbox","version":"test-version"}');
      return;
    }
    if (req.url === "/api/v1/signup-domains") {
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 200;
      res.end('{"enabled":false,"domains":[]}');
      return;
    }
    res.statusCode = req.url === "/" || req.url === "/api/v1/ready" ? 200 : 404;
    res.end();
  });
  publicPort = await listen(publicServer);

  driftServer = createServer((req, res) => {
    res.setHeader("Strict-Transport-Security", "max-age=31536000");
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (req.url === "/api/v1/info") {
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 200;
      res.end('{"name":"Mail Sandbox","version":"test-version"}');
      return;
    }
    if (req.url === "/api/v1/signup-domains") {
      res.setHeader("Content-Type", "application/json");
      res.statusCode = 200;
      res.end('{"enabled":true,"domains":["example.test"]}');
      return;
    }
    if (req.url === "/api/v1/session" || req.url === "/api/v1/admin/overview") {
      res.statusCode = 200;
      res.end("{}");
      return;
    }
    res.statusCode = req.url === "/" || req.url === "/api/v1/ready" ? 200 : 404;
    res.end();
  });
  driftPort = await listen(driftServer);
});

after(async () => {
  await Promise.all([
    new Promise<void>((resolve) => privateServer.close(() => resolve())),
    new Promise<void>((resolve) => publicServer.close(() => resolve())),
    new Promise<void>((resolve) => driftServer.close(() => resolve())),
  ]);
});

async function run(publicPortToUse: number) {
  return await new Promise<{ status: number | null; stdout: string; stderr: string }>(
    (resolve) => {
      const child = spawn("bash", ["scripts/verify-public-ingress.sh"], {
        cwd: process.cwd(),
        env: {
          ...process.env,
          PUBLIC_BASE_URL: `http://127.0.0.1:${publicPortToUse}`,
          PRIVATE_BASE_URL: `http://127.0.0.1:${privatePort}`,
          EXPECTED_VERSION: "test-version",
        },
      });
      let stdout = "";
      let stderr = "";
      child.stdout.setEncoding("utf8").on("data", (chunk) => (stdout += chunk));
      child.stderr.setEncoding("utf8").on("data", (chunk) => (stderr += chunk));
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    },
  );
}

test("public ingress audit passes the application-authenticated boundary", async () => {
  const result = await run(publicPort);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /public root -> HTTP 200/);
  assert.match(result.stdout, /unauthenticated application session -> HTTP 401/);
  assert.match(result.stdout, /unauthenticated Platform Admin API -> HTTP 401/);
  assert.match(result.stdout, /public signup remains disabled/);
});

test("public ingress audit fails closed when application auth drifts open", async () => {
  const result = await run(driftPort);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /unauthenticated application session expected HTTP 401, got 200/);
});
