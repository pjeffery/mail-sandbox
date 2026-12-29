/**
 * HTTP composition root: request safeguards, cookie sessions, mailbox routes and preview routes.
 *
 * Reading order: createApi -> auth/newSession -> account/session routes -> message helpers
 * -> private/public route registration -> static React fallback. Database ownership checks
 * are implemented in packages/database/src/messages.ts, not left to the browser.
 */
import {
  rewriteAppUrl,
  sessionCookie,
  sessionSecret,
} from "./client-context.js";
import { isTrustedOrigin } from "../../../packages/shared/src/origin.js";
import Fastify, {
  LogController,
  type FastifyRequest,
  type FastifyReply,
} from "fastify";
import cookie from "@fastify/cookie";
import rateLimit from "@fastify/rate-limit";
import staticFiles from "@fastify/static";
import { randomUUID } from "node:crypto";
import {
  dirname,
  resolve,
} from "node:path";
import {
  createWriteStream,
  existsSync,
  mkdirSync,
  readFileSync,
  type WriteStream,
} from "node:fs";
import { z } from "zod";
import { config } from "../../../packages/config/src/index.js";
import { pool } from "../../../packages/database/src/index.js";
import {
  createAccount,
  authenticate,
} from "../../../packages/database/src/accounts.js";
import {
  getMessage,
  getAttachment,
  listMessages,
  markMessageRead,
  deleteMessages,
  type Access,
} from "../../../packages/database/src/messages.js";
import {
  token,
  digest,
} from "../../../packages/shared/src/security.js";
import { readBlob } from "../../../packages/mail/src/storage.js";
import {
  safeHtml,
  previewCsp,
} from "../../../packages/mail/src/preview.js";
import {
  createApiKey,
  listApiKeys,
  revokeApiKey,
} from "../../../packages/database/src/api-keys.js";
import { registerSend } from "./send.js";
import {
  readIsolatedNativeMailboxPage,
  readIsolatedNativeFolders,
  readIsolatedNativeMessage,
} from "../../../packages/database/src/native-imap-cross-folder-read-model.js";
import {
  nativeProductionApiReadSelected,
  assertNativeApiReadAdmission,
} from "../../../packages/database/src/native-imap-production-api-mode.js";
import {
  requireVerifiedPilotTenant,
  type NativePilotReadGrant,
} from "../../../packages/database/src/native-imap-pilot-read-grant.js";
import {
  getSimulatorSettings,
  listSimulatorCredentials,
  createSimulatorCredential,
  revokeSimulatorCredential,
  simulatorModes,
  getSimulatorSequence,
  resetSimulatorSequence,
  listSimulatorEvents,
  apiSimulationModes,
  smtpSimulationModes,
} from "../../../packages/database/src/provider-simulator.js";
import {
  messagePolicy,
  resolvePolicyReply,
} from "../../../packages/database/src/email-policies.js";
import { registerAdmin } from "./admin.js";
import { registerConsumerBindingStatus } from "./consumer-bindings.js";
import { registerApplicationTenantReconciliation } from "./application-tenants.js";
import { registerTenantAdmin } from "./tenant-admin.js";
import {
  authenticateMailboxTestSession,
  endMailboxTestSession,
  exchangeMailboxTestSession,
  mailboxTestSessionCookieName,
} from "../../../packages/database/src/mailbox-test-sessions.js";
// These fields are populated by auth(), not accepted from the request body.
// Fastify decoration below initializes them before any route handler runs.
declare module "fastify" {
  interface FastifyRequest {
    mailboxId: string;
    csrf: string;
    testSessionId: string;
  }
}
// Validate at the HTTP boundary: malformed IDs and oversized filter values become 400s.
const uuid = z.uuid();
const params = z.object({ id: uuid, attachmentId: uuid.optional() });
const credentials = z.object({
  user: z.string().min(1).max(254),
  pass: z.string().min(1).max(512),
});
const filters = z.object({
  q: z.string().max(200).default(""),
  subject: z.string().max(200).default(""),
  from: z.string().max(200).default(""),
  to: z.string().max(200).default(""),
  page: z.coerce.number().int().min(1).max(100000).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(25),
  messageId: z.string().max(1000).optional(),
  folder: z.enum(["inbox", "sent"]).optional(),
});
// Only this isolated Fastify composition can consume the pending native
// projection. main.ts passes no option; a service environment variable alone
// can NEVER switch shared/API read authority.
const nativeFilters = filters.extend({
  folder: z.string().min(1).max(128).optional(),
});
const fail = (code: number, message: string) =>
  Object.assign(new Error(message), { statusCode: code });

function testSessionIdFromRequest(req: FastifyRequest) {
  const headerValue = req.headers["x-mail-sandbox-test-session"];
  const header =
    typeof headerValue === "string" && headerValue.trim()
      ? headerValue.trim()
      : undefined;
  const queryValue = (req.query as Record<string, unknown> | undefined)
    ?.test_session;
  const query =
    typeof queryValue === "string" && queryValue.trim()
      ? queryValue.trim()
      : undefined;
  if (header && query && header !== query)
    throw fail(400, "Conflicting test session context");
  const candidate = header ?? query;
  if (!candidate) return null;
  const parsed = uuid.safeParse(candidate);
  if (!parsed.success) throw fail(400, "Invalid test session context");
  return parsed.data;
}

const packageMetadata = JSON.parse(
  readFileSync(resolve("package.json"), "utf8"),
) as {
  version?: unknown;
};
if (
  typeof packageMetadata.version !== "string" ||
  !packageMetadata.version.trim()
)
  throw new Error("Root package.json must define the Mail Sandbox version");
const applicationVersion = packageMetadata.version;

function applicationLogDestination(): {
  stream?: { write(message: string): void };
  file?: WriteStream;
} {
  if (!config.APP_LOG_FILE) return {};
  const path = resolve(config.APP_LOG_FILE);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const file = createWriteStream(path, { flags: "a", mode: 0o600 });
  file.on("error", (error) => {
    process.stderr.write(
      `Mail Sandbox application log write failed: ${error.message}\n`,
    );
  });
  return {
    file,
    stream: {
      write(message: string) {
        process.stdout.write(message);
        if (!file.destroyed) file.write(message);
      },
    },
  };
}

/** Construct an unbound Fastify app. main.ts listens on a port; tests can use inject(). */
export async function createApi(
  options: Readonly<{
    nativeReadMode?: "isolated";
    verifiedNativeReadGrant?: NativePilotReadGrant;
  }> = {},
) {
  const prodNativeRead = nativeProductionApiReadSelected();
  const nativeRead = options.nativeReadMode === "isolated" || prodNativeRead;
  if (
    prodNativeRead &&
    (options.nativeReadMode || options.verifiedNativeReadGrant)
  )
    throw Error("HLP274_NATIVE_API_MODE_CONFLICT");
  // A production shadow read is deliberately additive: no existing message
  // listing, submission or mutation route changes authority until full
  // native-writer/observer and legacy-mirror handover is separately verified.
  if (options.verifiedNativeReadGrant && nativeRead)
    throw Error("HLP274_NATIVE_READ_MODE_CONFLICT");
  if (options.verifiedNativeReadGrant)
    requireVerifiedPilotTenant(options.verifiedNativeReadGrant);
  assertNativeApiReadAdmission(nativeRead, prodNativeRead);
  const applicationLog = applicationLogDestination();
  const app = Fastify({
    rewriteUrl: rewriteAppUrl,
    bodyLimit: 16384,
    logger: {
      level: "info",
      redact: [
        "req.headers.authorization",
        "req.headers.cookie",
        'req.headers["x-smtp2go-api-key"]',
        "req.body.api_key",
        'res.headers["set-cookie"]',
      ],
      ...(applicationLog.stream ? { stream: applicationLog.stream } : {}),
    },
    // URLs can contain bearer preview tokens. Avoid automatic request logging,
    // and use sanitized event logs rather than logging request bodies or errors wholesale.
    logController: new LogController({ disableRequestLogging: true }),
    genReqId: () => randomUUID(),
    // Ignore forwarded client addresses unless a deployment explicitly configures
    // trusted proxies. Otherwise attackers could spoof addresses to evade rate limits.
    trustProxy: false,
  });
  if (applicationLog.file)
    app.addHook("onClose", async () => {
      const file = applicationLog.file!;
      if (file.closed || file.destroyed) return;
      await new Promise<void>((resolveClose) => file.end(resolveClose));
    });
  await app.register(cookie);
  await app.register(rateLimit, { max: 300, timeWindow: "1 minute" });
  app.decorateRequest("mailboxId", "");
  app.decorateRequest("csrf", "");
  app.decorateRequest("testSessionId", "");
  /**
   * Bind a page to the session it was loaded with (HLP-382). The browser shares one
   * cookie between tabs, so a page names the session it believes it is using by
   * sending that session's CSRF value, on reads as well as mutations. If the cookie
   * now belongs to a different live session, refuse before any route runs. A dead or
   * missing session is left to the route's own authentication.
   */
  app.addHook("preHandler", async (req) => {
    const bound = req.headers["x-csrf-token"];
    const session = sessionSecret(req);
    if (!bound || !session || testSessionIdFromRequest(req)) return;
    const pathname = req.url.split("?", 1)[0];
    // Explicit sign-in replaces the session, so it is never bound to the old one.
    if (
      req.method === "POST" &&
      (pathname === "/api/v1/session" || pathname === "/api/v1/accounts")
    )
      return;
    const { rows } = await pool.query(
      "SELECT csrf FROM sessions WHERE token_hash=$1 AND expires_at>now()",
      [digest(session)],
    );
    if (rows[0] && rows[0].csrf !== bound) throw fail(403, "Session changed");
  });
  // This test-only native read-authority mode is never a capture writer.
  // Submission remains a separately fenced SMTP/API delivery concern.
  app.addHook("preHandler", async (req) => {
    const pathname = req.url.split("?", 1)[0];
    if (
      nativeRead &&
      req.method === "POST" &&
      (pathname === "/api/v1/send" ||
        pathname === "/v3/email/send" ||
        /^\/api\/v1\/messages\/[^/]+\/reply$/.test(pathname))
    )
      throw fail(409, "Native IMAP read authority excludes legacy submission");
  });
  // Shared response protections apply to API and UI requests. The HTML preview
  // handler later replaces this CSP with a stricter policy for its isolated document.
  app.addHook("onRequest", async (req, reply) => {
    reply.header(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    );
    reply
      .header("X-Content-Type-Options", "nosniff")
      .header("Referrer-Policy", "no-referrer")
      .header("Cache-Control", "no-store");
    // Protect mutations from foreign browser pages, including login/provisioning.
    // Authenticated mutations additionally require the session-specific CSRF token.
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) {
      const origin = req.headers.origin;
      if (origin && !isTrustedOrigin(origin, config))
        throw fail(403, "Untrusted origin");
      if (req.headers["sec-fetch-site"] === "cross-site")
        throw fail(403, "Cross-site request denied");
    }
  });
  // Expose useful validation/auth errors but hide internal SQL, paths and stack traces.
  app.setErrorHandler((error, req, reply) => {
    const e = error as Error & { statusCode?: number };
    const status = e instanceof z.ZodError ? 400 : (e.statusCode ?? 500);
    app.log[status >= 500 ? "error" : "warn"](
      { event: "http_error", requestId: req.id, status },
      "Request failed",
    );
    const message =
      status >= 500
        ? "Service unavailable"
        : e instanceof z.ZodError
          ? "Invalid request"
          : e.message;
    reply.code(status).send(
      req.routeOptions.url === "/v3/email/send"
        ? {
            request_id: req.id,
            data: {
              error: message,
              error_code: `HTTP_${status}`,
              sandbox: true,
            },
          }
        : { error: message },
    );
  });
  /**
   * Route pre-handler: resolve the HttpOnly cookie to one live account, then validate
   * CSRF on mutations. A cookie authenticates the user; the separate CSRF token
   * demonstrates that browser code could read this session's API response.
   */
  async function auth(req: FastifyRequest) {
    const testSessionId = testSessionIdFromRequest(req);
    if (testSessionId) {
      const resolved = await authenticateMailboxTestSession(
        testSessionId,
        req.cookies[mailboxTestSessionCookieName(testSessionId)],
      );
      if (!resolved) throw fail(401, "Test session expired or revoked");
      req.testSessionId = testSessionId;
      req.mailboxId = resolved.mailboxId;
      req.csrf = resolved.csrf;
      // A same-origin browser carries every matching HttpOnly test-session cookie.
      // Require the per-window CSRF value on reads as well as mutations so a window
      // cannot switch to another live test session merely by substituting its ID.
      if (req.headers["x-csrf-token"] !== req.csrf)
        throw fail(403, "Test session window binding required");
      return resolved;
    }

    const session = sessionSecret(req);
    if (!session) throw fail(401, "Sign in required");
    const { rows } = await pool.query(
      "SELECT s.mailbox_id,s.csrf FROM sessions s JOIN accounts a ON a.id=s.mailbox_id WHERE s.token_hash=$1 AND s.expires_at>now() AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())" +
        " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id" +
        " AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))",
      [digest(session)],
    );
    if (!rows[0]) throw fail(401, "Session expired");
    req.mailboxId = rows[0].mailbox_id;
    req.csrf = rows[0].csrf;
    if (
      !["GET", "HEAD"].includes(req.method) &&
      req.headers["x-csrf-token"] !== req.csrf
    )
      throw fail(403, "CSRF token required");
    return null;
  }

  async function ordinaryAccountAuth(req: FastifyRequest) {
    if (testSessionIdFromRequest(req))
      throw fail(403, "Credential management is unavailable in a test session");
    return auth(req);
  }
  /** Replace the requesting browser's old session and return a fresh CSRF token.
   * The cookie contains a random secret; only its hash is stored in PostgreSQL.
   * HTTPS is determined from trusted configuration, not forwarded request headers.
   */
  async function newSession(
    id: string,
    req: FastifyRequest,
    reply: FastifyReply,
  ) {
    const previous = sessionSecret(req);
    if (previous)
      await pool.query("DELETE FROM sessions WHERE token_hash=$1", [
        digest(previous),
      ]);
    const secret = token(),
      csrf = token();
    await pool.query(
      "INSERT INTO sessions(token_hash,mailbox_id,csrf,expires_at) VALUES($1,$2,$3,$4)",
      [
        digest(secret),
        id,
        csrf,
        new Date(Date.now() + config.SESSION_HOURS * 3600000),
      ],
    );
    reply.setCookie(sessionCookie(req).name, secret, {
      httpOnly: true,
      sameSite: "strict",
      secure: config.PUBLIC_BASE_URL.startsWith("https:"),
      path: sessionCookie(req).path,
      maxAge: config.SESSION_HOURS * 3600,
    });
    return csrf;
  }
  // Product metadata is public and contains no environment or credential material.
  app.get("/api/v1/info", async () => ({
    name: "Mail Sandbox",
    version: applicationVersion,
  }));
  // Liveness only proves this process responds. Readiness also probes the schema/database.
  app.get("/api/v1/health", async () => ({ status: "ok" }));
  app.get("/api/v1/ready", async () => {
    await pool.query("SELECT 1 FROM messages LIMIT 0");
    return { status: "ready" };
  });
  app.get("/api/v1/settings", async () => ({
    smtp: {
      host: config.SMTP_PUBLIC_HOST,
      port: config.SMTP_PORT,
      starttls: Boolean(config.SMTP_TLS_CERT),
      requireTLS: config.SMTP_REQUIRE_TLS,
    },
  }));
  // Provisioning intentionally needs no existing account. It also signs the browser
  // in, but returns the password only on this initial response. Apply a tighter limit.
  app.post(
    "/api/v1/accounts",
    { config: { rateLimit: { max: 10, timeWindow: "1 minute" } } },
    async (req, reply) => {
      if (!config.PUBLIC_SIGNUP_ENABLED)
        throw fail(403, "Public signup is disabled");
      const body = z
        .object({
          requestor: z.string().max(100).optional(),
          version: z.string().max(100).optional(),
        })
        .parse(req.body ?? {});
      const account = await createAccount(body.requestor, body.version);
      const csrf = await newSession(account.id, req, reply);
      return reply.code(201).send({ ...account, csrf });
    },
  );
  app.post(
    "/api/v1/session",
    { config: { rateLimit: { max: 15, timeWindow: "1 minute" } } },
    async (req, reply) => {
      const c = credentials.parse(req.body),
        id = await authenticate(c.user, c.pass);
      app.log.info({ event: id ? "http_auth_success" : "http_auth_failure" });
      if (!id) throw fail(401, "Invalid credentials");
      return { csrf: await newSession(id, req, reply), mailboxId: id };
    },
  );

  app.post(
    "/api/v1/test-sessions/:id/exchange",
    { config: { rateLimit: { max: 20, timeWindow: "1 minute" } } },
    async (req, reply) => {
      const { id } = z.object({ id: uuid }).parse(req.params);
      const { launchToken } = z
        .object({ launchToken: z.string().regex(/^[A-Za-z0-9_-]{43}$/) })
        .strict()
        .parse(req.body);
      const exchanged = await exchangeMailboxTestSession(id, launchToken);
      const cookieName = mailboxTestSessionCookieName(id);
      const maxAge = Math.max(
        1,
        Math.floor((Date.parse(exchanged.expiresAt) - Date.now()) / 1000),
      );
      reply.setCookie(cookieName, exchanged.secret, {
        httpOnly: true,
        sameSite: "strict",
        secure: config.PUBLIC_BASE_URL.startsWith("https:"),
        path: "/",
        maxAge,
      });
      app.log.info({
        event: "mailbox_test_session_exchanged",
        testSessionId: id,
        mailboxId: exchanged.user.id,
      });
      return {
        id,
        csrf: exchanged.csrf,
        expiresAt: exchanged.expiresAt,
        user: exchanged.user,
      };
    },
  );
  // On page reload, the browser can recover CSRF/session metadata without seeing
  // the HttpOnly cookie or asking the user to re-enter their SMTP password.
  app.get("/api/v1/session", { preHandler: auth }, async (req) => {
    const { rows } = await pool.query(
      `SELECT id,email_address,first_name,last_name
       FROM accounts WHERE id=$1`,
      [req.mailboxId],
    );
    const account = rows[0];
    return {
      mailboxId: req.mailboxId,
      csrf: req.csrf,
      testSession: Boolean(req.testSessionId),
      user: account
        ? {
            id: account.id,
            email: account.email_address,
            firstName: account.first_name ?? "",
            lastName: account.last_name ?? "",
          }
        : null,
    };
  });
  // Sign-out is deliberately idempotent for stale browser cookies. A live session still
  // requires its CSRF token; an expired/missing server session can only be discarded.
  app.delete("/api/v1/session", async (req, reply) => {
    const testSessionId = testSessionIdFromRequest(req);
    if (testSessionId) {
      const cookieName = mailboxTestSessionCookieName(testSessionId);
      try {
        await auth(req);
      } catch (error) {
        if ((error as { statusCode?: number }).statusCode !== 401) throw error;
      }
      if (req.mailboxId)
        await endMailboxTestSession(testSessionId, req.mailboxId);
      return reply.clearCookie(cookieName, { path: "/" }).code(204).send();
    }

    const session = sessionSecret(req);
    if (session) {
      try {
        await auth(req);
      } catch (error) {
        if ((error as { statusCode?: number }).statusCode !== 401) throw error;
      }
      if (req.mailboxId)
        await pool.query("DELETE FROM sessions WHERE token_hash=$1", [
          digest(session),
        ]);
    }
    return reply
      .clearCookie(sessionCookie(req).name, { path: sessionCookie(req).path })
      .code(204).send();
  });
  app.post(
    "/api/v1/api-keys",
    { preHandler: ordinaryAccountAuth },
    async (req, reply) => {
      const { name } = z
        .object({ name: z.string().trim().min(1).max(100) })
        .strict()
        .parse(req.body);
      return reply.code(201).send(await createApiKey(req.mailboxId, name));
    },
  );
  app.get(
    "/api/v1/api-keys",
    { preHandler: ordinaryAccountAuth },
    async (req) => ({
      keys: await listApiKeys(req.mailboxId),
    }),
  );
  app.delete(
    "/api/v1/api-keys/:id",
    { preHandler: ordinaryAccountAuth },
    async (req, reply) => {
      const { id } = z.object({ id: uuid }).parse(req.params);
      if (!(await revokeApiKey(req.mailboxId, id)))
        throw fail(404, "API key not found");
      return reply.code(204).send();
    },
  );
  // Simulation credentials are not ordinary mailbox/API keys. Never grant
  // their issuance through a temporary mailbox test-session authority.
  app.get(
    "/api/v1/provider-simulator",
    { preHandler: ordinaryAccountAuth },
    async (req) => ({
      settings: await getSimulatorSettings(req.mailboxId),
      credentials: await listSimulatorCredentials(req.mailboxId),
      modes: { api: apiSimulationModes, smtp: smtpSimulationModes },
    }),
  );
  app.get(
    "/api/v1/provider-simulator/events",
    { preHandler: ordinaryAccountAuth },
    async (req) => {
      const { before, limit } = z
        .object({
          before: z
            .string()
            .regex(/^[0-9]{1,19}$/)
            .optional(),
          limit: z.coerce.number().int().min(1).max(100).default(25),
        })
        .strict()
        .parse(req.query);
      return listSimulatorEvents(req.mailboxId, before, limit);
    },
  );
  app.post(
    "/api/v1/provider-simulator/credentials",
    { preHandler: ordinaryAccountAuth },
    async (req, reply) => {
      const { name, transport, mode, failAttempts } = z
        .object({
          name: z.string().trim().min(1).max(100),
          transport: z.enum(["api", "smtp"]),
          mode: z.enum(simulatorModes),
          failAttempts: z.number().int().min(1).max(20).optional(),
        })
        .strict()
        .parse(req.body);
      return reply
        .code(201)
        .send(
          await createSimulatorCredential(
            req.mailboxId,
            name,
            transport,
            mode,
            failAttempts,
          ),
        );
    },
  );
  app.get(
    "/api/v1/provider-simulator/credentials/:id/sequence",
    { preHandler: ordinaryAccountAuth },
    async (req) => {
      const { id } = z.object({ id: uuid }).parse(req.params);
      const state = await getSimulatorSequence(req.mailboxId, id);
      if (!state) throw fail(404, "Simulator sequence not found");
      return state;
    },
  );
  app.post(
    "/api/v1/provider-simulator/credentials/:id/sequence/reset",
    { preHandler: ordinaryAccountAuth },
    async (req) => {
      const { id } = z.object({ id: uuid }).parse(req.params);
      const { action } = z
        .object({
          action: z.enum(["restart", "recover"]),
        })
        .strict()
        .parse(req.body);
      const result = await resetSimulatorSequence(req.mailboxId, id, action);
      if (!result) throw fail(404, "Simulator sequence not found");
      return result;
    },
  );
  app.delete(
    "/api/v1/provider-simulator/credentials/:id",
    { preHandler: ordinaryAccountAuth },
    async (req, reply) => {
      const { id } = z.object({ id: uuid }).parse(req.params);
      if (!(await revokeSimulatorCredential(req.mailboxId, id)))
        throw fail(404, "Simulator credential not found");
      return reply.code(204).send();
    },
  );
  registerSend(app);
  registerConsumerBindingStatus(app);
  registerApplicationTenantReconciliation(app);
  registerTenantAdmin(app);
  registerAdmin(app);
  app.get("/api/v1/native-imap/folders", { preHandler: auth }, async (req) => {
    if (!nativeRead && !options.verifiedNativeReadGrant)
      throw fail(404, "Native folders unavailable");
    return readIsolatedNativeFolders(
      pool,
      req.mailboxId,
      options.verifiedNativeReadGrant,
    );
  });
  // Production shadow route is under the same authenticated live API and
  // uses an opaque, one-Tenant, expiring native observation grant. It never
  // replaces the ordinary /messages response or adds a new service/port.
  app.get(
    "/api/v1/native-imap/shadow-messages",
    { preHandler: auth },
    async (req) => {
      if (!options.verifiedNativeReadGrant)
        throw fail(404, "Native shadow reads unavailable");
      return readIsolatedNativeMailboxPage(
        pool,
        req.mailboxId,
        nativeFilters.parse(req.query),
        options.verifiedNativeReadGrant,
      );
    },
  );
  app.get("/api/v1/messages", { preHandler: auth }, async (req) =>
    nativeRead
      ? readIsolatedNativeMailboxPage(
          pool,
          req.mailboxId,
          nativeFilters.parse(req.query),
        )
      : listMessages(req.mailboxId, filters.parse(req.query)),
  );
  app.get(
    "/api/v1/messages/by-message-id/:messageId",
    { preHandler: auth },
    async (req) => {
      const { messageId } = z
        .object({ messageId: z.string().max(1000) })
        .parse(req.params);
      const result = nativeRead
        ? await readIsolatedNativeMailboxPage(
            pool,
            req.mailboxId,
            nativeFilters.parse({ messageId }),
          )
        : await listMessages(req.mailboxId, filters.parse({ messageId }));
      return result;
    },
  );
  // The same download/rendering handlers support two access paths. Private routes
  // run auth() first; preview routes instead present a validated message bearer token.
  const accessFor = (req: FastifyRequest): Access =>
    req.mailboxId
      ? { mailboxId: req.mailboxId }
      : {
          previewToken: z
            .object({ token: z.string().regex(/^[A-Za-z0-9_-]{43}$/) })
            .parse(req.params).token,
        };
  /** Resolve authorized message metadata or return the same 404 for missing/inaccessible IDs. */
  async function message(req: FastifyRequest) {
    const id = (req.params as { id?: string }).id;
    if (id) uuid.parse(id);
    if (nativeRead && req.mailboxId) {
      const native = await readIsolatedNativeMessage(pool, req.mailboxId, id!);
      if (!native) throw fail(404, "Message not found");
      return {
        ...native,
        previewUrl: `${config.PUBLIC_BASE_URL}/message/${native.preview_token}`,
      };
    }
    const m = await getMessage(accessFor(req), id);
    if (!m) throw fail(404, "Message not found");
    if (nativeRead) {
      // Preview bearer tokens must NOT reveal a copy expunged in Dovecot.
      // This server-side recheck never treats SQL capture as native presence.
      const native = await readIsolatedNativeMessage(pool, m.mailbox_id, m.id);
      if (!native) throw fail(404, "Message not found");
      return { ...native, previewUrl: m.previewUrl };
    }
    return m;
  }
  // Internal storage keys and mailbox IDs are useful to handlers, not API consumers.
  // previewUrl remains public to the authorized caller and should be treated as a secret.
  const publicMessage = (m: Awaited<ReturnType<typeof message>>) => {
    const {
      raw_message,
      mailbox_id,
      preview_token,
      email_policy_snapshot,
      ...visible
    } = m;
    return visible;
  };
  /** Send original bytes as a download. The inspector separately displays fetched text in <pre>. */
  async function raw(req: FastifyRequest, reply: FastifyReply) {
    const m = await message(req);
    return reply
      .type("text/plain; charset=utf-8")
      .header("Content-Disposition", 'attachment; filename="message.eml"')
      .send(readBlob(m.raw_message));
  }
  /** Authorize membership before opening the file; requested filenames never choose a path. */
  async function attachment(req: FastifyRequest, reply: FastifyReply) {
    const m = await message(req);
    const { attachmentId } = z.object({ attachmentId: uuid }).parse(req.params);
    const a = await getAttachment(accessFor(req), m.id, attachmentId);
    if (!a) throw fail(404, "Attachment not found");
    return (
      reply
        // Force download rather than inline execution, even for HTML/SVG attachments.
        // Encode the stored display name for the filename* header parameter.
        .type("application/octet-stream")
        .header(
          "Content-Disposition",
          `attachment; filename="attachment"; filename*=UTF-8''${encodeURIComponent(a.filename).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16)}`)}`,
        )
        .send(readBlob(a.storage_key))
    );
  }
  /** Safely preview only raster image attachments. SVG/HTML and all other active or
   * browser-interpreted formats remain download-only through attachment().
   */
  async function attachmentPreview(req: FastifyRequest, reply: FastifyReply) {
    const m = await message(req);
    const { attachmentId } = z.object({ attachmentId: uuid }).parse(req.params);
    const a = await getAttachment(accessFor(req), m.id, attachmentId);
    if (!a) throw fail(404, "Attachment not found");
    if (!/^image\/(png|jpeg|gif|webp)$/.test(a.content_type))
      throw fail(415, "Preview unavailable for this attachment type");
    return reply
      .type(a.content_type)
      .header("Content-Disposition", "inline")
      .header("Cache-Control", "private, no-store")
      .send(readBlob(a.storage_key));
  }

  /** Build an isolated email document, resolving only locally captured raster CID images.
   * CID (Content-ID) links refer to MIME attachments, e.g. <img src="cid:logo">.
   * There is deliberately no HTTP fetch, remote-image proxy or URL resolver here.
   */
  async function html(req: FastifyRequest, reply: FastifyReply) {
    const m = await message(req),
      cids = new Map<string, string>();
    for (const a of m.attachments) {
      if (a.content_id && /^image\/(png|jpeg|gif|webp)$/.test(a.content_type)) {
        const blob = await getAttachment(accessFor(req), m.id, a.id);
        const chunks: Buffer[] = [];
        for await (const chunk of readBlob(blob.storage_key))
          chunks.push(chunk as Buffer);
        cids.set(
          a.content_id.replace(/^<|>$/g, ""),
          `data:${a.content_type};base64,${Buffer.concat(chunks).toString("base64")}`,
        );
      }
    }
    return reply
      .header("Content-Security-Policy", previewCsp)
      .type("text/html; charset=utf-8")
      .send(safeHtml(m.html_body, cids));
  }
  // Private message routes always authenticate, including raw and attachment downloads.
  // Opening an authenticated Inbox message marks only that mailbox copy read. Public
  // preview routes below intentionally retain read-only, side-effect-free semantics.
  app.get("/api/v1/messages/:id", { preHandler: auth }, async (req) => {
    const m = await message(req);
    if (!nativeRead && m.folder === "inbox" && !m.is_read) {
      await markMessageRead(req.mailboxId, m.id, true);
      m.is_read = true;
    }
    const policy = messagePolicy(m);
    let replyPolicy = {
      ...policy,
      available: false,
      reason: "Only Inbox messages can be replied to",
      resolution: "",
      actualDestination: "",
    };
    if (m.folder === "inbox") {
      try {
        const resolved = await resolvePolicyReply(m, req.mailboxId);
        replyPolicy = {
          ...policy,
          available: true,
          reason: "",
          resolution: resolved.resolution,
          actualDestination: resolved.recipient.email_address,
        };
      } catch (error) {
        if ((error as { statusCode?: number }).statusCode !== 409) throw error;
        replyPolicy.reason = (error as Error).message;
      }
    }
    return { ...publicMessage(m), reply_policy: replyPolicy };
  });
  app.patch("/api/v1/messages/:id/read", { preHandler: auth }, async (req) => {
    const { id } = params.parse(req.params);
    const { read } = z.object({ read: z.boolean() }).strict().parse(req.body);
    if (nativeRead)
      throw fail(409, "Read state is owned by native IMAP; use an IMAP client");
    const result = await markMessageRead(req.mailboxId, id, read);
    if (!result) throw fail(404, "Message not found");
    return result;
  });
  app.get("/api/v1/messages/:id/raw", { preHandler: auth }, raw);
  app.get("/api/v1/messages/:id/html", { preHandler: auth }, html);
  app.get(
    "/api/v1/messages/:id/attachments/:attachmentId",
    { preHandler: auth },
    attachment,
  );
  app.get(
    "/api/v1/messages/:id/attachments/:attachmentId/preview",
    { preHandler: auth },
    attachmentPreview,
  );
  app.delete(
    "/api/v1/messages/:id",
    { preHandler: auth },
    async (req, reply) => {
      const { id } = params.parse(req.params);
      if (nativeRead)
        throw fail(409, "Deletion is owned by native IMAP; use an IMAP client");
      if (!(await deleteMessages(req.mailboxId, id)))
        throw fail(404, "Message not found");
      return reply.code(204).send();
    },
  );
  app.delete("/api/v1/messages", { preHandler: auth }, async (req, reply) => {
    if (nativeRead)
      throw fail(409, "Deletion is owned by native IMAP; use an IMAP client");
    await deleteMessages(req.mailboxId);
    return reply.code(204).send();
  });
  // A preview grants read-only access to one message without a cookie. Its database
  // lookup still checks account expiry/disable state. There are no public mutation routes.
  app.get("/api/v1/preview/:token", async (req) =>
    publicMessage(await message(req)),
  );
  app.get("/api/v1/preview/:token/raw", raw);
  app.get("/api/v1/preview/:token/html", html);
  app.get("/api/v1/preview/:token/attachments/:attachmentId", attachment);
  app.get(
    "/api/v1/preview/:token/attachments/:attachmentId/preview",
    attachmentPreview,
  );
  // Serve the Vite build when available. Non-API browser paths load the React entry
  // document (including /message/:token); unknown API paths must remain actual 404s.
  const root = resolve("apps/web/dist");
  if (existsSync(root)) {
    await app.register(staticFiles, { root, prefix: "/" });
    app.setNotFoundHandler((req, reply) =>
      req.url.startsWith("/api/") ||
      req.url.startsWith("/v3/") ||
      req.method !== "GET"
        ? reply.code(404).send({ error: "Not found" })
        : reply.sendFile("index.html"),
    );
  }
  return app;
}
