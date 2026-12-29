import type {
  FastifyInstance,
  FastifyRequest,
} from "fastify";
import {
  sessionCookie,
  sessionSecret,
} from "./client-context.js";
import { z } from "zod";
import { isIP } from "node:net";
import { pool } from "../../../packages/database/src/index.js";
import {
  createAccount,
  createManagedExternalAccount,
  createTenantManagedAccount,
} from "../../../packages/database/src/accounts.js";
import {
  createConsumer,
  createNamespace,
  createNamespaceBinding,
  createRestrictedDomain,
  listNamespaceAdministration,
  removeRestrictedDomain,
  removeTenantMailbox,
  setConsumerDisabled,
  setApplicationCapabilities,
  APPLICATION_CAPABILITY_KEYS,
  setTenantAccessPermissions,
  TENANT_ACCESS_PERMISSION_KEYS,
  setNamespaceBindingDisabled,
  setNamespaceDisabled,
  setRestrictedDomainDisabled,
  setTenantMailboxDisabled,
} from "../../../packages/database/src/namespaces.js";
import {
  createLocalRecipientRule,
  deleteLocalRecipientRule,
  listLocalRecipientRules,
} from "../../../packages/database/src/recipient-rules.js";
import { readSmtpSecurity } from "./smtp-security.js";
import { readPortActivity } from "./port-activity.js";
import { addKnownIp } from "../../../packages/database/src/connection-security.js";
import { deleteKnownIp } from "../../../packages/database/src/connection-security.js";
import { listKnownIps } from "../../../packages/database/src/connection-security.js";
import { listForeignConnections } from "../../../packages/database/src/connection-security.js";
import { validateKnownNetwork } from "../../../packages/database/src/connection-security.js";
import {
  getInternalMailDomains,
  listManagedInternalDomains,
  createManagedInternalDomain,
} from "../../../packages/database/src/internal-domains.js";
import { classifyDomain } from "../../../packages/shared/src/domain-risk.js";
import {
  getSimulatorSettings,
  setSimulatorSettings,
  listSimulatorMailboxSettings,
  listSimulatorEvents,
} from "../../../packages/database/src/provider-simulator.js";
import {
  listPlatformAccounts,
  platformOverview,
  resetPlatformAccountPassword,
  updatePlatformAccount,
} from "../../../packages/database/src/admin.js";
import {
  platformActivity,
  platformReportingTimeZone,
} from "../../../packages/database/src/activity.js";
import { digest } from "../../../packages/shared/src/security.js";
import { readAdminLog } from "./admin-log.js";
import { registerSignup } from "./signup.js";
import {
  createConsumerReadKey,
  listConsumerReadKeys,
  revokeConsumerReadKey,
} from "../../../packages/database/src/consumer-read-keys.js";
import { previewTenantDeletion } from "../../../packages/database/src/tenant-deletion-preflight.js";
import {
  getTenantAuthorityEvidence,
  recordTenantAuthorityStep,
} from "../../../packages/database/src/tenant-deletion-authority.js";
import { resumeBlockedTenantDeletionReview } from "../../../packages/database/src/tenant-deletion-review-checkpoints.js";
import { revalidateBlockedTenantDeletionReview } from "../../../packages/database/src/tenant-deletion-review-freshness.js";
import {
  recordTenantDeletionReview,
  listTenantDeletionReviews,
} from "../../../packages/database/src/tenant-deletion-audit.js";
import {
  grantTenantAdminAssignment,
  listTenantAdminAssignments,
  listTenantAdminCoverage,
  revokeTenantAdminAssignment,
} from "../../../packages/database/src/tenant-admin.js";
import {
  createTenantSenderIdentity,
  grantMailboxSenderAuthorization,
  listMailboxSenderAuthorizations,
  listTenantSenderIdentities,
  revokeMailboxSenderAuthorization,
  setTenantSenderIdentityDisabled,
} from "../../../packages/database/src/sender-authority.js";
import {
  createApplicationSubmissionKey,
  listApplicationSubmissionKeys,
  revokeApplicationSubmissionKey,
} from "../../../packages/database/src/application-submission-keys.js";
import {
  createApplicationReconciliationKey,
  listApplicationReconciliationKeys,
  revokeApplicationReconciliationKey,
} from "../../../packages/database/src/application-reconciliation-keys.js";
import {
  createApplicationCredential,
  listApplicationCredentials,
  revokeApplicationCredential,
  setApplicationCredentialCapabilities,
} from "../../../packages/database/src/application-credentials.js";
import {
  createMailboxTestSession,
  listMailboxTestSessions,
  revokeMailboxTestSession,
} from "../../../packages/database/src/mailbox-test-sessions.js";

import {
  deleteEmailPolicy,
  listEmailPolicies,
  saveEmailPolicy,
} from "../../../packages/database/src/email-policies.js";
const policySchema = z
  .object({
    address: z
      .email()
      .max(254)
      .transform((v) => v.toLowerCase()),
    submissionMailboxId: z.uuid(),
    replyMode: z.enum(["monitored", "redirected", "not_accepted"]),
    replyDestination: z
      .email()
      .max(254)
      .transform((v) => v.toLowerCase())
      .nullable(),
    fallback: z.boolean().default(false),
    owner: z.string().trim().min(1).max(120),
    alternativeContact: z.string().trim().max(500).default(""),
    lifecycle: z.enum(["active", "retired"]).default("active"),
    expectedRevision: z.number().int().min(0),
  })
  .strict();
const deletePolicySchema = z
  .object({ expectedRevision: z.number().int().min(1) })
  .strict();
const uuid = z.uuid();
const querySchema = z.object({ q: z.string().max(200).default("") });
const createMailboxTestSessionSchema = z
  .object({ targetMailboxId: z.uuid() })
  .strict();
const logQuerySchema = z.object({
  lines: z.coerce.number().int().optional(),
});
const activityQuerySchema = z
  .object({
    range: z.enum(["7", "30", "90"]).default("30"),
    start: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .optional(),
    end: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .optional(),
  })
  .strict();
const createMailboxSchema = z
  .object({
    domain: z.string().trim().min(1).max(253),
    requestor: z.string().trim().max(100).optional(),
    version: z.string().trim().max(100).optional(),
  })
  .strict();
const createExternalMailboxSchema = z
  .object({
    email: z.string().trim().email().max(254),
    requestor: z.string().trim().max(100).optional(),
    version: z.string().trim().max(100).optional(),
  })
  .strict();
const createConsumerSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    slug: z.string().trim().min(3).max(64),
  })
  .strict();
const createNamespaceSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    initialAdminAccountId: uuid.optional(),
    pending: z.boolean().default(false),
  })
  .strict();
const createNamespaceBindingSchema = z
  .object({
    consumerId: uuid,
    namespaceId: uuid,
    externalRef: z.string().trim().max(200).nullable().optional(),
  })
  .strict();
const namespaceStateSchema = z.object({ disabled: z.boolean() }).strict();
const applicationCapabilitiesSchema = z
  .object({
    capabilities: z
      .array(z.enum(APPLICATION_CAPABILITY_KEYS))
      .max(APPLICATION_CAPABILITY_KEYS.length),
  })
  .strict();
const tenantAccessPermissionsSchema = z
  .object({
    permissions: z
      .array(z.enum(TENANT_ACCESS_PERMISSION_KEYS))
      .max(TENANT_ACCESS_PERMISSION_KEYS.length),
  })
  .strict();
const createConsumerReadKeySchema = z
  .object({ name: z.string().trim().min(1).max(100) })
  .strict();
const createApplicationSubmissionKeySchema = z
  .object({ name: z.string().trim().min(1).max(100) })
  .strict();
const createApplicationReconciliationKeySchema = z
  .object({ name: z.string().trim().min(1).max(100) })
  .strict();
const createApplicationCredentialSchema = z
  .object({
    name: z.string().trim().min(1).max(100),
    capabilities: z
      .array(z.enum(APPLICATION_CAPABILITY_KEYS))
      .max(APPLICATION_CAPABILITY_KEYS.length)
      .optional(),
  })
  .strict();
const applicationCredentialCapabilitiesSchema = z
  .object({
    scopeMode: z.enum(["application", "restricted"]),
    capabilities: z
      .array(z.enum(APPLICATION_CAPABILITY_KEYS))
      .max(APPLICATION_CAPABILITY_KEYS.length),
  })
  .strict();
const domainSubmission = {
  domain: z.string().trim().min(3).max(253),
  riskAcknowledged: z.boolean().default(false),
};
const createInternalDomainSchema = z.object(domainSubmission).strict();
const createRestrictedDomainSchema = z
  .object({
    namespaceId: uuid,
    ...domainSubmission,
  })
  .strict();
const tenantAdminAssignmentSchema = z.object({ namespaceId: uuid }).strict();
const createTenantSenderIdentitySchema = z
  .object({
    namespaceId: uuid,
    address: z.string().trim().email().max(254),
    submissionMailboxId: uuid,
    label: z.string().trim().max(120).optional(),
  })
  .strict();
const tenantSenderIdentityStateSchema = z
  .object({ namespaceId: uuid, disabled: z.boolean() })
  .strict();
const senderAuthorizationSchema = z
  .object({ namespaceId: uuid, senderIdentityId: uuid })
  .strict();
const personName = z
  .string()
  .trim()
  .max(100)
  .regex(/^[\p{L}\p{M}][\p{L}\p{M} '.-]*$/u);
const createTenantMailboxSchema = z
  .object({
    firstName: personName.optional(),
    lastName: personName.optional(),
    namespaceId: uuid,
    email: z.string().trim().email().max(254),
    requestor: z.string().trim().max(100).optional(),
    version: z.string().trim().max(100).optional(),
  })
  .strict()
  .refine((body) => Boolean(body.firstName) === Boolean(body.lastName));
const recipientRuleSchema = z
  .object({
    pattern: z.string().trim().min(3).max(254),
    targetMailboxId: uuid,
  })
  .strict();
const smtpSecurityQuerySchema = z
  .object({
    lines: z.coerce.number().int().min(20).max(500).optional(),
    sourceIp: z
      .string()
      .trim()
      .max(64)
      .refine((value) => !value || isIP(value) !== 0, "Invalid IP address")
      .optional(),
    day: z.iso.date().optional(),
    before: z.coerce
      .number()
      .int()
      .min(1)
      .max(Number.MAX_SAFE_INTEGER)
      .optional(),
  })
  .strict();
const portActivityQuerySchema = z.object({
  port: z.coerce.number().int().refine((value) => [2525, 993, 18080].includes(value)).optional(),
  sourceIp: z.string().trim().max(64).refine((value) => !value || isIP(value) !== 0).optional(),
  day: z.iso.date().optional(),
  event: z.string().trim().max(64).regex(/^[a-z0-9_]*$/).optional(),
  limit: z.coerce.number().int().min(10).max(200).optional(),
  offset: z.coerce.number().int().min(0).max(5000).optional(),
}).strict();
const knownIpSchema = z
  .object({
    network: z.string().trim().min(2).max(64),
    label: z.string().trim().min(1).max(120),
  })
  .strict();
const knownIpDeleteSchema = z
  .object({
    network: z.string().trim().min(2).max(64),
  })
  .strict();
const foreignConnectionsQuerySchema = z.object({
  days: z.coerce
    .number()
    .int()
    .refine((n) => [0, 7, 30, 90, 365].includes(n))
    .default(30),
  offset: z.coerce.number().int().min(0).max(100000).default(0),
});
function checkedNetwork(value: string): string {
  try {
    return validateKnownNetwork(value);
  } catch {
    throw fail(400, "Enter a valid IPv4/IPv6 address or CIDR range");
  }
}
const changesSchema = z
  .object({
    role: z.enum(["mailbox", "platform_admin"]).optional(),
    disabled: z.boolean().optional(),
    retentionExempt: z.boolean().optional(),
  })
  .strict()
  .refine(
    (v) =>
      v.role !== undefined ||
      v.disabled !== undefined ||
      v.retentionExempt !== undefined,
    {
      message: "At least one account change is required",
    },
  );
const fail = (code: number, message: string) =>
  Object.assign(new Error(message), { statusCode: code });

function validDateOnly(value: string) {
  const parsed = new Date(`${value}T00:00:00Z`);
  return (
    !Number.isNaN(parsed.getTime()) &&
    parsed.toISOString().slice(0, 10) === value
  );
}

function shiftDate(date: string, days: number) {
  const value = new Date(`${date}T00:00:00Z`);
  value.setUTCDate(value.getUTCDate() + days);
  return value.toISOString().slice(0, 10);
}

function todayInReportingTimeZone() {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: platformReportingTimeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(new Date());
  const part = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((item) => item.type === type)?.value ?? "";
  return `${part("year")}-${part("month")}-${part("day")}`;
}

function resolveActivityRange(query: z.infer<typeof activityQuerySchema>) {
  let start: string;
  let end: string;

  if (query.start !== undefined || query.end !== undefined) {
    if (!query.start || !query.end)
      throw fail(400, "Custom activity range requires both start and end");
    if (!validDateOnly(query.start) || !validDateOnly(query.end))
      throw fail(400, "Activity dates must be valid YYYY-MM-DD calendar dates");
    start = query.start;
    end = query.end;
  } else {
    end = todayInReportingTimeZone();
    start = shiftDate(end, -(Number(query.range) - 1));
  }

  const startMs = Date.parse(`${start}T00:00:00Z`);
  const endMs = Date.parse(`${end}T00:00:00Z`);
  const days = Math.floor((endMs - startMs) / 86_400_000) + 1;
  if (days < 1)
    throw fail(400, "Activity start date must not be after end date");
  if (days > 366) throw fail(400, "Activity range must not exceed 366 days");

  return { start, end };
}

/** Resolve a live platform-admin session and apply CSRF to admin mutations. */
async function platformAdmin(req: FastifyRequest) {
  if (
    req.headers["x-mail-sandbox-test-session"] ||
    (req.query as Record<string, unknown> | undefined)?.test_session
  )
    throw fail(403, "Platform administration is unavailable in a test session");
  const session = sessionSecret(req);
  if (!session) throw fail(401, "Sign in required");
  const { rows } = await pool.query(
    `SELECT s.mailbox_id,s.csrf,a.email_address,a.role
     FROM sessions s
     JOIN accounts a ON a.id=s.mailbox_id
     WHERE s.token_hash=$1
       AND s.expires_at>now()
       AND a.disabled_at IS NULL
       AND (a.expires_at IS NULL OR a.expires_at>now())`,
    [digest(session)],
  );
  const actor = rows[0];
  if (!actor) throw fail(401, "Session expired");
  if (actor.role !== "platform_admin")
    throw fail(403, "Platform administrator required");
  if (
    !["GET", "HEAD"].includes(req.method) &&
    req.headers["x-csrf-token"] !== actor.csrf
  )
    throw fail(403, "CSRF token required");
  return actor as {
    mailbox_id: string;
    csrf: string;
    email_address: string;
    role: "platform_admin";
  };
}

type AdministrationEventInput = {
  actorId: string;
  action: string;
  objectType: string;
  objectRef?: string | null;
  result: string;
  consumerId?: string | null;
  namespaceId?: string | null;
  metadata?: Record<string, unknown>;
};

async function recordAdministrationEvent(
  app: FastifyInstance,
  event: AdministrationEventInput,
) {
  try {
    await pool.query(
      `INSERT INTO namespace_admin_events(
         actor_id,consumer_id,namespace_id,action,object_type,object_ref,result,metadata
       ) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
      [
        event.actorId,
        event.consumerId ?? null,
        event.namespaceId ?? null,
        event.action,
        event.objectType,
        event.objectRef ?? null,
        event.result,
        JSON.stringify(event.metadata ?? {}),
      ],
    );
  } catch (error) {
    app.log.error(
      { err: error, event: event.action, objectRef: event.objectRef },
      "Failed to record platform administration activity",
    );
  }
}

async function listAdministrationActivity() {
  const { rows } = await pool.query(
    `SELECT e.id,e.consumer_id,e.namespace_id,e.action,e.object_type,e.object_ref,
            e.result,e.metadata,e.created_at,
            c.name AS consumer_name,n.name AS namespace_name,
            a.email_address AS actor_email
       FROM namespace_admin_events e
       LEFT JOIN consumers c ON c.id=e.consumer_id
       LEFT JOIN tenant_namespaces n ON n.id=e.namespace_id
       LEFT JOIN accounts a ON a.id=e.actor_id
       ORDER BY e.created_at DESC,e.id DESC
       LIMIT 100`,
  );
  return rows;
}

/** Register the management surface separately from ordinary mailbox routes. */
export function registerAdmin(app: FastifyInstance) {
  registerSignup(app);

  app.get("/api/v1/admin/security/known-ips", async (req) => {
    await platformAdmin(req);
    return { knownIps: await listKnownIps() };
  });
  app.post("/api/v1/admin/security/known-ips", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = knownIpSchema.parse(req.body);
    const network = checkedNetwork(body.network);
    const created = await addKnownIp(network, body.label, actor.mailbox_id);
    if (!created) throw fail(409, "This network is already on the known list");
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "security.known_ip.create",
      objectType: "known_ip",
      objectRef: created.network,
      result: "created",
      metadata: { label: created.label },
    });
    return reply.code(201).send(created);
  });
  app.delete("/api/v1/admin/security/known-ips", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { network: supplied } = knownIpDeleteSchema.parse(req.body);
    const removed = await deleteKnownIp(checkedNetwork(supplied));
    if (!removed) throw fail(404, "Known network not found");
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "security.known_ip.delete",
      objectType: "known_ip",
      objectRef: removed.network,
      result: "deleted",
      metadata: { label: removed.label },
    });
    return reply.code(204).send();
  });
  app.get("/api/v1/admin/security/foreign-connections", async (req) => {
    await platformAdmin(req);
    const { days, offset } = foreignConnectionsQuerySchema.parse(req.query);
    return listForeignConnections(days, offset);
  });

  app.get("/api/v1/admin/email-policies", async (req) => {
    await platformAdmin(req);
    return { policies: await listEmailPolicies() };
  });
  app.put("/api/v1/admin/email-policies", async (req) => {
    const actor = await platformAdmin(req);
    return saveEmailPolicy(policySchema.parse(req.body), actor.mailbox_id);
  });
  app.delete("/api/v1/admin/email-policies/:id", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { expectedRevision } = deletePolicySchema.parse(req.body);
    await deleteEmailPolicy(id, expectedRevision, actor.mailbox_id);
    return reply.code(204).send();
  });
  // Explicit admin-only dry run. No MIME, capture, network delivery or bypass.
  app.post("/api/v1/admin/email-policies/:id/test", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { operation } = z
      .object({ operation: z.enum(["reply", "smtp_recipient"]) })
      .strict()
      .parse(req.body);
    const p = (
      await pool.query(
        "SELECT * FROM email_policies WHERE id=$1 AND lifecycle='active'",
        [id],
      )
    ).rows[0];
    if (!p) throw fail(404, "Active email policy not found");
    const rejected = p.reply_mode === "not_accepted";
    await pool.query(
      "INSERT INTO namespace_admin_events(actor_id,namespace_id,action,object_type,object_ref,result,metadata) VALUES($1,$2,'email.policy.test','email_policy',$3,'success',$4)",
      [
        actor.mailbox_id,
        p.namespace_id,
        id,
        JSON.stringify({
          operation,
          revision: p.revision,
          rejected,
          address: p.address,
        }),
      ],
    );
    return {
      operation,
      revision: p.revision,
      simulated: true,
      captured: false,
      delivered: false,
      wouldAccept: !rejected,
      smtpResponseCode:
        operation === "smtp_recipient" ? (rejected ? 550 : 250) : null,
      reason: rejected
        ? "Replies are not accepted by this email policy"
        : "Policy permits replies; active recipient validation still applies",
      normalInboundAction: "capture",
      alternativeContact: p.alternative_contact,
    };
  });

  app.get("/platform", async (_req, reply) => reply.redirect("platform.html"));

  // Dashboard sign-out must be safe to repeat. If the server-side session has
  // already expired, still clear the HttpOnly cookie so the browser returns to
  // the public landing page instead of immediately restoring mailbox state.
  app.delete("/api/v1/admin/session", async (req, reply) => {
    const session = sessionSecret(req);
    if (session) {
      // Ending a live session needs its own CSRF value, so a stale page cannot
      // sign out whoever now holds the cookie (HLP-382).
      const { rows } = await pool.query(
        "SELECT csrf FROM sessions WHERE token_hash=$1 AND expires_at>now()",
        [digest(session)],
      );
      if (rows[0] && req.headers["x-csrf-token"] !== rows[0].csrf)
        throw fail(403, "CSRF token required");
      await pool.query("DELETE FROM sessions WHERE token_hash=$1", [
        digest(session),
      ]);
    }
    return reply
      .clearCookie(sessionCookie(req).name, { path: sessionCookie(req).path })
      .code(204).send();
  });

  // HLP-129: read-only summary includes default-disabled mailboxes.
  app.get("/api/v1/admin/provider-simulator", async (req) => {
    await platformAdmin(req);
    return { mailboxes: await listSimulatorMailboxSettings() };
  });
  app.get("/api/v1/admin/provider-simulator/:id/events", async (req) => {
    await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    if (!(await getSimulatorSettings(id))) throw fail(404, "Mailbox not found");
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
    return listSimulatorEvents(id, before, limit);
  });
  app.get("/api/v1/admin/provider-simulator/:id", async (req) => {
    await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const settings = await getSimulatorSettings(id);
    if (!settings) throw fail(404, "Mailbox not found");
    return settings;
  });
  app.patch("/api/v1/admin/provider-simulator/:id", async (req) => {
    await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { apiEnabled, smtpEnabled } = z
      .object({
        apiEnabled: z.boolean(),
        smtpEnabled: z.boolean(),
      })
      .strict()
      .parse(req.body);
    const result = await setSimulatorSettings(id, apiEnabled, smtpEnabled);
    if (!result) throw fail(404, "Mailbox not found");
    return result;
  });

  app.get("/api/v1/admin/overview", async (req) => {
    const actor = await platformAdmin(req);
    return {
      ...(await platformOverview()),
      viewer: {
        id: actor.mailbox_id,
        email: actor.email_address,
        role: actor.role,
      },
    };
  });

  app.get("/api/v1/admin/activity", async (req) => {
    await platformAdmin(req);
    const range = resolveActivityRange(activityQuerySchema.parse(req.query));
    return platformActivity(range.start, range.end);
  });

  app.get("/api/v1/admin/administration-activity", async (req) => {
    await platformAdmin(req);
    return { events: await listAdministrationActivity() };
  });

  app.get("/api/v1/admin/accounts", async (req) => {
    await platformAdmin(req);
    const { q } = querySchema.parse(req.query);
    return { accounts: await listPlatformAccounts(q) };
  });

  app.get("/api/v1/admin/test-sessions", async (req) => {
    await platformAdmin(req);
    return { sessions: await listMailboxTestSessions() };
  });

  app.post(
    "/api/v1/admin/test-sessions",
    { config: { rateLimit: { max: 30, timeWindow: "1 minute" } } },
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { targetMailboxId } = createMailboxTestSessionSchema.parse(
        req.body ?? {},
      );
      const created = await createMailboxTestSession(
        actor.mailbox_id,
        targetMailboxId,
      );
      await recordAdministrationEvent(app, {
        actorId: actor.mailbox_id,
        action: "account.test-session.open",
        objectType: "mailbox_test_session",
        objectRef: created.id,
        result: "created",
        metadata: {
          mailboxId: created.mailboxId,
          email: created.email,
          expiresAt: created.expiresAt,
        },
      });
      return reply.code(201).send({
        id: created.id,
        mailboxId: created.mailboxId,
        email: created.email,
        expiresAt: created.expiresAt,
        launchUrl: `/test-session/${created.id}#launch=${encodeURIComponent(
          created.launchToken,
        )}`,
      });
    },
  );

  app.delete("/api/v1/admin/test-sessions/:id", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const revoked = await revokeMailboxTestSession(actor.mailbox_id, id);
    if (!revoked) throw fail(404, "Test session not found");
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "account.test-session.revoke",
      objectType: "mailbox_test_session",
      objectRef: id,
      result: "revoked",
      metadata: { mailboxId: revoked.mailboxId },
    });
    return reply.code(204).send();
  });

  app.get("/api/v1/admin/namespaces", async (req) => {
    await platformAdmin(req);
    const { q } = querySchema.parse(req.query);
    return listNamespaceAdministration(q);
  });

  app.post("/api/v1/admin/consumers", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createConsumerSchema.parse(req.body ?? {});
    const consumer = await createConsumer(
      actor.mailbox_id,
      body.name,
      body.slug,
    );
    app.log.info({
      event: "platform_consumer_created",
      actorMailboxId: actor.mailbox_id,
      consumerId: consumer.id,
    });
    return reply.code(201).send(consumer);
  });

  app.patch("/api/v1/admin/consumers/:id", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = namespaceStateSchema.parse(req.body ?? {});
    const consumer = await setConsumerDisabled(
      actor.mailbox_id,
      id,
      body.disabled,
    );
    if (!consumer) throw fail(404, "Consumer not found");
    return consumer;
  });

  app.put("/api/v1/admin/applications/:id/capabilities", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = applicationCapabilitiesSchema.parse(req.body ?? {});
    const application = await setApplicationCapabilities(
      actor.mailbox_id,
      id,
      body.capabilities,
    );
    if (!application) throw fail(404, "Application not found");
    app.log.info({
      event: "platform_application_capabilities_updated",
      actorMailboxId: actor.mailbox_id,
      applicationId: id,
      capabilities: application.capabilities,
    });
    return application;
  });

  app.post(
    "/api/v1/admin/consumers/:consumerId/read-keys",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
      const body = createConsumerReadKeySchema.parse(req.body ?? {});
      const key = await createConsumerReadKey(
        actor.mailbox_id,
        consumerId,
        body.name,
      );
      app.log.info({
        event: "platform_consumer_read_key_created",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        consumerReadKeyId: key.id,
      });
      return reply.code(201).send(key);
    },
  );

  app.post(
    "/api/v1/admin/applications/:consumerId/credentials",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
      const body = createApplicationCredentialSchema.parse(req.body ?? {});
      const key = await createApplicationCredential(
        actor.mailbox_id,
        consumerId,
        body.name,
        body.capabilities,
      );
      app.log.info({
        event: "platform_application_credential_created",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationCredentialId: key.id,
        scopeMode: key.scope_mode,
      });
      return reply.code(201).send(key);
    },
  );

  app.get("/api/v1/admin/applications/:consumerId/credentials", async (req) => {
    await platformAdmin(req);
    const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
    return { keys: await listApplicationCredentials(consumerId) };
  });

  app.put(
    "/api/v1/admin/applications/:consumerId/credentials/:id/capabilities",
    async (req) => {
      const actor = await platformAdmin(req);
      const { consumerId, id } = z
        .object({ consumerId: uuid, id: uuid })
        .parse(req.params);
      const body = applicationCredentialCapabilitiesSchema.parse(
        req.body ?? {},
      );
      const credential = await setApplicationCredentialCapabilities(
        actor.mailbox_id,
        consumerId,
        id,
        body.scopeMode,
        body.capabilities,
      );
      if (!credential) throw fail(404, "Application credential not found");
      app.log.info({
        event: "platform_application_credential_scope_updated",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationCredentialId: id,
        scopeMode: credential.scope_mode,
        capabilities: credential.capabilities,
      });
      return credential;
    },
  );

  app.delete(
    "/api/v1/admin/applications/:consumerId/credentials/:id",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId, id } = z
        .object({ consumerId: uuid, id: uuid })
        .parse(req.params);
      if (
        !(await revokeApplicationCredential(actor.mailbox_id, consumerId, id))
      )
        throw fail(404, "Application credential not found");
      app.log.info({
        event: "platform_application_credential_revoked",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationCredentialId: id,
      });
      return reply.code(204).send();
    },
  );

  app.post(
    "/api/v1/admin/applications/:consumerId/submission-keys",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
      const body = createApplicationSubmissionKeySchema.parse(req.body ?? {});
      const key = await createApplicationSubmissionKey(
        actor.mailbox_id,
        consumerId,
        body.name,
      );
      app.log.info({
        event: "platform_application_submission_key_created",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationSubmissionKeyId: key.id,
      });
      return reply.code(201).send(key);
    },
  );

  app.get(
    "/api/v1/admin/applications/:consumerId/submission-keys",
    async (req) => {
      await platformAdmin(req);
      const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
      return { keys: await listApplicationSubmissionKeys(consumerId) };
    },
  );

  app.delete(
    "/api/v1/admin/applications/:consumerId/submission-keys/:id",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId, id } = z
        .object({ consumerId: uuid, id: uuid })
        .parse(req.params);
      if (
        !(await revokeApplicationSubmissionKey(
          actor.mailbox_id,
          consumerId,
          id,
        ))
      )
        throw fail(404, "Application submission credential not found");
      app.log.info({
        event: "platform_application_submission_key_revoked",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationSubmissionKeyId: id,
      });
      return reply.code(204).send();
    },
  );

  app.post(
    "/api/v1/admin/applications/:consumerId/reconciliation-keys",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
      const body = createApplicationReconciliationKeySchema.parse(
        req.body ?? {},
      );
      const key = await createApplicationReconciliationKey(
        actor.mailbox_id,
        consumerId,
        body.name,
      );
      app.log.info({
        event: "platform_application_reconciliation_key_created",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationReconciliationKeyId: key.id,
      });
      return reply.code(201).send(key);
    },
  );

  app.get(
    "/api/v1/admin/applications/:consumerId/reconciliation-keys",
    async (req) => {
      await platformAdmin(req);
      const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
      return { keys: await listApplicationReconciliationKeys(consumerId) };
    },
  );

  app.delete(
    "/api/v1/admin/applications/:consumerId/reconciliation-keys/:id",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId, id } = z
        .object({ consumerId: uuid, id: uuid })
        .parse(req.params);
      if (
        !(await revokeApplicationReconciliationKey(
          actor.mailbox_id,
          consumerId,
          id,
        ))
      )
        throw fail(404, "Application reconciliation credential not found");
      app.log.info({
        event: "platform_application_reconciliation_key_revoked",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        applicationReconciliationKeyId: id,
      });
      return reply.code(204).send();
    },
  );

  app.get("/api/v1/admin/consumers/:consumerId/read-keys", async (req) => {
    await platformAdmin(req);
    const { consumerId } = z.object({ consumerId: uuid }).parse(req.params);
    return { keys: await listConsumerReadKeys(consumerId) };
  });

  app.delete(
    "/api/v1/admin/consumers/:consumerId/read-keys/:id",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { consumerId, id } = z
        .object({ consumerId: uuid, id: uuid })
        .parse(req.params);
      if (!(await revokeConsumerReadKey(actor.mailbox_id, consumerId, id)))
        throw fail(404, "Consumer credential not found");
      app.log.info({
        event: "platform_consumer_read_key_revoked",
        actorMailboxId: actor.mailbox_id,
        consumerId,
        consumerReadKeyId: id,
      });
      return reply.code(204).send();
    },
  );

  app.post("/api/v1/admin/namespaces", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createNamespaceSchema.parse(req.body ?? {});
    const namespace = await createNamespace(
      actor.mailbox_id,
      body.name,
      body.initialAdminAccountId,
      body.pending,
    );
    app.log.info({
      event: "platform_namespace_created",
      actorMailboxId: actor.mailbox_id,
      namespaceId: namespace.id,
    });
    return reply.code(201).send(namespace);
  });

  app.post("/api/v1/admin/namespace-bindings", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createNamespaceBindingSchema.parse(req.body ?? {});
    const binding = await createNamespaceBinding(
      actor.mailbox_id,
      body.consumerId,
      body.namespaceId,
      body.externalRef,
    );
    app.log.info({
      event: "platform_namespace_binding_created",
      actorMailboxId: actor.mailbox_id,
      consumerId: binding.consumer_id,
      namespaceId: binding.namespace_id,
    });
    return reply.code(201).send(binding);
  });

  app.put(
    "/api/v1/admin/tenant-access/:consumerId/:namespaceId/permissions",
    async (req) => {
      const actor = await platformAdmin(req);
      const params = z
        .object({ consumerId: uuid, namespaceId: uuid })
        .parse(req.params);
      const body = tenantAccessPermissionsSchema.parse(req.body ?? {});
      const access = await setTenantAccessPermissions(
        actor.mailbox_id,
        params.consumerId,
        params.namespaceId,
        body.permissions,
      );
      if (!access) throw fail(404, "Tenant Access not found");
      app.log.info({
        event: "platform_tenant_access_permissions_updated",
        actorMailboxId: actor.mailbox_id,
        consumerId: params.consumerId,
        namespaceId: params.namespaceId,
        permissions: access.permissions,
      });
      return access;
    },
  );

  app.patch(
    "/api/v1/admin/namespace-bindings/:consumerId/:namespaceId",
    async (req) => {
      const actor = await platformAdmin(req);
      const params = z
        .object({ consumerId: uuid, namespaceId: uuid })
        .parse(req.params);
      const body = namespaceStateSchema.parse(req.body ?? {});
      const binding = await setNamespaceBindingDisabled(
        actor.mailbox_id,
        params.consumerId,
        params.namespaceId,
        body.disabled,
      );
      if (!binding) throw fail(404, "Consumer namespace binding not found");
      return binding;
    },
  );

  app.patch("/api/v1/admin/namespaces/:id", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = namespaceStateSchema.parse(req.body ?? {});
    const namespace = await setNamespaceDisabled(
      actor.mailbox_id,
      id,
      body.disabled,
    );
    if (!namespace) throw fail(404, "Namespace not found");
    return namespace;
  });

  app.get("/api/v1/admin/internal-domains", async (req) => {
    await platformAdmin(req);
    const [managed, effective] = await Promise.all([
      listManagedInternalDomains(),
      getInternalMailDomains(),
    ]);
    return {
      managed,
      configured: effective.filter(
        (domain) => !managed.some((row) => row.domain === domain),
      ),
      domains: effective,
    };
  });

  app.get("/api/v1/admin/domain-risk", async (req) => {
    await platformAdmin(req);
    const query = z
      .object({ domain: z.string().min(1).max(253) })
      .strict()
      .parse(req.query);
    return classifyDomain(query.domain);
  });

  app.post("/api/v1/admin/internal-domains", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createInternalDomainSchema.parse(req.body ?? {});
    const record = await createManagedInternalDomain(
      actor.mailbox_id,
      body.domain,
      body.riskAcknowledged,
    );
    app.log.info({
      event: "platform_internal_domain_created",
      actorMailboxId: actor.mailbox_id,
      domain: record.domain,
    });
    return reply.code(201).send(record);
  });

  app.post("/api/v1/admin/restricted-domains", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createRestrictedDomainSchema.parse(req.body ?? {});
    const domain = await createRestrictedDomain(
      actor.mailbox_id,
      body.namespaceId,
      body.domain,
      body.riskAcknowledged,
    );
    app.log.info({
      event: "platform_restricted_domain_created",
      actorMailboxId: actor.mailbox_id,
      namespaceId: body.namespaceId,
      domain: domain.domain,
    });
    return reply.code(201).send(domain);
  });

  app.patch("/api/v1/admin/restricted-domains/:domain", async (req) => {
    const actor = await platformAdmin(req);
    const { domain } = z
      .object({ domain: z.string().min(3).max(253) })
      .parse(req.params);
    const body = namespaceStateSchema.parse(req.body ?? {});
    const restrictedDomain = await setRestrictedDomainDisabled(
      actor.mailbox_id,
      domain,
      body.disabled,
    );
    if (!restrictedDomain) throw fail(404, "Restricted domain not found");
    return restrictedDomain;
  });

  app.delete("/api/v1/admin/restricted-domains/:domain", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { domain } = z
      .object({ domain: z.string().min(3).max(253) })
      .parse(req.params);
    if (!(await removeRestrictedDomain(actor.mailbox_id, domain)))
      throw fail(404, "Restricted domain not found");
    return reply.code(204).send();
  });

  app.post("/api/v1/admin/tenant-mailboxes", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createTenantMailboxSchema.parse(req.body ?? {});
    const account = await createTenantManagedAccount(
      body.email,
      body.namespaceId,
      actor.mailbox_id,
      body.requestor || `platform-admin:${actor.email_address}`,
      body.version,
      body.firstName && body.lastName
        ? { firstName: body.firstName, lastName: body.lastName }
        : undefined,
    );
    app.log.info({
      event: "platform_tenant_mailbox_created",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: account.id,
      namespaceId: body.namespaceId,
      domain: account.domain,
    });
    return reply.code(201).send({ ...account, role: "mailbox" });
  });

  app.patch("/api/v1/admin/tenant-mailboxes/:id", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { disabled } = namespaceStateSchema.parse(req.body ?? {});
    const updated = await setTenantMailboxDisabled(
      actor.mailbox_id,
      id,
      disabled,
    );
    if (!updated) throw fail(404, "Tenant mailbox not found");
    app.log.info({
      event: disabled
        ? "platform_tenant_mailbox_disabled"
        : "platform_tenant_mailbox_enabled",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: id,
      namespaceId: updated.namespace_id,
    });
    return updated;
  });

  app.delete("/api/v1/admin/tenant-mailboxes/:id", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const removed = await removeTenantMailbox(actor.mailbox_id, id);
    if (!removed) throw fail(404, "Tenant mailbox not found");
    app.log.info({
      event: "platform_tenant_mailbox_deleted",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: id,
      targetEmail: removed.email_address,
    });
    return reply.code(204).send();
  });

  app.get("/api/v1/admin/logs", async (req) => {
    await platformAdmin(req);
    const { lines } = logQuerySchema.parse(req.query);
    return readAdminLog(lines);
  });

  app.get("/api/v1/admin/smtp-security", async (req) => {
    await platformAdmin(req);
    const { lines, sourceIp, day, before } = smtpSecurityQuerySchema.parse(
      req.query,
    );
    return readSmtpSecurity(lines, { sourceIp, day, before });
  });

  app.get("/api/v1/admin/port-activity", async (req) => {
    await platformAdmin(req);
    const query = portActivityQuerySchema.parse(req.query);
    return readPortActivity(query as Parameters<typeof readPortActivity>[0]);
  });

  app.get("/api/v1/admin/recipient-rules", async (req) => {
    await platformAdmin(req);
    return { rules: await listLocalRecipientRules() };
  });

  app.post("/api/v1/admin/external-mailboxes", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createExternalMailboxSchema.parse(req.body ?? {});
    const domain = body.email.toLowerCase().split("@").pop()!;
    if ((await getInternalMailDomains()).includes(domain))
      throw fail(
        400,
        "Configured sandbox domains must use ordinary mailbox provisioning",
      );
    const account = await createManagedExternalAccount(
      body.email,
      body.requestor || `platform-admin:${actor.email_address}`,
      body.version,
    );
    app.log.info({
      event: "platform_external_identity_created",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: account.id,
      domain,
    });
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "account.external.create",
      objectType: "account",
      objectRef: account.id,
      result: "created",
      metadata: { email: account.user, domain },
    });
    return reply.code(201).send({ ...account, role: "mailbox" });
  });

  app.post("/api/v1/admin/recipient-rules", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = recipientRuleSchema.parse(req.body ?? {});
    const rule = await createLocalRecipientRule(
      body.pattern,
      body.targetMailboxId,
      actor.mailbox_id,
    );
    app.log.info({
      event: "platform_recipient_rule_created",
      actorMailboxId: actor.mailbox_id,
      ruleId: rule.id,
      targetMailboxId: body.targetMailboxId,
    });
    return reply.code(201).send(rule);
  });

  app.delete("/api/v1/admin/recipient-rules/:id", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    if (!(await deleteLocalRecipientRule(id)))
      throw fail(404, "Recipient rule not found");
    app.log.info({
      event: "platform_recipient_rule_deleted",
      actorMailboxId: actor.mailbox_id,
      ruleId: id,
    });
    return reply.code(204).send();
  });

  app.get("/api/v1/admin/tenant-sender-identities", async (req) => {
    await platformAdmin(req);
    const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.query);
    return { identities: await listTenantSenderIdentities(namespaceId) };
  });

  app.post("/api/v1/admin/tenant-sender-identities", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createTenantSenderIdentitySchema.parse(req.body ?? {});
    const identity = await createTenantSenderIdentity(
      actor.mailbox_id,
      body.namespaceId,
      body.address,
      body.submissionMailboxId,
      body.label,
    );
    return reply.code(201).send(identity);
  });

  app.patch("/api/v1/admin/tenant-sender-identities/:id", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const body = tenantSenderIdentityStateSchema.parse(req.body ?? {});
    const identity = await setTenantSenderIdentityDisabled(
      actor.mailbox_id,
      body.namespaceId,
      id,
      body.disabled,
    );
    if (!identity) throw fail(404, "Sender identity not found");
    return identity;
  });

  app.get(
    "/api/v1/admin/tenant-mailboxes/:mailboxId/sender-authorizations",
    async (req) => {
      await platformAdmin(req);
      const { mailboxId } = z.object({ mailboxId: uuid }).parse(req.params);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.query);
      return {
        authorizations: await listMailboxSenderAuthorizations(
          namespaceId,
          mailboxId,
        ),
      };
    },
  );

  app.post(
    "/api/v1/admin/tenant-mailboxes/:mailboxId/sender-authorizations",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { mailboxId } = z.object({ mailboxId: uuid }).parse(req.params);
      const body = senderAuthorizationSchema.parse(req.body ?? {});
      const authorization = await grantMailboxSenderAuthorization(
        actor.mailbox_id,
        body.namespaceId,
        mailboxId,
        body.senderIdentityId,
      );
      return reply.code(201).send(authorization);
    },
  );

  app.delete(
    "/api/v1/admin/tenant-mailboxes/:mailboxId/sender-authorizations/:senderIdentityId",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { mailboxId, senderIdentityId } = z
        .object({ mailboxId: uuid, senderIdentityId: uuid })
        .parse(req.params);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.query);
      if (
        !(await revokeMailboxSenderAuthorization(
          actor.mailbox_id,
          namespaceId,
          mailboxId,
          senderIdentityId,
        ))
      )
        throw fail(404, "Sender authorization not found");
      return reply.code(204).send();
    },
  );

  app.get("/api/v1/admin/namespaces/:id/deletion-preflight", async (req) => {
    // Read-only Platform Admin authority; no destructive token is exposed.
    await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const preview = await previewTenantDeletion(id);
    if (!preview) throw fail(404, "Tenant not found");
    return preview;
  });

  app.post("/api/v1/admin/namespaces/:id/deletion-reviews", async (req, reply) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    z.object({}).strict().parse(req.body ?? {});
    const preview = await previewTenantDeletion(id);
    if (!preview) throw fail(404, "Tenant not found");
    const review = await recordTenantDeletionReview(actor.mailbox_id, preview);
    if (!review) throw fail(404, "Tenant not found");
    // Checkpoints reconstruct stored, blocked observations only.
    const checkpoints = await resumeBlockedTenantDeletionReview(id, review.id);
    const freshness = await revalidateBlockedTenantDeletionReview(id,review.id,actor.mailbox_id,preview);
    return reply.code(201).send({ ...review, checkpoints, freshness });
  });

  app.post("/api/v1/admin/namespaces/:id/deletion-reviews/:reviewId/resume", async (req) => {
    const actor = await platformAdmin(req);
    const { id, reviewId } = z.object({ id: uuid, reviewId: uuid }).parse(req.params);
    z.object({}).strict().parse(req.body ?? {});
    const checkpoints = await resumeBlockedTenantDeletionReview(id, reviewId);
    const preview = await previewTenantDeletion(id);
    if (!preview) throw fail(404,"Tenant not found");
    const freshness = await revalidateBlockedTenantDeletionReview(id,reviewId,actor.mailbox_id,preview);
    return { ...checkpoints, freshness };
  });

  app.get("/api/v1/admin/namespaces/:id/deletion-reviews", async (req) => {
    await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    return listTenantDeletionReviews(id);
  });

  // Records consent evidence only; never invokes an executor or Tenant fence.
  app.get("/api/v1/admin/namespaces/:id/deletion-reviews/:reviewId/authority", async req => {
    await platformAdmin(req);
    const { id,reviewId }=z.object({id:uuid,reviewId:uuid}).parse(req.params);
    return getTenantAuthorityEvidence(id,reviewId);
  });
  for(const [suffix,stage] of [
    ["authority-request","admin_requested"],
    ["authority-confirm","independent_admin_confirmed"],
    ["authority-revoke","revoked"],
  ] as const) {
    app.post("/api/v1/admin/namespaces/:id/deletion-reviews/:reviewId/"+suffix,
      async req => {
        const actor=await platformAdmin(req);
        const { id,reviewId }=z.object({id:uuid,reviewId:uuid}).parse(req.params);
        const {typedName}=z.object({typedName:z.string().min(1).max(120)}).strict().parse(req.body??{});
        const preview=stage==="revoked"?undefined:await previewTenantDeletion(id);
        if(stage!=="revoked" && !preview)throw fail(404,"Tenant not found");
        return recordTenantAuthorityStep(id,reviewId,actor.mailbox_id,typedName,stage,preview??undefined);
      });
  }

  app.get("/api/v1/admin/tenant-admin-coverage", async (req) => {
    await platformAdmin(req);
    return listTenantAdminCoverage();
  });

  app.get("/api/v1/admin/tenant-admins/:accountId/assignments", async (req) => {
    await platformAdmin(req);
    const { accountId } = z.object({ accountId: uuid }).parse(req.params);
    return listTenantAdminAssignments(accountId);
  });

  app.post(
    "/api/v1/admin/tenant-admins/:accountId/assignments",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { accountId } = z.object({ accountId: uuid }).parse(req.params);
      const { namespaceId } = tenantAdminAssignmentSchema.parse(req.body ?? {});
      const assignment = await grantTenantAdminAssignment(
        actor.mailbox_id,
        accountId,
        namespaceId,
      );
      app.log.info({
        event: "platform_tenant_admin_assignment_granted",
        actorMailboxId: actor.mailbox_id,
        targetMailboxId: accountId,
        namespaceId,
      });
      return reply.code(201).send(assignment);
    },
  );

  app.delete(
    "/api/v1/admin/tenant-admins/:accountId/assignments/:namespaceId",
    async (req, reply) => {
      const actor = await platformAdmin(req);
      const { accountId, namespaceId } = z
        .object({ accountId: uuid, namespaceId: uuid })
        .parse(req.params);
      if (
        !(await revokeTenantAdminAssignment(
          actor.mailbox_id,
          accountId,
          namespaceId,
        ))
      )
        throw fail(404, "Tenant Admin assignment not found");
      app.log.info({
        event: "platform_tenant_admin_assignment_revoked",
        actorMailboxId: actor.mailbox_id,
        targetMailboxId: accountId,
        namespaceId,
      });
      return reply.code(204).send();
    },
  );

  app.post("/api/v1/admin/accounts", async (req, reply) => {
    const actor = await platformAdmin(req);
    const body = createMailboxSchema.parse(req.body ?? {});
    const domain = body.domain.toLowerCase();
    if (!(await getInternalMailDomains()).includes(domain))
      throw fail(400, "Requested mailbox domain is not configured");

    const account = await createAccount(
      body.requestor || `platform-admin:${actor.email_address}`,
      body.version,
      domain,
    );
    app.log.info({
      event: "platform_account_created",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: account.id,
      domain,
    });
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "account.create",
      objectType: "account",
      objectRef: account.id,
      result: "created",
      metadata: { email: account.user, domain },
    });
    return reply.code(201).send({ ...account, role: "mailbox" });
  });

  app.post("/api/v1/admin/accounts/:id/reset-password", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const result = await resetPlatformAccountPassword(actor.mailbox_id, id);
    if (!result) throw fail(404, "Account not found");
    app.log.info({
      event: "platform_account_password_reset",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: id,
    });
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "account.password.reset",
      objectType: "account",
      objectRef: id,
      result: "updated",
      metadata: { email: result.user },
    });
    return result;
  });

  app.patch("/api/v1/admin/accounts/:id", async (req) => {
    const actor = await platformAdmin(req);
    const { id } = z.object({ id: uuid }).parse(req.params);
    const changes = changesSchema.parse(req.body);
    const updated = await updatePlatformAccount(actor.mailbox_id, id, changes);
    if (!updated) throw fail(404, "Account not found");
    app.log.info({
      event: "platform_account_updated",
      actorMailboxId: actor.mailbox_id,
      targetMailboxId: id,
      roleChanged: changes.role !== undefined,
      disabledChanged: changes.disabled !== undefined,
    });
    await recordAdministrationEvent(app, {
      actorId: actor.mailbox_id,
      action: "account.update",
      objectType: "account",
      objectRef: id,
      result: "updated",
      metadata: {
        email: updated.email_address,
        role: updated.role,
        disabled: Boolean(updated.disabled_at),
      },
    });
    return updated;
  });
}
