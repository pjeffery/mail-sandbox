import type {
  FastifyInstance,
  FastifyRequest,
} from "fastify";
import {
  sessionSecret,
} from "./client-context.js";
import { z } from "zod";
import { pool } from "../../../packages/database/src/index.js";
import {
  listTenantAuthorityEvidence,
  recordTenantAuthorityStep,
} from "../../../packages/database/src/tenant-deletion-authority.js";
import { previewTenantDeletion } from "../../../packages/database/src/tenant-deletion-preflight.js";
import { digest } from "../../../packages/shared/src/security.js";
import { createTenantManagedAccount } from "../../../packages/database/src/accounts.js";
import {
  createApiKey,
  listApiKeys,
  revokeApiKey,
} from "../../../packages/database/src/api-keys.js";
import {
  resetPlatformAccountPassword,
} from "../../../packages/database/src/admin.js";
import {
  assertTenantAdminNamespace,
  listTenantAdminActivity,
  listTenantAdminTenants,
  tenantAdminMailbox,
} from "../../../packages/database/src/tenant-admin.js";
import {
  deleteEmailPolicy,
  listEmailPolicies,
  saveEmailPolicy,
} from "../../../packages/database/src/email-policies.js";
import { setTenantMailboxDisabled } from "../../../packages/database/src/namespaces.js";
import {
  createTenantSenderIdentity,
  grantMailboxSenderAuthorization,
  listMailboxSenderAuthorizations,
  listTenantSenderIdentities,
  revokeMailboxSenderAuthorization,
  setTenantSenderIdentityDisabled,
} from "../../../packages/database/src/sender-authority.js";

const uuid = z.uuid();
const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

const mailboxCreateSchema = z
  .object({
    email: z.string().trim().email().max(254),
    requestor: z.string().trim().max(100).optional(),
    version: z.string().trim().max(100).optional(),
  })
  .strict();
const stateSchema = z.object({ disabled: z.boolean() }).strict();
const keySchema = z
  .object({ name: z.string().trim().min(1).max(100) })
  .strict();
const senderIdentitySchema = z
  .object({
    address: z.string().trim().email().max(254),
    submissionMailboxId: uuid,
    label: z.string().trim().max(120).optional(),
  })
  .strict();
const senderIdentityStateSchema = z
  .object({ disabled: z.boolean() })
  .strict();
const senderAuthorizationSchema = z
  .object({ senderIdentityId: uuid })
  .strict();
const policySchema = z
  .object({
    address: z.email().max(254).transform((v) => v.toLowerCase()),
    submissionMailboxId: uuid,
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

async function tenantAdmin(req: FastifyRequest) {
  if (
    req.headers["x-mail-sandbox-test-session"] ||
    (req.query as Record<string, unknown> | undefined)?.test_session
  )
    throw fail(403, "Tenant administration is unavailable in a test session");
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
  if (actor.role !== "tenant_admin")
    throw fail(403, "Tenant administrator required");
  if (
    !["GET", "HEAD"].includes(req.method) &&
    req.headers["x-csrf-token"] !== actor.csrf
  )
    throw fail(403, "CSRF token required");
  return actor as {
    mailbox_id: string;
    csrf: string;
    email_address: string;
    role: "tenant_admin";
  };
}

async function namespaceForAddress(address: string) {
  const domain = address.toLowerCase().split("@").pop() || "";
  const { rows } = await pool.query(
    `SELECT d.namespace_id
     FROM restricted_domains d
     JOIN tenant_namespaces n ON n.id=d.namespace_id
     WHERE d.domain=$1
       AND d.disabled_at IS NULL
       AND n.disabled_at IS NULL`,
    [domain],
  );
  return (rows[0]?.namespace_id as string | undefined) ?? null;
}

export function registerTenantAdmin(app: FastifyInstance) {
  // Tenant Admins may see pending evidence. Only the HLP-239 claimed owner
  // can consent, verified again in the transactional database service.
  app.get("/api/v1/tenant-admin/tenants/:namespaceId/deletion-authority-requests",
    async req => {
      const actor=await tenantAdmin(req);
      const {namespaceId}=z.object({namespaceId:uuid}).parse(req.params);
      if(!(await assertTenantAdminNamespace(actor.mailbox_id,namespaceId)))
        throw fail(404,"Tenant not found");
      return listTenantAuthorityEvidence(namespaceId);
    });
  for(const [suffix,stage] of [
    ["owner-consent","owner_consented"],
    ["authority-revoke","revoked"],
  ] as const) {
    app.post("/api/v1/tenant-admin/tenants/:namespaceId/deletion-reviews/:reviewId/"+suffix,
      async req => {
        const actor=await tenantAdmin(req);
        const {namespaceId,reviewId}=z.object({namespaceId:uuid,reviewId:uuid}).parse(req.params);
        const {typedName}=z.object({typedName:z.string().min(1).max(120)}).strict().parse(req.body??{});
        const preview=stage==="revoked"?undefined:await previewTenantDeletion(namespaceId);
        if(stage!=="revoked" && !preview)throw fail(404,"Tenant not found");
        return recordTenantAuthorityStep(namespaceId,reviewId,actor.mailbox_id,typedName,stage,preview??undefined);
      });
  }


  app.get("/tenant-admin", async (_req, reply) =>
    reply.redirect("tenant-admin.html"),
  );

  app.get("/api/v1/tenant-admin/tenants", async (req) => {
    const actor = await tenantAdmin(req);
    return {
      viewer: {
        id: actor.mailbox_id,
        email: actor.email_address,
        role: actor.role,
      },
      tenants: await listTenantAdminTenants(actor.mailbox_id),
    };
  });

  app.get(
    "/api/v1/tenant-admin/tenants/:namespaceId/activity",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.params);
      const activity = await listTenantAdminActivity(
        actor.mailbox_id,
        namespaceId,
      );
      if (!activity) throw fail(404, "Tenant not found");
      return { activity };
    },
  );

  app.post(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      const body = mailboxCreateSchema.parse(req.body ?? {});
      const account = await createTenantManagedAccount(
        body.email,
        namespaceId,
        actor.mailbox_id,
        body.requestor || `tenant-admin:${actor.email_address}`,
        body.version,
      );
      return reply.code(201).send({ ...account, role: "mailbox" });
    },
  );

  app.patch(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      const { disabled } = stateSchema.parse(req.body ?? {});
      const updated = await setTenantMailboxDisabled(
        actor.mailbox_id,
        id,
        disabled,
      );
      if (!updated) throw fail(404, "Mailbox not found");
      return updated;
    },
  );

  app.post(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/reset-password",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      const reset = await resetPlatformAccountPassword(actor.mailbox_id, id);
      if (!reset) throw fail(404, "Mailbox not found");
      await pool.query(
        `INSERT INTO namespace_admin_events(
           actor_id,namespace_id,action,object_type,object_ref,result,metadata
         ) VALUES($1,$2,'tenant-admin.mailbox.password-reset',
           'mailbox',$3,'success',$4::jsonb)`,
        [
          actor.mailbox_id,
          namespaceId,
          id,
          JSON.stringify({ email: mailbox.email_address }),
        ],
      );
      return reset;
    },
  );

  app.get(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/api-keys",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      return { keys: await listApiKeys(id) };
    },
  );

  app.post(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/api-keys",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      const { name } = keySchema.parse(req.body ?? {});
      const key = await createApiKey(id, name);
      await pool.query(
        `INSERT INTO namespace_admin_events(
           actor_id,namespace_id,action,object_type,object_ref,result,metadata
         ) VALUES($1,$2,'tenant-admin.mailbox.api-key-create',
           'api-key',$3,'success',$4::jsonb)`,
        [
          actor.mailbox_id,
          namespaceId,
          key.id,
          JSON.stringify({ mailboxId: id, name }),
        ],
      );
      return reply.code(201).send(key);
    },
  );

  app.delete(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/api-keys/:keyId",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id, keyId } = z
        .object({ namespaceId: uuid, id: uuid, keyId: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      if (!(await revokeApiKey(id, keyId)))
        throw fail(404, "API key not found");
      await pool.query(
        `INSERT INTO namespace_admin_events(
           actor_id,namespace_id,action,object_type,object_ref,result,metadata
         ) VALUES($1,$2,'tenant-admin.mailbox.api-key-revoke',
           'api-key',$3,'success',$4::jsonb)`,
        [
          actor.mailbox_id,
          namespaceId,
          keyId,
          JSON.stringify({ mailboxId: id }),
        ],
      );
      return reply.code(204).send();
    },
  );

  app.get(
    "/api/v1/tenant-admin/tenants/:namespaceId/sender-identities",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      return { identities: await listTenantSenderIdentities(namespaceId) };
    },
  );

  app.post(
    "/api/v1/tenant-admin/tenants/:namespaceId/sender-identities",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      const body = senderIdentitySchema.parse(req.body ?? {});
      const mailbox = await tenantAdminMailbox(
        actor.mailbox_id,
        body.submissionMailboxId,
      );
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Capture mailbox not found");
      const identity = await createTenantSenderIdentity(
        actor.mailbox_id,
        namespaceId,
        body.address,
        body.submissionMailboxId,
        body.label,
      );
      return reply.code(201).send(identity);
    },
  );

  app.patch(
    "/api/v1/tenant-admin/tenants/:namespaceId/sender-identities/:id",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      const { disabled } = senderIdentityStateSchema.parse(req.body ?? {});
      const identity = await setTenantSenderIdentityDisabled(
        actor.mailbox_id,
        namespaceId,
        id,
        disabled,
      );
      if (!identity) throw fail(404, "Sender identity not found");
      return identity;
    },
  );

  app.get(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/sender-authorizations",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      return {
        authorizations: await listMailboxSenderAuthorizations(namespaceId, id),
      };
    },
  );

  app.post(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/sender-authorizations",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      const { senderIdentityId } = senderAuthorizationSchema.parse(req.body ?? {});
      const authorization = await grantMailboxSenderAuthorization(
        actor.mailbox_id,
        namespaceId,
        id,
        senderIdentityId,
      );
      return reply.code(201).send(authorization);
    },
  );

  app.delete(
    "/api/v1/tenant-admin/tenants/:namespaceId/mailboxes/:id/sender-authorizations/:senderIdentityId",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id, senderIdentityId } = z
        .object({ namespaceId: uuid, id: uuid, senderIdentityId: uuid })
        .parse(req.params);
      const mailbox = await tenantAdminMailbox(actor.mailbox_id, id);
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Mailbox not found");
      if (
        !(await revokeMailboxSenderAuthorization(
          actor.mailbox_id,
          namespaceId,
          id,
          senderIdentityId,
        ))
      )
        throw fail(404, "Sender authorization not found");
      return reply.code(204).send();
    },
  );

  app.get(
    "/api/v1/tenant-admin/tenants/:namespaceId/email-policies",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      return {
        policies: (await listEmailPolicies()).filter(
          (policy) => policy.namespace_id === namespaceId,
        ),
      };
    },
  );

  app.put(
    "/api/v1/tenant-admin/tenants/:namespaceId/email-policies",
    async (req) => {
      const actor = await tenantAdmin(req);
      const { namespaceId } = z.object({ namespaceId: uuid }).parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      const body = policySchema.parse(req.body ?? {});
      if ((await namespaceForAddress(body.address)) !== namespaceId)
        throw fail(404, "Email policy address is outside this Tenant");
      const mailbox = await tenantAdminMailbox(
        actor.mailbox_id,
        body.submissionMailboxId,
      );
      if (!mailbox || mailbox.namespace_id !== namespaceId)
        throw fail(404, "Submitting mailbox not found");
      return saveEmailPolicy(body, actor.mailbox_id);
    },
  );

  app.delete(
    "/api/v1/tenant-admin/tenants/:namespaceId/email-policies/:id",
    async (req, reply) => {
      const actor = await tenantAdmin(req);
      const { namespaceId, id } = z
        .object({ namespaceId: uuid, id: uuid })
        .parse(req.params);
      if (!(await assertTenantAdminNamespace(actor.mailbox_id, namespaceId)))
        throw fail(404, "Tenant not found");
      const existing = (
        await pool.query(
          "SELECT id FROM email_policies WHERE id=$1 AND namespace_id=$2",
          [id, namespaceId],
        )
      ).rows[0];
      if (!existing) throw fail(404, "Email policy not found");
      const { expectedRevision } = deletePolicySchema.parse(req.body ?? {});
      await deleteEmailPolicy(id, expectedRevision, actor.mailbox_id);
      return reply.code(204).send();
    },
  );
}
