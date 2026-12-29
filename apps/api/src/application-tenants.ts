import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { authenticateApplicationReconciliationKey } from "../../../packages/database/src/application-reconciliation-keys.js";
import { reconcileApplicationTenant } from "../../../packages/database/src/application-tenant-reconciliation.js";
import { authenticateApplicationCredential } from "../../../packages/database/src/application-credentials.js";
import {
  claimTenantOwner,
  prepareTenantOwnerClaim,
} from "../../../packages/database/src/tenant-owner-onboarding.js";

const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

function bearer(value: string | string[] | undefined) {
  if (typeof value !== "string") return null;
  const match = /^Bearer\s+(.+)$/i.exec(value.trim());
  return match?.[1] ?? null;
}

/**
 * Narrow service-to-service Tenant reconciliation surface.
 *
 * A reconciliation credential identifies one Application. The caller supplies one
 * opaque external reference and cannot enumerate or mutate unrelated Tenants.
 */
export function registerApplicationTenantReconciliation(app: FastifyInstance) {
  // These routes do not mutate legacy live reconciliation. They add a
  // verified-owner, pending-first path for consumer migration.
  const verifiedOwner = z.object({
    subject: z.string().trim().min(1).max(200),
    email: z.email().trim().max(254),
    verifiedAt: z.iso.datetime({ offset: true }),
  }).strict();
  const ownerRoute = z.object({
    externalRef: z.string().trim().min(1).max(200),
  });
  const authenticateOwnerApplication = async (authorization: string | string[] | undefined) => {
    const secret = bearer(authorization);
    if (!secret) throw fail(401, "Application reconciliation credential required");
    const application = secret.startsWith("sandbox_application_")
      ? await authenticateApplicationCredential(secret, "tenant_reconcile")
      : null;
    const credential = application ??
      await authenticateApplicationReconciliationKey(secret);
    if (!credential) throw fail(401, "Invalid Application reconciliation credential");
    return { ...credential, credential_source: application ? "application" as const : "reconciliation" as const };
  };
  app.put("/api/v1/application-tenants/:externalRef/owner-onboarding", async (req) => {
    const credential = await authenticateOwnerApplication(req.headers.authorization);
    const { externalRef } = ownerRoute.parse(req.params);
    const body = z.object({
      name: z.string().trim().min(1).max(120),
      owner: verifiedOwner,
      renew: z.boolean().default(false),
    }).strict().parse(req.body ?? {});
    return prepareTenantOwnerClaim(credential, externalRef, body.name, body.owner, body.renew);
  });
  app.post("/api/v1/application-tenants/:externalRef/owner-claim", async (req) => {
    const credential = await authenticateOwnerApplication(req.headers.authorization);
    const { externalRef } = ownerRoute.parse(req.params);
    const body = z.object({
      owner: verifiedOwner,
      claimToken: z.string().min(32).max(200),
    }).strict().parse(req.body ?? {});
    return claimTenantOwner(credential, externalRef, body.owner, body.claimToken);
  });

  app.put("/api/v1/application-tenants/:externalRef", async (req) => {
    const secret = bearer(req.headers.authorization);
    if (!secret) throw fail(401, "Application reconciliation credential required");
    const applicationCredential = secret.startsWith("sandbox_application_")
      ? await authenticateApplicationCredential(secret, "tenant_reconcile")
      : null;
    const credential =
      applicationCredential ??
      (await authenticateApplicationReconciliationKey(secret));
    if (!credential) throw fail(401, "Invalid Application reconciliation credential");

    const { externalRef } = z
      .object({ externalRef: z.string().trim().min(1).max(200) })
      .parse(req.params);
    const body = z
      .object({
        name: z.string().trim().min(1).max(120),
        enabled: z.boolean().default(true),
      })
      .strict()
      .parse(req.body ?? {});

    return reconcileApplicationTenant(
      {
        ...credential,
        credential_source: applicationCredential ? "application" : "reconciliation",
      },
      externalRef,
      body.name,
      body.enabled,
    );
  });
}
