import type { FastifyInstance } from "fastify";
import { z } from "zod";
import {
  authenticateConsumerReadKey,
  getConsumerBindingStatus,
} from "../../../packages/database/src/consumer-read-keys.js";
import { authenticateApplicationCredential } from "../../../packages/database/src/application-credentials.js";

const fail = (code: number, message: string) =>
  Object.assign(new Error(message), { statusCode: code });

function bearer(value: string | undefined) {
  if (!value) return null;
  const match = /^Bearer\s+(.+)$/i.exec(value.trim());
  return match?.[1] ?? null;
}

/**
 * Read-only integration surface. The credential identifies one consumer; the
 * caller supplies one opaque external reference, so this cannot enumerate
 * consumers or namespaces and grants no mutation or mailbox authority.
 */
export function registerConsumerBindingStatus(app: FastifyInstance) {
  app.get("/api/v1/consumer-bindings/:externalRef", async (req) => {
    const secret = bearer(
      Array.isArray(req.headers.authorization)
        ? req.headers.authorization[0]
        : req.headers.authorization,
    );
    if (!secret) throw fail(401, "Consumer credential required");
    const credential = secret.startsWith("sandbox_application_")
      ? await authenticateApplicationCredential(secret, "tenant_status_read")
      : await authenticateConsumerReadKey(secret);
    if (!credential) throw fail(401, "Invalid consumer credential");

    const { externalRef } = z
      .object({ externalRef: z.string().trim().min(1).max(200) })
      .parse(req.params);
    const status = await getConsumerBindingStatus(
      credential.consumer_id,
      externalRef,
    );
    if (!status) throw fail(404, "Consumer binding not found");
    return status;
  });
}
