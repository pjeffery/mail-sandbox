import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { config } from "../../../packages/config/src/index.js";
import { getInternalMailDomains } from "../../../packages/database/src/internal-domains.js";
import { createAccount } from "../../../packages/database/src/accounts.js";

const signupSchema = z
  .object({
    requestor: z.string().max(100).optional(),
    version: z.string().max(100).optional(),
    domain: z.string().trim().max(253).optional(),
  })
  .strict();

const fail = (code: number, message: string) =>
  Object.assign(new Error(message), { statusCode: code });

/** Public signup metadata and domain-aware account provisioning for the browser UI. */
export function registerSignup(app: FastifyInstance) {
  app.get("/api/v1/signup-domains", async () => ({
    enabled: config.PUBLIC_SIGNUP_ENABLED,
    domains: config.PUBLIC_SIGNUP_ENABLED ? await getInternalMailDomains() : [],
  }));

  app.post(
    "/api/v1/signup",
    { config: { rateLimit: { max: 10, timeWindow: "1 minute" } } },
    async (req, reply) => {
      if (!config.PUBLIC_SIGNUP_ENABLED)
        throw fail(403, "Public signup is disabled");

      const body = signupSchema.parse(req.body ?? {});
      const requestedDomain = body.domain?.toLowerCase();
      if (
        requestedDomain &&
        !(await getInternalMailDomains()).includes(requestedDomain)
      )
        throw fail(400, "Requested signup domain is not configured");

      return reply
        .code(201)
        .send(
          await createAccount(
            body.requestor,
            body.version,
            requestedDomain,
          ),
        );
    },
  );
}
