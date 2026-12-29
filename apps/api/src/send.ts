import { randomUUID } from "node:crypto";
import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from "fastify";
import { z } from "zod";
import {
  config,
  maxBytes,
} from "../../../packages/config/src/index.js";
import { authenticateApiKey } from "../../../packages/database/src/api-keys.js";
import {
  authenticateSimulatorCredential,
  simulatorDecision,
  recordSimulatorEvent,
  nextSimulatorSequenceStep,
} from "../../../packages/database/src/provider-simulator.js";
import {
  authenticateApplicationSubmissionKey,
  resolveApplicationSubmissionAuthority,
} from "../../../packages/database/src/application-submission-keys.js";
import { authenticateApplicationCredential } from "../../../packages/database/src/application-credentials.js";
import { resolveTenantSenderIdentity } from "../../../packages/database/src/sender-authority.js";
import {
  smtp2goSendSchema,
  nativeSendSchema,
  normalizeSmtp2go,
  normalizeNative,
  composeApiMessage,
  type ApiMessage,
} from "../../../packages/mail/src/api-message.js";
import {
  capture,
  CaptureError,
} from "../../../packages/mail/src/capture.js";
import { registerCompose } from "./compose.js";

type SubmissionProfile = "mail_sandbox" | "smtp2go";

export const submissionProfiles = [
  {
    id: "mail_sandbox",
    label: "Mail Sandbox native",
    endpoint: "/api/v1/send",
    payload: "mail-sandbox-v1",
    authentication: [
      "Authorization: Bearer <mailbox-api-key>",
      "Authorization: Bearer <application-submission-key> + tenant_ref",
    ],
  },
  {
    id: "smtp2go",
    label: "SMTP2GO compatible",
    endpoint: "/v3/email/send",
    payload: "smtp2go-core",
    authentication: [
      "X-Smtp2go-Api-Key: <mailbox-api-key>",
      "api_key request field",
    ],
  },
] as const;

function submissionError(
  profile: SubmissionProfile,
  req: FastifyRequest,
  reply: FastifyReply,
  status: number,
  code: string,
  message: string,
) {
  if (profile === "smtp2go")
    return reply.code(status).send({
      request_id: req.id,
      data: { error_code: code, error: message, sandbox: true },
    });
  return reply.code(status).send({
    request_id: req.id,
    error: { code, message },
    sandbox: true,
  });
}

function singleHeader(value: string | string[] | undefined) {
  return typeof value === "string" ? value : undefined;
}

function bearer(value: string | undefined) {
  if (!value) return undefined;
  const match = /^Bearer\s+(.+)$/i.exec(value.trim());
  return match?.[1];
}

async function authenticateSubmission(
  req: FastifyRequest,
  profile: SubmissionProfile,
) {
  let candidates: Array<string | undefined>;
  if (profile === "smtp2go") {
    const body = z
      .object({ api_key: z.string().max(512).optional() })
      .passthrough()
      .safeParse(req.body);
    candidates = [
      singleHeader(req.headers["x-smtp2go-api-key"]),
      body.success ? body.data.api_key : undefined,
    ];
  } else {
    candidates = [bearer(singleHeader(req.headers.authorization))];
  }

  const supplied = candidates.filter((value): value is string =>
    Boolean(value),
  );
  if (!supplied.length) return { error: "missing" as const };
  if (new Set(supplied).size !== 1) return { error: "ambiguous" as const };

  const secret = supplied[0];
  if (profile === "mail_sandbox" && secret.startsWith("sandbox_application_")) {
    const applicationKey = await authenticateApplicationCredential(
      secret,
      "api_submission",
    );
    return applicationKey
      ? {
          applicationKey: {
            ...applicationKey,
            credential_source: "application" as const,
          },
        }
      : { error: "invalid" as const };
  }

  if (profile === "mail_sandbox" && secret.startsWith("sandbox_app_")) {
    const applicationKey = await authenticateApplicationSubmissionKey(secret);
    return applicationKey
      ? {
          applicationKey: {
            ...applicationKey,
            credential_source: "submission" as const,
          },
        }
      : { error: "invalid" as const };
  }

  if (secret.startsWith("sandbox_sim_")) {
    const simulation = await authenticateSimulatorCredential(secret, "api");
    return simulation ? { simulation } : { error: "invalid" as const };
  }

  const key = await authenticateApiKey(secret);
  return key ? { key } : { error: "invalid" as const };
}

function parseSubmission(
  profile: SubmissionProfile,
  body: unknown,
): ApiMessage | null {
  if (profile === "smtp2go") {
    const parsed = smtp2goSendSchema.safeParse(body);
    return parsed.success ? normalizeSmtp2go(parsed.data) : null;
  }
  const parsed = nativeSendSchema.safeParse(body);
  return parsed.success ? normalizeNative(parsed.data) : null;
}

/**
 * Register provider-shaped HTTP submission endpoints. Each request is validated by
 * one payload adapter, normalized into ApiMessage, then sent through the same durable
 * capture/local-delivery pipeline as SMTP. Application-scoped native API submission
 * additionally resolves explicit Tenant context and fails closed at the
 * Application↔Tenant capability/permission boundary.
 */
export function registerSend(app: FastifyInstance) {
  registerCompose(app);
  let active = 0;

  app.get("/api/v1/submission-profiles", async () => ({
    profiles: submissionProfiles,
  }));

  const handler =
    (profile: SubmissionProfile) =>
    async (req: FastifyRequest, reply: FastifyReply) => {
      const auth = await authenticateSubmission(req, profile);
      if ("error" in auth) {
        const message =
          auth.error === "ambiguous"
            ? "Provide one unambiguous sandbox API key"
            : "Invalid sandbox API key";
        return submissionError(
          profile,
          req,
          reply,
          401,
          "INVALID_API_KEY",
          message,
        );
      }

      if (active >= config.API_MAX_CAPTURES) {
        reply.header("Retry-After", "1");
        return submissionError(
          profile,
          req,
          reply,
          429,
          "CAPTURE_BUSY",
          "Capture capacity temporarily exhausted",
        );
      }

      active++;
      try {
        const message = parseSubmission(profile, req.body);
        if (!message)
          return submissionError(
            profile,
            req,
            reply,
            400,
            "INVALID_REQUEST",
            "Invalid or unsupported send fields",
          );

        let mailboxId: string;
        let apiKeyId: string | undefined;
        let effectiveSimulationMode: string | undefined;
        let simulation:
          Awaited<ReturnType<typeof simulatorDecision>> | undefined;
        let applicationAuthority:
          | Awaited<ReturnType<typeof resolveApplicationSubmissionAuthority>>
          | undefined;

        if ("applicationKey" in auth) {
          const applicationKey = auth.applicationKey;
          if (!applicationKey)
            return submissionError(
              profile,
              req,
              reply,
              401,
              "INVALID_API_KEY",
              "Invalid Application submission credential",
            );

          if (profile !== "mail_sandbox" || !message.tenantRef)
            return submissionError(
              profile,
              req,
              reply,
              400,
              "TENANT_CONTEXT_REQUIRED",
              "Application submission requires an explicit tenant_ref on the native Mail Sandbox API",
            );

          const authority = await resolveApplicationSubmissionAuthority(
            applicationKey,
            message.tenantRef,
            "api_submission",
          );
          if (!authority)
            return submissionError(
              profile,
              req,
              reply,
              403,
              "TENANT_SUBMISSION_DENIED",
              "Application is not authorised to submit mail for this Tenant",
            );

          const senderIdentity = await resolveTenantSenderIdentity(
            authority.namespaceId,
            message.sender,
          );
          if (!senderIdentity)
            return submissionError(
              profile,
              req,
              reply,
              403,
              "SENDER_NOT_AUTHORISED",
              "Sender is not an active managed identity in the authorised Tenant",
            );

          mailboxId = senderIdentity.captureMailboxId;
          applicationAuthority = authority;
        } else {
          if (message.tenantRef)
            return submissionError(
              profile,
              req,
              reply,
              400,
              "APPLICATION_CREDENTIAL_REQUIRED",
              "tenant_ref is valid only with an Application submission credential",
            );
          if ("simulation" in auth && auth.simulation) {
            // Re-check live authority after payload validation, immediately
            // before the simulation decision/capture boundary.
            simulation = await simulatorDecision(auth.simulation.id, "api");
            if (!simulation)
              return submissionError(
                profile,
                req,
                reply,
                401,
                "INVALID_API_KEY",
                "Simulation credential revoked or disabled",
              );
            mailboxId = simulation.mailbox_id;
            reply.header("X-Mail-Sandbox-Simulated", "true");
            const step = await nextSimulatorSequenceStep(simulation.id);
            const mode = step && Number(step.attempt_count) > step.fail_attempts
              ? "accepted" : simulation.mode;
            effectiveSimulationMode = mode;
            if (mode !== "accepted" && mode !== "ambiguous_after_accept") {
              // Every definite rejection occurs before capture; synthetic audit
              // is separate from genuine Mail Sandbox incident telemetry.
              if (mode === "delayed_timeout")
                await new Promise<void>((resolve) => setTimeout(resolve, 1200));
              const outcome = mode === "unavailable" ? "simulated_unavailable"
                : mode === "rate_limited" ? "simulated_rate_limited"
                : mode === "delayed_timeout" ? "simulated_timeout"
                : "simulated_rejected";
              await recordSimulatorEvent({ ...simulation, transport: "api" }, outcome);
              if (mode === "malformed_json")
                return reply.code(200).type("application/json").send('{"truncated":');
              if (mode === "recipient_rejected") {
                if (profile === "smtp2go")
                  return reply.code(200).send({
                    request_id: req.id,
                    data: {
                      succeeded: 0,
                      failed: message.to.length,
                      failures: message.to.map((address) => ({
                        email_address: address,
                        error: "Synthetic recipient rejection",
                      })),
                      sandbox: true,
                    },
                  });
                return submissionError(profile, req, reply, 422,
                  "SIMULATED_RECIPIENT_REJECTED", "Synthetic recipient rejected (test-only)");
              }
              if (mode === "rate_limited") reply.header("Retry-After", "3");
              const errors: Record<string, [number, string, string]> = {
                unavailable: [503, "SIMULATED_UNAVAILABLE", "Synthetic provider unavailable"],
                bad_request: [400, "SIMULATED_BAD_REQUEST", "Synthetic invalid request"],
                unauthorized: [401, "SIMULATED_UNAUTHORIZED", "Synthetic authentication failure"],
                forbidden: [403, "SIMULATED_FORBIDDEN", "Synthetic provider access denied"],
                unprocessable: [422, "SIMULATED_UNPROCESSABLE", "Synthetic validation rejection"],
                rate_limited: [429, "SIMULATED_RATE_LIMITED", "Synthetic rate limit"],
                server_error: [500, "SIMULATED_SERVER_ERROR", "Synthetic provider error"],
                delayed_timeout: [504, "SIMULATED_TIMEOUT", "Synthetic delayed timeout"],
              };
              const result = errors[mode];
              if (!result) throw new Error("Unsupported simulator mode");
              return submissionError(profile, req, reply, result[0], result[1], result[2]);
            }
          } else {
            mailboxId = auth.key.mailbox_id;
            apiKeyId = auth.key.id;
          }
        }

        const { stream, envelope } = await composeApiMessage(message);
        const result = await capture(
          stream,
          mailboxId,
          envelope,
          `api:${profile}:${randomUUID()}`,
          apiKeyId,
          [],
          applicationAuthority ?? undefined,
        );

        if (simulation) {
          try {
            await recordSimulatorEvent(
              { ...simulation, transport: "api" },
              effectiveSimulationMode === "ambiguous_after_accept"
                ? "ambiguous_after_capture" : "captured",
              result.id,
            );
          } catch {
            // Capture has already committed. Do not report failure and induce
            // duplicate consumer retries just because supplemental audit failed.
            req.log.error({ event: "provider_simulator_audit_failed", captureId: result.id });
          }
        }

        if (effectiveSimulationMode === "ambiguous_after_accept") {
          // The message is durable, but the client sees an ambiguous upstream
          // acknowledgement. Never claim it was definitely rejected.
          reply.header("X-Mail-Sandbox-Ambiguous", "true");
          return submissionError(profile, req, reply, 504,
            "SIMULATED_AMBIGUOUS_ACK", "Synthetic acknowledgement lost after acceptance");
        }

        if (profile === "smtp2go")
          return {
            request_id: req.id,
            data: {
              succeeded: envelope.to.length,
              failed: 0,
              failures: [],
              email_id: result.id,
              sandbox: true,
              status: "captured",
              preview_url: result.previewUrl,
            },
          };

        return {
          request_id: req.id,
          data: {
            status: "captured",
            message_id: result.id,
            recipients: envelope.to.length,
            internal_deliveries: result.internalDeliveries,
            preview_url: result.previewUrl,
          },
          sandbox: true,
        };
      } catch (e) {
        if (e instanceof CaptureError && e.responseCode === 552)
          return submissionError(
            profile,
            req,
            reply,
            413,
            "MESSAGE_TOO_LARGE",
            "Message exceeds sandbox limits",
          );
        if (e instanceof CaptureError && e.responseCode === 535)
          return submissionError(
            profile,
            req,
            reply,
            401,
            "INVALID_API_KEY",
            "Account or API key unavailable",
          );
        if (e instanceof CaptureError && e.responseCode === 553)
          return submissionError(
            profile,
            req,
            reply,
            403,
            "SENDER_NOT_AUTHORISED",
            "Sender identity is not authorised",
          );
        app.log.error(
          { event: "api_capture_failed", requestId: req.id, profile },
          "Capture failed",
        );
        return submissionError(
          profile,
          req,
          reply,
          503,
          "CAPTURE_UNAVAILABLE",
          "Capture unavailable",
        );
      } finally {
        active--;
      }
    };

  const routeOptions = {
    bodyLimit: Math.ceil(maxBytes * 1.5) + 65536,
    config: { rateLimit: { max: 60, timeWindow: "1 minute" } },
  };

  app.post("/api/v1/send", routeOptions, handler("mail_sandbox"));
  app.post("/v3/email/send", routeOptions, handler("smtp2go"));
}
