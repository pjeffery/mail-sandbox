/**
 * SMTP protocol adapter: authenticate a client, then hand its DATA stream to local storage.
 *
 * Read alongside packages/mail/src/capture.ts, which owns parsing, persistence and
 * local recipient delivery. SMTP supports ordinary mailbox AUTH plus Application-scoped
 * AUTH using username `app:<tenant-external-ref>` and an Application submission key.
 * No callback in this file performs DNS/MX lookup, relay, forwarding or Internet delivery.
 */
import { SMTPServer } from "smtp-server";
import { readFileSync } from "node:fs";
import {
  config,
  maxBytes,
} from "../../../packages/config/src/index.js";
import { authenticate } from "../../../packages/database/src/accounts.js";
import { recordSmtpConnection } from "../../../packages/database/src/connection-security.js";
import {
  authenticateSimulatorCredential,
  simulatorDecision,
  recordSimulatorEvent,
  nextSimulatorSequenceStep,
  type SimulatorCredential,
} from "../../../packages/database/src/provider-simulator.js";
import {
  authenticateApplicationSubmissionKey,
  resolveApplicationSubmissionAuthority,
  type ApplicationSubmissionAuthority,
} from "../../../packages/database/src/application-submission-keys.js";
import { resolveTenantSenderIdentity } from "../../../packages/database/src/sender-authority.js";
import {
  capture,
  CaptureError,
} from "../../../packages/mail/src/capture.js";
import {
  BanLimiter,
  Limiter,
} from "../../../packages/shared/src/security.js";
import { smtpSecurityEvent } from "../../../packages/shared/src/smtp-security-log.js";

function encodeApplicationSession(authority: ApplicationSubmissionAuthority) {
  return `application:${Buffer.from(JSON.stringify(authority), "utf8").toString("base64url")}`;
}

function decodeApplicationSession(value: string) {
  if (!value.startsWith("application:")) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(value.slice("application:".length), "base64url").toString(
        "utf8",
      ),
    ) as ApplicationSubmissionAuthority;
    return parsed?.credentialId &&
      parsed?.consumerId &&
      parsed?.namespaceId &&
      parsed?.permission === "smtp_submission"
      ? parsed
      : null;
  } catch {
    return null;
  }
}

/**
 * smtp-server owns sockets in its connection registry, not the documented
 * SMTPServerSession type. Isolate the pinned-library adapter here so only a
 * correctly authenticated simulator credential can deliberately drop its own
 * connection. Never use this for ordinary SMTP traffic.
 */
function disconnectSimulatorConnection(server: SMTPServer, sessionId: string) {
  type Connection = { session?: { id: string }; _socket?: { destroy(): void } };
  const connections = (server as unknown as { connections?: Set<Connection> }).connections;
  for (const connection of connections ?? []) {
    if (connection.session?.id === sessionId && connection._socket) {
      connection._socket.destroy();
      return true;
    }
  }
  return false;
}

/** Build a listener without binding a port; main.ts starts it and tests use temporary ports. */
export function createSmtp() {
  const limiter = new Limiter(),
    connections = new Limiter(60),
    bans = new BanLimiter(
      config.SMTP_AUTH_BAN_FAILURES,
      config.SMTP_AUTH_BAN_WINDOW_SECONDS * 1000,
      config.SMTP_AUTH_BAN_SECONDS * 1000,
    );

  // Per-SMTP-session decision prevents RCPT TO for multiple recipients from
  // consuming multiple sequence attempts. Weak keys avoid socket/session leaks.
  const rcptModes = new WeakMap<object, { credentialId: string; mode: string }>();

  const server = new SMTPServer({
    name: "mail-sandbox",
    banner: "Local sandbox delivery only",
    secure: false,
    authOptional: false,
    authMethods: ["PLAIN", "LOGIN"],
    disabledCommands: config.SMTP_TLS_CERT ? [] : ["STARTTLS"],
    allowInsecureAuth: !config.SMTP_REQUIRE_TLS,
    key: config.SMTP_TLS_KEY ? readFileSync(config.SMTP_TLS_KEY) : undefined,
    cert: config.SMTP_TLS_CERT ? readFileSync(config.SMTP_TLS_CERT) : undefined,
    disableReverseLookup: true,
    logger: false,
    size: maxBytes,
    maxClients: config.SMTP_MAX_CLIENTS,
    socketTimeout: 60_000,

    onConnect(session, cb) {
      // Keep admission independent of telemetry availability. Persist one daily
      // aggregate per source/outcome, including denied connections.
      const recordOutcome = (outcome: "allowed" | "rate_limited" | "banned") => {
        void recordSmtpConnection(session.remoteAddress, outcome).catch(() => {
          console.error(JSON.stringify({ event: "smtp_connection_history_write_failed" }));
        });
      };
      if (bans.isBanned(session.remoteAddress)) {
        recordOutcome("banned");
        smtpSecurityEvent("smtp_ip_banned", {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          code: 421,
          reason: "repeated-auth-failure",
        });
        return cb(new CaptureError("Temporarily blocked", 421));
      }
      const allowed = connections.allow(session.remoteAddress);
      recordOutcome(allowed ? "allowed" : "rate_limited");
      smtpSecurityEvent(
        allowed ? "smtp_connection" : "smtp_connection_rate_limited",
        {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          code: allowed ? undefined : 421,
        },
      );
      cb(allowed ? undefined : new CaptureError("Too many connections", 421));
    },

    onAuth(auth, session, cb) {
      if (bans.isBanned(session.remoteAddress)) {
        smtpSecurityEvent("smtp_ip_banned", {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          code: 454,
          tls: Boolean(session.secure),
          reason: "repeated-auth-failure",
        });
        return cb(new CaptureError("Temporarily blocked", 454));
      }
      if (config.SMTP_REQUIRE_TLS && !session.secure) {
        smtpSecurityEvent("smtp_tls_required", {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          code: 538,
          tls: false,
        });
        return cb(new CaptureError("STARTTLS required", 538));
      }
      if (session.secure)
        smtpSecurityEvent("smtp_tls_active", {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          tls: true,
        });
      if (!limiter.allow(session.remoteAddress)) {
        smtpSecurityEvent("smtp_auth_rate_limited", {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          code: 454,
          tls: Boolean(session.secure),
        });
        return cb(new CaptureError("Too many authentication attempts", 454));
      }
      if (
        !auth.username ||
        !auth.password ||
        auth.username.length > 254 ||
        auth.password.length > 512
      ) {
        const ban = bans.recordFailure(session.remoteAddress);
        smtpSecurityEvent("smtp_auth_failure", {
          sourceIp: session.remoteAddress,
          sessionId: session.id,
          code: 535,
          tls: Boolean(session.secure),
          reason: "invalid-credential-shape",
        });
        if (ban.newlyBanned)
          smtpSecurityEvent("smtp_ip_ban_created", {
            sourceIp: session.remoteAddress,
            sessionId: session.id,
            code: 421,
            reason: "repeated-auth-failure",
          });
        return cb(new CaptureError("Invalid credentials", 535));
      }

      // An explicitly prefixed simulator username is never a mailbox or
      // Application username. Ordinary credentials cannot enter this branch.
      if (auth.username.startsWith("sim:")) {
        const mailboxUsername = auth.username.slice(4).trim().toLowerCase();
        void authenticateSimulatorCredential(
          auth.password,
          "smtp",
          mailboxUsername,
        )
          .then(async (credential) => {
            // A valid simulator credential can deliberately model a provider
            // rejecting AUTH. This is never a real credential failure, so it
            // must not contribute to Fail2ban or hostile-login telemetry.
            if (credential?.mode === "smtp_auth_rejected") {
              // Persistent synthetic provider AUTH failures never recover just
              // because the counter reaches N: only an owner-authorized
              // explicit 'recover' operation can release this credential.
              const step = await nextSimulatorSequenceStep(credential.id);
              if (!step || !step.manually_recovered) {
                bans.clear(session.remoteAddress);
                await recordSimulatorEvent(
                  credential,
                  "simulated_rejected",
                );
                smtpSecurityEvent("smtp_simulator_outcome", {
                  sourceIp: session.remoteAddress,
                  sessionId: session.id,
                  mailboxId: credential.mailbox_id,
                  code: 535,
                  reason: "synthetic-auth-rejection",
                });
                return cb(new CaptureError("Synthetic provider authentication rejected", 535));
              }
            }
            const ban = credential
              ? null
              : bans.recordFailure(session.remoteAddress);
            if (credential) bans.clear(session.remoteAddress);
            smtpSecurityEvent(
              credential ? "smtp_simulator_auth_success" : "smtp_auth_failure",
              {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                mailboxId: credential?.mailbox_id,
                code: credential ? undefined : 535,
                reason: credential ? undefined : "invalid-simulator-credential",
              },
            );
            if (ban?.newlyBanned)
              smtpSecurityEvent("smtp_ip_ban_created", {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                code: 421,
                reason: "repeated-auth-failure",
              });
            cb(
              credential ? null : new CaptureError("Invalid credentials", 535),
              credential
                ? {
                    user: `simulator:${credential.id}:${credential.mailbox_id}`,
                  }
                : undefined,
            );
          })
          .catch(() => {
            smtpSecurityEvent("smtp_auth_unavailable", {
              sourceIp: session.remoteAddress,
              sessionId: session.id,
              code: 451,
            });
            cb(new CaptureError("Authentication unavailable", 451));
          });
        return;
      }

      if (auth.username.startsWith("app:")) {
        const externalRef = auth.username.slice(4).trim();
        void authenticateApplicationSubmissionKey(auth.password)
          .then(async (credential) =>
            credential && externalRef
              ? resolveApplicationSubmissionAuthority(
                  credential,
                  externalRef,
                  "smtp_submission",
                )
              : null,
          )
          .then((authority) => {
            const ban = authority
              ? null
              : bans.recordFailure(session.remoteAddress);
            if (authority) bans.clear(session.remoteAddress);
            smtpSecurityEvent(
              authority ? "smtp_application_auth_success" : "smtp_auth_failure",
              {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                code: authority ? undefined : 535,
                tls: Boolean(session.secure),
                applicationId: authority?.consumerId,
                namespaceId: authority?.namespaceId,
                reason: authority ? undefined : "application-tenant-denied",
              },
            );
            if (ban?.newlyBanned)
              smtpSecurityEvent("smtp_ip_ban_created", {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                code: 421,
                reason: "repeated-auth-failure",
              });
            cb(
              authority ? null : new CaptureError("Invalid credentials", 535),
              authority
                ? { user: encodeApplicationSession(authority) }
                : undefined,
            );
          })
          .catch(() => {
            smtpSecurityEvent("smtp_auth_unavailable", {
              sourceIp: session.remoteAddress,
              sessionId: session.id,
              code: 451,
              tls: Boolean(session.secure),
            });
            cb(new CaptureError("Authentication unavailable"));
          });
        return;
      }

      void authenticate(auth.username, auth.password)
        .then((id) => {
          const ban = id ? null : bans.recordFailure(session.remoteAddress);
          if (id) bans.clear(session.remoteAddress);
          smtpSecurityEvent(id ? "smtp_auth_success" : "smtp_auth_failure", {
            sourceIp: session.remoteAddress,
            sessionId: session.id,
            code: id ? undefined : 535,
            tls: Boolean(session.secure),
            mailboxId: id ?? undefined,
          });
          if (ban?.newlyBanned)
            smtpSecurityEvent("smtp_ip_ban_created", {
              sourceIp: session.remoteAddress,
              sessionId: session.id,
              code: 421,
              reason: "repeated-auth-failure",
            });
          cb(
            id ? null : new CaptureError("Invalid credentials", 535),
            id ? { user: id } : undefined,
          );
        })
        .catch(() => {
          smtpSecurityEvent("smtp_auth_unavailable", {
            sourceIp: session.remoteAddress,
            sessionId: session.id,
            code: 451,
            tls: Boolean(session.secure),
          });
          cb(new CaptureError("Authentication unavailable"));
        });
    },

    onMailFrom(_address, session, cb) {
      // A single SMTP connection can carry multiple MAIL/RCPT/DATA
      // transactions. Reset only the RCPT-stage cache for each new message.
      rcptModes.delete(session);
      cb();
    },

    onRcptTo(_address, session, cb) {
      const match = typeof session.user === "string"
        ? /^simulator:([0-9a-f-]{36}):([0-9a-f-]{36})$/.exec(session.user)
        : null;
      if (!match) return cb();
      void simulatorDecision(match[1], "smtp")
        .then(async (credential) => {
          if (!credential || credential.mailbox_id !== match[2])
            return cb(new CaptureError("Simulator credential revoked or disabled", 535));
          if (credential.mode === "smtp_recipient_rejected") {
            let decision = rcptModes.get(session);
            if (!decision || decision.credentialId !== credential.id) {
              const step = await nextSimulatorSequenceStep(credential.id);
              const mode = step && (step.manually_recovered ||
                Number(step.attempt_count) > step.fail_attempts)
                ? "accepted" : credential.mode;
              decision = { credentialId: credential.id, mode };
              rcptModes.set(session, decision);
            }
            if (decision.mode !== "smtp_recipient_rejected") return cb();
            await recordSimulatorEvent(
              { ...credential, transport: "smtp" },
              "simulated_rejected",
            );
            smtpSecurityEvent("smtp_simulator_outcome", {
              sourceIp: session.remoteAddress,
              sessionId: session.id,
              mailboxId: credential.mailbox_id,
              code: 550,
              reason: "synthetic-recipient-rejection",
            });
            return cb(new CaptureError("Synthetic recipient rejected", 550));
          }
          cb();
        })
        .catch(() => cb(new CaptureError("Simulation unavailable", 451)));
    },

    onData(stream, session, cb) {
      const user = session.user;
      if (typeof user !== "string") {
        stream.resume();
        return cb(new CaptureError("Authentication required", 530));
      }

      const envelope = {
        from: session.envelope.mailFrom
          ? session.envelope.mailFrom.address
          : "",
        to: session.envelope.rcptTo.map((r) => r.address),
      };
      const applicationAuthority = decodeApplicationSession(user);
      const simulatorSession =
        /^simulator:([0-9a-f-]{36}):([0-9a-f-]{36})$/.exec(user);

      const accept = (
        promise: ReturnType<typeof capture>,
        provenance: {
          mailboxId: string;
          applicationId?: string;
          namespaceId?: string;
        },
        simulator?: SimulatorCredential,
      ) =>
        promise
          .then(async (result) => {
            if (simulator) {
              try {
                await recordSimulatorEvent(simulator, "captured", result.id);
              } catch {
                // A captured message must not become an SMTP rejection merely
                // because optional synthetic audit persistence failed.
                smtpSecurityEvent("smtp_simulator_audit_failed", {
                  sourceIp: session.remoteAddress,
                  sessionId: session.id,
                  mailboxId: provenance.mailboxId,
                  captureId: result.id,
                  reason: "audit-failed-after-capture",
                });
              }
            }
            smtpSecurityEvent(
              simulator ? "smtp_simulator_captured" : "smtp_message_accepted",
              {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                mailboxId: provenance.mailboxId,
                applicationId: provenance.applicationId,
                namespaceId: provenance.namespaceId,
                captureId: result.id,
                internalDeliveries: result.internalDeliveries,
              },
            );
            cb(
              null,
              result.internalDeliveries
                ? `Captured ${result.id}; delivered ${result.internalDeliveries} internal`
                : `Captured ${result.id}`,
            );
          })
          .catch((error) => {
            smtpSecurityEvent("smtp_message_rejected", {
              sourceIp: session.remoteAddress,
              sessionId: session.id,
              mailboxId: provenance.mailboxId || undefined,
              applicationId: provenance.applicationId,
              namespaceId: provenance.namespaceId,
              code: error instanceof CaptureError ? error.responseCode : 451,
            });
            cb(
              error instanceof CaptureError
                ? error
                : new CaptureError("Local persistence unavailable"),
            );
          });

      if (simulatorSession) {
        const credentialId = simulatorSession[1];
        void simulatorDecision(credentialId, "smtp")
          .then(async (credential) => {
            if (!credential || credential.mailbox_id !== simulatorSession[2]) {
              stream.resume();
              return cb(
                new CaptureError(
                  "Simulation credential revoked or disabled",
                  535,
                ),
              );
            }
            const provenance = { ...credential, transport: "smtp" as const };
            const rcptDecision = rcptModes.get(session);
            const step = rcptDecision?.credentialId === credential.id
              ? null : await nextSimulatorSequenceStep(credential.id);
            const mode = rcptDecision?.credentialId === credential.id
              ? rcptDecision.mode
              : step && (step.manually_recovered ||
                  Number(step.attempt_count) > step.fail_attempts)
                ? "accepted" : credential.mode;
            const failures: Record<string, [number, string, "simulated_unavailable" |
              "simulated_rate_limited" | "simulated_rejected"]> = {
              unavailable: [451, "Synthetic provider unavailable", "simulated_unavailable"],
              smtp_temp_unavailable: [421, "Synthetic provider service unavailable", "simulated_unavailable"],
              smtp_throttled: [451, "Synthetic provider throttling", "simulated_rate_limited"],
              smtp_message_rejected: [554, "Synthetic message permanently rejected", "simulated_rejected"],
            };
            const failure = failures[mode];
            if (failure) {
              stream.resume();
              await recordSimulatorEvent(provenance, failure[2]);
              smtpSecurityEvent("smtp_simulator_outcome", {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                mailboxId: credential.mailbox_id,
                code: failure[0],
                reason: mode,
              });
              return cb(new CaptureError(failure[1], failure[0]));
            }
            if (mode === "smtp_delayed_timeout") {
              stream.resume();
              await recordSimulatorEvent(provenance, "simulated_timeout");
              // Bounded delay: allows a client with a short DATA timeout to
              // observe timeout without pinning server resources indefinitely.
              await new Promise<void>((resolve) => setTimeout(resolve, 1500));
              return cb(new CaptureError("Synthetic delayed acknowledgement", 451));
            }
            if (mode === "smtp_disconnect_before") {
              stream.resume();
              await recordSimulatorEvent(provenance, "simulated_disconnected");
              smtpSecurityEvent("smtp_simulator_outcome", {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                mailboxId: credential.mailbox_id,
                reason: "synthetic-disconnect-before-accept",
              });
              if (!disconnectSimulatorConnection(server, session.id))
                cb(new CaptureError("Simulation disconnect unavailable", 451));
              return;
            }
            if (mode === "smtp_disconnect_after") {
              // Deliberately commit capture before dropping the SMTP socket.
              // If the synthetic audit fails, capture is still accepted and
              // must never be misreported as a definite rejection.
              const result = await capture(
                stream, credential.mailbox_id, envelope, session.id,
              );
              try {
                await recordSimulatorEvent(
                  provenance, "ambiguous_after_capture", result.id,
                );
              } catch {
                smtpSecurityEvent("smtp_simulator_audit_failed", {
                  sourceIp: session.remoteAddress,
                  sessionId: session.id,
                  mailboxId: credential.mailbox_id,
                  captureId: result.id,
                  reason: "audit-failed-after-capture",
                });
              }
              smtpSecurityEvent("smtp_simulator_outcome", {
                sourceIp: session.remoteAddress,
                sessionId: session.id,
                mailboxId: credential.mailbox_id,
                captureId: result.id,
                reason: "synthetic-disconnect-after-accept",
              });
              if (!disconnectSimulatorConnection(server, session.id))
                cb(null, `Captured ${result.id}`);
              return;
            }
            accept(
              capture(stream, credential.mailbox_id, envelope, session.id),
              { mailboxId: credential.mailbox_id },
              provenance,
            );
          })
          .catch(() => {
            if (!stream.destroyed) stream.resume();
            cb(new CaptureError("Simulator unavailable", 451));
          });
        return;
      }

      if (applicationAuthority) {
        void resolveTenantSenderIdentity(
          applicationAuthority.namespaceId,
          envelope.from,
        )
          .then((sender) => {
            if (!sender) {
              stream.resume();
              throw new CaptureError("Sender identity is not authorised", 553);
            }
            return accept(
              capture(
                stream,
                sender.captureMailboxId,
                envelope,
                session.id,
                undefined,
                [],
                applicationAuthority,
              ),
              {
                mailboxId: sender.captureMailboxId,
                applicationId: applicationAuthority.consumerId,
                namespaceId: applicationAuthority.namespaceId,
              },
            );
          })
          .catch((error) => {
            if (!stream.destroyed) stream.resume();
            smtpSecurityEvent("smtp_message_rejected", {
              sourceIp: session.remoteAddress,
              sessionId: session.id,
              applicationId: applicationAuthority.consumerId,
              namespaceId: applicationAuthority.namespaceId,
              code: error instanceof CaptureError ? error.responseCode : 451,
            });
            cb(
              error instanceof CaptureError
                ? error
                : new CaptureError("Local persistence unavailable"),
            );
          });
        return;
      }

      void accept(capture(stream, user, envelope, session.id), {
        mailboxId: user,
      });
    },
  });

  server.on("error", () =>
    console.error(JSON.stringify({ event: "smtp_listener_error" })),
  );
  return server;
}
