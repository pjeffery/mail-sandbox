import { randomUUID } from "node:crypto";
import {
  sessionSecret,
} from "./client-context.js";
import type {
  FastifyInstance,
  FastifyRequest,
} from "fastify";
import { resolvePolicyReply } from "../../../packages/database/src/email-policies.js";
import { z } from "zod";
import {
  config,
  maxBytes,
} from "../../../packages/config/src/index.js";
import { pool } from "../../../packages/database/src/index.js";
import { getMessage } from "../../../packages/database/src/messages.js";
import { composeApiMessage } from "../../../packages/mail/src/api-message.js";
import {
  capture,
  CaptureError,
} from "../../../packages/mail/src/capture.js";
import {
  digest,
  hashPassword,
  verifyPassword,
} from "../../../packages/shared/src/security.js";
import {
  authenticateMailboxTestSession,
  mailboxTestSessionCookieName,
} from "../../../packages/database/src/mailbox-test-sessions.js";

const browserAttachmentSchema = z
  .object({
    filename: z
      .string()
      .min(1)
      .max(255)
      .refine((value) => !/[\r\n\0]/.test(value)),
    content_base64: z
      .string()
      .max(Math.ceil(maxBytes / 3) * 4)
      .refine(
        (value) =>
          value.length % 4 === 0 &&
          /^[A-Za-z0-9+/]*={0,2}$/.test(value) &&
          Buffer.from(value, "base64").toString("base64") === value,
        "Invalid base64",
      ),
    content_type: z
      .string()
      .max(200)
      .regex(/^[\w!#$&^.+-]+\/[\w!#$&^.+-]+$/)
      .default("application/octet-stream"),
  })
  .strict();

function validateBrowserMessageSize(
  value: { body: string; attachments: Array<{ content_base64: string }> },
  ctx: z.RefinementCtx,
) {
  const attachmentBytes = value.attachments.reduce(
    (total, attachment) =>
      total + Buffer.from(attachment.content_base64, "base64").length,
    0,
  );
  if (Buffer.byteLength(value.body, "utf8") + attachmentBytes > maxBytes) {
    ctx.addIssue({
      code: "custom",
      message: "Message body and attachments exceed the message size limit",
    });
  }
}

const composeSchema = z
  .object({
    recipientId: z.uuid(),
    subject: z
      .string()
      .max(1000)
      .refine((value) => !/[\r\n\0]/.test(value)),
    body: z.string().trim().min(1).max(maxBytes),
    attachments: z
      .array(browserAttachmentSchema)
      .max(config.MAX_ATTACHMENTS)
      .default([]),
  })
  .strict()
  .superRefine(validateBrowserMessageSize);

const replySchema = z
  .object({
    body: z.string().trim().min(1).max(maxBytes),
    attachments: z
      .array(browserAttachmentSchema)
      .max(config.MAX_ATTACHMENTS)
      .default([]),
  })
  .strict()
  .superRefine(validateBrowserMessageSize);
const messageParams = z.object({ id: z.uuid() });
const profileSchema = z
  .object({
    firstName: z.string().trim().max(100),
    lastName: z.string().trim().max(100),
  })
  .strict();
const passwordChangeSchema = z
  .object({
    currentPassword: z.string().min(1).max(512),
    newPassword: z.string().min(12).max(512),
  })
  .strict();

const fail = (code: number, message: string) =>
  Object.assign(new Error(message), { statusCode: code });

/** Resolve a live browser session and enforce CSRF on compose mutations. */
async function mailboxAuth(req: FastifyRequest) {
  const headerValue = req.headers["x-mail-sandbox-test-session"];
  const testSessionId =
    typeof headerValue === "string" && headerValue.trim()
      ? z.uuid().parse(headerValue.trim())
      : null;

  if (testSessionId) {
    const resolved = await authenticateMailboxTestSession(
      testSessionId,
      req.cookies[mailboxTestSessionCookieName(testSessionId)],
    );
    if (!resolved) throw fail(401, "Test session expired or revoked");
    req.testSessionId = testSessionId;
    req.mailboxId = resolved.mailboxId;
    req.csrf = resolved.csrf;
  } else {
    const session = sessionSecret(req);
    if (!session) throw fail(401, "Sign in required");
    const { rows } = await pool.query(
      `SELECT s.mailbox_id,s.csrf
       FROM sessions s
       JOIN accounts a ON a.id=s.mailbox_id
       WHERE s.token_hash=$1
         AND s.expires_at>now()
         AND a.disabled_at IS NULL
         AND (a.expires_at IS NULL OR a.expires_at>now())`,
      [digest(session)],
    );
    if (!rows[0]) throw fail(401, "Session expired");
    req.mailboxId = rows[0].mailbox_id;
    req.csrf = rows[0].csrf;
  }

  if (
    (Boolean(testSessionId) || !["GET", "HEAD"].includes(req.method)) &&
    req.headers["x-csrf-token"] !== req.csrf
  )
    throw fail(
      403,
      testSessionId ? "Test session window binding required" : "CSRF token required",
    );
}

function displayAddress(account: {
  email_address: string;
  first_name?: string | null;
  last_name?: string | null;
}) {
  const name = [account.first_name, account.last_name]
    .filter(Boolean)
    .join(" ");
  return name ? `${name} <${account.email_address}>` : account.email_address;
}

function replySubject(subject: string) {
  return /^\s*re\s*:/i.test(subject)
    ? subject
    : `Re: ${subject || "(No subject)"}`;
}

function referenceIds(value: string | null | undefined) {
  return value?.match(/<[^>]+>/g) ?? [];
}

/**
 * Browser compose is deliberately narrower than the SMTP2GO-compatible send API.
 * The signed-in account supplies the sender identity, and a selected active sandbox
 * account supplies the recipient identity. Neither address is accepted from the browser.
 */
export function registerCompose(app: FastifyInstance) {
  app.get("/api/v1/me", { preHandler: mailboxAuth }, async (req) => {
    const { rows } = await pool.query(
      `SELECT id,email_address,first_name,last_name
       FROM accounts
       WHERE id=$1
         AND disabled_at IS NULL
         AND (expires_at IS NULL OR expires_at>now())`,
      [req.mailboxId],
    );
    const account = rows[0];
    if (!account) throw fail(401, "Signed-in account unavailable");
    return {
      id: account.id,
      email: account.email_address,
      firstName: account.first_name ?? "",
      lastName: account.last_name ?? "",
    };
  });

  app.patch("/api/v1/me", { preHandler: mailboxAuth }, async (req) => {
    if (req.testSessionId)
      throw fail(403, "Profile changes are unavailable in a test session");
    const body = profileSchema.parse(req.body);
    const { rows } = await pool.query(
      `UPDATE accounts
       SET first_name=$2,last_name=$3
       WHERE id=$1
         AND disabled_at IS NULL
         AND (expires_at IS NULL OR expires_at>now())
       RETURNING id,email_address,first_name,last_name`,
      [req.mailboxId, body.firstName, body.lastName],
    );
    const account = rows[0];
    if (!account) throw fail(401, "Signed-in account unavailable");
    return {
      id: account.id,
      email: account.email_address,
      firstName: account.first_name ?? "",
      lastName: account.last_name ?? "",
    };
  });

  app.post("/api/v1/me/password", { preHandler: mailboxAuth }, async (req) => {
    if (req.testSessionId)
      throw fail(403, "Password changes are unavailable in a test session");
    const body = passwordChangeSchema.parse(req.body);
    const session = sessionSecret(req);
    if (!session) throw fail(401, "Sign in required");

    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const account = (
        await client.query(
          `SELECT password_hash
           FROM accounts
           WHERE id=$1
             AND disabled_at IS NULL
             AND (expires_at IS NULL OR expires_at>now())
           FOR UPDATE`,
          [req.mailboxId],
        )
      ).rows[0];
      if (!account) throw fail(401, "Signed-in account unavailable");
      if (!(await verifyPassword(body.currentPassword, account.password_hash)))
        throw fail(403, "Current password is incorrect");
      if (await verifyPassword(body.newPassword, account.password_hash))
        throw fail(
          400,
          "New password must be different from the current password",
        );

      const passwordHash = await hashPassword(body.newPassword);
      await client.query("UPDATE accounts SET password_hash=$2 WHERE id=$1", [
        req.mailboxId,
        passwordHash,
      ]);
      await client.query(
        "DELETE FROM sessions WHERE mailbox_id=$1 AND token_hash<>$2",
        [req.mailboxId, digest(session)],
      );
      await client.query("COMMIT");
      app.log.info({
        event: "account_password_changed",
        mailboxId: req.mailboxId,
      });
      return { changed: true };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  });

  app.get("/api/v1/directory", { preHandler: mailboxAuth }, async (req) => {
    const { rows } = await pool.query(
      `SELECT id,email_address,first_name,last_name
       FROM accounts
       WHERE id<>$1
         AND disabled_at IS NULL
         AND (expires_at IS NULL OR expires_at>now())
       ORDER BY lower(email_address)
       LIMIT 500`,
      [req.mailboxId],
    );
    return {
      users: rows.map((row) => ({
        id: row.id,
        email: row.email_address,
        firstName: row.first_name ?? "",
        lastName: row.last_name ?? "",
      })),
    };
  });

  app.post(
    "/api/v1/messages/send",
    {
      preHandler: mailboxAuth,
      bodyLimit: Math.ceil(maxBytes * 1.5) + 65536,
      config: { rateLimit: { max: 30, timeWindow: "1 minute" } },
    },
    async (req, reply) => {
      const body = composeSchema.parse(req.body);
      const { rows } = await pool.query(
        `SELECT id,email_address,first_name,last_name
         FROM accounts
         WHERE id=ANY($1::uuid[])
           AND disabled_at IS NULL
           AND (expires_at IS NULL OR expires_at>now())`,
        [[req.mailboxId, body.recipientId]],
      );
      const sender = rows.find((row) => row.id === req.mailboxId);
      const recipient = rows.find((row) => row.id === body.recipientId);
      if (!sender) throw fail(401, "Sender account unavailable");
      if (!recipient || recipient.id === sender.id)
        throw fail(404, "Sandbox recipient not found");

      const { stream, envelope } = await composeApiMessage({
        sender: displayAddress(sender),
        to: [recipient.email_address],
        cc: [],
        bcc: [],
        subject: body.subject,
        text_body: body.body,
        attachments: body.attachments.map((attachment) => ({
          filename: attachment.filename,
          fileblob: attachment.content_base64,
          mimetype: attachment.content_type,
        })),
      });

      try {
        const result = await capture(
          stream,
          req.mailboxId,
          envelope,
          `web:${randomUUID()}`,
          undefined,
          [recipient.email_address],
        );
        if (result.internalDeliveries !== 1)
          throw new CaptureError("Sandbox recipient unavailable", 550);
        app.log.info(
          {
            event: "web_message_sent",
            senderMailboxId: req.mailboxId,
            recipientMailboxId: recipient.id,
            messageId: result.id,
          },
          "Sandbox message sent",
        );
        return reply.code(201).send({
          id: result.id,
          recipient: {
            id: recipient.id,
            email: recipient.email_address,
          },
          previewUrl: result.previewUrl,
        });
      } catch (error) {
        if (error instanceof CaptureError && error.responseCode === 550)
          throw fail(409, "Sandbox recipient is no longer available");
        throw error;
      }
    },
  );

  /** Reply uses captured data only and never accepts an arbitrary browser target.
   * Prefer active sandbox Reply-To/From addresses, then fall back to the authenticated
   * sandbox account recorded when the original message entered the capture pipeline.
   * No branch performs external delivery.
   */
  app.post(
    "/api/v1/messages/:id/reply",
    {
      preHandler: mailboxAuth,
      bodyLimit: Math.ceil(maxBytes * 1.5) + 65536,
      config: { rateLimit: { max: 30, timeWindow: "1 minute" } },
    },
    async (req, reply) => {
      const { id } = messageParams.parse(req.params);
      const { body, attachments } = replySchema.parse(req.body);
      const original = await getMessage({ mailboxId: req.mailboxId }, id);
      if (!original) throw fail(404, "Message not found");
      if (original.folder !== "inbox")
        throw fail(409, "Only Inbox messages can be replied to");

      const sender = (await pool.query("SELECT id,email_address,first_name,last_name FROM accounts WHERE id=$1 AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>now())", [req.mailboxId])).rows[0];
      if (!sender) throw fail(401, "Sender account unavailable");
      const { recipient, resolution } = await resolvePolicyReply(original, req.mailboxId);

      const references = [
        ...referenceIds(original.references_header),
        ...referenceIds(original.message_id_header),
      ].filter((value, index, all) => all.indexOf(value) === index);
      const quoted = String(original.text_body || "")
        .split(/\r?\n/)
        .map((line) => `> ${line}`)
        .join("\n");
      const context = quoted
        ? `\n\nOn ${original.date_header || original.received_at}, ${original.from_header || original.mail_from} wrote:\n${quoted}`
        : "";
      const subject = replySubject(String(original.subject || ""));
      const { stream, envelope } = await composeApiMessage({
        sender: displayAddress(sender),
        to: [recipient.email_address],
        cc: [],
        bcc: [],
        subject,
        text_body: `${body}${context}`,
        inReplyTo: original.message_id_header || undefined,
        references: references.length ? references : undefined,
        attachments: attachments.map((attachment) => ({
          filename: attachment.filename,
          fileblob: attachment.content_base64,
          mimetype: attachment.content_type,
        })),
      });

      try {
        const result = await capture(
          stream,
          req.mailboxId,
          envelope,
          `web:${randomUUID()}`,
          undefined,
          [recipient.email_address],
        );
        if (result.internalDeliveries !== 1)
          throw new CaptureError("Sandbox recipient unavailable", 550);
        app.log.info(
          {
            event: "web_message_replied",
            senderMailboxId: req.mailboxId,
            recipientMailboxId: recipient.id,
            replyResolution: resolution,
            originalMessageId: original.id,
            messageId: result.id,
          },
          "Sandbox reply sent",
        );
        return reply.code(201).send({
          id: result.id,
          subject,
          recipient: {
            id: recipient.id,
            email: recipient.email_address,
          },
          previewUrl: result.previewUrl,
        });
      } catch (error) {
        if (error instanceof CaptureError && error.responseCode === 550)
          throw fail(409, "Sandbox recipient is no longer available");
        throw error;
      }
    },
  );
}
