/** Compose only in-memory MIME. No transport, path loading or URL fetching. */
import MailComposer from "nodemailer/lib/mail-composer/index.js";
import addressparser from "nodemailer/lib/addressparser/index.js";
import { z } from "zod";
import {
  config,
  maxBytes,
} from "../../config/src/index.js";

const line = z
  .string()
  .max(1000)
  .refine((v) => !/[\r\n\0]/.test(v));
const address = line.min(1).refine((v) => {
  const parsed = addressparser(v);
  return (
    parsed.length === 1 &&
    "address" in parsed[0] &&
    z.email().safeParse(parsed[0].address).success
  );
}, "Expected one email address, optionally with a display name");
const base64 = z
  .string()
  .max(Math.ceil(maxBytes / 3) * 4)
  .refine(
    (v) =>
      v.length % 4 === 0 &&
      /^[A-Za-z0-9+/]*={0,2}$/.test(v) &&
      Buffer.from(v, "base64").toString("base64") === v,
    "Invalid base64",
  );
const mimeType = z
  .string()
  .max(200)
  .regex(/^[\w!#$&^.+-]+\/[\w!#$&^.+-]+$/);
const filename = z
  .string()
  .min(1)
  .max(255)
  .refine((v) => !/[\r\n\0]/.test(v));

/**
 * Provider-neutral message model used after an HTTP payload adapter has validated
 * and normalized its provider-specific request shape. Browser compose also uses it.
 */
export type ApiMessage = {
  sender: string;
  tenantRef?: string;
  replyTo?: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  text_body?: string;
  html_body?: string;
  inReplyTo?: string;
  references?: string[];
  attachments: Array<{
    filename: string;
    fileblob: string;
    mimetype: string;
  }>;
};

const smtp2goAttachment = z
  .object({
    filename,
    fileblob: base64,
    mimetype: mimeType.default("application/octet-stream"),
  })
  .strict();

/** Existing SMTP2GO-compatible request shape. */
export const smtp2goSendSchema = z
  .object({
    api_key: z.string().max(512).optional(),
    sender: address,
    to: z.array(address).min(1).max(100),
    cc: z.array(address).max(100).default([]),
    bcc: z.array(address).max(100).default([]),
    subject: line.default(""),
    text_body: z.string().max(maxBytes).optional(),
    html_body: z.string().max(maxBytes).optional(),
    attachments: z
      .array(smtp2goAttachment)
      .max(config.MAX_ATTACHMENTS)
      .default([]),
  })
  .strict()
  .refine(
    (v) => Boolean(v.text_body || v.html_body),
    "A message body is required",
  );

// Backward-compatible export for existing callers/tests.
export const sendSchema = smtp2goSendSchema;

const nativeAttachment = z
  .object({
    filename,
    content_base64: base64,
    content_type: mimeType.default("application/octet-stream"),
  })
  .strict();

/** Mail Sandbox-owned request shape. It is deliberately not named after a provider. */
export const nativeSendSchema = z
  .object({
    tenant_ref: z.string().trim().min(1).max(200).optional(),
    from: address,
    reply_to: address.optional(),
    to: z.array(address).min(1).max(100),
    cc: z.array(address).max(100).default([]),
    bcc: z.array(address).max(100).default([]),
    subject: line.default(""),
    text: z.string().max(maxBytes).optional(),
    html: z.string().max(maxBytes).optional(),
    attachments: z
      .array(nativeAttachment)
      .max(config.MAX_ATTACHMENTS)
      .default([]),
  })
  .strict()
  .refine((v) => Boolean(v.text || v.html), "A message body is required");

export function normalizeSmtp2go(
  data: z.infer<typeof smtp2goSendSchema>,
): ApiMessage {
  return {
    sender: data.sender,
    to: data.to,
    cc: data.cc,
    bcc: data.bcc,
    subject: data.subject,
    text_body: data.text_body,
    html_body: data.html_body,
    attachments: data.attachments,
  };
}

export function normalizeNative(
  data: z.infer<typeof nativeSendSchema>,
): ApiMessage {
  return {
    sender: data.from,
    tenantRef: data.tenant_ref,
    replyTo: data.reply_to,
    to: data.to,
    cc: data.cc,
    bcc: data.bcc,
    subject: data.subject,
    text_body: data.text,
    html_body: data.html,
    attachments: data.attachments.map((attachment) => ({
      filename: attachment.filename,
      fileblob: attachment.content_base64,
      mimetype: attachment.content_type,
    })),
  };
}

export async function composeApiMessage(data: ApiMessage) {
  const mime = new MailComposer({
    from: data.sender,
    replyTo: data.replyTo,
    to: data.to,
    cc: data.cc,
    bcc: data.bcc,
    subject: data.subject,
    text: data.text_body,
    html: data.html_body,
    inReplyTo: data.inReplyTo,
    references: data.references,
    disableFileAccess: true,
    disableUrlAccess: true,
    attachments: data.attachments.map((a) => ({
      filename: a.filename,
      content: Buffer.from(a.fileblob, "base64"),
      contentType: a.mimetype,
    })),
  }).compile();
  // getEnvelope retains Bcc recipients; composed MIME omits the Bcc header.
  const envelope = mime.getEnvelope();
  if (!envelope.from) throw new Error("Missing composed sender");
  return {
    stream: mime.createReadStream(),
    envelope: { from: envelope.from, to: envelope.to },
  };
}
