/**
 * Durable capture pipeline shared by the SMTP listener and integration tests.
 *
 * Order matters: stream raw bytes to disk -> parse MIME -> persist attachment files ->
 * commit all metadata in PostgreSQL -> return success to SMTP. Files and SQL cannot
 * share one transaction, so failures require cleanup and careful commit handling.
 */
import {
  Writable,
  type Readable,
} from "node:stream";
import { pipeline } from "node:stream/promises";
import { randomUUID } from "node:crypto";
import {
  simpleParser,
  type Attachment,
} from "mailparser";
import {
  config,
  maxBytes,
} from "../../config/src/index.js";
import {
  pool,
  transaction,
  CommitUncertainError,
} from "../../database/src/index.js";
import { recordSubmissionActivity } from "../../database/src/activity.js";
import { enqueueImapDelivery } from "../../database/src/imap-delivery-outbox.js";
import { resolveLocalRecipients } from "../../database/src/recipient-rules.js";
import { capturePolicy } from "../../database/src/email-policies.js";
import {
  recheckApplicationSubmissionAuthority,
  type ApplicationSubmissionAuthority,
} from "../../database/src/application-submission-keys.js";
import {
  mailboxSenderAuthorised,
  resolveTenantSenderIdentity,
} from "../../database/src/sender-authority.js";
import { token } from "../../shared/src/security.js";
import {
  newKey,
  openBlob,
  readBlob,
  writeBlob,
  copyBlob,
  removeBlob,
  syncDirectory,
} from "./storage.js";
/** An expected rejection with an SMTP reply code; 451 is the default temporary failure. */
export class CaptureError extends Error {
  constructor(
    message: string,
    public responseCode = 451,
  ) {
    super(message);
  }
}
/**
 * Decode MIME without inventing missing text/HTML alternatives or replacing CID links.
 * In capture(), this runs only after the raw stream has passed the byte limit.
 * simpleParser still materializes parsed bodies/attachments in memory: disk streaming
 * bounds incoming data but does not make MIME parsing constant-memory.
 */
export async function parseMime(raw: Buffer | Readable) {
  return simpleParser(raw, {
    skipHtmlToText: true,
    skipTextToHtml: true,
    skipImageLinks: true,
    maxHtmlLengthToParse: maxBytes,
  });
}

/** Derive durable provenance from the existing transport-prefixed session identity. */
function submissionSource(sessionId: string) {
  if (sessionId.startsWith("web:")) return "web";
  if (sessionId.startsWith("api:mail_sandbox:")) return "api:mail_sandbox";
  if (sessionId.startsWith("api:smtp2go:")) return "api:smtp2go";
  return "smtp";
}

/**
 * Preparation ONLY: opt in to transactional, Inbox-only native delivery intent.
 * Read-only production has no such setting. Never writes to Dovecot or starts
 * a native writer; deny unknown modes before allocating any capture blobs.
 */
function nativeInboxOutboxPreparation(): boolean {
  const mode = process.env.HLP274_NATIVE_OUTBOX_CAPTURE_MODE;
  if (mode === undefined || mode === "") return false;
  if (mode !== "PREPARE_INBOX_ONLY") {
    throw new CaptureError("Native delivery capture mode not authorised", 451);
  }
  if (
    process.env.NODE_ENV === "production" &&
    (process.env.HLP274_RELEASE_TICKET !== "HLP-274" ||
      !/^[a-f0-9]{40}$/.test(process.env.HLP274_BUILT_SOURCE_SHA ?? ""))
  ) {
    throw new CaptureError(
      "Native delivery capture release not authorised",
      451,
    );
  }
  return true;
}

/**
 * Capture one authenticated SMTP message; resolves only after durable local persistence.
 *
 * The authenticated mailbox receives the sender-owned Sent copy. Envelope recipients
 * that exactly match active sandbox account email addresses receive independent Inbox
 * copies. Header To/Cc/Bcc values never route mail, and unmatched recipients are metadata
 * only: no DNS lookup, MX connection or external delivery is attempted.
 *
 * Every mailbox copy also records the authenticated submitting account as internal
 * routing provenance. Browser Reply can therefore simulate an application reply even
 * when the visible From address is an application identity rather than a sandbox account.
 *
 * @param stream Raw message bytes, excluding the SMTP DATA terminator.
 * @param mailboxId Account UUID established by SMTP AUTH/API key/session, never inferred from recipients.
 * @param envelope SMTP sender/recipients, kept separately from MIME header addresses.
 * @param sessionId Protocol session identifier used for provenance, capture metadata and logs.
 * @param apiKeyId Optional API-key ID whose revocation must be serialized with capture.
 * @param requiredInternalRecipients Optional addresses that must resolve to active local
 * accounts. Browser compose uses this to fail instead of silently degrading to capture-only.
 * @param applicationAuthority Optional Application/Tenant authority. When present, the
 * authenticated Application credential and Tenant permission are rechecked at commit.
 * @returns Sender capture ID, preview URL, and number of additional internal deliveries.
 */
export async function capture(
  stream: Readable,
  mailboxId: string,
  envelope: { from: string; to: string[] },
  sessionId: string,
  apiKeyId?: string,
  requiredInternalRecipients: string[] = [],
  applicationAuthority?: ApplicationSubmissionAuthority,
) {
  const prepareNativeInbox = nativeInboxOutboxPreparation();
  // Admission check before allocating or writing a single blob. An SMTP
  // session authenticated before a Tenant was fenced can otherwise spend
  // minutes streaming into unreferenced files after deletion preparation.
  // This is NOT the transactional gate: the final account UPDATE and Tenant
  // triggers below still arbitrate a fence that commits during MIME streaming.
  const available = await pool.query(
    "SELECT a.id FROM accounts a" +
      " LEFT JOIN tenant_namespaces n ON n.id=a.namespace_id" +
      " WHERE a.id=$1 AND a.disabled_at IS NULL" +
      " AND (a.expires_at IS NULL OR a.expires_at>now())" +
      " AND (a.namespace_id IS NULL OR (n.id IS NOT NULL" +
      " AND n.disabled_at IS NULL AND n.deletion_fenced_at IS NULL))",
    [mailboxId],
  );
  if (available.rowCount !== 1)
    throw new CaptureError("Mailbox not accepting messages", 451);

  // Track every file created by this attempt so a rejected capture can remove it.
  const keys: string[] = [],
    rawKey = newKey();
  keys.push(rawKey);
  let size = 0;
  try {
    const file = await openBlob(rawKey);
    // Keep draining oversize DATA without retaining further bytes, preserving SMTP framing.
    const limit = new Writable({
      write(chunk: Buffer, _encoding, cb) {
        size += chunk.length;
        if (size > maxBytes) return cb();
        // Delay the stream callback until the write completes. This supplies
        // backpressure: disk speed controls how quickly we consume network input.
        file.writeFile(chunk).then(() => cb(), cb);
      },
    });
    try {
      // The absolute timeout also stops a sender that keeps an idle timeout alive
      // indefinitely by sending tiny chunks. Always close the descriptor below.
      await pipeline(stream, limit, { signal: AbortSignal.timeout(300_000) });
      // fsync requests durable file contents; syncDirectory below covers the filename entry.
      await file.sync();
    } finally {
      await file.close();
    }
    if (size > maxBytes)
      throw new CaptureError("Message exceeds size limit", 552);
    await syncDirectory();
    let mail;
    try {
      mail = await parseMime(readBlob(rawKey));
    } catch {
      throw new CaptureError("Invalid MIME message", 554);
    }
    if (mail.attachments.length > config.MAX_ATTACHMENTS)
      throw new CaptureError("Too many attachments", 552);

    // HLP-138: Tenant-owned submissions may send only as an exact active managed
    // identity inside the authorised Tenant. Ordinary unscoped mailbox clients
    // retain their legacy sender behaviour during the bounded migration period.
    const headerFrom = mail.from?.text ?? "";
    if (applicationAuthority) {
      const [envelopeSender, headerSender] = await Promise.all([
        resolveTenantSenderIdentity(
          applicationAuthority.namespaceId,
          envelope.from,
        ),
        resolveTenantSenderIdentity(
          applicationAuthority.namespaceId,
          headerFrom,
        ),
      ]);
      if (
        !envelopeSender ||
        !headerSender ||
        envelopeSender.captureMailboxId !== mailboxId
      )
        throw new CaptureError("Sender identity is not authorised", 553);
    } else {
      const [envelopeAllowed, headerAllowed] = await Promise.all([
        mailboxSenderAuthorised(mailboxId, envelope.from, {
          allowNullReversePath: true,
        }),
        headerFrom.trim()
          ? mailboxSenderAuthorised(mailboxId, headerFrom)
          : Promise.resolve(true),
      ]);
      if (!envelopeAllowed || !headerAllowed)
        throw new CaptureError("Sender identity is not authorised", 553);
    }

    // SMTP envelope recipients, not message headers, determine internal delivery.
    // Addresses generated by Mail Sandbox are lowercase; normalize client input so
    // ordinary SMTP address case differences do not prevent a local match.
    const recipientAddresses = [
      ...new Set(
        envelope.to
          .map((address) => address.trim().toLowerCase())
          .filter(Boolean),
      ),
    ];
    // Exact active mailbox first, then an explicit administrator-managed
    // local rule. Unmatched recipients remain capture metadata only.
    const recipientRows = await resolveLocalRecipients(recipientAddresses);
    const matchedAddresses = new Set(
      recipientRows.map((row) => row.matched_address.toLowerCase()),
    );
    for (const address of requiredInternalRecipients) {
      if (!matchedAddresses.has(address.trim().toLowerCase()))
        throw new CaptureError("Required sandbox recipient unavailable", 550);
    }
    const recipientMailboxIds = recipientRows
      .map((row) => row.id as string)
      .filter((id) => id !== mailboxId);
    const uniqueRecipientMailboxIds = [...new Set(recipientMailboxIds)];

    type DeliveryAttachment = { id: string; key: string; a: Attachment };
    type Delivery = {
      mailboxId: string;
      id: string;
      preview: string;
      rawKey: string;
      folder: "inbox" | "sent";
      isRead: boolean;
      attachments: DeliveryAttachment[];
    };

    // The authenticated submitter owns the Sent copy. Each matched local recipient
    // receives independent storage so read state, deletion and retention remain mailbox-local.
    const senderAttachments: DeliveryAttachment[] = [];
    for (const a of mail.attachments) {
      const key = await writeBlob(a.content);
      keys.push(key);
      senderAttachments.push({ id: randomUUID(), key, a });
    }
    const deliveries: Delivery[] = [
      {
        mailboxId,
        id: randomUUID(),
        preview: token(),
        rawKey,
        folder: "sent",
        isRead: true,
        attachments: senderAttachments,
      },
    ];
    for (const recipientMailboxId of uniqueRecipientMailboxIds) {
      const deliveryRawKey = await copyBlob(rawKey);
      keys.push(deliveryRawKey);
      const deliveryAttachments: DeliveryAttachment[] = [];
      for (const a of mail.attachments) {
        const key = await writeBlob(a.content);
        keys.push(key);
        deliveryAttachments.push({ id: randomUUID(), key, a });
      }
      deliveries.push({
        mailboxId: recipientMailboxId,
        id: randomUUID(),
        preview: token(),
        rawKey: deliveryRawKey,
        folder: "inbox",
        isRead: false,
        attachments: deliveryAttachments,
      });
    }

    const source = submissionSource(sessionId);
    const referencesHeader = Array.isArray(mail.references)
      ? mail.references.join(" ")
      : (mail.references ?? null);

    await transaction(async (db) => {
      // Lock the submitter for the duration of capture before acquiring shared
      // account locks, preventing concurrent submissions from deadlocking on a
      // later SHARE-to-UPDATE lock upgrade. Rollback also rolls back activity.
      await db.query("UPDATE accounts SET last_used_at=now() WHERE id=$1", [
        mailboxId,
      ]);
      // Lock every selected account against deletion/disable changes until capture commits.
      // A recipient disabled between resolution and commit makes this attempt retryable
      // rather than allowing a new message into a disabled mailbox.
      const targetIds = deliveries.map((delivery) => delivery.mailboxId);
      const accounts = await db.query(
        `SELECT id FROM accounts
         WHERE id=ANY($1::uuid[])
           AND disabled_at IS NULL
           AND (expires_at IS NULL OR expires_at>now())
         FOR SHARE`,
        [targetIds],
      );
      if (accounts.rowCount !== targetIds.length)
        throw new CaptureError("Account unavailable");

      // Serialize API acceptance with revocation; a key revoked while MIME is being
      // parsed must not commit another capture. SMTP callers have no API key.
      if (apiKeyId) {
        const key = await db.query(
          "SELECT id FROM api_keys WHERE id=$1 AND mailbox_id=$2 AND revoked_at IS NULL FOR UPDATE",
          [apiKeyId, mailboxId],
        );
        if (!key.rowCount) throw new CaptureError("API key unavailable", 535);
        await db.query("UPDATE api_keys SET last_used_at=now() WHERE id=$1", [
          apiKeyId,
        ]);
      }

      if (
        applicationAuthority &&
        !(await recheckApplicationSubmissionAuthority(db, applicationAuthority))
      )
        throw new CaptureError(
          "Application submission authority unavailable",
          535,
        );

      const policySnapshot = await capturePolicy(
        db,
        mail.from?.text || "",
        mail.replyTo?.text || "",
        envelope.from,
        mailboxId,
      );
      for (const delivery of deliveries) {
        // raw_message stores the raw blob KEY, not decoded text. Every mailbox has an
        // independent raw key and preview token, while the RFC message bytes are equal.
        await db.query(
          `INSERT INTO messages(
             id,mailbox_id,preview_token,message_id_header,smtp_session_id,
             mail_from,from_header,subject,text_body,html_body,headers,date_header,
             raw_message,size_bytes,folder,is_read,submission_source,
             reply_to_header,in_reply_to_header,references_header,email_policy_snapshot
           ) VALUES(
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21
           )`,
          [
            delivery.id,
            delivery.mailboxId,
            delivery.preview,
            mail.messageId ?? null,
            sessionId,
            envelope.from,
            mail.from?.text ?? "",
            mail.subject ?? "",
            mail.text ?? "",
            mail.html || "",
            JSON.stringify(mail.headerLines),
            mail.date?.toISOString() ?? null,
            delivery.rawKey,
            size,
            delivery.folder,
            delivery.isRead,
            source,
            mail.replyTo?.text ?? null,
            mail.inReplyTo ?? null,
            referencesHeader,
            JSON.stringify(policySnapshot),
          ],
        );
        // SQL intent and the new Inbox copy commit or roll back together.
        // Sent copies are not native Inbox deliveries; no IMAP I/O occurs here.
        if (
          prepareNativeInbox &&
          delivery.folder === "inbox" &&
          !(await enqueueImapDelivery(db, delivery.id, delivery.mailboxId))
        ) {
          throw new CaptureError("Native Inbox outbox conflict", 451);
        }
        // Keep the authenticated submitter separate from application-controlled headers.
        // This relationship is internal-only and supplies the final sandbox Reply fallback.
        await db.query(
          "INSERT INTO message_submission_origins(message_id,mailbox_id) VALUES($1,$2)",
          [delivery.id, mailboxId],
        );
        if (applicationAuthority)
          await db.query(
            `INSERT INTO message_application_submission_origins(
               message_id,consumer_id,namespace_id,credential_id,
               application_credential_id,permission
             ) VALUES($1,$2,$3,$4,$5,$6)`,
            [
              delivery.id,
              applicationAuthority.consumerId,
              applicationAuthority.namespaceId,
              applicationAuthority.credentialSource === "submission"
                ? applicationAuthority.credentialId
                : null,
              applicationAuthority.credentialSource === "application"
                ? applicationAuthority.credentialId
                : null,
              applicationAuthority.permission,
            ],
          );
        // Header addresses describe the message; the envelope describes SMTP recipients.
        // Missing Bcc headers stay missing even if envelope recipients suggest blind copies.
        for (const kind of ["to", "cc", "bcc"] as const) {
          const field = mail[kind];
          for (const group of Array.isArray(field)
            ? field
            : field
              ? [field]
              : [])
            for (const r of group.value)
              await db.query(
                "INSERT INTO message_recipients(message_id,kind,address,name) VALUES($1,$2,$3,$4)",
                [delivery.id, kind, r.address ?? "", r.name ?? ""],
              );
        }
        for (const address of envelope.to)
          await db.query(
            "INSERT INTO message_recipients(message_id,kind,address) VALUES($1,'envelope-recipient',$2)",
            [delivery.id, address],
          );
        for (const { id: aid, key, a } of delivery.attachments)
          await db.query(
            "INSERT INTO attachments(id,message_id,filename,content_type,content_disposition,content_id,size_bytes,storage_key) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            [
              aid,
              delivery.id,
              (a.filename ?? "attachment").slice(0, 255),
              a.contentType,
              a.contentDisposition ?? "attachment",
              a.contentId ?? null,
              a.size,
              key,
            ],
          );
      }

      await recordSubmissionActivity(
        db,
        source,
        uniqueRecipientMailboxIds.length,
      );
    });

    const senderDelivery = deliveries[0];
    console.log(
      JSON.stringify({
        event: "message_accepted",
        mailboxId,
        messageId: senderDelivery.id,
        sizeBytes: size,
        internalDeliveries: deliveries.length - 1,
        submissionSource: source,
        applicationId: applicationAuthority?.consumerId,
        namespaceId: applicationAuthority?.namespaceId,
      }),
    );
    return {
      id: senderDelivery.id,
      previewUrl: `${config.PUBLIC_BASE_URL}/message/${senderDelivery.preview}`,
      internalDeliveries: deliveries.length - 1,
    };
  } catch (error) {
    // A lost COMMIT response may mean the rows committed. Preserve their files;
    // retention later reclaims only confirmed unreferenced blobs.
    if (!(error instanceof CommitUncertainError))
      await Promise.allSettled(keys.map(removeBlob));
    throw error;
  }
}
