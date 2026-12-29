/**
 * Disabled-by-default durable IMAP delivery journal for HLP-251.
 *
 * No service imports or schedules these functions yet. Mail Sandbox SQL/blobs
 * remain authoritative for capture/raw MIME. The eventual writer MUST verify
 * Dovecot's existing message UUID correlation before writing or acking, so a
 * crash after Maildir delivery and before SQL acknowledgement cannot duplicate
 * a message. Never identify messages using client-supplied Message-ID.
 */
import type {
  PoolClient,
} from "pg";
import {
  renewInactiveMailboxLease,
} from "./native-imap-inactive-shared-lease.js";
import type {
  MailboxLease,
} from "./native-imap-inactive-shared-lease.js";
import { pool } from "./index.js";
import { assertReceiptMatchesClaim } from "./native-imap-uid-receipt.js";
import type { VerifiedNativeInboxReceipt } from "./native-imap-uid-receipt.js";

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
function assertUuid(value: string) {
  if (!uuid.test(value)) throw new Error("Invalid native delivery UUID");
}
export type ImapDeliveryClaim = {
  message_id: string;
  mailbox_id: string;
  lease_id: string;
  attempts: number;
};
/** Called only INSIDE the message capture transaction after its final mailbox copy is inserted. */
export async function enqueueImapDelivery(
  db: PoolClient, messageId: string, mailboxId: string,
): Promise<boolean> {
  assertUuid(messageId);
  assertUuid(mailboxId);
  const { rowCount } = await db.query(
    `INSERT INTO imap_delivery_outbox(message_id,mailbox_id)
      SELECT m.id,m.mailbox_id FROM messages m
       WHERE m.id=$1 AND m.mailbox_id=$2
      ON CONFLICT (message_id) DO NOTHING`,
    [messageId, mailboxId],
  );
  return rowCount === 1;
}
/** Atomically lease only currently live, owned mailbox copies. No external I/O under SQL lock. */
export async function claimImapDeliveries(
  leaseId: string, limit = 25, seconds = 90,
): Promise<ImapDeliveryClaim[]> {
  assertUuid(leaseId);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 50 ||
      !Number.isSafeInteger(seconds) || seconds < 15 || seconds > 300)
    throw new Error("Unsafe native IMAP claim bounds");
  const { rows } = await pool.query<ImapDeliveryClaim>(
    `WITH eligible AS (
       SELECT o.message_id
         FROM imap_delivery_outbox o
         JOIN messages m ON m.id=o.message_id AND m.mailbox_id=o.mailbox_id
         JOIN accounts a ON a.id=m.mailbox_id
        WHERE o.state IN ('pending','leased')
          AND o.next_attempt_at<=now()
          AND (o.lease_expires_at IS NULL OR o.lease_expires_at<now())
          AND a.disabled_at IS NULL
          AND (a.expires_at IS NULL OR a.expires_at>now())
          AND NOT EXISTS (
            SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id
              AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
        ORDER BY o.next_attempt_at, o.created_at, o.message_id
        FOR UPDATE OF o SKIP LOCKED
        LIMIT $1
     )
     UPDATE imap_delivery_outbox o
        SET state='leased', lease_id=$2,
            lease_expires_at=now()+($3::int * interval '1 second'),
            attempts=o.attempts+1, updated_at=now()
       FROM eligible e WHERE e.message_id=o.message_id
     RETURNING o.message_id,o.mailbox_id,o.lease_id,o.attempts`,
    [limit, leaseId, seconds],
  );
  return rows;
}
/** Only call after checking the actual mailbox/folder UID and immutable message UUID.
 * The SQL acknowledgement is not proof that Dovecot was updated.
 */
export async function acknowledgeVerifiedImapDelivery(
  claim: ImapDeliveryClaim, receipt: VerifiedNativeInboxReceipt,
): Promise<boolean> {
  assertUuid(claim.message_id);
  assertUuid(claim.mailbox_id);
  assertUuid(claim.lease_id);
  assertReceiptMatchesClaim(claim, receipt);
  const { rowCount } = await pool.query(
    `UPDATE imap_delivery_outbox
        SET state='acknowledged',lease_id=NULL,lease_expires_at=NULL,
            native_uidvalidity=$4,native_uid=$5,
            acknowledged_at=now(),updated_at=now(),last_error_code=NULL
      WHERE message_id=$1 AND mailbox_id=$2 AND lease_id=$3
        AND state='leased' AND lease_expires_at>now()
        AND EXISTS (
          SELECT 1 FROM messages m JOIN accounts a ON a.id=m.mailbox_id
           WHERE m.id=$1 AND m.mailbox_id=$2
             AND a.disabled_at IS NULL
             AND (a.expires_at IS NULL OR a.expires_at>now())
             AND NOT EXISTS (
               SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id
                 AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))
        )`,
    [claim.message_id,claim.mailbox_id,claim.lease_id,receipt.uidValidity,receipt.uid],
  );
  return rowCount === 1;
}
/** Retry only the exact lease holder. Never overwrite another worker's lease. */
export async function releaseImapDelivery(
  claim: ImapDeliveryClaim, errorCode: string, retrySeconds = 30,
): Promise<boolean> {
  assertUuid(claim.message_id);
  assertUuid(claim.mailbox_id);
  assertUuid(claim.lease_id);
  if (!/^[A-Z][A-Z0-9_]{0,63}$/.test(errorCode) ||
      !Number.isSafeInteger(retrySeconds) || retrySeconds < 1 || retrySeconds > 3600)
    throw new Error("Unsafe native IMAP retry parameters");
  const { rowCount } = await pool.query(
    `UPDATE imap_delivery_outbox
        SET state='pending',lease_id=NULL,lease_expires_at=NULL,
            next_attempt_at=now()+($4::int * interval '1 second'),
            last_error_code=$5,updated_at=now()
      WHERE message_id=$1 AND mailbox_id=$2 AND lease_id=$3
        AND state='leased'`,
    [claim.message_id,claim.mailbox_id,claim.lease_id,retrySeconds,errorCode],
  );
  return rowCount === 1;
}

/**
 * Dormant fenced outbound acknowledgement. Caller must already be executing
 * the actual isolated native delivery under withInactiveMailboxLease, not just
 * holding an outbox row lease. This UPDATE participates in the SAME commit.
 * An unknown external acknowledgement still requires native re-observation.
 */
export async function acknowledgeFencedImapDeliveryInTransaction(
  db:PoolClient,claim:ImapDeliveryClaim,receipt:VerifiedNativeInboxReceipt,
  lease:MailboxLease,
):Promise<boolean>{
  assertUuid(claim.message_id);
  assertUuid(claim.mailbox_id);
  assertUuid(claim.lease_id);
  assertReceiptMatchesClaim(claim,receipt);
  if(lease.role!=="delivery" || lease.mailboxId!==claim.mailbox_id ||
     !await renewInactiveMailboxLease(db,lease))return false;
  const result=await db.query(
    "UPDATE imap_delivery_outbox SET state='acknowledged',"+
    " lease_id=NULL,lease_expires_at=NULL,native_uidvalidity=$4,native_uid=$5,"+
    " acknowledged_at=clock_timestamp(),updated_at=clock_timestamp(),"+
    " last_error_code=NULL WHERE message_id=$1 AND mailbox_id=$2"+
    " AND lease_id=$3 AND state='leased' AND lease_expires_at>clock_timestamp()"+
    " AND EXISTS (SELECT 1 FROM messages m JOIN accounts a ON a.id=m.mailbox_id"+
    " WHERE m.id=$1 AND m.mailbox_id=$2 AND a.disabled_at IS NULL"+
    " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
    " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id"+
    " AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)))",
    [claim.message_id,claim.mailbox_id,claim.lease_id,receipt.uidValidity,receipt.uid]);
  return result.rowCount===1;
}
