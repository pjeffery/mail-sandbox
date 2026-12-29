/**
 * Mailbox-scoped data access used by HTTP routes and retention jobs.
 * Authorization predicates live here as well as in request handlers: a guessed message
 * UUID must never bypass mailbox ownership or a message-specific preview token.
 */
import { createHash } from "node:crypto";
import {
  pool,
  transaction,
} from "./index.js";
import { retireBlobIfUnreferenced } from "./blob-retirement.js";
import { config } from "../../config/src/index.js";
import {
  removeBlob,
  oldBlobKeys,
} from "../../mail/src/storage.js";
/** Callers supply either an authenticated mailbox UUID or a single-message bearer token. */
export type Access = { mailboxId: string } | { previewToken: string };
// Only these two hard-coded SQL fragments are selected dynamically. Access values
// are always separate query parameters; no token or mailbox ID becomes SQL source.
function scope(access: Access) {
  return "mailboxId" in access
    ? { sql: "m.mailbox_id=$1", value: access.mailboxId }
    : { sql: "m.preview_token=$1", value: access.previewToken };
}
/** Fetch an authorized message plus recipient/attachment metadata; null means unavailable.
 * Private routes supply id; public routes locate the message using its unique preview token.
 * The result includes internal storage fields for handlers, which must strip them from JSON.
 */
export async function getMessage(access: Access, id?: string) {
  const s = scope(access),
    args = [s.value];
  if (id) args.push(id);
  const { rows } = await pool.query(
    `SELECT m.* FROM messages m JOIN accounts a ON a.id=m.mailbox_id WHERE ${s.sql} ${id ? "AND m.id=$2" : ""} AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now()) AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))`,
    args,
  );
  if (!rows[0]) return null;
  const m = rows[0];
  const [recipients, attachments] = await Promise.all([
    pool.query(
      "SELECT kind,address,name FROM message_recipients WHERE message_id=$1 ORDER BY id",
      [m.id],
    ),
    pool.query(
      "SELECT id,filename,content_type,content_disposition,content_id,size_bytes FROM attachments WHERE message_id=$1 ORDER BY id",
      [m.id],
    ),
  ]);
  return {
    ...m,
    recipients: recipients.rows,
    attachments: attachments.rows,
    previewUrl: `${config.PUBLIC_BASE_URL}/message/${m.preview_token}`,
  };
}
/** Recheck both message access and attachment membership before returning a storage key. */
export async function getAttachment(
  access: Access,
  id: string,
  attachmentId: string,
) {
  const s = scope(access);
  const { rows } = await pool.query(
    `SELECT t.* FROM attachments t JOIN messages m ON m.id=t.message_id JOIN accounts a ON a.id=m.mailbox_id WHERE ${s.sql} AND m.id=$2 AND t.id=$3 AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now()) AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL))`,
    [s.value, id, attachmentId],
  );
  return rows[0] ?? null;
}
/** Search one authenticated mailbox and return newest-first summaries with pagination.
 * The caller must authenticate the account first. Bodies and raw files are loaded only
 * when the inspector requests a particular message. Message-ID matches may be nonunique.
 * Omitting folder preserves the historical API behaviour of searching the whole mailbox.
 */
export async function listMessages(
  mailboxId: string,
  filter: {
    q: string;
    subject: string;
    from: string;
    to: string;
    page: number;
    limit: number;
    messageId?: string;
    folder?: "inbox" | "sent";
  },
) {
  const args: unknown[] = [mailboxId];
  const clauses = ["m.mailbox_id=$1",
    "EXISTS (SELECT 1 FROM accounts a WHERE a.id=m.mailbox_id AND a.disabled_at IS NULL" +
    " AND (a.expires_at IS NULL OR a.expires_at>now()) AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)))"];
  // Optional filters append parameter placeholders. Repeated ? markers in one
  // expression deliberately refer to the same value (for the combined search field).
  const add = (value: string, sql: string) => {
    if (value) {
      args.push(value);
      clauses.push(sql.replaceAll("?", `$${args.length}`));
    }
  };
  // Treat user-entered % and _ as literal characters, not SQL wildcard operators.
  // The outer % signs implement a case-insensitive substring search via ILIKE.
  const like = (s: string) => (s ? `%${s.replace(/[\\%_]/g, "\\$&")}%` : "");
  add(
    like(filter.q),
    `(m.subject ILIKE ? OR m.from_header ILIKE ? OR EXISTS(SELECT 1 FROM message_recipients r WHERE r.message_id=m.id AND r.address ILIKE ?))`,
  );
  add(like(filter.subject), "m.subject ILIKE ?");
  add(like(filter.from), "m.from_header ILIKE ?");
  add(
    like(filter.to),
    `EXISTS(SELECT 1 FROM message_recipients r WHERE r.message_id=m.id AND r.address ILIKE ?)`,
  );
  add(filter.messageId ?? "", "m.message_id_header = ?");
  add(filter.folder ?? "", "m.folder = ?");
  const where = clauses.join(" AND ");
  const total = Number(
    (await pool.query(`SELECT count(*) FROM messages m WHERE ${where}`, args))
      .rows[0].count,
  );
  const { rows } = await pool.query(
    `SELECT m.id,m.from_header,m.mail_from,m.subject,m.received_at,m.size_bytes,
            m.message_id_header,m.in_reply_to_header,m.references_header,
            m.preview_token,m.folder,m.is_read,m.submission_source,
            COALESCE((SELECT json_agg(json_build_object('kind',r.kind,'address',r.address,'name',r.name)) FROM message_recipients r WHERE r.message_id=m.id),'[]') recipients
     FROM messages m
     WHERE ${where}
     ORDER BY m.received_at DESC,m.id DESC
     LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
    [...args, filter.limit, (filter.page - 1) * filter.limit],
  );
  return {
    messages: rows.map((m) => ({
      ...m,
      previewUrl: `${config.PUBLIC_BASE_URL}/message/${m.preview_token}`,
    })),
    total,
    page: filter.page,
    limit: filter.limit,
  };
}

/** Change read state only inside the authenticated mailbox; null means inaccessible. */
/** Stop a legacy SQL read/delete writer from racing an already admitted
 * native observer. The account SHARE lock serialises with the quiescence
 * account UPDATE lock; the lease SHARE lock then serialises with its CAS.
 * Existing databases without the *pending* shared-lease schema are unchanged.
 * This is a cutover DENIAL, not native projection/read-back support.
 */
async function guardLegacySqlMailboxMutation(db: import("pg").PoolClient,
  mailboxId: string): Promise<void> {
  const schema = await db.query<{ lease: string | null }>(
    "SELECT to_regclass('public.native_imap_observer_leases')::text AS lease");
  if (!schema.rows[0]?.lease) return;
  const initial = await db.query<{namespace_id:string|null}>(
    "SELECT namespace_id FROM accounts WHERE id=$1", [mailboxId]);
  if (!initial.rowCount) return;
  const tenant = initial.rows[0].namespace_id;
  if (tenant) {
    const namespace = await db.query(
      "SELECT id FROM tenant_namespaces WHERE id=$1" +
      " AND disabled_at IS NULL AND deletion_fenced_at IS NULL FOR SHARE",
      [tenant]);
    if (namespace.rowCount !== 1)
      throw new Error("HLP251_SQL_MAILBOX_TENANT_FENCED");
  }
  const account = await db.query(
    "SELECT id FROM accounts WHERE id=$1 AND namespace_id IS NOT DISTINCT FROM $2::uuid" +
    " AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())" +
    " FOR SHARE", [mailboxId,tenant]);
  if (account.rowCount !== 1)
    throw new Error("HLP251_SQL_MAILBOX_NOT_ACTIVE");
  const lease = await db.query<{lease_role:string; live:boolean}>(
    "SELECT lease_role,expires_at>clock_timestamp() AS live" +
    " FROM native_imap_observer_leases" +
    " WHERE mailbox_id=$1 AND folder_name='INBOX' FOR SHARE",[mailboxId]);
  if (lease.rows[0] &&
      (lease.rows[0].lease_role !== "delivery" || lease.rows[0].live !== true))
    throw new Error("HLP251_SQL_WRITER_NATIVE_AUTHORITY_HOLD");
}

export async function markMessageRead(
  mailboxId: string,
  id: string,
  read: boolean,
) {
  return transaction(async db => {
    await guardLegacySqlMailboxMutation(db, mailboxId);
    const { rows } = await db.query(
      "UPDATE messages SET is_read=$3 WHERE mailbox_id=$1 AND id=$2 RETURNING id,is_read,folder",
      [mailboxId, id, read],
    );
    return rows[0] ?? null;
  });
}

/** Delete one owned message, or reset that mailbox when id is omitted.
 * The SQL trigger in migrations/001_initial.sql queues blob keys before cascading
 * metadata deletion. File cleanup happens after the delete commits.
 */
export async function deleteMessages(mailboxId: string, id?: string) {
  const deleted = await transaction(async db => {
    await guardLegacySqlMailboxMutation(db, mailboxId);
    const result = await db.query(
      `DELETE FROM messages WHERE mailbox_id=$1 ${id ? "AND id=$2" : ""}`,
      id ? [mailboxId, id] : [mailboxId],
    );
    return result.rowCount;
  });
  // Production HTTP only commits the durable SQL outbox. A separate cleanup
  // identity reclaims files, so request handlers never need queue DELETE.
  // Preserve eager cleanup for local development and existing test fixtures.
  if (process.env.NODE_ENV !== "production") await collectGarbage();
  return deleted;
}
/** Atomically acknowledge durable cleanup intent and append terminal
 * audit evidence. Both normal GC and the old-file sweep first commit a
 * blob_garbage row, so a crash after unlink is recoverable on the next run.
 * History is never rewritten; the event means confirmed absence, not that
 * this particular worker performed the unlink.
 */
async function finaliseRetainedGarbage(key:string,requireQueued:boolean) {
  return transaction(async db=>{
    const acknowledged=await db.query(
      "DELETE FROM blob_garbage WHERE storage_key=$1 RETURNING storage_key",[key],
    );
    if(requireQueued && !acknowledged.rowCount)return 0;
    const digest=createHash("sha256").update(key).digest("hex");
    await db.query(
      "INSERT INTO tenant_deletion_resource_events"+
      "(operation_id,event_kind,resource_type,observed_count,storage_key_sha256)"+
      " SELECT DISTINCT c.operation_id,'test_blob_gc_finalised','blob',1,$2"+
      " FROM tenant_deletion_blob_cleanup c"+
      " WHERE c.storage_key=$1 AND c.status='retained_referenced'"+
      " AND right(current_database(),5)='_test'"+
      " ON CONFLICT DO NOTHING",
      [key,digest],
    );
    return acknowledged.rowCount??0;
  });
}

/** Retry queued file removals. Remove a queue entry only after its file is gone.
 * If deletion fails, the entry remains for the next cleanup run; missing files are OK.
 */
export async function collectGarbage() {
  // Legacy/imported keys can have multiple message references. Leave
  // queued files intact until the final database reference is removed.
  const { rows } = await pool.query(
    `SELECT q.storage_key FROM blob_garbage q
     WHERE NOT EXISTS (SELECT 1 FROM messages m
                       WHERE m.raw_message=q.storage_key)
       AND NOT EXISTS (SELECT 1 FROM attachments a
                       WHERE a.storage_key=q.storage_key)
       AND NOT EXISTS (SELECT 1 FROM tenant_deletion_legacy_blob_holds h
                       WHERE h.storage_key=q.storage_key)
     LIMIT 10000`,
  );
  let reclaimed=0;
  for (const row of rows) {
    // A privileged legacy preservation insertion takes this SAME key lock.
    // Hold it until physical unlink and queued audit are both completed.
    const key=row.storage_key;
    const coordinator=await pool.connect();
    let held=false,broken=false;
    try {
      await coordinator.query(
        "SELECT pg_advisory_lock(hashtextextended($1::text,921338))",[key],
      );
      held=true;
      const preserved=await coordinator.query(
        "SELECT 1 FROM tenant_deletion_legacy_blob_holds WHERE storage_key=$1",
        [key],
      );
      if(preserved.rowCount)continue;
      const decision=await retireBlobIfUnreferenced(key);
      if(decision!=="retired")continue;
      await removeBlob(key);
      reclaimed += await finaliseRetainedGarbage(key,true);
    } finally {
      if(held){
        try {
          const released=await coordinator.query(
            "SELECT pg_advisory_unlock(hashtextextended($1::text,921338)) AS ok",
            [key],
          );
          if(released.rows[0]?.ok!==true)broken=true;
        }catch{broken=true;}
      }
      coordinator.release(broken);
    }
  }
  return reclaimed;
}
/** Scheduled/CLI retention: expire records, process deletion jobs, then reclaim old orphans. */
export async function cleanup() {
  const inactiveDays = config.MESSAGE_RETENTION_DAYS;
  const removed = await transaction(async (db) => {
    let count = 0;
    if (inactiveDays > 0) {
      const result = await db.query(
        `WITH removed AS (
           DELETE FROM messages m USING accounts a
           WHERE m.mailbox_id=a.id
             AND a.role <> 'platform_admin'
             AND a.retention_exempt = false
             AND NOT EXISTS (
               SELECT 1 FROM tenant_namespaces ns
               WHERE ns.id=a.namespace_id AND ns.deletion_fenced_at IS NOT NULL
             )
             AND GREATEST(a.created_at, COALESCE(a.last_used_at,a.created_at))
                 < now() - ($1::int * interval '1 day')
           RETURNING m.mailbox_id
         ), totals AS (
           SELECT mailbox_id,count(*)::int AS message_count
           FROM removed GROUP BY mailbox_id
         )
         INSERT INTO mailbox_retention_events(mailbox_id,cleared_at,message_count)
         SELECT mailbox_id,now(),message_count FROM totals
         ON CONFLICT (mailbox_id) DO UPDATE SET
           cleared_at=EXCLUDED.cleared_at,
           message_count=EXCLUDED.message_count
         RETURNING message_count`,
        [inactiveDays],
      );
      count = result.rows.reduce(
        (sum: number, row: { message_count: number }) => sum + row.message_count, 0,
      );
    }
    // Explicit account expiration still applies when message-age retention is disabled.
    count +=
      (
        await db.query(
          "DELETE FROM messages WHERE mailbox_id IN (" +
          "SELECT a.id FROM accounts a WHERE a.expires_at<=now()" +
          " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns" +
          " WHERE ns.id=a.namespace_id AND ns.deletion_fenced_at IS NOT NULL))",
        )
      ).rowCount ?? 0;
    await db.query(
      "DELETE FROM sessions s WHERE s.expires_at<=now()" +
      " AND NOT EXISTS (SELECT 1 FROM accounts a JOIN tenant_namespaces ns" +
      " ON ns.id=a.namespace_id WHERE a.id=s.mailbox_id" +
      " AND ns.deletion_fenced_at IS NOT NULL)",
    );
    await db.query(
      "DELETE FROM accounts a WHERE a.expires_at<=now()" +
      " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns" +
      " WHERE ns.id=a.namespace_id AND ns.deletion_fenced_at IS NOT NULL)",
    );
    return count;
  });
  // SQL changes commit first. A filesystem failure cannot restore deleted messages,
  // but the transactional garbage table records which file deletions need retrying.
  const garbage = await collectGarbage();
  let orphans = 0;
  // DATA has a five-minute timeout; 24h grace protects in-flight files.
  // Unattributed historical files must not be swept during Tenant deletion
  // preparation. Take the SAME advisory lock as fence preparation and keep
  // it until the filesystem unlink + durable finalisation have finished.
  // Holding it merely around the SELECT would allow a fence to commit
  // between the check and unlink. Bound the lock to one file at a time.
  for (const key of await oldBlobKeys(new Date(Date.now() - 86400000))) {
    const coordinator=await pool.connect();
    let lockHeld=false;
    let discard=false;
    try {
      await coordinator.query(
        "SELECT pg_advisory_lock(hashtextextended('hlp243-orphan-sweep',243061))",
      );
      lockHeld=true;
      const fencing=await coordinator.query(
        "SELECT EXISTS(SELECT 1 FROM tenant_namespaces" +
        " WHERE deletion_fenced_at IS NOT NULL) AS active",
      );
      if(fencing.rows[0].active)break;
      const used=await coordinator.query(
        "SELECT 1 FROM messages WHERE raw_message=$1" +
        " UNION ALL SELECT 1 FROM attachments WHERE storage_key=$1",
        [key],
      );
      const preserved=await coordinator.query(
        "SELECT 1 FROM tenant_deletion_legacy_blob_holds WHERE storage_key=$1",
        [key],
      );
      if (!used.rowCount && !preserved.rowCount &&
          await retireBlobIfUnreferenced(key,{queueForCleanup:true})==="retired") {
        // Durable queue entry commits before unlink. An interrupted worker
        // can safely retry via collectGarbage().
        await removeBlob(key);
        await finaliseRetainedGarbage(key,true);
        orphans++;
      }
    } finally {
      if(lockHeld) {
        try{
          const unlocked=await coordinator.query(
            "SELECT pg_advisory_unlock(hashtextextended('hlp243-orphan-sweep',243061)) AS ok",
          );
          if(unlocked.rows[0]?.ok!==true)discard=true;
        }catch{discard=true;}
      }
      coordinator.release(discard);
    }
  }
  console.log(
    JSON.stringify({ event: "cleanup", messages: removed, garbage, orphans }),
  );
  return { removed, garbage, orphans };
}