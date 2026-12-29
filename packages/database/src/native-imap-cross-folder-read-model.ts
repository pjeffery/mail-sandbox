/**
 * HLP-251: isolated, read-only, multi-folder native projection for the ACTUAL
 * Fastify/React route seam. The SQL projection is durable but is NOT native
 * attestation: the caller's independently authenticated MailKit observer and
 * accepted cross-folder writer must populate it. This module cannot activate
 * on the shared service and never writes IMAP, folders, messages or leases.
 */
import type {
  Pool,
  PoolClient,
} from "pg";
import type {getMessage} from "./messages.js";
import {nativeProductionApiReadSelected} from "./native-imap-production-api-mode.js";
import {config} from "../../config/src/index.js";
import {
  requireVerifiedPilotTenant,
  type NativePilotReadGrant,
} from "./native-imap-pilot-read-grant.js";

const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const folderPattern=/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
export type NativeReadFilter=Readonly<{
  q:string;subject:string;from:string;to:string;
  page:number;limit:number;messageId?:string;folder?:string;
}>;
type ProjectionCopy=Readonly<{
  source_message_id:string;folder_name:string;uid:string;
  mime_sha256:string;flags:string[];uidvalidity:string;
  received_at:Date;id:string;subject:string;from_header:string;
  mail_from:string;size_bytes:number;message_id_header:string|null;
  in_reply_to_header:string|null;references_header:string|null;
  preview_token:string;submission_source:string|null;
  recipients:Array<{kind:string;address:string;name:string}>;
}>;
type NativeCopy=Omit<ProjectionCopy,"uid"> & Readonly<{
  uid:number;uidValidity:number;is_read:boolean;folder:string;
}>;

function gate(grant?:NativePilotReadGrant):string|null{
  if(grant)return requireVerifiedPilotTenant(grant);
  // Reads still require active observer lease plus a verified QRESYNC
  // checkpoint and witness receipt for EVERY folder in snapshot().
  if(nativeProductionApiReadSelected())return null;
  if(process.env.NODE_ENV!=="test" ||
     process.env.GITHUB_ACTIONS!=="true" ||
     process.env.HLP251_NATIVE_SANDBOX_MODE!=="isolated" ||
     process.env.HLP251_NATIVE_API_READ_CUTOVER!=="1" ||
     process.versions.node.split(".")[0]!=="24" ||
     process.env.TEST_DATABASE_URL!==process.env.DATABASE_URL)
    throw Error("HLP251_NATIVE_API_CUTOVER_NOT_AUTHORISED");
  const u=new URL(process.env.TEST_DATABASE_URL??"");
  if(u.protocol!=="postgresql:" || u.hostname!=="127.0.0.1" ||
     !/^\d{2,5}$/.test(u.port) ||
     !/^\/hlp251_[a-z0-9_]*_test$/.test(u.pathname))
    throw Error("HLP251_NATIVE_API_CUTOVER_NONDISPOSABLE_DB");
  return null;
}
export function canonicalNativeFolder(name:string):string{
  const value=name==="inbox"?"INBOX":name==="sent"?"Sent":name;
  if(!folderPattern.test(value)||value.includes("..")||value.includes("//")||
     value.endsWith("/")||
     (/^inbox(?:\/|$)/i.test(value)&&!/^INBOX(?:\/|$)/.test(value)))
    throw Error("HLP251_NATIVE_API_INVALID_FOLDER");
  return value;
}
async function snapshot<T>(pool:Pool, mailboxId:string,
  action:(db:PoolClient,copies:readonly NativeCopy[])=>Promise<T>,
  grant?:NativePilotReadGrant):Promise<T>{
  const pilotTenant=gate(grant);
  if(!uuid.test(mailboxId))throw Error("HLP251_NATIVE_API_INVALID_OWNER");
  const db=await pool.connect();
  try{
    await db.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const owner=await db.query(
      "SELECT a.id FROM accounts a WHERE a.id=$1 AND a.disabled_at IS NULL"+
      " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
      " AND NOT EXISTS(SELECT 1 FROM tenant_namespaces n WHERE n.id=a.namespace_id"+
      " AND (n.disabled_at IS NOT NULL OR n.deletion_fenced_at IS NOT NULL))"+
      (pilotTenant?" AND a.namespace_id=$2::uuid":""),
      pilotTenant?[mailboxId,pilotTenant]:[mailboxId]);
    if(owner.rowCount!==1)throw Error("HLP251_NATIVE_API_OWNER_INACTIVE");
    // INBOX is the ONE mailbox-wide sentinel for all native folders.
    const lease=await db.query<{fencing_epoch:string}>(
      "SELECT fencing_epoch::text FROM native_imap_observer_leases"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX' AND lease_role='observer'"+
      " AND expires_at>clock_timestamp()",[mailboxId]);
    if(lease.rowCount!==1)throw Error("HLP251_NATIVE_API_OBSERVER_FENCE_HELD");
    const epoch=lease.rows[0].fencing_epoch;
    // A cursor without a matching witnessed QRESYNC receipt is NOT safe to
    // expose. Check EVERY folder, including empty ones, before reading copies.
    const cursors=await db.query<{
      folder_name:string;uidvalidity:string;observed_sequence:string;
      checkpoint_folder:string|null;checkpoint_validity:string|null;
      checkpoint_sequence:string|null;checkpoint_epoch:string|null;
      nonce:string|null;
    }>(
      "SELECT c.folder_name,c.uidvalidity::text,c.observed_sequence::text,"+
      " q.folder_name AS checkpoint_folder,q.uidvalidity::text AS checkpoint_validity,"+
      " q.observed_sequence::text AS checkpoint_sequence,"+
      " q.fencing_epoch::text AS checkpoint_epoch,r.nonce"+
      " FROM native_imap_observation_cursors c"+
      " LEFT JOIN native_imap_qresync_checkpoints q ON"+
      " q.mailbox_id=c.mailbox_id AND q.folder_name=c.folder_name"+
      " LEFT JOIN native_imap_witness_receipts r ON"+
      " r.mailbox_id=q.mailbox_id AND r.folder_name=q.folder_name"+
      " AND r.observer_id=q.observer_id AND r.nonce=q.receipt_nonce"+
      " AND r.fencing_epoch=q.fencing_epoch AND r.payload_sha256=q.receipt_sha256"+
      " WHERE c.mailbox_id=$1 ORDER BY c.folder_name",[mailboxId]);
    if(!cursors.rowCount)throw Error("HLP251_NATIVE_API_NO_WITNESSED_FOLDERS");
    const folders=new Map<string,number>();
    for(const c of cursors.rows){
      if(canonicalNativeFolder(c.folder_name)!==c.folder_name ||
         !c.checkpoint_folder || !c.nonce ||
         c.uidvalidity!==c.checkpoint_validity ||
         c.observed_sequence!==c.checkpoint_sequence ||
         c.checkpoint_epoch!==epoch)
        throw Error("HLP251_NATIVE_API_STALE_OR_UNWITNESSED_FOLDER");
      const validity=Number(c.uidvalidity);
      if(!Number.isSafeInteger(validity)||validity<1||validity>4294967295)
        throw Error("HLP251_NATIVE_API_INVALID_UIDVALIDITY");
      folders.set(c.folder_name,validity);
    }
    // Use LEFT JOIN, then refuse *any* lost SQL ownership. An INNER JOIN
    // could silently hide orphaned native copies from the browser.
    const projected=await db.query<ProjectionCopy>(
      "SELECT p.source_message_id,p.folder_name,p.uid::text,p.mime_sha256,"+
      " p.flags,c.uidvalidity::text,m.id,m.subject,m.from_header,m.mail_from,"+
      " m.received_at,m.size_bytes,m.message_id_header,m.in_reply_to_header,"+
      " m.references_header,m.preview_token,m.submission_source,"+
      " COALESCE((SELECT json_agg(json_build_object('kind',r.kind,'address',r.address,"+
      " 'name',r.name)) FROM message_recipients r WHERE r.message_id=m.id),'[]') recipients"+
      " FROM native_imap_projection_copies p"+
      " JOIN native_imap_observation_cursors c ON"+
      " c.mailbox_id=p.mailbox_id AND c.folder_name=p.folder_name"+
      " LEFT JOIN messages m ON m.id=p.source_message_id AND m.mailbox_id=p.mailbox_id"+
      " WHERE p.mailbox_id=$1 ORDER BY p.folder_name,p.uid",
      [mailboxId]);
    if((projected.rowCount??0)>10000)
      throw Error("HLP251_NATIVE_API_UNSAFE_PROJECTION_SIZE");
    const tombs=await db.query<{folder_name:string;source_message_id:string;uid:string}>(
      "SELECT folder_name,source_message_id,uid::text FROM native_imap_expunge_tombstones"+
      " WHERE mailbox_id=$1",[mailboxId]);
    const tombSet=new Set(tombs.rows.map(t=>t.folder_name+":"+t.source_message_id));
    const copies:NativeCopy[]=[];
    for(const c of projected.rows){
      if(!c.id || c.id!==c.source_message_id ||
         !folders.has(c.folder_name) ||
         tombSet.has(c.folder_name+":"+c.source_message_id) ||
         !/^[a-f0-9]{64}$/.test(c.mime_sha256) || !Array.isArray(c.flags))
        throw Error("HLP251_NATIVE_API_UNOWNED_OR_EXPUNGED_COPY");
      const uid=Number(c.uid);
      if(!Number.isSafeInteger(uid)||uid<1||uid>4294967295)
        throw Error("HLP251_NATIVE_API_INVALID_UID");
      copies.push({...c,uid,uidValidity:folders.get(c.folder_name)!,
        folder:c.folder_name==="INBOX"?"inbox":
          c.folder_name==="Sent"?"sent":c.folder_name,
        is_read:c.flags.includes("\\Seen")});
    }
    const result=await action(db,copies);
    await db.query("COMMIT");
    return result;
  }catch(e){
    await db.query("ROLLBACK").catch(()=>{});
    throw e;
  }finally{db.release();}
}
function matches(c:NativeCopy,f:NativeReadFilter):boolean{
  if(f.folder && c.folder_name!==canonicalNativeFolder(f.folder))return false;
  const contains=(value:string,query:string)=>value.toLowerCase().includes(query.toLowerCase());
  if(f.subject&&!contains(c.subject,f.subject))return false;
  if(f.from&&!contains(c.from_header,f.from))return false;
  if(f.to&&!c.recipients.some(r=>contains(r.address,f.to)))return false;
  if(f.messageId && c.message_id_header!==f.messageId)return false;
  if(f.q&&!([c.subject,c.from_header].some(x=>contains(x,f.q))||
    c.recipients.some(r=>contains(r.address,f.q))))return false;
  return true;
}
/** Folder discovery shares the same verified snapshot and observer epoch
 * as message lists. Disabled or unwitnessed native folders never leak names.
 */
export async function readIsolatedNativeFolders(
  pool:Pool,mailboxId:string,grant?:NativePilotReadGrant,
):
  Promise<{folders:string[];source:"native_imap"}>{
  return snapshot(pool,mailboxId,async(db)=>{
    const r=await db.query<{folder_name:string}>(
      "SELECT folder_name FROM native_imap_observation_cursors"+
      " WHERE mailbox_id=$1 ORDER BY folder_name",[mailboxId]);
    return {folders:r.rows.map(row=>row.folder_name==="INBOX"?"inbox":
      row.folder_name==="Sent"?"sent":row.folder_name),
      source:"native_imap" as const};
  },grant);
}
/** Server-selected mailbox identity, never a client-supplied tenant parameter. */
export async function readIsolatedNativeMailboxPage(
  pool:Pool,mailboxId:string,filter:NativeReadFilter,grant?:NativePilotReadGrant,
):Promise<{messages:unknown[];total:number;page:number;limit:number;source:"native_imap"}>{
  if(!Number.isSafeInteger(filter.page)||filter.page<1||
     !Number.isSafeInteger(filter.limit)||filter.limit<1||filter.limit>100)
    throw Error("HLP251_NATIVE_API_BAD_PAGINATION");
  if(filter.folder)canonicalNativeFolder(filter.folder);
  return snapshot(pool,mailboxId,async(_db,copies)=>{
    const selected=copies.filter(c=>matches(c,filter))
      .sort((a,b)=>b.received_at.getTime()-a.received_at.getTime()||
        b.id.localeCompare(a.id));
    const page=selected.slice((filter.page-1)*filter.limit,filter.page*filter.limit);
    return {messages:page.map(c=>({
      id:c.id,from_header:c.from_header,mail_from:c.mail_from,subject:c.subject,
      received_at:c.received_at,size_bytes:c.size_bytes,
      message_id_header:c.message_id_header,in_reply_to_header:c.in_reply_to_header,
      references_header:c.references_header,preview_token:c.preview_token,
      folder:c.folder,is_read:c.is_read,submission_source:c.submission_source,
      recipients:c.recipients,uid:c.uid,uidValidity:c.uidValidity,flags:c.flags,
    })),total:selected.length,page:filter.page,limit:filter.limit,
      source:"native_imap" as const};
  },grant);
}
/** Details must be from the same durable native membership and SQL snapshot.
 * Never change SQL is_read as a side effect of opening a native message.
 */
export async function readIsolatedNativeMessage(
  pool:Pool,mailboxId:string,messageId:string,grant?:NativePilotReadGrant,
):Promise<NonNullable<Awaited<ReturnType<typeof getMessage>>>|null>{
  if(!uuid.test(messageId))throw Error("HLP251_NATIVE_API_INVALID_MESSAGE");
  return snapshot(pool,mailboxId,async(db,copies)=>{
    const owned=copies.filter(c=>c.id===messageId);
    if(owned.length===0)return null;
    // One message can have copies in more than one Dovecot folder (COPY).
    // Without a selected copy identity, details must not guess which Seen flag
    // is authoritative.
    if(owned.length!==1)throw Error("HLP251_NATIVE_API_AMBIGUOUS_COPY");
    const copy=owned[0];
    const m=await db.query(
      "SELECT m.* FROM messages m WHERE m.id=$1 AND m.mailbox_id=$2",
      [messageId,mailboxId]);
    if(m.rowCount!==1)throw Error("HLP251_NATIVE_API_SOURCE_DISAPPEARED");
    const [recipients,attachments]=await Promise.all([
      db.query("SELECT kind,address,name FROM message_recipients WHERE message_id=$1 ORDER BY id",[messageId]),
      db.query("SELECT id,filename,content_type,content_disposition,content_id,size_bytes"+
        " FROM attachments WHERE message_id=$1 ORDER BY id",[messageId]),
    ]);
    return {...m.rows[0],folder:copy.folder,is_read:copy.is_read,
      authority:"native_imap",previewUrl:`${config.PUBLIC_BASE_URL}/message/${m.rows[0].preview_token}`,
      uid:copy.uid,uidValidity:copy.uidValidity,flags:copy.flags,
      recipients:recipients.rows,attachments:attachments.rows};
  },grant);
}
