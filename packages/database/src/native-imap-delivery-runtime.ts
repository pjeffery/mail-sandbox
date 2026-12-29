/** HLP-274: one-shot, fail-closed, native IMAP outbox coordinator.
 * NO scheduled caller and NO production activation. The only accepted
 * release authority is a signer-verified, opaque native-writer grant.
 * Any uncertain native APPEND is permanently leased for manual review:
 * never retry, never claim "dead", and never allow the old mirror to run.
 */
import {
  randomUUID,
  createPublicKey,
  verify,
} from "node:crypto";
import type {Pool} from "pg";
import {verifySoleOwnerRuntimeRecord} from "./sole-owner-runtime-authority.js";
import {acquireRuntimeOwnership} from "./native-imap-runtime-exclusion.js";
import {withCommittedInactiveDeliveryLease} from
  "./native-imap-inactive-shared-lease.js";
import type {VerifiedMirrorStopWitness} from
  "./native-imap-mirror-stop-proof.js";
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha=/^[a-f0-9]{40}$/;
const scopes=new WeakMap<object,{tenantId:string;mailboxId:string;
  writerId:string;expiresAt:number}>();
export type NativeWriterGrant=Readonly<{kind:"HLP274_NATIVE_WRITER_VERIFIED"}>;
export type NativeReceipt=Readonly<{uid:number;uidValidity:number}>;
export type NativeAppend=(mailboxId:string,raw:Buffer,messageId:string,
  stillOwns:()=>Promise<boolean>)=>Promise<NativeReceipt>;

export function verifyNativeWriterApproval(bytes:Buffer,sig:Buffer,pem:string,
  env:NodeJS.ProcessEnv,now=Date.now()):NativeWriterGrant{
  if(process.versions.node.split(".")[0]!=="24"||
     env.NODE_ENV!=="production"||env.GITHUB_ACTIONS==="true"||
     env.HLP251_NATIVE_SANDBOX_MODE||
     env.HLP274_RELEASE_TICKET!=="HLP-274"||
     !sha.test(env.HLP274_BUILT_SOURCE_SHA??""))
    throw Error("HLP274_NATIVE_WRITER_NOT_AUTHORISED");
  if(bytes.length<120||bytes.length>4096||sig.length!==64)
    throw Error("HLP274_NATIVE_WRITER_SIGNATURE_REQUIRED");
  let key;
  try{key=createPublicKey(pem);}catch{throw Error("HLP274_NATIVE_WRITER_INVALID_KEY");}
  if(key.asymmetricKeyType!=="ed25519"||!verify(null,bytes,key,sig))
    throw Error("HLP274_NATIVE_WRITER_SIGNATURE_REQUIRED");
  let p:Record<string,unknown>;
  try{p=JSON.parse(bytes.toString("utf8")) as Record<string,unknown>;}
  catch{throw Error("HLP274_NATIVE_WRITER_INVALID_RECORD");}
  if(!p||typeof p!=="object"||Array.isArray(p)||
     Object.keys(p).sort().join(",")!==
       ["approvedAt","expiresAt","mailboxId","nonce","purpose","sourceSha","tenantId","writerId"].join(",")||
     p.purpose!==(env.HLP274_NATIVE_WRITER_PROFILE==="EXISTING_STANDALONE_LIVE"
       ? "HLP274_LIVE_NATIVE_WRITER_V1" : "HLP274_SYNTHETIC_NATIVE_WRITER_V1")||
     p.sourceSha!==env.HLP274_BUILT_SOURCE_SHA||
     typeof p.tenantId!=="string"||!uuid.test(p.tenantId)||
     typeof p.mailboxId!=="string"||!uuid.test(p.mailboxId)||
     typeof p.writerId!=="string"||!uuid.test(p.writerId)||
     typeof p.nonce!=="string"||!/^[a-f0-9]{48}$/.test(p.nonce)||
     !Number.isSafeInteger(p.approvedAt)||!Number.isSafeInteger(p.expiresAt)||
     (p.approvedAt as number)>now||(p.approvedAt as number)<now-86400000||
     (p.expiresAt as number)<=now||(p.expiresAt as number)>now+86400000)
    throw Error("HLP274_NATIVE_WRITER_SCOPE_HOLD");
  const grant=Object.freeze({kind:"HLP274_NATIVE_WRITER_VERIFIED"} as const);
  scopes.set(grant,{tenantId:p.tenantId,mailboxId:p.mailboxId,
    writerId:p.writerId,expiresAt:p.expiresAt as number});
  return grant;
}
/** Authenticated sole-owner operational receipt; no fabricated Ed25519 key.
 * Explicitly refuses shared/non-synthetic or a missing exact mailbox scope.
 * Like signed mode, this only creates an opaque, short-lived grant; it never
 * bypasses the unchanged PG owner lock and mirror-stop requirements.
 */
export function verifySoleOwnerNativeWriterApproval(
  bytes:Buffer,env:NodeJS.ProcessEnv,now=Date.now(),
):NativeWriterGrant{
  const p=verifySoleOwnerRuntimeRecord(
    bytes,env,"HLP274_SOLE_OWNER_SYNTHETIC_WRITER_V1",
    ["mailboxId","writerId"],now);
  if(env.HLP274_NATIVE_WRITER_PROFILE!=="EXISTING_STANDALONE_LIVE"||
     !uuid.test(env.HLP274_APPROVED_SYNTHETIC_MAILBOX_ID??"")||
     p.mailboxId!==env.HLP274_APPROVED_SYNTHETIC_MAILBOX_ID||
     typeof p.writerId!=="string"||!uuid.test(p.writerId))
    throw Error("HLP274_SOLE_OWNER_WRITER_MAILBOX_OR_OPERATOR_SCOPE_HOLD");
  const grant=Object.freeze({kind:"HLP274_NATIVE_WRITER_VERIFIED"} as const);
  scopes.set(grant,{tenantId:p.tenantId as string,
    mailboxId:p.mailboxId as string,writerId:p.writerId,
    expiresAt:p.expiresAt as number});
  return grant;
}
function scope(grant:NativeWriterGrant){
  const s=scopes.get(grant);
  if(!s||Date.now()>=s.expiresAt||
     process.env.NODE_ENV!=="production"||
     process.env.GITHUB_ACTIONS==="true")
    throw Error("HLP274_NATIVE_WRITER_GRANT_REQUIRED");
  return s;
}
export function requireNativeWriterScope(grant:NativeWriterGrant){
  return scope(grant);
}
export async function deliverOneNative(
  pg:Pool,grant:NativeWriterGrant,loadRaw:(key:string)=>Promise<Buffer>,
  append:NativeAppend,signedStop?:VerifiedMirrorStopWitness,
  retainedOwnership?:NonNullable<Awaited<ReturnType<typeof acquireRuntimeOwnership>>>,
):Promise<"held"|"empty"|"acknowledged"|"uncertain">{
  const s=scope(grant);
  const ownership=retainedOwnership??await acquireRuntimeOwnership(pg,"native-writer");
  if(!ownership)return "held";
  try{
    // The running old Standalone image is older than this advisory lock.
    // A human/host-runner MUST first prove its container STOPPED. An
    // independent query checks legacy DB sessions as a second defence.
    const old=await pg.query<{active:boolean}>(
      "SELECT EXISTS(SELECT 1 FROM pg_stat_activity"+
      " WHERE datname=current_database() AND application_name='mail-sandbox-imap'"+
      " AND pid<>pg_backend_pid()) AS active");
    if(old.rows[0]?.active)return "held";
    const leased=await withCommittedInactiveDeliveryLease(pg,s.mailboxId,
      s.writerId,async(db,lease)=>{
        const useNativeLock=process.env.NODE_ENV==="production" &&
          process.env.HLP274_RELEASE_TICKET==="HLP-274" &&
          process.env.GITHUB_ACTIONS!=="true" &&
          !process.env.HLP251_NATIVE_SANDBOX_MODE;
        const member=useNativeLock
          ? await db.query(
            "SELECT public.native_imap_lock_active_account($1::uuid) AS tenant_id",
            [s.mailboxId])
          : await db.query(
            "SELECT a.namespace_id AS tenant_id FROM accounts a"+
            " JOIN tenant_namespaces ns ON ns.id=a.namespace_id"+
            " WHERE a.id=$1 AND ns.id=$2 AND a.disabled_at IS NULL"+
            " AND ns.disabled_at IS NULL AND ns.deletion_fenced_at IS NULL"+
            " FOR UPDATE OF a",[s.mailboxId,s.tenantId]);
        if(member.rowCount!==1||member.rows[0]?.tenant_id!==s.tenantId)
          throw Error("HLP274_NATIVE_WRITER_TENANT_HOLD");
        // A claim survives a crash or an ambiguous APPEND acknowledgement.
        // Refuse ANY new delivery for this mailbox until that prior claim
        // is independently reconciled, even if the original lock vanished.
        const unresolved=await db.query(
          "SELECT 1 FROM imap_delivery_outbox WHERE mailbox_id=$1"+
          " AND (state IN ('leased','dead') OR attempts>0 AND state='pending')"+
          " LIMIT 1",[s.mailboxId]);
        if(unresolved.rowCount!==0)return null;
        const jobs=await db.query<{message_id:string;raw_message:string}>(
          "SELECT o.message_id,m.raw_message FROM imap_delivery_outbox o"+
          " JOIN messages m ON m.id=o.message_id AND m.mailbox_id=o.mailbox_id"+
          " WHERE o.mailbox_id=$1 AND o.state='pending' AND o.attempts=0"+
          " AND o.next_attempt_at<=clock_timestamp() ORDER BY o.created_at"+
          " FOR UPDATE OF o SKIP LOCKED LIMIT 1",[s.mailboxId]);
        if(jobs.rowCount!==1)return null;
        const job=jobs.rows[0],claimId=randomUUID();
        // An old mutation tombstone takes precedence over a pending SQL
        // delivery. Never reinstall a message previously expunged by IMAP.
        const expunged=await db.query(
          "SELECT 1 FROM native_imap_expunge_tombstones"+
          " WHERE mailbox_id=$1 AND source_message_id=$2 LIMIT 1",
          [s.mailboxId,job.message_id]);
        if(expunged.rowCount!==0)
          throw Error("HLP274_NATIVE_WRITER_EXPUNGED_MESSAGE_HOLD");
        const changed=await db.query(
          "UPDATE imap_delivery_outbox SET state='leased',attempts=1,"+
          " lease_id=$3,lease_expires_at=clock_timestamp()+interval '10 minutes',"+
          " updated_at=clock_timestamp()"+
          " WHERE message_id=$1 AND mailbox_id=$2 AND state='pending'"+
          " AND attempts=0 RETURNING message_id",
          [job.message_id,s.mailboxId,claimId]);
        if(changed.rowCount!==1)throw Error("HLP274_NATIVE_WRITER_LEASE_LOST");
        return {key:job.raw_message,claimId,messageId:job.message_id,
          epoch:lease.epoch};
      },signedStop,s.tenantId);
    if(leased.status==="held")return "held";
    if(!leased.value)return "empty";
    const job=leased.value;
    let raw:Buffer;
    try{
      raw=await loadRaw(job.key);
      if(raw.length<1||raw.length>20*1024*1024)
        throw Error("HLP274_NATIVE_WRITER_UNSAFE_RAW_SIZE");
    }catch{return "uncertain";} // claim intentionally held: no retry
    // Bind every external I/O boundary to BOTH the retained session-level
    // PG owner lock and the exact mailbox delivery epoch. A lost connection,
    // expired lease or tenant/owner change cannot start another file write.
    const stillOwns=async ():Promise<boolean>=>{
      try{
        if(Date.now()>=s.expiresAt||
           (signedStop&&Date.now()>=signedStop.expiresAt)||
           !await ownership.assertHeld())return false;
        const active=await pg.query(
          "SELECT 1 FROM native_imap_observer_leases"+
          " WHERE mailbox_id=$1 AND folder_name='INBOX'"+
          " AND holder_id=$2 AND fencing_epoch=$3"+
          " AND lease_role='delivery' AND expires_at>clock_timestamp()",
          [s.mailboxId,s.writerId,job.epoch]);
        return active.rowCount===1;
      }catch{return false;}
    };
    if(!await stillOwns())return "uncertain";
    let receipt:NativeReceipt;
    try{
      receipt=await append(s.mailboxId,raw,job.messageId,stillOwns);
      if(!Number.isSafeInteger(receipt.uid)||
         receipt.uid<1||receipt.uid>4294967295||
         !Number.isSafeInteger(receipt.uidValidity)||
         receipt.uidValidity<1||receipt.uidValidity>4294967295)
        return "uncertain";
    }catch{return "uncertain";}
    // Crash/failover may have dropped the PG session while MailKit APPEND
    // finished. Do not turn an unowned native result into a SQL receipt.
    if(!await stillOwns())return "uncertain";
    try{
      const acknowledged=await withCommittedInactiveDeliveryLease(pg,
        s.mailboxId,s.writerId,async(db,lease)=>{
          if(lease.epoch!==job.epoch)return false;
          const r=await db.query(
            "UPDATE imap_delivery_outbox SET state='acknowledged',"+
            " lease_id=NULL,lease_expires_at=NULL,acknowledged_at=clock_timestamp(),"+
            " native_uidvalidity=$3,native_uid=$4,updated_at=clock_timestamp()"+
            " WHERE message_id=$1 AND mailbox_id=$2 AND state='leased'"+
            " AND lease_id=$5 AND attempts=1 RETURNING message_id",
            [job.messageId,s.mailboxId,receipt.uidValidity,
              receipt.uid,job.claimId]);
          return r.rowCount===1;
        },signedStop,s.tenantId);
      return acknowledged.status==="committed"&&acknowledged.value
        ? "acknowledged":"uncertain";
    }catch{return "uncertain";}
  }finally{
    // A broken owner session must not obscure the deliberate uncertain
    // delivery outcome. The DB connection will be discarded by release().
    if(!retainedOwnership)await ownership.release().catch(()=>{});
  }
}
