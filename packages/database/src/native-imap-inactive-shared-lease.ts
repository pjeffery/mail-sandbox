/**
 * HLP-251 inactive shared mailbox lease adapter.
 * Deliberately has no runtime caller: pending migrations and live mirror remain
 * unchanged. The owner transaction prevents observer/delivery overlap.
 * External Maildir I/O cannot be made atomic by a SQL lease: callers must
 * prove exclusive operation and reconcile uncertain native acknowledgements.
 */
import type {
  Pool,
  PoolClient,
} from "pg";
import {
  requireVerifiedMirrorStopWitness,
  type VerifiedMirrorStopWitness,
} from "./native-imap-mirror-stop-proof.js";

export type MailboxRole = "observer" | "delivery";
export type MailboxLease = Readonly<{
  mailboxId: string;
  holderId: string;
  epoch: number;
  role: MailboxRole;
}>;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
function check(mailboxId:string,holderId:string):void {
  if(!uuid.test(mailboxId)||!uuid.test(holderId))
    throw Error("INVALID_MAILBOX_LEASE_ID");
}
export async function claimInactiveMailboxLease(
  db:PoolClient, mailboxId:string, holderId:string, role:MailboxRole,
):Promise<MailboxLease|null>{
  check(mailboxId,holderId);
  if(role!=="observer"&&role!=="delivery")throw Error("INVALID_MAILBOX_ROLE");
  // Caller owns BEGIN / COMMIT. Lock the account before the lease in every
  // role's acquisition path so takeover and tenant deletion cannot interleave.
  const nativeProduction=process.env.NODE_ENV==="production" &&
    process.env.HLP274_RELEASE_TICKET==="HLP-274" &&
    process.env.GITHUB_ACTIONS!=="true" &&
    !process.env.HLP251_NATIVE_SANDBOX_MODE;
  const owner=await db.query(
    nativeProduction
      ? "SELECT public.native_imap_lock_active_account($1::uuid) AS tenant_id"
      : "SELECT a.id FROM accounts a WHERE a.id=$1 AND a.disabled_at IS NULL"+
    " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
    " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id"+
    " AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)) FOR UPDATE",
    [mailboxId]);
  if(owner.rowCount!==1||
     (nativeProduction && owner.rows[0]?.tenant_id==null))return null;
  const result=await db.query<{fencing_epoch:string}>(
    "INSERT INTO native_imap_observer_leases"+
    " (mailbox_id,folder_name,fencing_epoch,holder_id,lease_role,expires_at)"+
    " VALUES($1,'INBOX',1,$2,$3,clock_timestamp()+interval '30 seconds')"+
    " ON CONFLICT (mailbox_id,folder_name) DO UPDATE SET"+
    " fencing_epoch=CASE WHEN native_imap_observer_leases.expires_at<=clock_timestamp()"+
    " THEN native_imap_observer_leases.fencing_epoch+1"+
    " ELSE native_imap_observer_leases.fencing_epoch END,"+
    " holder_id=EXCLUDED.holder_id,lease_role=EXCLUDED.lease_role,"+
    " acquired_at=clock_timestamp(),expires_at=EXCLUDED.expires_at"+
    " WHERE (native_imap_observer_leases.holder_id=EXCLUDED.holder_id"+
    " AND native_imap_observer_leases.lease_role=EXCLUDED.lease_role"+
    " AND native_imap_observer_leases.expires_at>clock_timestamp())"+
    " OR (native_imap_observer_leases.lease_role='quiesced'"+
    " AND EXCLUDED.lease_role='observer'"+
    " AND native_imap_observer_leases.expires_at<=clock_timestamp())"+
    " OR (native_imap_observer_leases.lease_role='observer'"+
    " AND EXCLUDED.lease_role='observer'"+
    " AND native_imap_observer_leases.expires_at<=clock_timestamp())"+
    " RETURNING fencing_epoch",
    [mailboxId,holderId,role]);
  if(result.rowCount!==1)return null;
  const epoch=Number(result.rows[0].fencing_epoch);
  if(!Number.isSafeInteger(epoch)||epoch<1)throw Error("UNSAFE_MAILBOX_EPOCH");
  return {mailboxId,holderId,epoch,role};
}
export async function renewInactiveMailboxLease(
  db:PoolClient,lease:MailboxLease,
):Promise<boolean>{
  check(lease.mailboxId,lease.holderId);
  if(!Number.isSafeInteger(lease.epoch)||lease.epoch<1 ||
     (lease.role!=="observer"&&lease.role!=="delivery"))
    throw Error("INVALID_MAILBOX_LEASE");
  // Caller should use this inside a transaction immediately before commit.
  const result=await db.query(
    "UPDATE native_imap_observer_leases SET expires_at=clock_timestamp()+interval '30 seconds'"+
    " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
    " AND fencing_epoch=$3 AND lease_role=$4 AND expires_at>clock_timestamp()"+
    " AND EXISTS (SELECT 1 FROM accounts a WHERE a.id=$1"+
    " AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
    " AND NOT EXISTS (SELECT 1 FROM tenant_namespaces ns WHERE ns.id=a.namespace_id"+
    " AND (ns.disabled_at IS NOT NULL OR ns.deletion_fenced_at IS NOT NULL)))"+
    " RETURNING fencing_epoch",
    [lease.mailboxId,lease.holderId,lease.epoch,lease.role]);
  return result.rowCount===1;
}
export async function withInactiveMailboxLease<T>(
  pool:Pool, mailboxId:string,holderId:string,role:MailboxRole,
  action:(db:PoolClient,lease:MailboxLease)=>Promise<T>,
):Promise<{status:"held"}|{status:"committed";value:T;lease:MailboxLease}>{
  const db=await pool.connect();
  try {
    await db.query("BEGIN");
    const lease=await claimInactiveMailboxLease(db,mailboxId,holderId,role);
    if(!lease){await db.query("ROLLBACK");return {status:"held"};}
    const value=await action(db,lease);
    if(!await renewInactiveMailboxLease(db,lease)){
      await db.query("ROLLBACK");return {status:"held"};
    }
    await db.query("COMMIT");
    return {status:"committed",value,lease};
  }catch(error){await db.query("ROLLBACK");throw error;}
  finally{db.release();}
}

/**
 * CI-only graceful handover. Real production quiescence additionally needs an
 * independent native-ack/worker witness; these caller booleans grant no such
 * authority. Pending 068's outbox trigger serialises enqueue/state changes
 * on the same mailbox lease row before this CAS can commit.
 */
export type InactiveDeliveryDrain=Readonly<{
  mailboxId:string;
  holderId:string;
  epoch:number;
  schedulerDrained:true;
  nativeAcknowledgementsNotApplicable:true;
}>;
function assertIsolatedQuiescence():void{
  if(process.env.GITHUB_ACTIONS!=="true"||
     process.env.NODE_ENV!=="test"||
     process.env.HLP251_NATIVE_SANDBOX_MODE!=="isolated"||
     process.env.HLP251_RUN_MUTATION_SQL!=="1")
    throw Error("HLP251_DELIVERY_QUIESCENCE_PRODUCTION_DISABLED");
}
async function quiesceOneInTransaction(
  db:PoolClient,proof:InactiveDeliveryDrain,
):Promise<boolean>{
  check(proof.mailboxId,proof.holderId);
  if(!Number.isSafeInteger(proof.epoch)||proof.epoch<1||
     proof.schedulerDrained!==true||
     proof.nativeAcknowledgementsNotApplicable!==true)return false;
  // Lock the namespace FIRST to conflict with concurrent disable/delete.
  // Recheck membership under the account lock to reject namespace reassignment.
  const membership=await db.query<{namespace_id:string|null}>(
    "SELECT namespace_id FROM accounts WHERE id=$1",[proof.mailboxId]);
  if(membership.rowCount!==1)return false;
  const namespaceId=membership.rows[0].namespace_id;
  if(namespaceId){
    const tenant=await db.query(
      "SELECT id FROM tenant_namespaces WHERE id=$1"+
      " AND disabled_at IS NULL AND deletion_fenced_at IS NULL FOR SHARE",
      [namespaceId]);
    if(tenant.rowCount!==1)return false;
  }
  const account=await db.query(
    "SELECT id FROM accounts WHERE id=$1 AND namespace_id IS NOT DISTINCT FROM $2::uuid"+
    " AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())"+
    " FOR UPDATE",[proof.mailboxId,namespaceId]);
  if(account.rowCount!==1)return false;
  // Serialise with every pending outbox producer/claim (068's trigger
  // takes FOR SHARE on this same row before modifying an outbox row).
  const lease=await db.query(
    "SELECT mailbox_id FROM native_imap_observer_leases"+
    " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
    " AND fencing_epoch=$3 AND lease_role='delivery'"+
    " AND expires_at>clock_timestamp() FOR UPDATE",
    [proof.mailboxId,proof.holderId,proof.epoch]);
  if(lease.rowCount!==1)return false;
  // This is a fresh READ COMMITTED statement AFTER the lease row is locked.
  const pending=await db.query(
    "SELECT 1 FROM imap_delivery_outbox WHERE mailbox_id=$1"+
    " AND state<>'acknowledged' LIMIT 1",[proof.mailboxId]);
  if(pending.rowCount!==0)return false;
  const moved=await db.query(
    "UPDATE native_imap_observer_leases SET"+
    " lease_role='quiesced',expires_at=clock_timestamp()"+
    " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
    " AND fencing_epoch=$3 AND lease_role='delivery'"+
    " AND expires_at>clock_timestamp() RETURNING mailbox_id",
    [proof.mailboxId,proof.holderId,proof.epoch]);
  return moved.rowCount===1;
}
export async function quiesceInactiveDeliveryMailbox(
  pool:Pool,proof:InactiveDeliveryDrain,
):Promise<"quiesced"|"held">{
  assertIsolatedQuiescence();
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    if(!await quiesceOneInTransaction(db,proof)){
      await db.query("ROLLBACK");return "held";
    }
    await db.query("COMMIT");
    return "quiesced";
  }catch(error){await db.query("ROLLBACK").catch(()=>{});throw error;}
  finally{db.release();}
}
/**
 * One transaction for a fully drained scheduler's mailbox cohort. No partial
 * committed quiescence when a later mailbox is held or a pre-commit fault is
 * injected. A lost COMMIT acknowledgement remains an operator HOLD, NEVER
 * evidence that a retry or automatic handover is safe.
 */
export async function quiesceInactiveDeliveryBatch(
  pool:Pool,proofs:readonly InactiveDeliveryDrain[],
  beforeCommit?:()=>Promise<void>,
):Promise<"quiesced"|"held">{
  assertIsolatedQuiescence();
  if(proofs.length===0)return "quiesced";
  const keys=new Set<string>();
  for(const p of proofs){
    check(p.mailboxId,p.holderId);
    if(keys.has(p.mailboxId))return "held";
    keys.add(p.mailboxId);
  }
  // Stable ordering protects concurrent batch shutdowns from lock inversion.
  const ordered=[...proofs].sort((a,b)=>a.mailboxId.localeCompare(b.mailboxId));
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    for(const proof of ordered){
      if(!await quiesceOneInTransaction(db,proof)){
        await db.query("ROLLBACK");return "held";
      }
    }
    if(beforeCommit)await beforeCommit();
    await db.query("COMMIT");
    return "quiesced";
  }catch(error){await db.query("ROLLBACK").catch(()=>{});throw error;}
  finally{db.release();}
}

/**
 * External Maildir I/O requires a DURABLE delivery claim committed BEFORE
 * any filesystem mutation. The second transaction holds the same row lock
 * across I/O. If the process crashes, that transaction rolls back but the
 * earlier committed delivery row survives; after expiry neither a new
 * delivery owner nor an observer can take it without explicit reconciliation.
 *
 * The legacy withInactiveMailboxLease remains SQL-only (e.g. observer).
 */
export async function withCommittedInactiveDeliveryLease<T>(
  pool:Pool,mailboxId:string,holderId:string,
  action:(db:PoolClient,lease:MailboxLease)=>Promise<T>,
  signedStop?:VerifiedMirrorStopWitness,tenantId?:string,
):Promise<{status:"held"}|{status:"committed";value:T;lease:MailboxLease}>{
  const production=process.env.NODE_ENV==="production"&&
    process.env.HLP274_RELEASE_TICKET==="HLP-274"&&
    process.env.GITHUB_ACTIONS!=="true"&&
    !process.env.HLP251_NATIVE_SANDBOX_MODE;
  const claimed=production
    ? await claimNativeDeliveryAfterMirrorStop(pool,mailboxId,holderId,signedStop,tenantId)
    : await withInactiveMailboxLease(pool,mailboxId,holderId,
        "delivery",async(_db,lease)=>lease);
  if(claimed.status==="held")return {status:"held"};
  const lease=claimed.lease;
  const db=await pool.connect();
  try{
    await db.query("BEGIN");
    if(!await renewInactiveMailboxLease(db,lease)){
      await db.query("ROLLBACK");return {status:"held"};
    }
    const value=await action(db,lease);
    if(!await renewInactiveMailboxLease(db,lease)){
      await db.query("ROLLBACK");return {status:"held"};
    }
    await db.query("COMMIT");
    return {status:"committed",value,lease};
  }catch(error){
    await db.query("ROLLBACK");
    throw error;
  }finally{db.release();}
}

/** The first native writer must inherit an existing quiesced mirror epoch.
 * Never allow a new row or expired delivery row to substitute for a witnessed
 * stopped mirror. Reentry by the SAME still-live holder is allowed only while
 * the original signed stop witness remains valid.
 */
export async function claimNativeDeliveryAfterMirrorStop(
  pool:Pool,mailboxId:string,holderId:string,
  signedStop?:VerifiedMirrorStopWitness,tenantId?:string,
):Promise<{status:"held"}|{status:"committed";value:MailboxLease;lease:MailboxLease}>{
  check(mailboxId,holderId);
  if(!tenantId||!uuid.test(tenantId))
    throw Error("HLP274_NATIVE_TAKEOVER_TENANT_SCOPE_REQUIRED");
  if(!tenantId||!uuid.test(tenantId))
    throw Error("HLP274_NATIVE_TAKEOVER_TENANT_SCOPE_REQUIRED");
  const stop=requireVerifiedMirrorStopWitness(signedStop!);
  if(process.env.NODE_ENV!=="production"||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE)
    throw Error("HLP274_NATIVE_TAKEOVER_RUNTIME_DISABLED");
  const db=await pool.connect();
  let committing=false,discard=false;
  try{
    await db.query("BEGIN");
    await db.query("SET LOCAL statement_timeout = '5s'");
    await db.query("SET LOCAL lock_timeout = '1500ms'");
    const owner=await db.query<{tenant_id:string|null}>(
      "SELECT public.native_imap_lock_active_account($1::uuid) AS tenant_id",
      [mailboxId]);
    if(owner.rowCount!==1||owner.rows[0]?.tenant_id!==tenantId){
      await db.query("ROLLBACK");return {status:"held"};
    }
    const previous=await db.query<{fencing_epoch:string;lease_role:string;
      holder_id:string;expired:boolean;acquired_ms:string}>(
      "SELECT fencing_epoch::text,lease_role,holder_id,"+
      " (expires_at<=clock_timestamp()) AS expired,"+
      " (extract(epoch from acquired_at)*1000)::bigint::text AS acquired_ms"+
      " FROM native_imap_observer_leases WHERE mailbox_id=$1"+
      " AND folder_name='INBOX' FOR UPDATE",[mailboxId]);
    if(previous.rowCount!==1){await db.query("ROLLBACK");return {status:"held"};}
    const row=previous.rows[0];
    const oldEpoch=Number(row.fencing_epoch);
    if(!Number.isSafeInteger(oldEpoch)||oldEpoch<1){
      await db.query("ROLLBACK");return {status:"held"};
    }
    const again=row.lease_role==="delivery"&&row.holder_id===holderId&&
      !row.expired;
    const first=row.lease_role==="quiesced"&&row.expired&&
      stop.capturedAt>=Number(row.acquired_ms);
    if(!again&&!first){await db.query("ROLLBACK");return {status:"held"};}
    const pending=await db.query(
      "SELECT 1 FROM imap_delivery_outbox WHERE mailbox_id=$1"+
      " AND state<>'acknowledged' LIMIT 1",[mailboxId]);
    if(first&&pending.rowCount){await db.query("ROLLBACK");return {status:"held"};}
    if(Date.now()>=stop.expiresAt){
      await db.query("ROLLBACK");return {status:"held"};
    }
    const nextEpoch=first?oldEpoch+1:oldEpoch;
    if(!Number.isSafeInteger(nextEpoch)){
      await db.query("ROLLBACK");return {status:"held"};
    }
    const updated=await db.query(
      "UPDATE native_imap_observer_leases SET"+
      " lease_role='delivery',holder_id=$2,fencing_epoch=$3,"+
      " acquired_at=clock_timestamp(),"+
      " expires_at=clock_timestamp()+interval '30 seconds'"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX'"+
      " AND fencing_epoch=$4 AND lease_role=$5 AND holder_id=$6"+
      " RETURNING fencing_epoch",[mailboxId,holderId,nextEpoch,oldEpoch,
        row.lease_role,row.holder_id]);
    if(updated.rowCount!==1){await db.query("ROLLBACK");return {status:"held"};}
    committing=true;await db.query("COMMIT");
    const lease:MailboxLease={mailboxId,holderId,epoch:nextEpoch,role:"delivery"};
    return {status:"committed",value:lease,lease};
  }catch(error){
    discard=true;
    if(!committing)await db.query("ROLLBACK").catch(()=>{});
    if(committing)throw Error("HLP274_NATIVE_TAKEOVER_COMMIT_UNKNOWN_HOLD",{cause:error});
    throw error;
  }finally{db.release(discard);}
}
