/**
 * HLP-274: atomically admit externally signed cross-folder witness receipts.
 * No source signing, projection writes, message mutations or IMAP I/O here.
 * Requires an independently verified exact MailKit capture and the narrow
 * NOLOGIN native observer SQL identity with schema-owner lock function.
 */
import type {
  Pool,
  PoolClient,
} from "pg";
import {
  assertVerifiedCrossFolderBatch,
  type VerifiedCrossFolderBatch,
} from "./native-imap-cross-folder-witness.js";

export async function admitNativeSignedReceipts(
  pool:Pool,proof:VerifiedCrossFolderBatch,
):Promise<"admitted"|"held">{
  if(process.versions.node.split(".")[0]!=="24"||
     process.env.NODE_ENV!=="production"||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.HLP274_NATIVE_OBSERVER_SQL_ADMISSION!=="SIGNED_RECEIPTS_ONLY"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE)
    throw Error("HLP274_SIGNED_RECEIPT_ADMISSION_DISABLED");
  const b=assertVerifiedCrossFolderBatch(proof);
  if(!b||!Number.isSafeInteger(b.epoch)||b.epoch<1||
     !Array.isArray(b.witnesses)||b.witnesses.length<1||
     b.witnesses.length>128||
     new Set(b.witnesses.map(w=>w.folder)).size!==b.witnesses.length||
     !b.witnesses.some(w=>w.folder==="INBOX"))
    throw Error("HLP274_SIGNED_RECEIPT_SCOPE_HOLD");
  const db:PoolClient=await pool.connect();
  let done=false,discard=false;
  try{
    await db.query("BEGIN");
    await db.query("SET LOCAL statement_timeout = '5s'");
    await db.query("SET LOCAL lock_timeout = '1500ms'");
    const role=await db.query<{principal:string;login:string}>(
      "SELECT current_user AS principal,session_user AS login");
    if(role.rows[0]?.principal!=="mail_sandbox_native_observer"||
       role.rows[0]?.login!=="mail_sandbox_native_observer_login"){
      await db.query("ROLLBACK");done=true;return "held";
    }
    const owner=await db.query<{tenant_id:string|null}>(
      "SELECT public.native_imap_lock_active_account($1::uuid) AS tenant_id",
      [b.mailboxId]);
    if(owner.rowCount!==1||owner.rows[0].tenant_id!==b.tenantId){
      await db.query("ROLLBACK");done=true;return "held";
    }
    const lease=await db.query(
      "SELECT 1 FROM public.native_imap_observer_leases"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
      " AND fencing_epoch=$3 AND lease_role='observer'"+
      " AND expires_at>clock_timestamp() FOR UPDATE",
      [b.mailboxId,b.observerId,b.epoch]);
    if(lease.rowCount!==1){
      await db.query("ROLLBACK");done=true;return "held";
    }
    const unsettled=await db.query(
      "SELECT 1 FROM public.imap_delivery_outbox"+
      " WHERE mailbox_id=$1 AND state<>'acknowledged' LIMIT 1",
      [b.mailboxId]);
    if(unsettled.rowCount){
      await db.query("ROLLBACK");done=true;return "held";
    }
    for(const w of b.witnesses){
      if(!/^[a-f0-9]{48}$/.test(w.nonce)||
         !/^[a-f0-9]{64}$/.test(w.digest)){
        await db.query("ROLLBACK");done=true;return "held";
      }
      await db.query(
        "INSERT INTO public.native_imap_witness_receipts"+
        " (mailbox_id,folder_name,observer_id,nonce,fencing_epoch,payload_sha256)"+
        " VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
        [b.mailboxId,w.folder,b.observerId,w.nonce,b.epoch,w.digest]);
      const exact=await db.query(
        "SELECT 1 FROM public.native_imap_witness_receipts"+
        " WHERE mailbox_id=$1 AND folder_name=$2 AND observer_id=$3"+
        " AND nonce=$4 AND fencing_epoch=$5 AND payload_sha256=$6",
        [b.mailboxId,w.folder,b.observerId,w.nonce,b.epoch,w.digest]);
      if(exact.rowCount!==1){
        await db.query("ROLLBACK");done=true;return "held";
      }
    }
    const final=await db.query(
      "SELECT 1 FROM public.native_imap_observer_leases"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
      " AND fencing_epoch=$3 AND lease_role='observer'"+
      " AND expires_at>clock_timestamp() FOR UPDATE",
      [b.mailboxId,b.observerId,b.epoch]);
    if(final.rowCount!==1){
      await db.query("ROLLBACK");done=true;return "held";
    }
    await db.query("COMMIT");done=true;
    return "admitted";
  }catch(error){
    try{if(!done)await db.query("ROLLBACK");}
    catch{discard=true;}
    throw error;
  }finally{db.release(discard);}
}
