/**
 * HLP-274 production CANDIDATE: signed MailKit/QRESYNC receipts, exact
 * SQL+blob ownership and entire cross-folder projection in ONE transaction.
 * This is not a live activation or a signer: the caller must first bind the
 * independent Ed25519 witness to a real certificate-pinned MailKit capture.
 * All failures, including ambiguous COMMIT, fail closed.
 */
import type {Pool} from "pg";
import {createHash} from "node:crypto";
import {
  assertVerifiedCrossFolderBatch,
  type VerifiedCrossFolderBatch,
} from "./native-imap-cross-folder-witness.js";
import {
  planCrossFolderObservation,
  type FolderObservation,
  type FolderState,
  type ProvenTransfer,
  type ProvenAppend,
} from "./native-imap-cross-folder-observer.js";

const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const nonce=/^[a-f0-9]{48}$/;
const sha=/^[a-f0-9]{64}$/;
const decimal=/^[1-9][0-9]*$/;
const MAX=18446744073709551615n;
export type FolderWitnessRef=Readonly<{
  folder:string;nonce:string;digest:string;
  previousModseq:string;highestModseq:string;
}>;
export type CrossFolderBatch=Readonly<{
  mailboxId:string;tenantId:string;observerId:string;epoch:number;
  owned:readonly {messageId:string;mimeSha256:string}[];
  observations:readonly FolderObservation[];
  witnesses:readonly FolderWitnessRef[];
  transfers:readonly ProvenTransfer[];
  appends:readonly ProvenAppend[];
}>;
function guard():void{
  if(process.env.NODE_ENV!=="production"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.HLP274_NATIVE_OBSERVER_SQL_ADMISSION!==
       "SIGNED_ATOMIC_PROJECTION"||
     process.versions.node.split(".")[0]!=="24")
    throw Error("HLP274_PRODUCTION_PROJECTION_DISABLED");
}
function validCounter(n:string):boolean {
  return decimal.test(n)&&n.length<=20&&BigInt(n)<=MAX;
}
function safeBatch(b:CrossFolderBatch):boolean{
  if(!uuid.test(b.mailboxId)||!uuid.test(b.tenantId)||
     !uuid.test(b.observerId)||!Number.isSafeInteger(b.epoch)||b.epoch<1||
     b.observations.length!==b.witnesses.length ||
     b.observations.length===0||b.observations.length>128 ||
     new Set(b.witnesses.map(w=>w.folder)).size!==b.witnesses.length)return false;
  const expected=new Set(b.observations.map(o=>o.folder));
  return b.witnesses.every(w=>expected.has(w.folder)&&
    nonce.test(w.nonce)&&sha.test(w.digest)&&
    validCounter(w.previousModseq)&&validCounter(w.highestModseq)&&
    BigInt(w.highestModseq)>=BigInt(w.previousModseq));
}
type CursorRow={folder_name:string;uidvalidity:string;observed_sequence:string};
type CopyRow={folder_name:string;source_message_id:string;uid:string;
  mime_sha256:string;flags:string[]};
type TombRow={folder_name:string;source_message_id:string;uid:string;
  uidvalidity:string;observed_sequence:string};
export async function persistProductionCrossFolderBatch(
  pool:Pool,proof:VerifiedCrossFolderBatch,
  loadRaw:(key:string)=>Promise<Buffer>,
):Promise<"initialised"|"updated"|"unchanged"|"held">{
  guard();
  // Only a cryptographically checked, immutable proof object from the
  // separate witness boundary is eligible for transactional admission.
  const b=assertVerifiedCrossFolderBatch(proof);
  if(!safeBatch(b)||b.owned.length>128||typeof loadRaw!=="function")return "held";
  const db=await pool.connect();
  let committing=false;
  let discard=false;
  try{
    await db.query("BEGIN");
    await db.query("SET LOCAL statement_timeout = '30s'");
    await db.query("SET LOCAL lock_timeout = '1500ms'");
    const role=await db.query<{principal:string;login:string}>(
      "SELECT current_user AS principal,session_user AS login");
    if(role.rows[0]?.principal!=="mail_sandbox_native_observer"||
       role.rows[0]?.login!=="mail_sandbox_native_observer_login"){
      await db.query("ROLLBACK");return "held";
    }
    // SECURITY DEFINER verifies the independently authenticated native
    // session_user, takes the tenant->account lock and holds both to COMMIT.
    const owner=await db.query<{tenant_id:string|null}>(
      "SELECT public.native_imap_lock_active_account($1::uuid) AS tenant_id",
      [b.mailboxId]);
    if(owner.rowCount!==1||owner.rows[0]?.tenant_id!==b.tenantId){
      await db.query("ROLLBACK");return "held";
    }
    // One INBOX sentinel fences all folders; no per-folder lease takeover.
    const lease=await db.query(
      "SELECT 1 FROM native_imap_observer_leases"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
      " AND fencing_epoch=$3 AND lease_role='observer'"+
      " AND expires_at>clock_timestamp() FOR UPDATE",
      [b.mailboxId,b.observerId,b.epoch]);
    if(lease.rowCount!==1){await db.query("ROLLBACK");return "held";}
    const unsettled=await db.query(
      "SELECT 1 FROM imap_delivery_outbox WHERE mailbox_id=$1"+
      " AND state<>'acknowledged' LIMIT 1",[b.mailboxId]);
    if(unsettled.rowCount){await db.query("ROLLBACK");return "held";}

    // The signed receipt, cursor, copies, mutation ledger, tombstones and
    // checkpoint must all survive or all roll back. No earlier admission COMMIT.
    for(const w of b.witnesses){
      await db.query(
        "INSERT INTO native_imap_witness_receipts"+
        " (mailbox_id,folder_name,observer_id,nonce,fencing_epoch,payload_sha256)"+
        " VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
        [b.mailboxId,w.folder,b.observerId,w.nonce,b.epoch,w.digest]);
      const receipt=await db.query(
        "SELECT 1 FROM native_imap_witness_receipts"+
        " WHERE mailbox_id=$1 AND folder_name=$2 AND observer_id=$3"+
        " AND nonce=$4 AND payload_sha256=$5 AND fencing_epoch=$6",
        [b.mailboxId,w.folder,b.observerId,w.nonce,w.digest,b.epoch]);
      if(receipt.rowCount!==1){await db.query("ROLLBACK");return "held";}
    }
    const cursors=await db.query<CursorRow>(
      "SELECT folder_name,uidvalidity::text,observed_sequence::text"+
      " FROM native_imap_observation_cursors WHERE mailbox_id=$1"+
      " ORDER BY folder_name FOR UPDATE",[b.mailboxId]);
    const copyRows=await db.query<CopyRow>(
      "SELECT folder_name,source_message_id,uid::text,mime_sha256,flags"+
      " FROM native_imap_projection_copies WHERE mailbox_id=$1",
      [b.mailboxId]);
    const tombRows=await db.query<TombRow>(
      "SELECT folder_name,source_message_id,uid::text,"+
      " uidvalidity::text,observed_sequence::text"+
      " FROM native_imap_expunge_tombstones WHERE mailbox_id=$1",[b.mailboxId]);
    const previous:FolderState[]=cursors.rows.map(c=>({
      folder:c.folder_name,uidValidity:Number(c.uidvalidity),
      sequence:Number(c.observed_sequence),
      copies:copyRows.rows.filter(r=>r.folder_name===c.folder_name).map(r=>({
        messageId:r.source_message_id,uid:Number(r.uid),
        mimeSha256:r.mime_sha256,flags:r.flags,
      })),
      tombstones:tombRows.rows.filter(r=>r.folder_name===c.folder_name).map(t=>({
        messageId:t.source_message_id,uid:Number(t.uid),
        uidValidity:Number(t.uidvalidity),sequence:Number(t.observed_sequence),
      })),
    }));
    if(copyRows.rows.length!==previous.reduce((n,p)=>n+p.copies.length,0)||
       tombRows.rows.length!==previous.reduce((n,p)=>n+p.tombstones.length,0)){
      await db.query("ROLLBACK");return "held";
    }
    // Compare the actual immutable original MIME blob against every signed
    // native MIME digest while holding tenant, account and sentinel locks.
    // A source-labelled digest, unverified key or absent blob is NOT evidence.
    const unique=new Set(b.owned.map(o=>o.messageId));
    if(unique.size!==b.owned.length){
      await db.query("ROLLBACK");return "held";
    }
    const ownership=await db.query<{id:string;raw_message:string}>(
      "SELECT message_id AS id,raw_key AS raw_message"+
      " FROM public.native_imap_lock_owned_originals($1::uuid,$2::uuid[])",
      [b.mailboxId,b.owned.map(x=>x.messageId)]);
    if(ownership.rowCount!==b.owned.length){
      await db.query("ROLLBACK");return "held";
    }
    const keys=new Map(ownership.rows.map(o=>[o.id,o.raw_message]));
    for(const owned of b.owned){
      const key=keys.get(owned.messageId);
      if(typeof key!=="string"||key.length<1||key.length>1024){
        await db.query("ROLLBACK");return "held";
      }
      const raw=await loadRaw(key);
      if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>20_000_000||
         createHash("sha256").update(raw).digest("hex")!==owned.mimeSha256){
        await db.query("ROLLBACK");return "held";
      }
    }
    const plan=planCrossFolderObservation(b.mailboxId,b.owned,previous,
      b.observations,b.transfers,b.appends);
    if(plan.status==="held"){await db.query("ROLLBACK");return "held";}
    const old=new Map(previous.map(p=>[p.folder,p]));
    for(const state of plan.folders){
      const w=b.witnesses.find(x=>x.folder===state.folder)!;
      const prior=old.get(state.folder);
      const q=await db.query<{uidvalidity:string;observed_sequence:string;
        highest_modseq:string;observer_id:string;receipt_nonce:string;
        receipt_sha256:string;fencing_epoch:string}>(
        "SELECT uidvalidity::text,observed_sequence::text,"+
        " highest_modseq::text,observer_id,receipt_nonce,receipt_sha256,"+
        " fencing_epoch::text FROM native_imap_qresync_checkpoints"+
        " WHERE mailbox_id=$1 AND folder_name=$2 FOR UPDATE",
        [b.mailboxId,state.folder]);
      if(q.rowCount!==Number(Boolean(prior))){
        await db.query("ROLLBACK");return "held";
      }
      if(prior){
        const oldCheckpoint=q.rows[0];
        if(Number(oldCheckpoint.uidvalidity)!==state.uidValidity||
           Number(oldCheckpoint.observed_sequence)!==prior.sequence||
           oldCheckpoint.fencing_epoch!==String(b.epoch)){
          await db.query("ROLLBACK");return "held";
        }
        if(plan.status==="unchanged"){
          if(prior.sequence!==state.sequence ||
             oldCheckpoint.highest_modseq!==w.highestModseq ||
             oldCheckpoint.receipt_nonce!==w.nonce ||
             oldCheckpoint.receipt_sha256!==w.digest ||
             oldCheckpoint.observer_id!==b.observerId){
            await db.query("ROLLBACK");return "held";
          }
          continue;
        }
        if(state.sequence===prior.sequence){
          // Mixed unchanged/changed folder batch. No new receipt or update
          // for the unchanged folder; exact checkpoint replay is required.
          if(oldCheckpoint.highest_modseq!==w.highestModseq ||
             oldCheckpoint.receipt_nonce!==w.nonce ||
             oldCheckpoint.receipt_sha256!==w.digest){
            await db.query("ROLLBACK");return "held";
          }
          continue;
        }
        if(oldCheckpoint.highest_modseq!==w.previousModseq){
          await db.query("ROLLBACK");return "held";
        }
        const cursor=await db.query(
          "UPDATE native_imap_observation_cursors SET"+
          " observed_sequence=$3,observed_at=clock_timestamp()"+
          " WHERE mailbox_id=$1 AND folder_name=$2 AND observed_sequence=$4",
          [b.mailboxId,state.folder,state.sequence,prior.sequence]);
        if(cursor.rowCount!==1){await db.query("ROLLBACK");return "held";}
      }else{
        if(w.previousModseq!==w.highestModseq){
          await db.query("ROLLBACK");return "held";
        }
        await db.query(
          "INSERT INTO native_imap_observation_cursors"+
          " (mailbox_id,folder_name,uidvalidity,observed_sequence)"+
          " VALUES($1,$2,$3,$4)",
          [b.mailboxId,state.folder,state.uidValidity,state.sequence]);
      }
      await db.query(
        "DELETE FROM native_imap_projection_copies"+
        " WHERE mailbox_id=$1 AND folder_name=$2",[b.mailboxId,state.folder]);
      for(const copy of state.copies)
        await db.query(
          "INSERT INTO native_imap_projection_copies"+
          " (mailbox_id,folder_name,source_message_id,uid,mime_sha256,flags)"+
          " VALUES($1,$2,$3,$4,$5,$6)",
          [b.mailboxId,state.folder,copy.messageId,copy.uid,
            copy.mimeSha256,copy.flags]);
      const currentTombs=new Set(previous
        .find(p=>p.folder===state.folder)?.tombstones.map(t=>t.messageId)??[]);
      for(const tomb of state.tombstones){
        if(currentTombs.has(tomb.messageId))continue;
        await db.query(
          "INSERT INTO native_imap_expunge_tombstones"+
          " (mailbox_id,folder_name,uidvalidity,uid,source_message_id,observed_sequence)"+
          " VALUES($1,$2,$3,$4,$5,$6)",
          [b.mailboxId,state.folder,tomb.uidValidity,tomb.uid,
            tomb.messageId,tomb.sequence]);
      }
      if(prior){
        await db.query(
          "UPDATE native_imap_qresync_checkpoints SET"+
          " highest_modseq=$3,observed_sequence=$4,observer_id=$5,"+
          " receipt_nonce=$6,receipt_sha256=$7,fencing_epoch=$8,"+
          " observed_at=clock_timestamp()"+
          " WHERE mailbox_id=$1 AND folder_name=$2",
          [b.mailboxId,state.folder,w.highestModseq,state.sequence,
            b.observerId,w.nonce,w.digest,b.epoch]);
      }else{
        await db.query(
          "INSERT INTO native_imap_qresync_checkpoints"+
          " (mailbox_id,folder_name,uidvalidity,highest_modseq,observed_sequence,"+
          " observer_id,receipt_nonce,receipt_sha256,fencing_epoch)"+
          " VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
          [b.mailboxId,state.folder,state.uidValidity,w.highestModseq,
            state.sequence,b.observerId,w.nonce,w.digest,b.epoch]);
      }
    }
    if(plan.status!=="unchanged"){
      for(const m of plan.mutations){
        const result=await db.query(
          "INSERT INTO native_imap_mutation_ledger"+
          " (mailbox_id,folder_name,uidvalidity,uid,observed_sequence,"+
          " source_message_id,mutation_kind,before_flags,after_flags)"+
          " VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
          [b.mailboxId,m.folder,m.uidValidity,m.uid,m.sequence,
            m.messageId,m.kind,m.beforeFlags,m.afterFlags]);
        if(result.rowCount!==1){await db.query("ROLLBACK");return "held";}
      }
    }
    // Revalidate the shared epoch after all folder writes; the row remains
    // locked until COMMIT. Never silently release an observer to delivery.
    const renewed=await db.query(
      "UPDATE native_imap_observer_leases SET expires_at=clock_timestamp()"+
      " +interval '30 seconds' WHERE mailbox_id=$1 AND folder_name='INBOX'"+
      " AND holder_id=$2 AND fencing_epoch=$3 AND lease_role='observer'"+
      " AND expires_at>clock_timestamp()",
      [b.mailboxId,b.observerId,b.epoch]);
    if(renewed.rowCount!==1){await db.query("ROLLBACK");return "held";}
    committing=true;
    await db.query("COMMIT");
    return plan.status==="unchanged"?"unchanged":
      previous.length===0?"initialised":"updated";
  }catch(error){
    discard=true;
    if(!committing)await db.query("ROLLBACK").catch(()=>{});
    if(committing)throw Error("HLP274_PRODUCTION_PROJECTION_COMMIT_UNKNOWN_HOLD",{cause:error});
    throw error;
  }finally{db.release(discard);}
}
