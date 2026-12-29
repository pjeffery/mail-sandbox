/**
 * HLP-251 PENDING / ISOLATED ONLY: persist a whole-mailbox, cross-folder
 * Dovecot observation in one PostgreSQL transaction. This is not a deployed
 * observer or trust root. Receipts must have been independently verified and
 * stored by the isolated evidence collector BEFORE this adapter is called.
 * The database receipt is necessary, not proof of native authentication.
 */
import type {Pool} from "pg";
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
  if(process.env.NODE_ENV!=="test"||process.env.GITHUB_ACTIONS!=="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE!=="isolated"||
     process.env.HLP251_RUN_MUTATION_SQL!=="1"||
     process.env.HLP251_P4_CROSS_FOLDER_SQL_CANDIDATE!=="1"||
     process.versions.node.split(".")[0]!=="24"||
     !process.env.TEST_DATABASE_URL||
     process.env.DATABASE_URL!==process.env.TEST_DATABASE_URL)
    throw Error("HLP251_CROSS_FOLDER_STORE_DISABLED");
  const u=new URL(process.env.TEST_DATABASE_URL);
  if(u.protocol!=="postgresql:"||u.hostname!=="127.0.0.1"||
     !/^\d{2,5}$/.test(u.port)||u.pathname!=="/hlp251_stage2b_p4_test")
    throw Error("HLP251_CROSS_FOLDER_STORE_UNSAFE_DATABASE");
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
export async function persistIsolatedCrossFolderBatch(
  pool:Pool,proof:VerifiedCrossFolderBatch,
):Promise<"initialised"|"updated"|"unchanged"|"held">{
  guard();
  // Only a cryptographically checked, immutable proof object from the
  // separate witness boundary is eligible for transactional admission.
  const b=assertVerifiedCrossFolderBatch(proof);
  if(!safeBatch(b))return "held";
  const db=await pool.connect();
  let committing=false;
  let discard=false;
  try{
    await db.query("BEGIN");
    // Read membership first, lock tenant before account before lease.
    const lookup=await db.query<{namespace_id:string|null}>(
      "SELECT namespace_id FROM accounts WHERE id=$1",[b.mailboxId]);
    if(lookup.rowCount!==1||lookup.rows[0].namespace_id!==b.tenantId){
      await db.query("ROLLBACK");return "held";
    }
    const tenant=await db.query(
      "SELECT id FROM tenant_namespaces WHERE id=$1"+
      " AND disabled_at IS NULL AND deletion_fenced_at IS NULL FOR SHARE",
      [b.tenantId]);
    if(tenant.rowCount!==1){await db.query("ROLLBACK");return "held";}
    const account=await db.query(
      "SELECT id FROM accounts WHERE id=$1 AND namespace_id=$2"+
      " AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())"+
      " FOR UPDATE",[b.mailboxId,b.tenantId]);
    if(account.rowCount!==1){await db.query("ROLLBACK");return "held";}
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

    // Receipt records are external inputs, not created by the SQL projector.
    for(const w of b.witnesses){
      const receipt=await db.query(
        "SELECT 1 FROM native_imap_witness_receipts"+
        " WHERE mailbox_id=$1 AND folder_name=$2 AND observer_id=$3"+
        " AND nonce=$4 AND payload_sha256=$5 AND fencing_epoch=$6 FOR SHARE",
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
    // Source IDs are verified under the same account/fence lock. The actual
    // SHA-256 bytes still require a separate SQL/blob auditor; values passed
    // here must never be represented as independent provenance.
    const unique=new Set(b.owned.map(o=>o.messageId));
    if(unique.size!==b.owned.length||b.owned.length>10000){
      await db.query("ROLLBACK");return "held";
    }
    const ownership=await db.query(
      "SELECT m.id FROM messages m WHERE m.mailbox_id=$1"+
      " AND m.id=ANY($2::uuid[]) FOR SHARE",
      [b.mailboxId,b.owned.map(x=>x.messageId)]);
    if(ownership.rowCount!==b.owned.length){await db.query("ROLLBACK");return "held";}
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
    if(committing)throw Error("HLP251_CROSS_FOLDER_COMMIT_UNKNOWN_HOLD",{cause:error});
    throw error;
  }finally{db.release(discard);}
}
