/**
 * HLP-251 dormant, SQL-only QRESYNC checkpoint. Must run inside the
 * SAME caller-owned transaction as observed flags, events, expunge tombstone
 * and signed witness receipt. No service imports, listener or migration.
 * Signature/provenance verification is performed by the isolated MailKit
 * witness transport before invoking this adapter.
 */
import type {
  PoolClient,
} from "pg";

export type InactiveQresyncReceipt=Readonly<{
  mailboxId:string;
  observerId:string;
  nonce:string;
  digest:string;
  uidValidity:number;
  previousModSeq:string;
  highestModSeq:string;
  observedSequence:number;
  fencingEpoch:number;
}>;
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const decimal=/^[1-9][0-9]*$/;
export async function persistInactiveQresyncInTransaction(
  db:PoolClient, proof:InactiveQresyncReceipt,
):Promise<"inserted"|"updated"|"duplicate"|"held">{
  if(!uuid.test(proof.mailboxId)||!uuid.test(proof.observerId)||
     !/^[a-f0-9]{48}$/.test(proof.nonce)||
     !/^[a-f0-9]{64}$/.test(proof.digest)||
     !Number.isSafeInteger(proof.uidValidity)||proof.uidValidity<1||
     proof.uidValidity>4294967295||
     !Number.isSafeInteger(proof.observedSequence)||proof.observedSequence<1||
     !Number.isSafeInteger(proof.fencingEpoch)||proof.fencingEpoch<1||
     !decimal.test(proof.previousModSeq)||!decimal.test(proof.highestModSeq)||
     BigInt(proof.highestModSeq)>18446744073709551615n||
     BigInt(proof.highestModSeq)<BigInt(proof.previousModSeq))
    return "held";
  // The caller must have inserted this VERIFIED receipt in this transaction.
  // Caller-provided labels are not sufficient to create a durable checkpoint.
  const receipt=await db.query(
    "SELECT 1 FROM native_imap_witness_receipts"+
    " WHERE mailbox_id=$1 AND folder_name='INBOX' AND observer_id=$2"+
    " AND nonce=$3 AND fencing_epoch=$4 AND payload_sha256=$5 FOR UPDATE",
    [proof.mailboxId,proof.observerId,proof.nonce,proof.fencingEpoch,proof.digest]);
  if(receipt.rowCount!==1)return "held";
  const lease=await db.query(
    "SELECT 1 FROM native_imap_observer_leases WHERE mailbox_id=$1"+
    " AND folder_name='INBOX' AND holder_id=$2 AND fencing_epoch=$3"+
    " AND lease_role='observer' AND expires_at>clock_timestamp() FOR UPDATE",
    [proof.mailboxId,proof.observerId,proof.fencingEpoch]);
  if(lease.rowCount!==1)return "held";
  const projection=await db.query(
    "SELECT 1 FROM native_imap_observation_cursors"+
    " WHERE mailbox_id=$1 AND folder_name='INBOX' AND uidvalidity=$2"+
    " AND observed_sequence=$3 FOR UPDATE",
    [proof.mailboxId,proof.uidValidity,proof.observedSequence]);
  if(projection.rowCount!==1)return "held";
  const found=await db.query<{
    uidvalidity:string; highest_modseq:string; observed_sequence:string;
    observer_id:string; receipt_nonce:string; receipt_sha256:string;
  }>(
    "SELECT uidvalidity,highest_modseq,observed_sequence,observer_id,"+
    " receipt_nonce,receipt_sha256 FROM native_imap_qresync_checkpoints"+
    " WHERE mailbox_id=$1 AND folder_name='INBOX' FOR UPDATE",[proof.mailboxId]);
  if(found.rowCount===1){
    const old=found.rows[0];
    if(Number(old.uidvalidity)!==proof.uidValidity)return "held";
    if(Number(old.observed_sequence)===proof.observedSequence)
      return old.observer_id===proof.observerId &&
        old.receipt_nonce===proof.nonce && old.receipt_sha256===proof.digest &&
        old.highest_modseq===proof.highestModSeq?"duplicate":"held";
    if(Number(old.observed_sequence)+1!==proof.observedSequence||
       old.highest_modseq!==proof.previousModSeq)return "held";
    const updated=await db.query(
      "UPDATE native_imap_qresync_checkpoints SET highest_modseq=$2,"+
      " observed_sequence=$3,observer_id=$4,receipt_nonce=$5,receipt_sha256=$6,"+
      " fencing_epoch=$7,observed_at=clock_timestamp()"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX'",
      [proof.mailboxId,proof.highestModSeq,proof.observedSequence,
       proof.observerId,proof.nonce,proof.digest,proof.fencingEpoch]);
    return updated.rowCount===1?"updated":"held";
  }
  const inserted=await db.query(
    "INSERT INTO native_imap_qresync_checkpoints"+
    " (mailbox_id,folder_name,uidvalidity,highest_modseq,observed_sequence,"+
    " observer_id,receipt_nonce,receipt_sha256,fencing_epoch)"+
    " VALUES($1,'INBOX',$2,$3,$4,$5,$6,$7,$8)",
    [proof.mailboxId,proof.uidValidity,proof.highestModSeq,
     proof.observedSequence,proof.observerId,proof.nonce,proof.digest,proof.fencingEpoch]);
  return inserted.rowCount===1?"inserted":"held";
}
