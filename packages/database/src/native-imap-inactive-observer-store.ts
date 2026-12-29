/**
 * Dormant PostgreSQL-backed observer-store bridge for HLP-251 acceptance.
 * Takes evidence from an independently verified, authenticated MailKit
 * transport. No service uses it, and no built-in native socket is started.
 */
import type {
  Pool,
} from "pg";
import type {
  DormantObserverStore,
  NativeCheckpoint,
  WitnessedNativeBatch,
} from "./native-imap-dormant-observer.js";

export type InactiveVerifiedObserverProof=Readonly<{
  observerId:string;
  mailboxId:string;
  digest:string;
  qresync:Readonly<{
    proved:boolean;
    uidValidity:number;
    previousModSeq:string;
    highestModSeq:string;
  }>;
  sequence:number;
}>;
export function createInactivePgObserverStore(
  pool:Pool, proof:InactiveVerifiedObserverProof,
  persistAtomic:()=>Promise<"initialised"|"updated"|"unchanged"|"held">,
):DormantObserverStore{
  async function readCheckpoint(mailboxId:string):Promise<NativeCheckpoint|null>{
    if(mailboxId!==proof.mailboxId)return null;
    const r=await pool.query<{
      uidvalidity:string;highest_modseq:string;observed_sequence:string;
    }>(
      "SELECT uidvalidity,highest_modseq,observed_sequence FROM"+
      " native_imap_qresync_checkpoints WHERE mailbox_id=$1 AND folder_name='INBOX'",
      [mailboxId]);
    return r.rowCount===1 ? {
      mailboxId,uidValidity:Number(r.rows[0].uidvalidity),
      highestModSeq:r.rows[0].highest_modseq,
      generation:Number(r.rows[0].observed_sequence),
    } : null;
  }
  async function persistWitnessAndCheckpoint(
    batch:WitnessedNativeBatch,
  ):Promise<"committed"|"duplicate"|"held">{
    const q=proof.qresync;
    if(!q.proved || batch.mailboxId!==proof.mailboxId ||
       batch.uidValidity!==q.uidValidity ||
       batch.previousModSeq!==q.previousModSeq ||
       batch.nextModSeq!==q.highestModSeq ||
       batch.generation!==proof.sequence ||
       batch.witnessDigest!==proof.digest ||
       (batch.hasExpunges&&!batch.nativeDeletionProof))
      return "held";
    // The injected SQL writer MUST implement the trusted receipt, ownership,
    // cursor, tombstones and checkpoint in a single fenced transaction.
    const outcome=await persistAtomic();
    return outcome==="updated"?"committed":
      outcome==="unchanged"?"duplicate":"held";
  }
  return {readCheckpoint,persistWitnessAndCheckpoint};
}
