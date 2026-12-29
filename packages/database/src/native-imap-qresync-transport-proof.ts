/**
 * HLP-274: a signed SQL-write batch must describe the EXACT genuine
 * certificate-pinned MailKit QRESYNC capture, including VANISHED(EARLIER).
 * This pure verifier does not authenticate the collector process, acquire
 * the SQL lease, sign evidence, or enable native writes by itself.
 */
import type {KeyObject} from "node:crypto";
import {
  verifyCrossFolderNativeWitness,
  assertVerifiedCrossFolderBatch,
  type SignedCrossFolderWitness,
  type VerifiedCrossFolderBatch,
} from "./native-imap-cross-folder-witness.js";
type Copy=Readonly<{Uid:number;MimeSha256:string;Flags:readonly string[]}>;
type Folder=Readonly<{Name:string;UidValidity:number;HighestModSeq:number;
  Copies:readonly Copy[];VanishedEarlierUids:readonly number[];
  QresyncResumeObserved:boolean}>;
export type NativeMailKitCapture=Readonly<{
  Marker:"HLP274_UNATTESTED_READONLY_NATIVE_BASELINE_V1";
  MailboxId:string;Folders:readonly Folder[];
  QresyncContinuityVerified:false;SqlOwnershipVerified:false;
  CanAuthorizeNativeWrites:false;
}>;
export type CommittedNativeFolder=Readonly<{
  folder:string;uidValidity:number;highestModSeq:number;
  copies:readonly {uid:number;messageId:string}[];
}>;
const sha=/^[a-f0-9]{64}$/;
const validUid=(n:number)=>Number.isSafeInteger(n)&&n>=1&&n<=4294967295;
function equal(a:readonly string[],b:readonly string[]):boolean{
  const aa=[...a].sort(),bb=[...b].sort();
  return aa.length===bb.length&&aa.every((x,i)=>x===bb[i]);
}
export function verifySignedNativeMailKitBinding(
  signed:SignedCrossFolderWitness,
  raw:NativeMailKitCapture,
  previous:readonly CommittedNativeFolder[],
  trust:Readonly<{
    keyId:string;publicKey:KeyObject;tlsCertificateSha256:string;
    nowMs:number;mailboxId:string;tenantId:string;epoch:number;
  }>,
):VerifiedCrossFolderBatch{
  const hold=(reason:string):never=>{throw Error("HLP274_QRESYNC_BINDING_"+reason);};
  if(raw?.Marker!=="HLP274_UNATTESTED_READONLY_NATIVE_BASELINE_V1"||
     raw.MailboxId!==trust.mailboxId||
     raw.QresyncContinuityVerified!==false||
     raw.SqlOwnershipVerified!==false||
     raw.CanAuthorizeNativeWrites!==false||
     !Array.isArray(raw.Folders)||!Array.isArray(previous)||
     raw.Folders.length<1||raw.Folders.length>128)
    hold("BAD_TRANSPORT");
  // No caller-supplied unsigned native-state object is eligible for SQL.
  const proof=verifyCrossFolderNativeWitness(signed,trust);
  const batch=assertVerifiedCrossFolderBatch(proof);
  if(batch.observations.length!==raw.Folders.length||
     batch.witnesses.length!==raw.Folders.length||
     new Set(raw.Folders.map(f=>f.Name)).size!==raw.Folders.length||
     new Set(previous.map(f=>f.folder)).size!==previous.length)
    hold("FOLDER_SET");
  const old=new Map(previous.map(f=>[f.folder,f]));
  const native=new Map(raw.Folders.map(f=>[f.Name,f]));
  for(const obs of batch.observations){
    const now=native.get(obs.folder);
    const w=batch.witnesses.find(r=>r.folder===obs.folder);
    const prev=old.get(obs.folder);
    if(!now||!w)throw Error("HLP274_QRESYNC_BINDING_MISSING_FOLDER_OR_WITNESS");
    if(obs.complete!==true||
       !validUid(now.UidValidity)||obs.uidValidity!==now.UidValidity||
       !Number.isSafeInteger(now.HighestModSeq)||now.HighestModSeq<1||
       w.highestModseq!==String(now.HighestModSeq)||
       (prev? w.previousModseq!==String(prev.highestModSeq):
         w.previousModseq!==w.highestModseq)||
       now.QresyncResumeObserved!==Boolean(prev)||
       !Array.isArray(now.Copies)||!Array.isArray(now.VanishedEarlierUids)||
       now.Copies.length!==obs.copies.length)
      hold("GENERATION_OR_FOLDER");
    const current=new Map<number,Copy>();
    for(const c of now.Copies){
      if(!validUid(c.Uid)||!sha.test(c.MimeSha256)||
         !Array.isArray(c.Flags)||new Set(c.Flags).size!==c.Flags.length||
         current.has(c.Uid))hold("COPY_INVALID");
      current.set(c.Uid,c);
    }
    const ids=new Set<string>();
    for(const c of obs.copies){
      const actual=current.get(c.uid);
      if(!actual||ids.has(c.messageId)||c.mimeSha256!==actual.MimeSha256||
         !equal(c.flags,actual.Flags))hold("SIGNED_COPY_MISMATCH");
      ids.add(c.messageId);
    }
    const vanished=new Set(now.VanishedEarlierUids);
    if(vanished.size!==now.VanishedEarlierUids.length||
       [...vanished].some(uid=>!validUid(uid)||current.has(uid)))
      hold("INVALID_VANISHED");
    let expectedIds:string[]=[];
    if(prev){
      if(prev.uidValidity!==now.UidValidity||
         !Number.isSafeInteger(prev.highestModSeq)||
         prev.highestModSeq<1||now.HighestModSeq<prev.highestModSeq||
         new Set(prev.copies.map(x=>x.uid)).size!==prev.copies.length)
        hold("PREVIOUS_GENERATION");
      const previously=new Map(prev.copies.map(c=>[c.uid,c.messageId]));
      if([...vanished].some(uid=>!previously.has(uid))||
         prev.copies.some(c=>!current.has(c.uid)&&!vanished.has(c.uid)))
        hold("UNPROVEN_EXPUNGE");
      // A server VANISHED(EARLIER) can describe a MOVE, not only an
      // independent EXPUNGE. The signed transfer must name this exact
      // previous UID and source message; never invent one from absence.
      const moved=new Set<number>();
      for(const transfer of batch.transfers){
        if(transfer.kind!=="MOVE"||transfer.sourceFolder!==obs.folder)
          continue;
        if(!vanished.has(transfer.sourceUid)||
           previously.get(transfer.sourceUid)!==transfer.messageId||
           moved.has(transfer.sourceUid))hold("UNPROVEN_MOVE_SOURCE");
        moved.add(transfer.sourceUid);
      }
      expectedIds=[...vanished].filter(uid=>!moved.has(uid))
        .map(uid=>previously.get(uid)!);
    }else if(vanished.size)hold("UNEXPECTED_BASELINE_VANISHED");
    if(!equal(obs.confirmedExpunges,expectedIds))
      hold("EXPUNGE_MISMATCH");
  }
  if([...old.keys()].some(folder=>!native.has(folder)))
    hold("DROPPED_FOLDER");
  return proof;
}
