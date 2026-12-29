/**
 * HLP-274: production-shaped one-shot MailKit READ-ONLY transport coordinator.
 * Same existing Standalone image and DB; no new service, signer or writer.
 * The output is UNATTESTED until QRESYNC, SQL ownership and lease receipts
 * are separately proven. Never directly call a SQL projection writer here.
 */
import {
  lstat,
  readFile,
} from "node:fs/promises";
import {spawn} from "node:child_process";
import {createPublicKey} from "node:crypto";
import {
  verifySignedNativeMailKitBinding,
  type CommittedNativeFolder,
} from
  "../../../packages/database/src/native-imap-qresync-transport-proof.js";
import type {SignedCrossFolderWitness} from
  "../../../packages/database/src/native-imap-cross-folder-witness.js";
import {
  issueVerifiedPilotReadGrant,
  requireVerifiedPilotTenant,
} from
  "../../../packages/database/src/native-imap-pilot-read-grant.js";
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const hex=/^[a-f0-9]{64}$/;
const keys=[
  "HLP274_RELEASE_TRUST_ROOT_FILE",
  "HLP274_NATIVE_PILOT_APPROVAL_FILE",
  "HLP274_NATIVE_PILOT_SIGNATURE_FILE",
  "HLP274_NATIVE_OBSERVER_USERNAME_FILE",
  "HLP274_NATIVE_OBSERVER_PASSWORD_FILE",
  "HLP274_NATIVE_OBSERVER_TLS_PIN_FILE",
] as const;
function required():void{
  if(process.versions.node.split(".")[0]!=="24"||
     process.env.NODE_ENV!=="production"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.HLP274_NATIVE_OBSERVER_RUNTIME!=="EXPLICIT_READONLY_REVIEW")
    throw Error("HLP274_OBSERVER_COORDINATOR_DISABLED");
}
async function secrets():Promise<Buffer[]>{
  const names=keys.map(k=>process.env[k]);
  if(names.some(v=>!v||!v.startsWith("/run/secrets/")))
    throw Error("HLP274_OBSERVER_REQUIRED_SECRETS_MISSING");
  for(const path of names){
    const st=await lstat(path!);
    if(!st.isFile()||st.isSymbolicLink()||st.size<1||st.size>8192||
       (st.mode&0o077)!==0)
      throw Error("HLP274_OBSERVER_INSECURE_SECRET");
  }
  return Promise.all(names.map(path=>readFile(path!)));
}
type ObservedCopy={Uid:number;MimeSha256:string;Flags:string[]};
type ObservedFolder={Name:string;UidValidity:number;HighestModSeq:number;
  Copies:ObservedCopy[];VanishedEarlierUids:number[];
  QresyncResumeObserved:boolean};
type Unattested={Marker:"HLP274_UNATTESTED_READONLY_NATIVE_BASELINE_V1";
  MailboxId:string;Folders:ObservedFolder[];
  QresyncContinuityVerified:false;SqlOwnershipVerified:false;
  CanAuthorizeNativeWrites:false};
type Previous=Record<string,{UidValidity:number;HighestModSeq:number;
  KnownUids:number[]}>;
function verifyOutput(raw:string,mailboxId:string,folders:string[],
  previous?:Previous):Unattested{
  if(raw.length>8_000_000)throw Error("HLP274_OBSERVER_OUTPUT_TOO_LARGE");
  let result:Unattested;
  try{result=JSON.parse(raw) as Unattested;}
  catch{throw Error("HLP274_OBSERVER_UNPARSABLE_OUTPUT");}
  if(result?.Marker!=="HLP274_UNATTESTED_READONLY_NATIVE_BASELINE_V1"||
     result.MailboxId!==mailboxId||!Array.isArray(result.Folders)||
     result.Folders.length!==folders.length||
     result.QresyncContinuityVerified!==false||
     result.SqlOwnershipVerified!==false||
     result.CanAuthorizeNativeWrites!==false)
    throw Error("HLP274_OBSERVER_UNTRUSTED_RESPONSE");
  let total=0;
  for(let i=0;i<folders.length;i++){
    const f=result.Folders[i];
    if(!f||f.Name!==folders[i]||!Number.isSafeInteger(f.UidValidity)||
       f.UidValidity<1||!Number.isSafeInteger(f.HighestModSeq)||
       f.HighestModSeq<0||!Array.isArray(f.Copies))
      throw Error("HLP274_OBSERVER_FOLDER_RESPONSE_HOLD");
    if(!Array.isArray(f.VanishedEarlierUids)||
       f.VanishedEarlierUids.some(x=>!Number.isSafeInteger(x)||x<1||x>4294967295)||
       new Set(f.VanishedEarlierUids).size!==f.VanishedEarlierUids.length||
       f.QresyncResumeObserved!==(previous!==undefined))
      throw Error("HLP274_OBSERVER_QRESYNC_RESPONSE_HOLD");
    if(previous){
      const old=previous[f.Name];
      if(!old||old.UidValidity!==f.UidValidity||
         f.HighestModSeq<old.HighestModSeq)
        throw Error("HLP274_OBSERVER_QRESYNC_GENERATION_HOLD");
      const live=new Set(f.Copies.map(c=>c.Uid));
      const missing=old.KnownUids.filter(uid=>!live.has(uid));
      const reported=new Set(f.VanishedEarlierUids);
      if(missing.length!==reported.size||missing.some(uid=>!reported.has(uid)))
        throw Error("HLP274_OBSERVER_QRESYNC_VANISHED_HOLD");
    }else if(f.VanishedEarlierUids.length!==0){
      throw Error("HLP274_OBSERVER_UNREQUESTED_VANISHED_HOLD");
    }
    total+=f.Copies.length;
    const uids=new Set<number>();
    for(const c of f.Copies){
      if(!c||!Number.isSafeInteger(c.Uid)||c.Uid<1||
         c.Uid>4294967295||!hex.test(c.MimeSha256)||
         !Array.isArray(c.Flags)||c.Flags.some(x=>!
           ["\\Seen","\\Flagged","\\Answered","\\Deleted","\\Draft"].includes(x))||
         uids.has(c.Uid))
        throw Error("HLP274_OBSERVER_UNTRUSTED_MESSAGE");
      uids.add(c.Uid);
    }
  }
  if(total>10000)throw Error("HLP274_OBSERVER_TOO_MANY_MESSAGES");
  return result;
}
async function collect(payload:string):Promise<string>{
  return new Promise((resolve,reject)=>{
    const child=spawn("/usr/share/dotnet/dotnet",
      ["/opt/native-imap-observer/NativeObserver.dll"],{
        stdio:["pipe","pipe","ignore"],
        env:{NODE_ENV:"production",HLP274_RELEASE_TICKET:"HLP-274",
          HLP274_NATIVE_OBSERVER_COORDINATOR_VERIFIED:"1",
          DOTNET_ROOT:"/usr/share/dotnet"},
      });
    let output="",complete=false;
    const finish=(error?:Error)=>{
      if(complete)return;
      complete=true;clearTimeout(timer);
      if(error)reject(error);else resolve(output);
    };
    const timer=setTimeout(()=>{
      child.kill("SIGKILL");finish(Error("HLP274_OBSERVER_TIMEOUT_HOLD"));
    },60000);
    child.once("error",()=>finish(Error("HLP274_OBSERVER_START_HOLD")));
    child.stdout.on("data",(part:Buffer)=>{
      output+=part.toString("utf8");
      if(output.length>8_000_000){
        child.kill("SIGKILL");
        finish(Error("HLP274_OBSERVER_OUTPUT_TOO_LARGE"));
      }
    });
    child.once("close",code=>{
      if(code!==0)finish(Error("HLP274_OBSERVER_NATIVE_READ_HOLD"));
      else finish();
    });
    child.stdin.on("error",()=>{});
    child.stdin.end(payload);
  });
}
async function main():Promise<void>{
  required();
  const [key,manifest,signature,usernameRaw,passwordRaw,pinRaw]=await secrets();
  const readGrant=issueVerifiedPilotReadGrant(manifest,signature,
    key.toString("utf8"),process.env);
  const tenantId=requireVerifiedPilotTenant(readGrant);
  const mailboxId=process.env.HLP274_NATIVE_OBSERVER_MAILBOX_ID??"";
  const username=usernameRaw.toString("utf8").trim();
  const password=passwordRaw.toString("utf8").trim();
  const pin=pinRaw.toString("utf8").trim();
  const folders=(process.env.HLP274_NATIVE_OBSERVER_FOLDERS??"INBOX").split(",");
  if(!uuid.test(mailboxId)||username!=="hlp274-observer-"+mailboxId||
     password.length<20||password.length>512||/\s/.test(password)||
     !hex.test(pin)||folders.length<1||folders.length>128||
     !folders.includes("INBOX")||new Set(folders).size!==folders.length)
    throw Error("HLP274_OBSERVER_TENANT_MAILBOX_SCOPE_HOLD");
  const untilMs=Number(process.env.HLP274_NATIVE_OBSERVER_UNTIL_MS);
  if(!Number.isSafeInteger(untilMs)||untilMs<=Date.now()||
     untilMs>Date.now()+90000)
    throw Error("HLP274_OBSERVER_OPERATION_WINDOW_HOLD");
  // Do not open SQL until the independent exact-source grant is verified.
  const {openNativeObserverPool}=await import("./native-observer-db.js");
  const pool=await openNativeObserverPool();
  try{
    const match=await pool.query(
      "SELECT 1 FROM accounts a LEFT JOIN tenant_namespaces n"+
      " ON n.id=a.namespace_id"+
      " WHERE a.id=$1 AND COALESCE(a.namespace_id,a.id)=$2"+
      " AND a.disabled_at IS NULL"+
      " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
      " AND (a.namespace_id IS NULL OR (n.id IS NOT NULL"+
      " AND n.disabled_at IS NULL AND n.deletion_fenced_at IS NULL))",
      [mailboxId,tenantId]);
    if(match.rowCount!==1)
      throw Error("HLP274_OBSERVER_MEMBERSHIP_HOLD");
    const holderId=process.env.HLP274_NATIVE_OBSERVER_HOLDER_ID??"";
    if(!uuid.test(holderId))
      throw Error("HLP274_OBSERVER_HOLDER_REQUIRED");
    const lease=await pool.query<{fencing_epoch:string}>(
      "SELECT fencing_epoch::text FROM native_imap_observer_leases"+
      " WHERE mailbox_id=$1 AND folder_name='INBOX' AND holder_id=$2"+
      " AND lease_role='observer' AND expires_at>clock_timestamp()" ,
      [mailboxId,holderId]);
    if(lease.rowCount!==1)
      throw Error("HLP274_OBSERVER_EXACT_LEASE_REQUIRED");
    const checkpoint=await pool.query<{folder_name:string;uidvalidity:string;
      highest_modseq:string}>(
      "SELECT folder_name,uidvalidity::text,highest_modseq::text"+
      " FROM native_imap_qresync_checkpoints"+
      " WHERE mailbox_id=$1 AND observer_id=$2 AND fencing_epoch=$3"+
      " ORDER BY folder_name",[mailboxId,holderId,lease.rows[0].fencing_epoch]);
    if(checkpoint.rowCount!==0 && checkpoint.rowCount!==folders.length)
      throw Error("HLP274_OBSERVER_INCOMPLETE_CHECKPOINT_HOLD");
    let previous:Record<string,{UidValidity:number;HighestModSeq:number;
      KnownUids:number[]}>|undefined;
    const previousState:CommittedNativeFolder[]=[];
    if(checkpoint.rowCount){
      const copies=await pool.query<{folder_name:string;uid:string;
        source_message_id:string}>(
        "SELECT folder_name,uid::text,source_message_id::text"+
        " FROM native_imap_projection_copies"+
        " WHERE mailbox_id=$1 ORDER BY folder_name,uid",[mailboxId]);
      previous={};
      for(const c of checkpoint.rows){
        const validity=Number(c.uidvalidity),modseq=Number(c.highest_modseq);
        if(!folders.includes(c.folder_name)||!Number.isSafeInteger(validity)||
           validity<1||validity>4294967295||!Number.isSafeInteger(modseq)||
           modseq<1)
          throw Error("HLP274_OBSERVER_UNSAFE_CHECKPOINT_HOLD");
        const ids=copies.rows.filter(x=>x.folder_name===c.folder_name)
          .map(x=>Number(x.uid));
        if(ids.length>10000||ids.some(x=>!Number.isSafeInteger(x)||
           x<1||x>4294967295))
          throw Error("HLP274_OBSERVER_UNSAFE_UID_SET");
        previous[c.folder_name]={UidValidity:validity,HighestModSeq:modseq,
          KnownUids:ids};
        previousState.push({folder:c.folder_name,uidValidity:validity,
          highestModSeq:modseq,copies:copies.rows
            .filter(x=>x.folder_name===c.folder_name)
            .map(x=>({uid:Number(x.uid),messageId:x.source_message_id}))});
      }
      if(Object.keys(previous).length!==folders.length)
        throw Error("HLP274_OBSERVER_INCOMPLETE_CHECKPOINT_HOLD");
    }
    const result=verifyOutput(await collect(JSON.stringify({
      MailboxId:mailboxId,ObserverUsername:username,
      ObserverPassword:password,TlsCertificateSha256:pin,Folders:folders,
      Previous:previous
    })),mailboxId,folders,previous);
    if(Date.now()>=untilMs||requireVerifiedPilotTenant(readGrant)!==tenantId)
      throw Error("HLP274_OBSERVER_OPERATION_WINDOW_HOLD");
    // An independently signed batch may be compared to this SAME real
    // MailKit capture. Verification is read-only: no receipt is inserted,
    // no SQL projector is activated and no signer private key is loaded.
    let signedWitnessBound=false;
    let signedSqlReceiptsAdmitted=false;
    let sqlProjectionAdmitted=false;
    const witnessFile=process.env.HLP274_NATIVE_OBSERVER_WITNESS_FILE;
    if(witnessFile){
      const signerId=process.env.HLP274_NATIVE_OBSERVER_WITNESS_KEY_ID??"";
      if(!witnessFile.startsWith("/run/secrets/")||!uuid.test(signerId))
        throw Error("HLP274_NATIVE_OBSERVER_WITNESS_SCOPE_HOLD");
      const stat=await lstat(witnessFile);
      if(!stat.isFile()||stat.isSymbolicLink()||
         stat.size<120||stat.size>8_000_000||(stat.mode&0o077)!==0)
        throw Error("HLP274_NATIVE_OBSERVER_WITNESS_FILE_HOLD");
      const signed=JSON.parse(await readFile(witnessFile,"utf8")) as
        SignedCrossFolderWitness;
      const epoch=Number(lease.rows[0].fencing_epoch);
      if(!Number.isSafeInteger(epoch)||epoch<1||
         signed?.batch?.observerId!==holderId)
        throw Error("HLP274_NATIVE_OBSERVER_WITNESS_EPOCH_HOLD");
      const verified=verifySignedNativeMailKitBinding(
        signed,result,previousState,{
          keyId:signerId,publicKey:createPublicKey(key.toString("utf8")),
          tlsCertificateSha256:pin,nowMs:Date.now(),mailboxId,tenantId,epoch,
        });
      signedWitnessBound=true;
      if(process.env.HLP274_NATIVE_OBSERVER_SQL_ADMISSION===
          "SIGNED_ATOMIC_PROJECTION"){
        const {persistProductionCrossFolderBatch}=await import(
          "../../../packages/database/src/native-imap-production-projection.js");
        const {readBlob}=await import("../../../packages/mail/src/storage.js");
        const loadRaw=async(key:string):Promise<Buffer>=>{
          const chunks:Buffer[]=[];let bytes=0;
          for await(const part of readBlob(key)){
            const chunk=Buffer.isBuffer(part)?part:Buffer.from(part);
            bytes+=chunk.length;
            if(bytes>20_000_000)throw Error("HLP274_SOURCE_BLOB_SIZE_HOLD");
            chunks.push(chunk);
          }
          return Buffer.concat(chunks);
        };
        const admitted=await persistProductionCrossFolderBatch(
          pool,verified,loadRaw);
        if(admitted==="held")
          throw Error("HLP274_OBSERVER_ATOMIC_SQL_PROJECTION_HOLD");
        signedSqlReceiptsAdmitted=true;
        sqlProjectionAdmitted=true;
      }else if(process.env.HLP274_NATIVE_OBSERVER_SQL_ADMISSION===
          "SIGNED_RECEIPTS_ONLY"){
        const {admitNativeSignedReceipts}=await import(
          "../../../packages/database/src/native-imap-signed-receipt-admission.js");
        const admitted=await admitNativeSignedReceipts(pool,verified);
        if(admitted!=="admitted")
          throw Error("HLP274_OBSERVER_SIGNED_RECEIPT_SQL_HOLD");
        signedSqlReceiptsAdmitted=true;
      }
    }
    if(process.env.HLP274_NATIVE_OBSERVER_SQL_ADMISSION===
         "SIGNED_ATOMIC_PROJECTION"&&!sqlProjectionAdmitted)
      throw Error("HLP274_SIGNED_PROJECTION_MISSING_CAPTURE_HOLD");
    console.log(JSON.stringify({event:"hlp274_readonly_unattested_transport",
      mailboxId,folderCount:result.Folders.length,verifiedSqlWrites:0,
      signedWitnessBound,signedSqlReceiptsAdmitted,
      sqlProjectionAdmitted,mayEnableWrites:false}));
  }finally{await pool.end();}
}
void main().catch(error=>{
  console.error(error instanceof Error && error.message.startsWith("HLP274_")?
    error.message:"HLP274_OBSERVER_UNCERTAIN_HOLD");
  process.exitCode=78;
});
