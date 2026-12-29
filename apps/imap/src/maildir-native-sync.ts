/**
 * Single-owner, crash-recoverable Maildir -> SQL reconciliation.
 * Dovecot owns Maildir flags and UID indexes; no writer may run beside the
 * legacy SQL mirror. The durable per-message catalogue (including tombstones)
 * is the authority for distinguishing a new SQL capture from an EXPUNGEd copy.
 */
import {
  createHash,
  randomUUID,
} from "node:crypto";
import {
  mkdir,
  rename,
  unlink,
  open,
  stat,
} from "node:fs/promises";
import { createReadStream } from "node:fs";
import {
  join,
  relative,
} from "node:path";
import type {
  Pool,
  PoolClient,
} from "pg";
import { parseMime } from "../../../packages/mail/src/capture.js";
import {
  readBlob,
  writeBlob,
} from "../../../packages/mail/src/storage.js";
import { token } from "../../../packages/shared/src/security.js";
import {
  scanMailbox,
  sameSnapshot,
  folderMaildir,
  existingFileId,
  type NativeFile,
} from "./maildir-native-scan.js";
const UUID=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const hold=(reason:string):never=>{throw Error("HLP274_NATIVE_SYNC_"+reason+"_HOLD");};
type SqlMessage={id:string;folder:string;is_read:boolean;raw_message:string};
type Catalogue={message_id:string;relative_path:string|null;
 mime_sha256:string;folder_name:string;seen:boolean;
 missing_since:Date|null;state:"active"|"deleted_by_native"|"deleted_by_sql"};
type Snapshot={files:NativeFile[];signature:string};
const MAX=20_000_000;
async function sourceBytes(key:string):Promise<Buffer>{
  const chunks:Buffer[]=[];let size=0;
  for await(const piece of readBlob(key)){
    const part=Buffer.isBuffer(piece)?piece:Buffer.from(piece);
    size+=part.length;if(size>MAX)hold("OVERSIZED_SQL_SOURCE");
    chunks.push(part);
  }
  return Buffer.concat(chunks);
}
const sha=(bytes:Buffer)=>createHash("sha256").update(bytes).digest("hex");
function rel(root:string,file:NativeFile):string {
 const result=relative(root,file.path);
 if(result.startsWith("..")||result.startsWith("/")||result.includes("\\"))
   hold("PATH_ESCAPE");
 return result;
}
async function stableSnapshot(root:string,id:string):Promise<Snapshot>{
 const first=await scanMailbox(root,id);
 await new Promise(resolve=>setTimeout(resolve,220));
 const second=await scanMailbox(root,id);
 if(!sameSnapshot(first,second))hold("CONCURRENT_DOVECOT_CHANGE");
 return {files:second,signature:sha(Buffer.from(JSON.stringify(second.map(x=>[x.path,x.sha256,x.fingerprint]))))};
}
async function installRaw(root:string,id:string,folder:string,messageId:string,
 raw:Buffer,read:boolean):Promise<string>{
 const dir=folderMaildir(root,id,folder);
 for(const part of ["cur","new","tmp"])
   await mkdir(join(dir,part),{recursive:true,mode:0o700});
 const destination=join(dir,"cur",messageId+(read?":2,S":":2,"));
 const previous=await stat(destination).catch(e=>{
   if((e as NodeJS.ErrnoException).code==="ENOENT")return null;
   throw e;
 });
 if(previous){
   const existing=await stableSnapshot(root,id);
   const match=existing.files.find(f=>f.path===destination);
   if(!match||match.sha256!==sha(raw))hold("EXISTING_NATIVE_BYTES_CONFLICT");
   return destination;
 }
 const tmp=join(dir,"tmp",randomUUID()+".new");
 const f=await open(tmp,"wx",0o600);
 try{await f.writeFile(raw);await f.sync();}
 finally{await f.close();}
 try{
   // Refuse replacement, even after a concurrent writer installed this
   // source UUID. A two-stage link operation is atomic and exclusive.
   const {link}=await import("node:fs/promises");
   await link(tmp,destination);
   const parent=await open(join(dir,"cur"),"r");
   try{await parent.sync();}finally{await parent.close();}
 }finally{await unlink(tmp).catch(()=>{});}
 return destination;
}
async function changeSeen(file:NativeFile,read:boolean):Promise<NativeFile>{
  if(file.seen===read)return file;
  const colon=file.name.lastIndexOf(":2,");
  const base=colon<0?file.name:file.name.slice(0,colon);
  const oldFlags=colon<0?"":file.name.slice(colon+3);
  const nextFlags=[...new Set([...oldFlags.replaceAll("S",""),
    ...(read?["S"]:[])])].sort().join("");
  const destination=join(file.path.slice(0,-file.name.length),
    base+":2,"+nextFlags);
  const previous=await stat(destination).catch(e=>{
    if((e as NodeJS.ErrnoException).code==="ENOENT")return null;
    throw e;
  });
  if(previous)hold("FLAGS_TARGET_ALREADY_EXISTS");
  const before=await stat(file.path);
  if(before.size!==file.size)hold("FLAGS_FILE_CHANGED");
  await rename(file.path,destination);
  return {...file,path:destination,name:base+":2,"+nextFlags,seen:read};
}
async function insertImported(db:PoolClient,id:string,messageId:string,
 file:NativeFile):Promise<void>{
 const chunks:Buffer[]=[];
 let total=0;
 for await(const item of createReadStream(file.path)){
   const b=Buffer.isBuffer(item)?item:Buffer.from(item);
   total+=b.length;if(total>MAX)hold("NATIVE_IMPORT_TOO_LARGE");
   chunks.push(b);
 }
 const raw=Buffer.concat(chunks);
 if(sha(raw)!==file.sha256)hold("NATIVE_IMPORT_CHANGED");
 const mail=await parseMime(raw);
 const addresses=(value:typeof mail.from|typeof mail.to)=>Array.isArray(value)?
   value.flatMap(x=>x.value):(value?.value??[]);
 const rawKey=await writeBlob(raw);
 await db.query(
   "INSERT INTO messages"+
   " (id,mailbox_id,preview_token,message_id_header,mail_from,"+
   " from_header,subject,text_body,html_body,headers,date_header,"+
   " raw_message,size_bytes,folder,is_read,submission_source)"+
   " VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'imap')",
   [messageId,id,token(),mail.messageId??null,
    addresses(mail.from)[0]?.address??"",
    Array.isArray(mail.from)?mail.from.map(x=>x.text).join(", "):
      mail.from?.text??"",
    mail.subject??"",mail.text??"",mail.html||"",
    JSON.stringify(mail.headerLines),mail.date?.toISOString()??null,
    rawKey,raw.length,file.folder,file.seen]);
 for(const kind of ["to","cc","bcc"] as const){
   for(const person of addresses(mail[kind])){
     await db.query("INSERT INTO message_recipients"+
       " (message_id,kind,address,name) VALUES($1,$2,$3,$4)",
       [messageId,kind,person.address??"",person.name??""]);
   }
 }
 for(const attachment of mail.attachments){
   const key=await writeBlob(attachment.content);
   await db.query("INSERT INTO attachments"+
     " (id,message_id,filename,content_type,content_disposition,"+
     " content_id,size_bytes,storage_key)"+
     " VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
     [randomUUID(),messageId,attachment.filename??"",
      attachment.contentType??"application/octet-stream",
      attachment.contentDisposition??"attachment",
      attachment.cid??null,attachment.size,key]);
 }
}
export type NativeSyncStats={mailboxes:number;files:number;newSql:number;
 imports:number;flags:number;moves:number;expunges:number;pending:number};
export async function reconcileNativeMailbox(pool:Pool,root:string,
 mailboxId:string,dryRun=false):Promise<Omit<NativeSyncStats,"mailboxes">>{
 if(!UUID.test(mailboxId))hold("MAILBOX_ID");
 await mkdir(join(root,mailboxId,"Maildir"),{recursive:true,mode:0o700});
 const snapshot=await stableSnapshot(root,mailboxId);
 const {rows:sql}=await pool.query<SqlMessage>(
  "SELECT id,folder,is_read,raw_message FROM messages WHERE mailbox_id=$1",
  [mailboxId]);
 const {rows:catalog}=await pool.query<Catalogue>(
  "SELECT message_id,relative_path,mime_sha256,folder_name,seen,"+
  " missing_since,state FROM imap_native_maildir_catalog WHERE mailbox_id=$1",
  [mailboxId]);
 const mailRoot=join(root,mailboxId);
 const filePaths=new Map(snapshot.files.map(f=>[rel(mailRoot,f),f]));
 const known=new Map(catalog.map(c=>[c.message_id,c]));
 const sqlById=new Map(sql.map(m=>[m.id,m]));
 const resolved=new Map<string,NativeFile>();
 const assigned=new Set<string>();
 const rawHashes=new Map<string,string>();
 const digestCounts=new Map<string,number>();
 for(const message of sql){
   const bytes=await sourceBytes(message.raw_message);
   const fingerprint=sha(bytes);
   rawHashes.set(message.id,fingerprint);
   digestCounts.set(fingerprint,(digestCounts.get(fingerprint)??0)+1);
 }
 // Existing verified catalogue rows take precedence over filename claims.
 for(const c of catalog.filter(c=>c.state==="active")){
   const file=c.relative_path?filePaths.get(c.relative_path):undefined;
   if(file){
     if(file.sha256!==c.mime_sha256)hold("TRACKED_MIME_CHANGED");
     resolved.set(c.message_id,file);assigned.add(rel(mailRoot,file));
   }
 }
 for(const message of sql){
   if(resolved.has(message.id)||known.has(message.id))continue;
   const digest=rawHashes.get(message.id)!;
   const matches=snapshot.files.filter(f=>!assigned.has(rel(mailRoot,f))&&
      f.sha256===digest&&existingFileId(f.name)===message.id);
   if(matches.length>1)hold("DUPLICATE_SOURCE_UUID");
   if(matches.length===1){
     const file=matches[0];resolved.set(message.id,file);
     assigned.add(rel(mailRoot,file));
   }
 }
 // Dovecot MOVE can rename the base filename: match only unique original
 // bytes across the COMPLETE mailbox, never an RFC Message-ID header.
 for(const c of catalog.filter(c=>c.state==="active"&&!resolved.has(c.message_id))){
   const oldBase=c.relative_path?.split("/").at(-1)?.split(":2,")[0];
   const candidates=snapshot.files.filter(f=>
     !assigned.has(rel(mailRoot,f))&&f.sha256===c.mime_sha256);
   // An IMAP COPY may have the same MIME as the expunged source, but
   // is already assigned by its durable catalogue path. Only a still
   // unassigned same-base file can represent a proven MOVE.
   const matches=candidates.filter(f=>
     existingFileId(f.name)===existingFileId(oldBase??"")&&
     f.name.split(":2,")[0]===oldBase);
   // Real Dovecot UID MOVE may regenerate the underlying Maildir base
   // filename. Accept its destination solely when MIME ownership is unique
   // across this entire SQL mailbox and there is one unassigned native copy.
   // Identical-content COPY/APPEND ambiguity must always HOLD.
   const safeMatches=matches.length>0?matches:candidates;
   if(safeMatches.length>0&&
      ((digestCounts.get(c.mime_sha256)??0)!==1||
       safeMatches.length!==1||candidates.length!==1))
     hold("AMBIGUOUS_OWNED_MIME");
   if(safeMatches.length===1){
     const file=safeMatches[0];resolved.set(c.message_id,file);
     assigned.add(rel(mailRoot,file));
   }
 }
 let newSql=0,imports=0,flags=0,moves=0,expunges=0,pending=0;
 if(dryRun){
   for(const m of sql){
     const file=resolved.get(m.id);
     if(!file){if(known.has(m.id))pending++;else newSql++;}
     else if(m.folder!==file.folder)moves++;
     else if(m.is_read!==file.seen)flags++;
   }
   imports=snapshot.files.length-assigned.size;
   return {files:snapshot.files.length,newSql,imports,flags,moves,expunges,pending};
 }
 const db=await pool.connect();
 let committing=false,broken=false;
 try{
   await db.query("BEGIN");
   await db.query("SET LOCAL lock_timeout='1500ms'");
   const account=await db.query(
    "SELECT 1 FROM accounts a LEFT JOIN tenant_namespaces n ON n.id=a.namespace_id"+
    " WHERE a.id=$1 AND a.disabled_at IS NULL"+
    " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
    " AND (a.namespace_id IS NULL OR (n.id IS NOT NULL"+
    " AND n.disabled_at IS NULL AND n.deletion_fenced_at IS NULL)) FOR UPDATE OF a",
    [mailboxId]);
   if(account.rowCount!==1)hold("ACCOUNT_INACTIVE");
   // Refuse stale SQL reads: no second writer may silently take over after
   // our catalogue and native snapshots were read.
   const [live,recorded]=await Promise.all([
     db.query<{id:string;folder:string;is_read:boolean}>(
       "SELECT id,folder,is_read FROM messages WHERE mailbox_id=$1",
       [mailboxId]),
     db.query<Catalogue>(
       "SELECT message_id,relative_path,mime_sha256,folder_name,seen,"+
       " missing_since,state FROM imap_native_maildir_catalog"+
       " WHERE mailbox_id=$1 FOR UPDATE",[mailboxId]),
   ]);
   if(JSON.stringify(live.rows.map(x=>[x.id,x.folder,x.is_read]).sort())!==
      JSON.stringify(sql.map(x=>[x.id,x.folder,x.is_read]).sort())||
      JSON.stringify(recorded.rows.map(x=>[x.message_id,x.relative_path,x.state]).sort())!==
      JSON.stringify(catalog.map(x=>[x.message_id,x.relative_path,x.state]).sort()))
     hold("CONCURRENT_SQL_CHANGE");
   for(const message of sql){
     const current=known.get(message.id),file=resolved.get(message.id);
     const mime=rawHashes.get(message.id)!;
     if(current?.state==="deleted_by_native"||
        current?.state==="deleted_by_sql")hold("SQL_TOMBSTONE_RESURRECTION");
     if(file){
       if(!current&&message.folder!==file.folder)
         hold("BASELINE_WRONG_FOLDER_REQUIRES_OFFLINE_RELOCATION");
       let observed=file;
       // A user changing flags in the IMAP client wins when both surfaces
       // changed. When only HTTP changed, do not overwrite SQL with old flags.
       if(current && file.seen!==current.seen){
         if(message.is_read!==file.seen){
           await db.query("UPDATE messages SET is_read=$3"+
            " WHERE mailbox_id=$1 AND id=$2",[mailboxId,message.id,file.seen]);
           flags++;
         }
       }else if(message.is_read!==file.seen){
         // SQL-only \Seen change: reflect it back into Maildir rather than
         // continuously undoing the browser's explicit read/unread action.
         observed=await changeSeen(file,message.is_read);
         flags++;
       }
       if(message.folder!==observed.folder){
         await db.query("UPDATE messages SET folder=$3"+
           " WHERE mailbox_id=$1 AND id=$2",[mailboxId,message.id,observed.folder]);
         moves++;
       }
       await db.query("INSERT INTO imap_native_maildir_catalog"+
        " (mailbox_id,message_id,relative_path,mime_sha256,folder_name,seen)"+
        " VALUES($1,$2,$3,$4,$5,$6)"+
        " ON CONFLICT(mailbox_id,message_id) DO UPDATE SET"+
        " relative_path=excluded.relative_path,folder_name=excluded.folder_name,"+
        " seen=excluded.seen,missing_since=NULL,last_seen_at=now()"+
        " WHERE imap_native_maildir_catalog.state='active'",
        [mailboxId,message.id,rel(mailRoot,observed),mime,
         observed.folder,observed.seen]);
     }else if(current){
       // No file in any folder: a full stable snapshot must prove absence
       // for at least 30 seconds before SQL deletion.
       if(!current.missing_since){
         await db.query("UPDATE imap_native_maildir_catalog"+
          " SET missing_since=now() WHERE mailbox_id=$1 AND message_id=$2",
          [mailboxId,message.id]);pending++;
       }else if(Date.now()-new Date(current.missing_since).getTime()>30000){
         await db.query("UPDATE imap_native_maildir_catalog"+
           " SET state='deleted_by_native',relative_path=NULL,"+
           " missing_since=NULL,last_seen_at=now()"+
           " WHERE mailbox_id=$1 AND message_id=$2",[mailboxId,message.id]);
         await db.query("DELETE FROM messages WHERE mailbox_id=$1 AND id=$2",
           [mailboxId,message.id]);expunges++;
       }else pending++;
     }else{
       // Crash-safe append: a previously installed original UUID is first
       // recognised from the snapshot. Never overwrite a native file.
       const raw=await sourceBytes(message.raw_message);
       const path=await installRaw(root,mailboxId,message.folder,message.id,raw,
         message.is_read);
       await db.query("INSERT INTO imap_native_maildir_catalog"+
        " (mailbox_id,message_id,relative_path,mime_sha256,folder_name,seen)"+
        " VALUES($1,$2,$3,$4,$5,$6)",
        [mailboxId,message.id,relative(mailRoot,path),mime,message.folder,
         message.is_read]);newSql++;
     }
   }
   for(const record of catalog){
     if(record.state!=="active"||sqlById.has(record.message_id))continue;
     const path=record.relative_path?filePaths.get(record.relative_path):null;
     if(path){
       await unlink(path.path);
       // The external native deletion must succeed before DB tombstone.
     }
     await db.query("UPDATE imap_native_maildir_catalog"+
       " SET state='deleted_by_sql',relative_path=NULL,missing_since=NULL"+
       " WHERE mailbox_id=$1 AND message_id=$2",[mailboxId,record.message_id]);
   }
   for(const file of snapshot.files){
     if(assigned.has(rel(mailRoot,file)))continue;
     // A previously expunged SQL UUID may never be reimported even if
     // somebody copied an old Maildir file back into place.
     const id=existingFileId(file.name);
     if(id&&known.get(id)?.state!=="active"&&known.has(id))
       hold("EXPUNGED_FILE_RESURRECTION");
     const newId=randomUUID();
     await insertImported(db,mailboxId,newId,file);
     await db.query("INSERT INTO imap_native_maildir_catalog"+
      " (mailbox_id,message_id,relative_path,mime_sha256,folder_name,seen)"+
      " VALUES($1,$2,$3,$4,$5,$6)",
      [mailboxId,newId,rel(mailRoot,file),file.sha256,file.folder,file.seen]);
     imports++;
   }
   committing=true;
   await db.query("COMMIT");
   return {files:snapshot.files.length,newSql,imports,flags,moves,expunges,pending};
 }catch(e){
   broken=true;
   if(!committing)await db.query("ROLLBACK").catch(()=>{});
   if(committing)throw Error("HLP274_NATIVE_SYNC_COMMIT_UNCERTAIN_HOLD",{cause:e});
   throw e;
 }finally{db.release(broken);}
}
