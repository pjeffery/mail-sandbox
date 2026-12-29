/**
 * Safely inspect a complete Maildir++ snapshot without modifying any file.
 * Dovecot remains the sole writer of flags, UIDs and folder operations.
 * PostgreSQL's original MIME blobs establish ownership; a filename alone
 * is never authentication or a licence to delete another mailbox's message.
 */
import { createHash } from "node:crypto";
import {
  open,
  readdir,
  lstat,
} from "node:fs/promises";
import { join } from "node:path";
import { constants } from "node:fs";
export type NativeFile = Readonly<{
  folder:string; name:string; path:string; sha256:string; size:number;
  seen:boolean; fingerprint:string;
}>;
const accountPattern=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const maildirFilename=/^[^/\x00:]+(?::2,([A-Za-z]*))?$/;
const protectedFile=/^(?:dovecot-|subscriptions|maildirsize|courier)/;
const MAX_BYTES=25*1024*1024;
const safeFolder=(folder:string)=>
  folder==="INBOX"||folder==="inbox"||
  /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/.test(folder)&&
  !folder.includes("..")&&!folder.includes("//")&&
  !folder.endsWith("/")&&!/^inbox\b/i.test(folder);
const hold=(reason:string):never=>{throw Error("HLP274_MAILDIR_"+reason+"_HOLD");};
function resolveFolder(name:string):string{
  if(name==="Maildir")return "inbox";
  if(!name.startsWith(".")||name.length<2||name.includes(".."))hold("FOLDER_NAME");
  const folder=name.slice(1).replaceAll(".","/");
  if(!safeFolder(folder))hold("FOLDER_NAME");
  return folder.toLowerCase()==="sent"?"sent":folder;
}
async function digestFile(path:string):Promise<{sha256:string;size:number;fingerprint:string}>{
  const initial=await lstat(path);
  if(!initial.isFile()||initial.isSymbolicLink()||initial.size>MAX_BYTES)
    hold("UNSAFE_FILE");
  const f=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{
    const st=await f.stat();
    if(!st.isFile()||st.ino!==initial.ino||st.size!==initial.size)
      hold("FILE_REPLACED");
    const hash=createHash("sha256");
    const chunk=Buffer.alloc(65536);
    let size=0;
    while(true){
      const {bytesRead}=await f.read(chunk,0,chunk.length,null);
      if(bytesRead===0)break;
      size+=bytesRead;if(size>MAX_BYTES)hold("MESSAGE_TOO_LARGE");
      hash.update(chunk.subarray(0,bytesRead));
    }
    const end=await f.stat();
    if(end.ino!==st.ino||end.size!==st.size||end.mtimeMs!==st.mtimeMs)
      hold("CONCURRENT_FILE_CHANGE");
    return {sha256:hash.digest("hex"),size,
      fingerprint:String(st.ino)+":"+String(st.mtimeMs)+":"+size};
  }finally{await f.close();}
}
export async function scanMailbox(root:string,mailboxId:string):Promise<NativeFile[]>{
  if(!accountPattern.test(mailboxId))hold("INVALID_MAILBOX");
  const base=join(root,mailboxId,"Maildir");
  const stat=await lstat(base);
  if(!stat.isDirectory()||stat.isSymbolicLink())hold("UNSAFE_MAILBOX_DIR");
  const folders=[{folder:"inbox",dir:base}];
  for(const entry of await readdir(base,{withFileTypes:true})){
    if(!entry.name.startsWith("."))continue;
    if(!entry.isDirectory()||entry.isSymbolicLink())hold("UNSAFE_FOLDER_DIR");
    folders.push({folder:resolveFolder(entry.name),dir:join(base,entry.name)});
  }
  if(new Set(folders.map(x=>x.folder)).size!==folders.length)
    hold("DUPLICATE_FOLDER_ALIAS");
  const files:NativeFile[]=[];
  for(const {folder,dir} of folders){
    for(const part of ["cur","new"]){
      const location=join(dir,part);
      let entries;
      try{entries=await readdir(location,{withFileTypes:true});}
      catch(e){if((e as NodeJS.ErrnoException).code==="ENOENT")continue;throw e;}
      for(const entry of entries){
        if(entry.name.startsWith(".")||protectedFile.test(entry.name))continue;
        if(!entry.isFile()||entry.isSymbolicLink())hold("UNSAFE_MESSAGE_ENTRY");
        const flags=maildirFilename.exec(entry.name);
        if(!flags)hold("UNSAFE_FILENAME");
        const path=join(location,entry.name),metadata=await digestFile(path);
        files.push({folder,name:entry.name,path,
          seen:(flags?.[1]??"").includes("S"),...metadata});
        if(files.length>10000)hold("SNAPSHOT_TOO_LARGE");
      }
    }
  }
  return files.sort((a,b)=>a.path.localeCompare(b.path));
}
export function sameSnapshot(a:readonly NativeFile[],b:readonly NativeFile[]):boolean{
  return a.length===b.length&&a.every((v,i)=>{
    const next=b[i];
    return !!next&&v.path===next.path&&v.sha256===next.sha256&&
      v.fingerprint===next.fingerprint;
  });
}
export function existingFileId(filename:string):string|null{
  const id=filename.split(":")[0];
  return accountPattern.test(id)?id:null;
}
export function folderMaildir(root:string,mailboxId:string,folder:string):string{
  if(!accountPattern.test(mailboxId)||!safeFolder(folder))hold("INVALID_TARGET");
  const base=join(root,mailboxId,"Maildir");
  return folder==="inbox"||folder==="INBOX"?base:
    join(base,"."+(folder.toLowerCase()==="sent"?"Sent":folder).replaceAll("/","."));
}
