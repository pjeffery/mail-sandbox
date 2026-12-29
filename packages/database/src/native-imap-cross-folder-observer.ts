/**
 * HLP-251 pure cross-folder observation planner. It performs NO SQL, native
 * IMAP, filesystem or service work. Only an independently authenticated,
 * certificate-pinned native witness plus a fenced SQL transaction may turn
 * this plan into an admitted projection. Labels are not attestation.
 *
 * A MOVE is a proved disappearance from one folder and a proved arrival in
 * another, never two inferred events. APPEND and COPY require exact owned
 * MIME identities and a distinct native provenance assertion. A missing
 * message without a VANISHED/expunge or MOVE proof always HOLDS.
 */
export type NativeCopy=Readonly<{
  messageId:string;uid:number;mimeSha256:string;flags:readonly string[];
}>;
export type FolderState=Readonly<{
  folder:string;uidValidity:number;sequence:number;
  copies:readonly NativeCopy[];
  tombstones:readonly {messageId:string;uid:number;uidValidity:number;sequence:number}[];
}>;
export type FolderObservation=Readonly<{
  folder:string;uidValidity:number;sequence:number;complete:true;
  copies:readonly NativeCopy[];
  confirmedExpunges:readonly string[];
}>;
export type ProvenTransfer=Readonly<{
  kind:"MOVE"|"COPY";
  messageId:string;sourceFolder:string;destinationFolder:string;
  sourceUid:number;destinationUid:number;mimeSha256:string;
}>;
export type ProvenAppend=Readonly<{
  messageId:string;folder:string;uid:number;mimeSha256:string;
  // The source SQL/blob auditor separately verifies that the APPEND import
  // committed to this exact mailbox; this label alone cannot prove it.
  committedOwnedImport:true;
}>;
export type FolderMutation=Readonly<{
  folder:string;kind:"FLAGS_CHANGED"|"EXPUNGED";
  messageId:string;uid:number;uidValidity:number;sequence:number;
  beforeFlags:readonly string[];afterFlags:readonly string[];
}>;
export type FolderPlan=
  | {status:"held";reason:string}
  | {status:"unchanged"|"planned";folders:readonly FolderState[];
     mutations:readonly FolderMutation[];transfers:readonly ProvenTransfer[];
     appends:readonly ProvenAppend[]};

const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const digest=/^[a-f0-9]{64}$/;
const folderPattern=/^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const flags=new Set(["\\Seen","\\Flagged","\\Answered","\\Deleted","\\Draft"]);
function validFolder(name:string):boolean {
  return typeof name==="string"&&folderPattern.test(name)&&
    !name.includes("..")&&!name.includes("//")&&!name.endsWith("/")&&
    (!/^inbox(?:\/|$)/i.test(name)||/^INBOX(?:\/|$)/.test(name));
}
function validUid(n:number):boolean {
  return Number.isSafeInteger(n)&&n>=1&&n<=4294967295;
}
function cleanCopies(copies:readonly NativeCopy[]):NativeCopy[]|null {
  if(!Array.isArray(copies)||copies.length>10000)return null;
  const result:NativeCopy[]=[];
  const uids=new Set<number>(),ids=new Set<string>();
  for(const c of copies){
    if(!c||!uuid.test(c.messageId)||!validUid(c.uid)||
       !digest.test(c.mimeSha256)||!Array.isArray(c.flags)||
       c.flags.some((x:string)=>!flags.has(x))||
       new Set(c.flags).size!==c.flags.length||
       uids.has(c.uid)||ids.has(c.messageId))return null;
    uids.add(c.uid);ids.add(c.messageId);
    result.push({...c,flags:[...c.flags].sort()});
  }
  return result.sort((a,b)=>a.uid-b.uid);
}
const key=(folder:string,id:string)=>folder+"\x00"+id;
function identical(a:unknown,b:unknown):boolean {
  return JSON.stringify(a)===JSON.stringify(b);
}
export function planCrossFolderObservation(
  mailboxId:string,owned:readonly {messageId:string;mimeSha256:string}[],
  previous:readonly FolderState[],observed:readonly FolderObservation[],
  transfers:readonly ProvenTransfer[],appends:readonly ProvenAppend[],
):FolderPlan{
  const held=(reason:string):FolderPlan=>({status:"held",reason});
  if(!uuid.test(mailboxId)||!Array.isArray(owned)||!Array.isArray(previous)||
     !Array.isArray(observed)||!Array.isArray(transfers)||!Array.isArray(appends)||
     observed.length<1||observed.length>128||previous.length>128)
    return held("INVALID_MAILBOX_OR_BATCH");
  const source=new Map(owned.map(x=>[x.messageId,x.mimeSha256]));
  if(source.size!==owned.length || owned.length>10000 ||
     owned.some(x=>!uuid.test(x.messageId)||!digest.test(x.mimeSha256)))
    return held("SOURCE_OWNERSHIP_UNPROVEN");
  const priorFolders=new Map(previous.map(x=>[x.folder,x]));
  const nextFolders=new Map(observed.map(x=>[x.folder,x]));
  if(priorFolders.size!==previous.length||nextFolders.size!==observed.length||
     [...priorFolders.keys(),...nextFolders.keys()].some(x=>!validFolder(x))||
     [...priorFolders.keys()].some(x=>!nextFolders.has(x)))
    return held("FOLDER_DELETION_OR_DUPLICATE_UNPROVEN");
  const priorCopies=new Map<string,NativeCopy>();
  const disappeared=new Map<string,NativeCopy>();
  const additions=new Map<string,NativeCopy>();
  const results:FolderState[]=[];
  const mutations:FolderMutation[]=[];
  let changed=false;
  let total=0;
  for(const obs of [...observed].sort((a,b)=>a.folder.localeCompare(b.folder))){
    const now=cleanCopies(obs.copies);
    const prev=priorFolders.get(obs.folder);
    const before=prev?cleanCopies(prev.copies):[];
    if(obs.complete!==true||!validUid(obs.uidValidity)||
       !Number.isSafeInteger(obs.sequence)||obs.sequence<1||
       !now||!before||!Array.isArray(obs.confirmedExpunges)||
       new Set(obs.confirmedExpunges).size!==obs.confirmedExpunges.length||
       obs.confirmedExpunges.some((x:string)=>!uuid.test(x)))
      return held("UNVERIFIED_FOLDER_OBSERVATION");
    total+=now.length;
    if(total>10000)return held("UNSAFE_NATIVE_SNAPSHOT_SIZE");
    if((!prev&&obs.sequence!==1)||
       (prev&&(obs.uidValidity!==prev.uidValidity||
         obs.sequence<prev.sequence||obs.sequence>prev.sequence+1)))
      return held("UIDVALIDITY_OR_SEQUENCE_DISCONTINUITY");
    const tombs=prev?.tombstones??[];
    if(tombs.some((t:FolderState["tombstones"][number])=>!uuid.test(t.messageId)||!validUid(t.uid)||
        t.uidValidity!==obs.uidValidity||t.sequence>obs.sequence))
      return held("INVALID_DURABLE_TOMBSTONE");
    const priorById=new Map(before.map(c=>[c.messageId,c]));
    const nextById=new Map(now.map(c=>[c.messageId,c]));
    for(const c of now){
      if(source.get(c.messageId)!==c.mimeSha256)
        return held("UNOWNED_NATIVE_MIME");
      if(tombs.some((t:FolderState["tombstones"][number])=>t.messageId===c.messageId||t.uid===c.uid))
        return held("TOMBSTONE_RESURRECTION");
      const old=priorById.get(c.messageId);
      if(old && (old.uid!==c.uid||old.mimeSha256!==c.mimeSha256))
        return held("UID_REASSIGNMENT_OR_MIME_CHANGE");
      if(!old&&previous.length>0)additions.set(key(obs.folder,c.messageId),c);
      if(old && !identical(old.flags,c.flags)){
        if(obs.sequence===prev!.sequence)return held("STALE_FLAGS_REPLAY");
        mutations.push({folder:obs.folder,kind:"FLAGS_CHANGED",
          messageId:c.messageId,uid:c.uid,uidValidity:obs.uidValidity,
          sequence:obs.sequence,beforeFlags:old.flags,afterFlags:c.flags});
      }
    }
    for(const c of before){
      const k=key(obs.folder,c.messageId);
      priorCopies.set(k,c);
      if(!nextById.has(c.messageId))disappeared.set(k,c);
    }
    if(prev&&obs.sequence===prev.sequence){
      if(disappeared.size&&[...disappeared.keys()].some(k=>k.startsWith(obs.folder+"\x00")))
        return held("STALE_REMOVAL_REPLAY");
      const provedReplay=obs.confirmedExpunges.every((id:string)=>
        tombs.some((t:FolderState["tombstones"][number])=>t.messageId===id && t.sequence===obs.sequence &&
          t.uidValidity===obs.uidValidity));
      if(now.length!==before.length||!provedReplay)
        return held("REPLAY_CONFLICT");
    }
    const nextTombs=[...tombs];
    if(prev){
      for(const missing of before.filter(c=>!nextById.has(c.messageId))){
        if(obs.sequence===prev.sequence)return held("MISSING_NEW_GENERATION");
        nextTombs.push({messageId:missing.messageId,uid:missing.uid,
          uidValidity:obs.uidValidity,sequence:obs.sequence});
        mutations.push({folder:obs.folder,kind:"EXPUNGED",
          messageId:missing.messageId,uid:missing.uid,uidValidity:obs.uidValidity,
          sequence:obs.sequence,beforeFlags:missing.flags,afterFlags:[]});
      }
    }
    const state:FolderState={folder:obs.folder,uidValidity:obs.uidValidity,
      sequence:obs.sequence,copies:now,tombstones:nextTombs};
    results.push(state);
    // FolderState is sourced from SQL and external JSON. Object key insertion
    // order is not a semantic change and must not force a new generation on
    // exact witnessed replay (even when key order differs).
    if(!prev||prev.folder!==state.folder||
       prev.uidValidity!==state.uidValidity||prev.sequence!==state.sequence||
       !identical(before,state.copies)||!identical(prev.tombstones,state.tombstones))
      changed=true;
  }
  const usedMissing=new Set<string>(),usedAdded=new Set<string>();
  for(const m of transfers){
    const from=key(m.sourceFolder,m.messageId),to=key(m.destinationFolder,m.messageId);
    const prior=priorCopies.get(from),dest=additions.get(to);
    if(!validFolder(m.sourceFolder)||!validFolder(m.destinationFolder)||
       m.sourceFolder===m.destinationFolder||!uuid.test(m.messageId)||
       !digest.test(m.mimeSha256)||!prior||!dest||
       prior.uid!==m.sourceUid||dest.uid!==m.destinationUid||
       prior.mimeSha256!==m.mimeSha256||dest.mimeSha256!==m.mimeSha256||
       usedAdded.has(to)||usedMissing.has(from)||
       (m.kind==="MOVE" && !disappeared.has(from))||
       (m.kind==="COPY" && disappeared.has(from))||
       !["MOVE","COPY"].includes(m.kind))
      return held("UNVERIFIED_CROSS_FOLDER_TRANSFER");
    usedAdded.add(to);
    if(m.kind==="MOVE")usedMissing.add(from);
  }
  const usedAppend=new Set<string>();
  for(const a of appends){
    const k=key(a.folder,a.messageId),dest=additions.get(k);
    if(!validFolder(a.folder)||!uuid.test(a.messageId)||!validUid(a.uid)||
       !digest.test(a.mimeSha256)||a.committedOwnedImport!==true||
       !dest||dest.uid!==a.uid||dest.mimeSha256!==a.mimeSha256||
       usedAdded.has(k)||usedAppend.has(k))
      return held("UNVERIFIED_NATIVE_APPEND");
    usedAppend.add(k);usedAdded.add(k);
  }
  if([...additions.keys()].some(k=>!usedAdded.has(k)))
    return held("UNPROVEN_MOVE_COPY_OR_APPEND");
  for(const obs of observed){
    const reported=new Set(obs.confirmedExpunges);
    const missing=[...disappeared].filter(([k])=>k.startsWith(obs.folder+"\x00"));
    if(priorFolders.get(obs.folder)?.sequence===obs.sequence)continue;
    for(const [k,c] of missing)
      if(!usedMissing.has(k)&&!reported.has(c.messageId))
        return held("MISSING_VANISHED_OR_MOVE_PROOF");
    for(const id of reported)
      if(!missing.some(([k,c])=>c.messageId===id&&!usedMissing.has(k)))
        return held("INVALID_EXPUNGE_PROOF");
  }
  // A proven MOVE does not permanently EXPUNGE the moved message.
  // Leave sticky tombstones only for genuine expunges; a later MOVE back
  // to a former folder must remain possible.
  const finalFolders=results.map(state=>({
    ...state,
    tombstones:state.tombstones.filter(t=>
      t.sequence!==state.sequence ||
      !usedMissing.has(key(state.folder,t.messageId))),
  }));
  const finalMutations=mutations.filter(m=>
    m.kind!=="EXPUNGED" || !usedMissing.has(key(m.folder,m.messageId)));
  // A first complete, independently witnessed baseline is allowed to contain
  // already-owned copies. It does not infer APPEND or EXPUNGE for that history.
  if(!previous.length&&transfers.length===0&&appends.length===0){
    return {status:"planned",folders:finalFolders,mutations:[],transfers:[],appends:[]};
  }
  // New folders are allowed only when every new copy has an explicit
  // transfer/append proof; the additions map above enforces this.
  return {status:changed?"planned":"unchanged",folders:finalFolders,
    mutations:finalMutations,transfers:[...transfers],appends:[...appends]};
}
