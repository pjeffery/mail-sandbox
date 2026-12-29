/**
 * Continuously reconcile original MIME/flags/folders through a durable
 * PostgreSQL ownership fence, after an observed old-mirror stop.
 * This is NOT a scheduler that runs inside Fastify or the old IMAP bridge.
 */
import {createServer} from "node:http";
import {
  pool,
  assertProductionRuntimeDbPrivileges,
} from
  "../../../packages/database/src/index.js";
import {acquireRuntimeOwnership} from
  "../../../packages/database/src/native-imap-runtime-exclusion.js";
import {reconcileNativeMailbox} from "./maildir-native-sync.js";
const source=process.env.HLP274_BUILT_SOURCE_SHA??"";
const root=process.env.IMAP_MIRROR_DIR??"";
if(process.env.HLP274_NATIVE_SYNC_RUNTIME!=="DURABLE_SQL_MAILDIR_OWNER"||
   process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
   process.env.NODE_ENV!=="production"||
   process.env.GITHUB_ACTIONS==="true"||
   process.env.HLP251_NATIVE_SANDBOX_MODE||
   process.env.MAIL_SANDBOX_DB_CLIENT!=="mail-sandbox-native-sync"||
   !/^[a-f0-9]{40}$/.test(source)||root!=="/srv/vmail")
  throw Error("HLP274_NATIVE_SYNC_EXPLICIT_RUNTIME_REQUIRED");
await assertProductionRuntimeDbPrivileges();
const lock=await acquireRuntimeOwnership(pool,"native-writer");
if(!lock)throw Error("HLP274_SQL_MIRROR_STILL_OWNS_RUNTIME");
const ownership=lock;
let stopping=false,ready=false,failed=false;
async function assertOwner(){
 if(!(await ownership.assertHeld()))throw Error("HLP274_NATIVE_SYNC_ADVISORY_OWNER_LOST");
 const rows=await pool.query<{source_sha:string}>(
   "SELECT source_sha FROM imap_native_activation WHERE sole_row=true");
 if(rows.rowCount!==1||rows.rows[0].source_sha!==source)
   throw Error("HLP274_NATIVE_SYNC_RELEASE_FENCE_MISSING");
 const old=await pool.query<{active:boolean}>(
   "SELECT EXISTS(SELECT 1 FROM pg_stat_activity"+
   " WHERE datname=current_database() AND"+
   " application_name='mail-sandbox-imap' AND pid<>pg_backend_pid()) AS active");
 if(old.rows[0]?.active)throw Error("HLP274_LEGACY_IMAP_SQL_SESSION_ACTIVE");
}
const http=createServer((req,res)=>{
 if(req.method!=="GET"||req.url!=="/health")
   return void res.writeHead(404).end();
 res.writeHead(ready&&!failed?200:503).end(ready&&!failed?"native-sync-ready":"native-sync-unavailable");
});
const halt=async()=>{stopping=true;ready=false;
 if(http.listening)await new Promise<void>(r=>http.close(()=>r()));
 try{await ownership.release();}finally{await pool.end();}
};
process.on("SIGTERM",()=>{stopping=true;ready=false;});
process.on("SIGINT",()=>{stopping=true;ready=false;});
let cycles=0;
try{
 await assertOwner();
 http.listen(9187,"127.0.0.1");
 while(!stopping){
   await assertOwner();
   const {rows}=await pool.query<{id:string}>(
     "SELECT a.id FROM accounts a LEFT JOIN tenant_namespaces n ON n.id=a.namespace_id"+
     " WHERE a.disabled_at IS NULL"+
     " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
     " AND (a.namespace_id IS NULL OR (n.id IS NOT NULL"+
     " AND n.disabled_at IS NULL AND n.deletion_fenced_at IS NULL))"+
     " ORDER BY a.id LIMIT 10001");
   if(rows.length>10000)throw Error("HLP274_NATIVE_SYNC_UNBOUNDED_MAILBOXES");
   const summary={mailboxes:rows.length,files:0,newSql:0,imports:0,
     flags:0,moves:0,expunges:0,pending:0};
   for(const row of rows){
     if(stopping)break;
     await assertOwner();
     const stats=await reconcileNativeMailbox(pool,root,row.id);
     for(const key of Object.keys(stats) as (keyof typeof stats)[])
       summary[key]+=stats[key];
   }
   if(!stopping){
     ready=true;cycles++;
     if(cycles===1||summary.newSql||summary.imports||summary.flags||
       summary.moves||summary.expunges)
       console.log(JSON.stringify({event:"hlp274_native_sync_completed",cycles,...summary}));
     await new Promise(resolve=>setTimeout(resolve,6000));
   }
 }
}catch(error){
 failed=true;ready=false;
 console.error(JSON.stringify({event:"hlp274_native_sync_halt",
   reason:error instanceof Error?error.message:"UNKNOWN"}));
 process.exitCode=78;
}finally{await halt();}
