/** HLP-274 one-shot native observer uses dedicated restricted PostgreSQL
 * credentials, never shared API/SMTP credentials or a privileged migrator.
 * The existing production app remains untouched until exact-source GO.
 */
import {
  lstat,
  readFile,
} from "node:fs/promises";
import {Pool} from "pg";
import {assertNativeObserverDatabaseRole} from
  "../../../packages/database/src/native-imap-observer-role.js";

export async function openNativeObserverPool():Promise<Pool>{
  const path=process.env.HLP274_NATIVE_OBSERVER_DATABASE_URL_FILE??"";
  if(!path.startsWith("/run/secrets/")||
     process.env.NODE_ENV!=="production"||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE)
    throw Error("HLP274_NATIVE_OBSERVER_DB_SECRET_REQUIRED");
  const st=await lstat(path);
  if(!st.isFile()||st.isSymbolicLink()||
     st.size<30||st.size>2048||(st.mode&0o077)!==0)
    throw Error("HLP274_NATIVE_OBSERVER_DB_SECRET_UNSAFE");
  const connectionString=(await readFile(path,"utf8")).trim();
  let target:URL;
  try{target=new URL(connectionString);}
  catch{throw Error("HLP274_NATIVE_OBSERVER_DB_URL_INVALID");}
  if(target.protocol!=="postgresql:"||target.hostname!=="postgres"||
     target.port!==""&&target.port!=="5432"||
     target.pathname!=="/mail_sandbox"||
     target.username!=="mail_sandbox_native_observer_login"||
     !target.password||target.search||target.hash)
    throw Error("HLP274_NATIVE_OBSERVER_DB_TARGET_HOLD");
  const pool=new Pool({
    connectionString,
    options:"-c role=mail_sandbox_native_observer",
    application_name:"mail-sandbox-native-observer",
    max:2,connectionTimeoutMillis:5000,idleTimeoutMillis:1000,
  });
  try{await assertNativeObserverDatabaseRole(pool);return pool;}
  catch(error){await pool.end();throw error;}
}
