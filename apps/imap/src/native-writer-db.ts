/** HLP-274 native delivery uses its own SQL identity, never API credentials.
 * This module is called ONLY after signed exact-source writer/mirror-stop
 * verification. No automatic role creation, credential generation or grants.
 */
import {
  lstat,
  readFile,
} from "node:fs/promises";
import {Pool} from "pg";
import {assertNativeWriterDatabaseRole} from
  "../../../packages/database/src/native-imap-production-roles.js";

export async function openNativeWriterPool():Promise<Pool>{
  const path=process.env.HLP274_NATIVE_WRITER_DATABASE_URL_FILE??"";
  if(!path.startsWith("/run/secrets/")||
     process.env.NODE_ENV!=="production"||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE)
    throw Error("HLP274_NATIVE_WRITER_DB_SECRET_REQUIRED");
  const stat=await lstat(path);
  if(!stat.isFile()||stat.isSymbolicLink()||
     stat.size<30||stat.size>2048||(stat.mode&0o077)!==0)
    throw Error("HLP274_NATIVE_WRITER_DB_SECRET_UNSAFE");
  const connectionString=(await readFile(path,"utf8")).trim();
  let target:URL;
  try{target=new URL(connectionString);}
  catch{throw Error("HLP274_NATIVE_WRITER_DB_URL_INVALID");}
  if(target.protocol!=="postgresql:"||target.hostname!=="postgres"||
     target.port!==""&&target.port!=="5432"||
     target.pathname!=="/mail_sandbox"||
     target.username!=="mail_sandbox_native_writer_login"||
     !target.password||target.search||target.hash)
    throw Error("HLP274_NATIVE_WRITER_DB_TARGET_HOLD");
  const pool=new Pool({
    connectionString,
    // PostgreSQL must authenticate as a dedicated login with membership in
    // the NOLOGIN native writer role; reject a login lacking that membership.
    options:"-c role=mail_sandbox_native_writer",
    application_name:"mail-sandbox-native-writer",
    max:2,
    connectionTimeoutMillis:5000,
    idleTimeoutMillis:1000,
  });
  try{await assertNativeWriterDatabaseRole(pool);return pool;}
  catch(err){await pool.end();throw err;}
}
