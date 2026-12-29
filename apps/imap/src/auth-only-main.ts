/**
 * HLP-274 production-shaped auth endpoint, NO SQL->Maildir mirror or native
 * writer. NOT referenced by current Standalone Compose. An independent signed
 * release authority plus a distinct image review are required before use.
 */
import {readFile} from "node:fs/promises";
import {lstat} from "node:fs/promises";
import {verifySoleOwnerAuthAuthority} from "../../../packages/database/src/sole-owner-runtime-authority.js";
import {
  verifyAuthOnlyReleaseAuthority,
  validatePinnedApprovalPublicKey,
  authenticateApprovedTenant,
} from "./native-auth-release-authority.js";

const ownerMode=process.env.HLP274_RELEASE_APPROVAL_MODE==="SOLE_OWNER_SYNTHETIC";
if(!ownerMode&&process.env.HLP274_RELEASE_APPROVAL_MODE!=="SIGNED_ED25519")
  throw Error("HLP274_AUTH_APPROVAL_MODE_HOLD");
const releaseRoot=process.env.HLP274_RELEASE_TRUST_ROOT_FILE;
const manifest=process.env.HLP274_RELEASE_APPROVAL_FILE;
const signatureFile=process.env.HLP274_RELEASE_APPROVAL_SIGNATURE_FILE;
const tokenPath=process.env.IMAP_BRIDGE_TOKEN_FILE;
if(!manifest||!tokenPath||(!ownerMode&&(!releaseRoot||!signatureFile))||
   process.env.HLP274_AUTH_ONLY_RUNTIME!=="EXPLICIT_R2_REVIEW"||
   process.env.IMAP_MIRROR_DIR||process.env.HLP251_IMAP_SCHEDULER_MODE)
  throw Error("HLP274_AUTH_ONLY_NOT_RELEASED");

for(const file of (ownerMode?[manifest,tokenPath]:
  [releaseRoot!,manifest,signatureFile!,tokenPath])){
  if(!file.startsWith("/run/secrets/"))
    throw Error("HLP274_AUTH_ONLY_UNSAFE_SECRET_PATH");
  const info=await lstat(file);
  if(!info.isFile()||info.isSymbolicLink()||info.size>8192||
     (info.mode & 0o022)!==0||
     (ownerMode&&file===manifest&&
      ((info.mode&0o777)!==0o600||info.uid!==(process.getuid?.()??-1))))
    throw Error("HLP274_AUTH_ONLY_INSECURE_SECRET");
}
const approval=ownerMode
  ? verifySoleOwnerAuthAuthority(await readFile(manifest),process.env)
  : verifyAuthOnlyReleaseAuthority(
      await readFile(manifest),await readFile(signatureFile!),
      validatePinnedApprovalPublicKey(await readFile(releaseRoot!,"utf8")),
      process.env);
const token=(await readFile(tokenPath,"utf8")).trim();
if(token.length<32||token.length>512||/\s/.test(token))
  throw Error("HLP274_AUTH_ONLY_WEAK_BRIDGE_SECRET");

// The release record is checked BEFORE opening SQL or the listener.
const {createImapAuthBridge}=await import("./bridge.js");
const {authenticate}=await import("../../../packages/database/src/accounts.js");
const {assertProductionRuntimeDbPrivileges,pool}=
  await import("../../../packages/database/src/index.js");
await assertProductionRuntimeDbPrivileges();
await pool.query("SELECT 1");
const server=createImapAuthBridge(token,(user,password)=>
  Date.now()>=approval.expiresAt
    ? Promise.resolve(null)
    : authenticateApprovedTenant(authenticate,(query,args)=>pool.query(query,[...args]),
        approval.tenantId,user,password));
const port=Number(process.env.IMAP_BRIDGE_PORT??9185);
if(port!==9185)throw Error("HLP274_AUTH_ONLY_PORT_SCOPE_HOLD");
await new Promise<void>((resolve,reject)=>{
  server.once("error",reject);
  server.listen(port,"0.0.0.0",()=>{
    server.off("error",reject);resolve();
  });
});
console.log(JSON.stringify({event:"hlp274_auth_only_bridge_ready",
  sourceSha:approval.sourceSha,tenantCount:1,writeAuthority:false}));
async function close():Promise<void>{
  await new Promise<void>(resolve=>server.close(()=>resolve()));
  await pool.end();
}
for(const signal of ["SIGTERM","SIGINT"])
  process.once(signal,()=>void close());
