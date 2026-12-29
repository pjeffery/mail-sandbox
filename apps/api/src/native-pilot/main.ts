/** Private pilot entrypoint. Never invoked from current Standalone Compose. */
import {
  lstat,
  readFile,
} from "node:fs/promises";
import {issueVerifiedPilotReadGrant} from
  "../../../../packages/database/src/native-imap-pilot-read-grant.js";
const paths=[
  process.env.HLP274_RELEASE_TRUST_ROOT_FILE,
  process.env.HLP274_NATIVE_PILOT_APPROVAL_FILE,
  process.env.HLP274_NATIVE_PILOT_SIGNATURE_FILE,
];
if(process.env.HLP274_NATIVE_PILOT_RUNTIME!=="EXPLICIT_R2_REVIEW"||
   paths.some(x=>!x||!x.startsWith("/run/secrets/"))||
   process.env.NODE_ENV!=="production"||
   process.env.GITHUB_ACTIONS==="true"||
   process.env.HLP251_NATIVE_SANDBOX_MODE)
  throw Error("HLP274_NATIVE_PILOT_SERVICE_DISABLED");
for(const path of paths){
  const st=await lstat(path!);
  if(!st.isFile()||st.isSymbolicLink()||st.size>8192||
    (st.mode&0o022)!==0)
    throw Error("HLP274_NATIVE_PILOT_UNSAFE_APPROVAL_FILE");
}
const [pem,manifest,signature]=await Promise.all([
  readFile(paths[0]!,"utf8"),readFile(paths[1]!),readFile(paths[2]!),
]);
// Signed authority is checked BEFORE connecting to the database or
// exposing the listener. No environment flag alone can enable reads.
const grant=issueVerifiedPilotReadGrant(
  manifest,signature,pem,process.env);
// Defer connection configuration and Fastify imports until after the
// exact-source signed pilot grant is validated.
const {assertProductionRuntimeDbPrivileges,pool}=await import(
  "../../../../packages/database/src/index.js");
const {createPrivateNativePilot}=await import("./service.js");
await assertProductionRuntimeDbPrivileges();
const app=await createPrivateNativePilot(pool,grant);
const port=Number(process.env.HLP274_PRIVATE_PILOT_PORT??18081);
const dockerLoopback=process.env.HLP274_DOCKER_LOOPBACK_PORT_SCOPE==="YES";
if(!Number.isSafeInteger(port)||port!==18081||
   (!dockerLoopback&&process.env.HTTP_HOST &&
     process.env.HTTP_HOST!=="127.0.0.1"))
  throw Error("HLP274_NATIVE_PILOT_NETWORK_SCOPE_HOLD");
// Docker host-only publishing 127.0.0.1:18081 requires listening on the
// container interface; without that dedicated scope remain loopback-only.
await app.listen({host:dockerLoopback?"0.0.0.0":"127.0.0.1",port});
console.log(JSON.stringify({event:"hlp274_private_native_read_ready",
  privateOnly:true,mutations:false}));
for(const signal of ["SIGTERM","SIGINT"])
  process.once(signal,()=>void app.close().then(()=>pool.end()));
