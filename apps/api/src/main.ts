/**
 * HTTP process entry point: serve the API and the built React application.
 * Read server.ts for routes, sessions and message access checks.
 */
import { createApi } from "./server.js";
import { config } from "../../../packages/config/src/index.js";
import {
  assertProductionRuntimeDbPrivileges,
  pool,
} from "../../../packages/database/src/index.js";
// Native shadow reads are available on the EXISTING live API only with an
// explicit exact-source, short-lived, cryptographically verified tenant grant.
// Never enable native message lists or IMAP writes from an environment flag.
let verifiedNativeReadGrant:import(
  "../../../packages/database/src/native-imap-pilot-read-grant.js"
).NativePilotReadGrant|undefined;
if(process.env.HLP274_NATIVE_API_READ_SHADOW){
  if(process.env.HLP274_NATIVE_API_READ_SHADOW!=="EXPLICIT_R2_REVIEW"||
     process.env.HLP274_RELEASE_TICKET!=="HLP-274"||
     process.env.NODE_ENV!=="production"||
     process.env.GITHUB_ACTIONS==="true"||
     process.env.HLP251_NATIVE_SANDBOX_MODE)
    throw Error("HLP274_LIVE_NATIVE_READ_SHADOW_DISABLED");
  const {lstat,readFile}=await import("node:fs/promises");
  const names=["HLP274_RELEASE_TRUST_ROOT_FILE",
    "HLP274_NATIVE_PILOT_APPROVAL_FILE",
    "HLP274_NATIVE_PILOT_SIGNATURE_FILE"] as const;
  const paths=names.map(n=>process.env[n]);
  if(paths.some(p=>!p?.startsWith("/run/secrets/")))
    throw Error("HLP274_LIVE_NATIVE_READ_APPROVAL_REQUIRED");
  for(const file of paths){
    const st=await lstat(file!);
    if(!st.isFile()||st.isSymbolicLink()||st.size<1||st.size>8192||
       (st.mode&0o022)!==0)
      throw Error("HLP274_LIVE_NATIVE_READ_UNSAFE_APPROVAL");
  }
  const [pem,record,signature]=await Promise.all(paths.map(p=>readFile(p!)));
  const {issueVerifiedPilotReadGrant}=await import(
    "../../../packages/database/src/native-imap-pilot-read-grant.js");
  verifiedNativeReadGrant=issueVerifiedPilotReadGrant(record,signature,
    pem.toString("utf8"),process.env);
}
await assertProductionRuntimeDbPrivileges();
const app = verifiedNativeReadGrant
  ? await createApi({verifiedNativeReadGrant})
  : await createApi();
await app.listen({ host: config.HTTP_HOST, port: config.HTTP_PORT });
// Stop accepting requests and close Fastify before releasing its database connections.
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(
    signal,
    () =>
      void app
        .close()
        .then(() => pool.end())
        .then(() => process.exit(0)),
  );
