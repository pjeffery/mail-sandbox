/** HLP-274: external-approval boundary for a future auth-ONLY IMAP bridge.
 * This is NOT a writable native-IMAP authorisation or deployment path.
 * In particular the existing combined SQL->Maildir scheduler is never used.
 */
import {
  createPublicKey,
  verify,
} from "node:crypto";
import type {KeyObject} from "node:crypto";

const sha = /^[a-f0-9]{40}$/;
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
export type AuthOnlyReleaseAuthority = Readonly<{
  sourceSha:string;
  tenantId:string;
  nonce:string;
  approvedAt:number;
  expiresAt:number;
  purpose:"HLP274_SYNTHETIC_IMAP_AUTH_ONLY_V1";
}>;
export function verifyAuthOnlyReleaseAuthority(
  payload:Buffer,signature:Buffer,publicKey:KeyObject,
  env:NodeJS.ProcessEnv,now=Date.now(),
):AuthOnlyReleaseAuthority{
  if(process.versions.node.split(".")[0]!=="24"||
     env.NODE_ENV!=="production"||
     env.GITHUB_ACTIONS==="true"||
     env.HLP251_NATIVE_SANDBOX_MODE||
     env.HLP274_RELEASE_TICKET!=="HLP-274"||
     !sha.test(env.HLP274_BUILT_SOURCE_SHA??""))
    throw Error("HLP274_AUTH_ONLY_NOT_PRODUCTION_APPROVED");
  if(payload.length<90||payload.length>2048||
     signature.length!==64||
     !verify(null,payload,publicKey,signature))
    throw Error("HLP274_AUTH_ONLY_APPROVER_SIGNATURE_REQUIRED");
  let parsed:unknown;
  try{parsed=JSON.parse(payload.toString("utf8"));}
  catch{throw Error("HLP274_AUTH_ONLY_INVALID_APPROVAL");}
  if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))
    throw Error("HLP274_AUTH_ONLY_INVALID_APPROVAL");
  const p=parsed as Record<string,unknown>;
  if(Object.keys(p).sort().join(",")!==
       ["approvedAt","expiresAt","nonce","purpose","sourceSha","tenantId"].join(",")||
     p.purpose!=="HLP274_SYNTHETIC_IMAP_AUTH_ONLY_V1"||
     typeof p.sourceSha!=="string"||!sha.test(p.sourceSha)||
     p.sourceSha!==env.HLP274_BUILT_SOURCE_SHA||
     typeof p.tenantId!=="string"||!uuid.test(p.tenantId)||
     typeof p.nonce!=="string"||!/^[a-f0-9]{48}$/.test(p.nonce)||
     !Number.isSafeInteger(p.approvedAt)||!Number.isSafeInteger(p.expiresAt)||
     (p.approvedAt as number)>now||(p.approvedAt as number)<now-86400000||
     (p.expiresAt as number)<=now||(p.expiresAt as number)>now+86400000)
    throw Error("HLP274_AUTH_ONLY_APPROVAL_SCOPE_OR_EXPIRY_HOLD");
  return p as AuthOnlyReleaseAuthority;
}
export function validatePinnedApprovalPublicKey(pem:string):KeyObject{
  const key=createPublicKey(pem);
  if(key.asymmetricKeyType!=="ed25519")
    throw Error("HLP274_AUTH_ONLY_ED25519_TRUST_ROOT_REQUIRED");
  return key;
}


/** Authenticate a mailbox, then enforce its *current* tenant scope in SQL.
 * No verified human approval ever grants a cross-tenant mailbox login.
 */
export async function authenticateApprovedTenant(
  authenticate:(user:string,password:string)=>Promise<string|null>,
  lookup:(query:string,params:readonly string[])=>Promise<{rowCount:number|null}>,
  tenantId:string,user:string,password:string,
):Promise<string|null>{
  if(!uuid.test(tenantId))throw Error("HLP274_AUTH_ONLY_INVALID_TENANT_ID");
  const id=await authenticate(user,password);
  if(!id||!uuid.test(id))return null;
  const match=await lookup(
    "SELECT 1 FROM accounts a JOIN tenant_namespaces ns ON ns.id=a.namespace_id"+
    " WHERE a.id=$1 AND ns.id=$2 AND a.disabled_at IS NULL"+
    " AND (a.expires_at IS NULL OR a.expires_at>clock_timestamp())"+
    " AND ns.disabled_at IS NULL AND ns.deletion_fenced_at IS NULL",
    [id,tenantId]);
  return match.rowCount===1?id:null;
}
