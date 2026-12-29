/** HLP-274 cryptographically authorised production read-only shadow pilot.
 * Never enables native writes or the legacy SQL->Maildir mirror.
 * Runtime grant is opaque: a caller cannot manufacture one with an env flag.
 */
import {
  createPublicKey,
  verify,
} from "node:crypto";
import type {KeyObject} from "node:crypto";
const grants=new WeakMap<object,{tenantId:string;expiresAt:number}>();
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha=/^[a-f0-9]{40}$/;
export type NativePilotReadGrant=Readonly<{kind:"HLP274_VERIFIED_PRIVATE_READ_GRANT"}>;
export function issueVerifiedPilotReadGrant(
  bytes:Buffer,signature:Buffer,keyPem:string,
  env:NodeJS.ProcessEnv,now=Date.now(),
):NativePilotReadGrant{
  if(process.versions.node.split(".")[0]!=="24"||
     env.NODE_ENV!=="production"||
     env.GITHUB_ACTIONS==="true"||
     env.HLP251_NATIVE_SANDBOX_MODE||
     env.HLP274_RELEASE_TICKET!=="HLP-274"||
     !sha.test(env.HLP274_BUILT_SOURCE_SHA??""))
    throw Error("HLP274_NATIVE_PILOT_PRODUCTION_AUTH_REQUIRED");
  let key:KeyObject;
  try{key=createPublicKey(keyPem);}
  catch{throw Error("HLP274_NATIVE_PILOT_INVALID_TRUST_ROOT");}
  if(key.asymmetricKeyType!=="ed25519"||
     bytes.length<90||bytes.length>2048||signature.length!==64||
     !verify(null,bytes,key,signature))
    throw Error("HLP274_NATIVE_PILOT_SIGNATURE_REQUIRED");
  let raw:unknown;
  try{raw=JSON.parse(bytes.toString("utf8"));}
  catch{throw Error("HLP274_NATIVE_PILOT_INVALID_MANIFEST");}
  if(!raw||typeof raw!=="object"||Array.isArray(raw))
    throw Error("HLP274_NATIVE_PILOT_INVALID_MANIFEST");
  const p=raw as Record<string,unknown>;
  const fields=["approvedAt","expiresAt","nonce","purpose","sourceSha","tenantId"];
  if(Object.keys(p).sort().join(",")!==fields.join(","))
    throw Error("HLP274_NATIVE_PILOT_INVALID_FIELD_SET");
  if(p.purpose!=="HLP274_SYNTHETIC_NATIVE_READ_PILOT_V1")
    throw Error("HLP274_NATIVE_PILOT_PURPOSE_HOLD");
  if(p.sourceSha!==env.HLP274_BUILT_SOURCE_SHA)
    throw Error("HLP274_NATIVE_PILOT_SOURCE_HOLD");
  if(typeof p.tenantId!=="string"||!uuid.test(p.tenantId))
    throw Error("HLP274_NATIVE_PILOT_TENANT_HOLD");
  if(typeof p.nonce!=="string"||!/^[a-f0-9]{48}$/.test(p.nonce))
    throw Error("HLP274_NATIVE_PILOT_NONCE_HOLD");
  if(!Number.isSafeInteger(p.approvedAt)||!Number.isSafeInteger(p.expiresAt)||
     (p.approvedAt as number)>now||(p.approvedAt as number)<now-86400000||
     (p.expiresAt as number)<=now||(p.expiresAt as number)>now+86400000)
    throw Error("HLP274_NATIVE_PILOT_EXPIRY_HOLD");
  const grant=Object.freeze({kind:"HLP274_VERIFIED_PRIVATE_READ_GRANT"} as const);
  grants.set(grant,{tenantId:p.tenantId,expiresAt:p.expiresAt as number});
  return grant;
}
export function requireVerifiedPilotTenant(grant:unknown):string{
  if(!grant||typeof grant!=="object")
    throw Error("HLP274_NATIVE_PILOT_READ_AUTHORITY_MISSING");
  const tenant=grants.get(grant);
  if(!tenant||Date.now()>=tenant.expiresAt||
     process.env.NODE_ENV!=="production"||
     process.env.GITHUB_ACTIONS==="true")
    throw Error("HLP274_NATIVE_PILOT_READ_AUTHORITY_MISSING");
  return tenant.tenantId;
}
