/** Independent, signed, short-lived stop witness for the PRE-LOCK legacy
 * image. A database advisory lock cannot retroactively fence that image.
 * This record alone is not a replacement for the host operator check.
 */
import {
  createPublicKey,
  verify,
} from "node:crypto";
import {verifySoleOwnerRuntimeRecord} from "./sole-owner-runtime-authority.js";
const sha=/^[a-f0-9]{40}$/;
const id=/^[a-f0-9]{64}$/;
const verifiedStop=new WeakSet<object>();
export type VerifiedMirrorStopWitness=Readonly<{
  oldContainerId:string;capturedAt:number;expiresAt:number;
}>;
export function requireVerifiedMirrorStopWitness(
  proof:VerifiedMirrorStopWitness,now=Date.now(),
):VerifiedMirrorStopWitness{
  if(!proof||!verifiedStop.has(proof)||now>=proof.expiresAt)
    throw Error("HLP274_MIRROR_STOP_UNVERIFIED_OR_EXPIRED");
  return proof;
}

/** Owner-observed PRE-LOCK stop: restricted to one exact old container.
 * An owner-held record alone is not a host stop check; the executor must
 * independently verify Docker stopped=true and restart=no.
 */
export function verifySoleOwnerMirrorStopWitness(
  bytes:Buffer,exactSha:string,env:NodeJS.ProcessEnv,now=Date.now(),
):VerifiedMirrorStopWitness{
  const p=verifySoleOwnerRuntimeRecord(
    bytes,env,"HLP274_SOLE_OWNER_SYNTHETIC_MIRROR_STOP_V1",
    ["fencingEpoch","legacyMirrorStopped","oldContainerId","restartDisabled"],
    now);
  if(exactSha!==env.HLP274_BUILT_SOURCE_SHA||
     !id.test(env.HLP274_LEGACY_CONTAINER_ID??"")||
     p.oldContainerId!==env.HLP274_LEGACY_CONTAINER_ID||
     p.legacyMirrorStopped!==true||p.restartDisabled!==true||
     !Number.isSafeInteger(p.fencingEpoch)||
     (p.fencingEpoch as number)<1)
    throw Error("HLP274_SOLE_OWNER_MIRROR_STOP_OR_EPOCH_HOLD");
  const proof=Object.freeze({
    oldContainerId:p.oldContainerId as string,
    capturedAt:p.issuedAt as number,expiresAt:p.expiresAt as number,
  });
  verifiedStop.add(proof);
  return proof;
}
export function verifyMirrorStopWitness(
  bytes:Buffer,sig:Buffer,pem:string,exactSha:string,now=Date.now(),
):Readonly<{oldContainerId:string;capturedAt:number;expiresAt:number}>{
  if(!sha.test(exactSha)||bytes.length<100||bytes.length>2048||
     sig.length!==64)throw Error("HLP274_MIRROR_STOP_WITNESS_INVALID");
  let key;
  try{key=createPublicKey(pem);}
  catch{throw Error("HLP274_MIRROR_STOP_WITNESS_INVALID_KEY");}
  if(key.asymmetricKeyType!=="ed25519"||!verify(null,bytes,key,sig))
    throw Error("HLP274_MIRROR_STOP_SIGNATURE_REQUIRED");
  let p:Record<string,unknown>;
  try{p=JSON.parse(bytes.toString("utf8")) as Record<string,unknown>;}
  catch{throw Error("HLP274_MIRROR_STOP_WITNESS_INVALID_JSON");}
  if(!p||typeof p!=="object"||Array.isArray(p)||
     Object.keys(p).sort().join(",")!==
       ["capturedAt","expiresAt","nonce","oldContainerId","purpose","sourceSha"].join(",")||
     p.purpose!=="HLP274_LEGACY_MIRROR_STOPPED_V1"||
     p.sourceSha!==exactSha||typeof p.oldContainerId!=="string"||
     !id.test(p.oldContainerId)||typeof p.nonce!=="string"||
     !/^[a-f0-9]{48}$/.test(p.nonce)||
     !Number.isSafeInteger(p.capturedAt)||!Number.isSafeInteger(p.expiresAt)||
     (p.capturedAt as number)>now||(p.capturedAt as number)<now-600000||
     (p.expiresAt as number)<=now||(p.expiresAt as number)>now+600000)
    throw Error("HLP274_MIRROR_STOP_WITNESS_STALE_OR_WRONG_SCOPE");
  const proof=Object.freeze({oldContainerId:p.oldContainerId,
    capturedAt:p.capturedAt as number,expiresAt:p.expiresAt as number});
  verifiedStop.add(proof);
  return proof;
}
